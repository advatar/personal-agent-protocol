//! Company-side request authentication. A verified Session identifies an agent
//! request; clinical account authority must be independently established.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, DecodingKey, crypto,
    jwk::{Jwk, ThumbprintHash},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use url::Url;

const MAX_JWT: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid_session")]
    InvalidSession,
    #[error("version_unsupported")]
    VersionUnsupported,
    #[error("invalid_configuration")]
    InvalidConfiguration,
}

#[derive(Clone, Deserialize)]
pub struct ApprovedClient {
    pub client_id: String,
    pub client_name: String,
    pub jwks_uri: String,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
}

impl ApprovedClient {
    pub fn validate(&self) -> Result<(), Error> {
        let client = https_url(&self.client_id)?;
        let keys = https_url(&self.jwks_uri)?;
        if self.client_name.trim().is_empty()
            || client.origin() != keys.origin()
            || self.token_endpoint_auth_method != "private_key_jwt"
            || self.redirect_uris.iter().any(|uri| {
                https_url(uri).map_or(true, |url| url.origin() != client.origin())
                    && !Url::parse(uri).is_ok_and(|url| {
                        url.scheme() == "http"
                            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
                            && url.username().is_empty()
                            && url.password().is_none()
                            && url.fragment().is_none()
                    })
            })
        {
            return Err(Error::InvalidConfiguration);
        }
        Ok(())
    }
}

/// Only public keys fetched from an administrator-approved client's metadata
/// may construct this value. Tokens cannot provide their own operator trust.
#[derive(Clone)]
pub struct ClientKeys {
    pub client_id: String,
    keys: Vec<Jwk>,
}

impl ClientKeys {
    /// Authenticate a private_key_jwt against this approved operator. The caller
    /// must atomically consume (client_id, jti) in durable storage before use.
    pub fn verify_client_assertion(
        &self,
        token: &str,
        issuer: &str,
        now: i64,
    ) -> Result<String, Error> {
        self.verify_client_assertion_with_deadline(token, issuer, now)
            .map(|(id, _)| id)
    }

    /// Return the verified replay identity and its exclusive expiry (Unix seconds).
    pub fn verify_client_assertion_with_deadline(
        &self,
        token: &str,
        issuer: &str,
        now: i64,
    ) -> Result<(String, i64), Error> {
        #[derive(Deserialize)]
        struct Claims {
            iss: String,
            sub: String,
            aud: String,
            iat: i64,
            exp: i64,
            jti: String,
        }
        #[derive(Deserialize)]
        struct AssertionHeader {
            alg: String,
            kid: String,
            typ: Option<String>,
            crit: Option<Vec<String>>,
            b64: Option<bool>,
        }
        let (header, claims): (AssertionHeader, Claims) = parse(token)?;
        let algorithm = match header.alg.as_str() {
            "ES256" => Algorithm::ES256,
            "PS384" => Algorithm::PS384,
            _ => return Err(Error::InvalidSession),
        };
        if header.typ.as_deref().is_some_and(|typ| typ != "JWT")
            || header.crit.is_some_and(|values| !values.is_empty())
            || header.b64 == Some(false)
            || claims.iss != self.client_id
            || claims.sub != self.client_id
            || claims.aud != issuer
            || now < 0
            || claims.iat < 0
            || claims.iat > now.saturating_add(5)
            || claims.exp <= now
            || claims.exp <= claims.iat
            || claims.exp.saturating_sub(claims.iat) > 300
            || !opaque_id(&claims.jti)
            || claims.jti.len() < 16
        {
            return Err(Error::InvalidSession);
        }
        let key = self
            .keys
            .iter()
            .find(|key| key.common.key_id.as_deref() == Some(&header.kid))
            .ok_or(Error::InvalidSession)?;
        verify_signature(token, key, algorithm)?;
        Ok((claims.jti, claims.exp))
    }

    pub fn from_metadata(metadata: &ApprovedClient, jwks: &[u8]) -> Result<Self, Error> {
        metadata.validate()?;
        #[derive(Deserialize)]
        struct Set {
            keys: Vec<serde_json::Value>,
        }
        let set: Set = serde_json::from_slice(jwks).map_err(|_| Error::InvalidConfiguration)?;
        if jwks.len() > 100_000 || set.keys.is_empty() || set.keys.len() > 16 {
            return Err(Error::InvalidConfiguration);
        }
        let mut keys = Vec::new();
        let mut kids = std::collections::HashSet::new();
        for raw in set.keys {
            validate_public_key(&raw).map_err(|_| Error::InvalidConfiguration)?;
            let key: Jwk = serde_json::from_value(raw).map_err(|_| Error::InvalidConfiguration)?;
            let kid = key
                .common
                .key_id
                .as_deref()
                .filter(|kid| !kid.is_empty())
                .ok_or(Error::InvalidConfiguration)?;
            if !kids.insert(kid.to_owned()) {
                return Err(Error::InvalidConfiguration);
            }
            DecodingKey::from_jwk(&key).map_err(|_| Error::InvalidConfiguration)?;
            keys.push(key);
        }
        Ok(Self {
            client_id: metadata.client_id.clone(),
            keys,
        })
    }
}

#[derive(Clone)]
pub struct Verifier {
    company_id: String,
    max_age_seconds: i64,
    clock_skew_seconds: i64,
}

impl Verifier {
    pub fn new(company_id: &str) -> Result<Self, Error> {
        https_url(company_id)?;
        Ok(Self {
            company_id: company_id.into(),
            max_age_seconds: 60,
            clock_skew_seconds: 5,
        })
    }

    pub fn verify(
        &self,
        token: &str,
        method: &str,
        request_url: &str,
        keys: &ClientKeys,
        access: Option<AccessTokenBinding<'_>>,
        now: i64,
    ) -> Result<VerifiedSession, Error> {
        self.verify_with_deadline(token, method, request_url, keys, access, now)
            .map(|(session, _)| session)
    }

    /// Earliest exclusive expiry of the signed request and its operator delegation.
    pub fn verify_with_deadline(
        &self,
        token: &str,
        method: &str,
        request_url: &str,
        keys: &ClientKeys,
        access: Option<AccessTokenBinding<'_>>,
        now: i64,
    ) -> Result<(VerifiedSession, i64), Error> {
        let (header, claims): (Header, SessionClaims) = parse(token)?;
        if header.alg != "ES256"
            || header.typ != "poppy-session+jwt"
            || header
                .crit
                .as_ref()
                .is_some_and(|values| !values.is_empty())
            || header.b64 == Some(false)
            || claims.iss != keys.client_id
            || claims.aud != self.company_id
            || claims.htm != method
            || claims.htu != request_target(request_url)?
            || now < 0
            || claims.iat < 0
            || claims.iat > now.saturating_add(self.clock_skew_seconds)
            || claims.iat < now.saturating_sub(self.max_age_seconds)
            || !opaque_id(&claims.sid)
            || !opaque_id(&claims.sub)
            || !opaque_id(&claims.jti)
            || claims.agent_id.as_deref().is_some_and(|id| !opaque_id(id))
        {
            return Err(Error::InvalidSession);
        }

        let delegation = header.poppy_dlg.as_deref().ok_or(Error::InvalidSession)?;
        let (delegation_header, delegated): (Header, DelegationClaims) = parse(delegation)?;
        let algorithm = match delegation_header.alg.as_str() {
            "ES256" => Algorithm::ES256,
            "PS384" => Algorithm::PS384,
            _ => return Err(Error::InvalidSession),
        };
        if delegation_header.typ != "poppy-delegation+jwt"
            || delegation_header
                .crit
                .as_ref()
                .is_some_and(|values| !values.is_empty())
            || delegation_header.b64 == Some(false)
            || delegated.iss != claims.iss
            || delegated.exp <= now
            || delegated.iat < 0
            || delegated.iat > now.saturating_add(self.clock_skew_seconds)
            || delegated.exp <= delegated.iat
            || delegated.exp.saturating_sub(delegated.iat) > 86_400
            || !opaque_id(&delegated.jti)
        {
            return Err(Error::InvalidSession);
        }
        let root = keys
            .keys
            .iter()
            .find(|key| key.common.key_id.as_deref() == Some(delegation_header.kid.as_str()))
            .ok_or(Error::InvalidSession)?;
        verify_signature(delegation, root, algorithm)?;

        let raw_key = delegated.cnf.jwk;
        validate_public_key(&raw_key)?;
        if raw_key.get("kty").and_then(|v| v.as_str()) != Some("EC") {
            return Err(Error::InvalidSession);
        }
        let delegated_key: Jwk =
            serde_json::from_value(raw_key).map_err(|_| Error::InvalidSession)?;
        if header.kid != delegated_key.thumbprint(ThumbprintHash::SHA256) {
            return Err(Error::InvalidSession);
        }
        verify_signature(token, &delegated_key, Algorithm::ES256)?;

        match access {
            None if claims.ath.is_none() => {}
            Some(access)
                if access.client_id == claims.iss
                    && claims.ath.as_deref()
                        == Some(
                            URL_SAFE_NO_PAD
                                .encode(Sha256::digest(access.token.as_bytes()))
                                .as_str(),
                        ) => {}
            _ => return Err(Error::InvalidSession),
        }
        let deadline = delegated.exp.min(
            claims
                .iat
                .saturating_add(self.max_age_seconds)
                .saturating_add(1),
        );
        Ok((
            VerifiedSession {
                client_id: claims.iss,
                session_id: claims.sid,
                user_id: claims.sub,
                agent_id: claims.agent_id,
                request_id: claims.jti,
                issued_at: claims.iat,
            },
            deadline,
        ))
    }
}

/// Supply only after independent OAuth validation, including audience, expiry,
/// revocation and scopes. This verifier does not validate account authority.
pub struct AccessTokenBinding<'a> {
    pub token: &'a str,
    pub client_id: &'a str,
}

#[derive(Clone, Serialize)]
pub struct VerifiedSession {
    pub client_id: String,
    pub session_id: String,
    pub user_id: String,
    pub agent_id: Option<String>,
    pub request_id: String,
    pub issued_at: i64,
}

#[derive(Deserialize)]
struct Header {
    typ: String,
    alg: String,
    kid: String,
    poppy_dlg: Option<String>,
    crit: Option<Vec<String>>,
    b64: Option<bool>,
}

#[derive(Deserialize)]
struct SessionClaims {
    iss: String,
    aud: String,
    sid: String,
    sub: String,
    htm: String,
    htu: String,
    iat: i64,
    jti: String,
    agent_id: Option<String>,
    ath: Option<String>,
}

#[derive(Deserialize)]
struct DelegationClaims {
    iss: String,
    iat: i64,
    exp: i64,
    jti: String,
    cnf: Confirmation,
}
#[derive(Deserialize)]
struct Confirmation {
    jwk: serde_json::Value,
}

fn parse<H: DeserializeOwned, C: DeserializeOwned>(token: &str) -> Result<(H, C), Error> {
    if token.len() > MAX_JWT {
        return Err(Error::InvalidSession);
    }
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(Error::InvalidSession);
    }
    let header = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| Error::InvalidSession)?;
    let claims = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| Error::InvalidSession)?;
    Ok((
        serde_json::from_slice(&header).map_err(|_| Error::InvalidSession)?,
        serde_json::from_slice(&claims).map_err(|_| Error::InvalidSession)?,
    ))
}

fn verify_signature(token: &str, jwk: &Jwk, algorithm: Algorithm) -> Result<(), Error> {
    let key = DecodingKey::from_jwk(jwk).map_err(|_| Error::InvalidSession)?;
    let (message, signature) = token.rsplit_once('.').ok_or(Error::InvalidSession)?;
    if !crypto::verify(signature, message.as_bytes(), &key, algorithm)
        .map_err(|_| Error::InvalidSession)?
    {
        return Err(Error::InvalidSession);
    }
    Ok(())
}

fn opaque_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

pub fn request_target(url: &str) -> Result<String, Error> {
    let mut url = https_url(url).map_err(|_| Error::InvalidSession)?;
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.into())
}

pub fn https_url(value: &str) -> Result<Url, Error> {
    let url = Url::parse(value).map_err(|_| Error::InvalidConfiguration)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::InvalidConfiguration);
    }
    Ok(url)
}

fn validate_public_key(raw: &serde_json::Value) -> Result<(), Error> {
    if ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
        .iter()
        .any(|field| raw.get(field).is_some())
        || raw
            .get("use")
            .is_some_and(|value| value.as_str() != Some("sig"))
        || raw.get("key_ops").is_some_and(|value| {
            value
                .as_array()
                .is_none_or(|ops| !ops.iter().any(|op| op.as_str() == Some("verify")))
        })
    {
        return Err(Error::InvalidSession);
    }
    let algorithm = match raw.get("kty").and_then(|value| value.as_str()) {
        Some("EC") => {
            if raw.get("crv").and_then(|value| value.as_str()) != Some("P-256")
                || ["x", "y"].iter().any(|field| {
                    raw.get(field)
                        .and_then(|value| value.as_str())
                        .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
                        .is_none_or(|value| value.len() != 32)
                })
            {
                return Err(Error::InvalidSession);
            }
            "ES256"
        }
        Some("RSA") => {
            if raw
                .get("n")
                .and_then(|value| value.as_str())
                .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
                .is_none_or(|value| !(256..=512).contains(&value.len()))
            {
                return Err(Error::InvalidSession);
            }
            "PS384"
        }
        _ => return Err(Error::InvalidSession),
    };
    if raw
        .get("alg")
        .is_some_and(|value| value.as_str() != Some(algorithm))
    {
        return Err(Error::InvalidSession);
    }
    Ok(())
}

/// Untrusted registry-selection hint. The returned value must match an approved
/// client before metadata is fetched; only verify() establishes identity.
pub fn client_id_hint(token: &str) -> Result<String, Error> {
    let (_, claims): (Header, SessionClaims) = parse(token)?;
    Ok(claims.iss)
}

pub fn verify_version(version: &str) -> Result<(), Error> {
    if version == "1.0" {
        Ok(())
    } else {
        Err(Error::VersionUnsupported)
    }
}
