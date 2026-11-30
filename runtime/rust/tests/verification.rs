use poppy_company::{AccessTokenBinding, ApprovedClient, ClientKeys, Error, Verifier};
use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize)]
struct Vector {
    assertion: String,
    #[serde(rename = "invalidAssertions")]
    invalid_assertions: Vec<String>,
    name: String,
    now: i64,
    metadata: ApprovedClient,
    jwks: serde_json::Value,
    token: String,
    #[serde(rename = "signedIn")]
    signed_in: String,
    negatives: Vec<String>,
}

#[test]
fn upstream_validator_signatures_are_verified_without_sharing_signing_code() {
    let output = Command::new("node")
        .arg("tests/vectors.ts")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("Node 22.18+ is required");
    assert!(output.status.success(), "vector generator failed");
    let vectors: Vec<Vector> = serde_json::from_slice(&output.stdout).expect("generated vectors");
    assert_eq!(vectors.len(), 2);
    let verifier = Verifier::new("https://providehr.example").unwrap();
    for vector in vectors {
        let keys =
            ClientKeys::from_metadata(&vector.metadata, &serde_json::to_vec(&vector.jwks).unwrap())
                .unwrap();
        assert!(
            keys.verify_client_assertion(
                &vector.assertion,
                "https://providehr.example/poppy",
                vector.now
            )
            .is_ok()
        );
        for assertion in &vector.invalid_assertions {
            assert!(
                keys.verify_client_assertion(
                    assertion,
                    "https://providehr.example/poppy",
                    vector.now
                )
                .is_err()
            );
        }
        assert!(
            keys.verify_client_assertion(
                &vector.assertion,
                "https://other.example/poppy",
                vector.now
            )
            .is_err()
        );
        let verify = |token: &str| {
            verifier.verify(
                token,
                "GET",
                "https://providehr.example/v1/poppy/capabilities",
                &keys,
                None,
                vector.now,
            )
        };
        assert!(verify(&vector.token).is_ok(), "{}", vector.name);
        for token in &vector.negatives {
            assert!(verify(token).is_err(), "{}", vector.name);
        }
        assert!(verify(&vector.signed_in).is_err());
        assert!(
            verifier
                .verify(
                    &vector.signed_in,
                    "GET",
                    "https://providehr.example/v1/poppy/capabilities",
                    &keys,
                    Some(AccessTokenBinding {
                        token: "synthetic-oauth-token",
                        client_id: &keys.client_id
                    }),
                    vector.now
                )
                .is_ok()
        );
        assert!(
            verifier
                .verify(
                    &vector.signed_in,
                    "GET",
                    "https://providehr.example/v1/poppy/capabilities",
                    &keys,
                    Some(AccessTokenBinding {
                        token: "other-token",
                        client_id: &keys.client_id
                    }),
                    vector.now
                )
                .is_err()
        );
        assert_eq!(
            poppy_company::verify_version("2.0"),
            Err(Error::VersionUnsupported)
        );
    }
}

#[test]
fn metadata_identity_and_public_key_boundaries() {
    let metadata = ApprovedClient {
        client_id: "https://agent.example/agent.json".into(),
        client_name: "Fixture".into(),
        jwks_uri: "https://other.example/keys".into(),
        redirect_uris: vec![],
        token_endpoint_auth_method: "private_key_jwt".into(),
    };
    assert!(metadata.validate().is_err());
    assert!(ClientKeys::from_metadata(&metadata, br#"{"keys":[]}"#).is_err());
    assert!(Verifier::new("http://providehr.example").is_err());
}
