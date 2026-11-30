// Generate fresh, non-production requests using the upstream validator's actual
// signing code. Output contains public keys and short-lived test tokens only.
import {
    signJwt,
    signPs384,
    generateKey,
    generateRsaKey,
    signDelegation,
    signSessionJwt,
    randomId,
} from "../../../kit/company/validate/jose.ts";

const clientId = "https://agent.example/agent.json";
const companyId = "https://providehr.example";
const endpoint = companyId + "/v1/poppy/capabilities";
const now = Math.floor(Date.now() / 1000);
const delegated = await generateKey();
const metadata = {
    client_id: clientId,
    client_name: "Synthetic test agent",
    jwks_uri: "https://agent.example/jwks.json",
    redirect_uris: ["http://127.0.0.1:8400/callback"],
    token_endpoint_auth_method: "private_key_jwt",
};
const cases: unknown[] = [];
for (const root of [await generateKey(), await generateRsaKey()]) {
    root.publicJwk.kid = "operator-key";
    const delegation = await signDelegation({
        root,
        delegated: delegated.publicJwk,
        iss: clientId,
        iat: now - 10,
        lifetime: 600,
    });
    const common = {
        key: delegated,
        delegation,
        iss: clientId,
        aud: companyId,
        sid: randomId(),
        sub: randomId(),
        method: "GET",
        url: endpoint,
        iat: now,
    };
    const token = await signSessionJwt(common);
    const assertionClaims = {
        iss: clientId,
        sub: clientId,
        aud: companyId + "/poppy",
        iat: now,
        exp: now + 120,
        jti: randomId(),
    };
    const assertion = (claims: Record<string, unknown>) =>
        (root.publicJwk.kty === "RSA" ? signPs384 : signJwt)(
            {
                typ: "JWT",
                alg: root.publicJwk.kty === "RSA" ? "PS384" : "ES256",
                kid: "operator-key",
            },
            claims,
            root.privateKey,
        );

    cases.push({
        assertion: await assertion(assertionClaims),
        invalidAssertions: await Promise.all(
            [
                { ...assertionClaims, aud: companyId + "/poppy/oauth/token" },
                { ...assertionClaims, sub: "other-client" },
                { ...assertionClaims, exp: now },
                { ...assertionClaims, exp: now + 600 },
                { ...assertionClaims, iat: now + 60 },
                { ...assertionClaims, jti: "short" },
            ].map(assertion),
        ),
        name: root.publicJwk.kty,
        now,
        metadata,
        jwks: { keys: [root.publicJwk] },
        token,
        shortDelegation: await signSessionJwt({ ...common, delegation: await signDelegation({ root, delegated: delegated.publicJwk, iss: clientId, iat: now, lifetime: 3 }) }),
        signedIn: await signSessionJwt({ ...common, accessToken: "synthetic-oauth-token" }),
        negatives: [
            await signSessionJwt({ ...common, aud: "https://other.example" }),
            await signSessionJwt({ ...common, method: "POST" }),
            await signSessionJwt({ ...common, url: companyId + "/other" }),
            await signSessionJwt({ ...common, iat: now - 61 }),
            await signSessionJwt({ ...common, iat: now + 60 }),
            await signSessionJwt({ ...common, delegation: null }),
            await signSessionJwt({ ...common, typ: "JWT" }),
            await signSessionJwt({ ...common, kid: "wrong-key" }),
        ],
    });
}
console.log(JSON.stringify(cases));
