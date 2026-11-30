# Company request verification

This library implements Poppy 1.0 delegated Session signature verification.
The upstream specification and validator remain unmodified.

The host first approves an exact client metadata identity, fetches its metadata
and public keys with safe networking, validates it with ApprovedClient and
ClientKeys, and then calls Verifier on the actual method and configured public
request URL. ES256 and PS384 operator delegations are accepted. Session
signatures use ES256. Unsupported versions and invalid signatures have stable
errors that carry no tokens or clinical data.

AccessTokenBinding must be constructed only after the host independently
validates the OAuth token's audience, client, scopes, expiry and revocation.
Verification checks ath and client binding. A successful verification supplies
request identity. Clinical permissions remain the host's responsibility.

Replay rejection, Session-owned state and rate limits belong to the host's
shared storage and policy layer. The first ProvidEHR consumer is a stateless
public capability probe. It issues no grants and admits no patient data.

Run cargo test --manifest-path runtime/rust/Cargo.toml from the fork.
The integration test invokes Node 22.18+ to create fresh ES256 and PS384 requests
using kit/company/validate/jose.ts. No private key fixture is stored.

The ProvidEHR implementation plan and remaining workforce OAuth, patient
delegation, disclosure, Epic and review milestones are tracked in
https://github.com/advatar/ProvidEHR/issues/2654.
