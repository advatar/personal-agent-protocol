## Poppy OAuth operator client assertions

- [x] Verify ES256/PS384 private_key_jwt with independent upstream signer tests.
- [x] Verify build and commit/push owned runtime support. Rust tests and Clippy pass; TypeScript and static build pass. Tracks ProvidEHR #2665.

# ProvidEHR Company runtime

Tracking is in the ProvidEHR issue for the Poppy entry point (this fork has issues disabled).

- [x] Verify ES256/PS384 operator delegations and ES256 request signatures.
- [x] Enforce client, Company, request, time and token binding.
- [x] Qualify with the unchanged upstream validator's signing implementation; Rust tests and Clippy pass. All 121 upstream kit tests, TypeScript, formatting and static-site build pass.
- [ ] Wire opt-in public discovery and capability verification into ProvidEHR.
- [ ] Record workforce OAuth, patient authorization and Epic production dependencies.
