# Single JWT secret via HKDF, not two env vars

`JWT_SECRET_KEY` is the only auth secret in the environment; `infra-jwt` derives two independent
keys from it via HKDF — one for access-token EdDSA signing, one for refresh-token HS256 signing —
rather than requiring two separate secrets to configure and rotate.

> Extended by [ADR-0009](0009-crypto-agile-jwt-keyring.md): optional `JWT_PREVIOUS_SECRET_KEYS`
> may be configured alongside `JWT_SECRET_KEY` to retain verification-only keys during zero-downtime
> rotation windows while keeping single-secret-per-generation HKDF derivation.
