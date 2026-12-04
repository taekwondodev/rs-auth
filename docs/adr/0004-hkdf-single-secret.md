# Single JWT secret via HKDF, not two env vars

`JWT_SECRET_KEY` is the single active master secret in the environment. `infra-jwt` derives independent signing keys from it via HKDF rather than requiring operators to manage and rotate separate access and refresh secrets in lockstep.

Extended by [ADR-0009](0009-crypto-agile-jwt-keyring.md) to support verification-only `JWT_PREVIOUS_SECRET_KEYS` during zero-downtime key rotation.
