# Crypto-agile `(kid, alg)` JWT key ring, zero-downtime rotation, and OIDC discovery

Extends [ADR-0004](0004-hkdf-single-secret.md) for standalone SSO deployments with zero-downtime key rotation and stateless downstream JWKS verification:

- **Per-generation HKDF secrets**: `JWT_SECRET_KEY` signs new tokens; optional `JWT_PREVIOUS_SECRET_KEYS` stay verification-only in the key ring and JWKS until retired.
- **Deterministic `kid` across stateless HA replicas**: access key IDs derive from RFC 7638 / RFC 8037 / RFC 9964 JWK thumbprints and refresh key IDs from domain-separated HKDF, so replicas produce identical `kid` values without shared state or extra env vars.
- **Strict `(kid, alg)` pinning**: every minted JWT carries `kid` and `alg`; verification looks up `(kid, alg)` and pins validation to that algorithm, preventing algorithm-confusion attacks.
- **Single issuer source of truth**: `iss` and `/.well-known/openid-configuration` both derive from `AUTH_PUBLIC_URL` (no separate `JWT_ISSUER` env var) so discovery metadata and minted tokens cannot drift.
- **Crypto-agility without domain crypto deps**: `SigningAlg` and `PublicJwk` live in `domain-auth` as pure data ([ADR-0005](0005-claims-data-behavior-split.md)), allowing new algorithms (such as post-quantum `ML-DSA` / `kty: "AKP"`) without changing port contracts.
