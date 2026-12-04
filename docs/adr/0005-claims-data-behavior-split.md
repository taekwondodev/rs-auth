# Claims data and crypto logic split across crates

`AccessTokenClaims` and `RefreshTokenClaims` live in `domain-auth` as plain data without encode/decode methods; `infra-jwt::JwtCrypto` owns all signing, verification, HKDF, and key-encoding operations.

This keeps `domain-auth` free of JWT and asymmetric crypto dependencies (enforced by `tests/architecture_invariants.rs::workspace_dependency_direction`) and allows adding claim fields without changing `infra-jwt` unless validation rules change.
