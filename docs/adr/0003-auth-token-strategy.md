# Auth token strategy: stateless access token, stateful refresh token with family-based reuse detection

Access tokens are EdDSA-signed, stateless, 5 minute TTL — no Redis lookup, verified by signature
alone, kept short-lived to bound the blast radius of a leaked token without paying a Redis
round-trip on every request. Central SSO access tokens carry `typ: "JWT"`, while OAuth 2.1
client-bound access tokens (`aud = client_id`) carry RFC 9068 `typ: "at+jwt"` so downstream client
tokens can never be accepted by central `/v1/auth/*` account-management endpoints.

Refresh tokens are HS256-signed, stateful, 24 hour TTL, always validated against Redis so they can
be revoked before expiry. Each `Session` (`session:{jti}`) and `Family` (`family:{family_id}`) is
stored as a Redis Hash bound to `(UserId, client_id)` (namespaced as `sso` for central browser
sessions vs `client:{client_id}` for OAuth 2.1 clients), with `family:{family_id}` tracking the
current head `jti`. Refresh rotation runs atomically in Redis (compare-and-rotate on the family's
head `jti`, verifying `(UserId, client_id)` binding and millisecond `user_revoked_before` cutoff);
a refresh token presented after rotation, concurrently against an already-rotated head, or with a
mismatched `client_id` is treated as replay and triggers `revoke_family`, killing the entire chain
rather than just the one token.
