# rs-server

Authentication service: WebAuthn passkey + JWT (EdDSA access, HS256 refresh) auth, built as a hexagonal-architecture Cargo workspace.

## Language

**UserId**:
Cross-context identifier for "which user", living in the `domain-shared` crate so other bounded contexts can reference a user without depending on `domain-auth`. See ADR-0001/`domain-shared`'s scope rule in `AGENTS.md`.
_Avoid_: User (that's `domain-auth`'s entity, not the shared-kernel identifier)

**Session**:
A single active refresh-token grant, tracked in Redis as a Hash at `session:{jti} → { user_id, client_id, family_id }` with a TTL, binding each refresh token to `(UserId, client_id)` (or the `sso` namespace for central browser sessions); deleting the key invalidates that specific token.
_Avoid_: token, JTI (JTI is the technical field a session is keyed by, not the domain concept)

**Family**:
The rotation chain of refresh tokens issued from one login or OAuth grant, tracked in Redis as a Hash at `family:{family_id} → { jti, user_id, client_id }`. Reuse of a token outside its family's current head, or with a mismatched `(UserId, client_id)` binding, signals replay and triggers revocation of the whole chain. See ADR-0003.
_Avoid_: chain, lineage

**Reuse detection**:
The check that a presented refresh token's `session:{jti}` still exists in Redis and matches the expected `(UserId, client_id, family_id)` binding; a valid JWT with a missing session or mismatched client binding means replay or cross-client misuse, and triggers `revoke_family`.
_Avoid_: replay check

**Credential**:
A single WebAuthn passkey bound to a user, stored as one row in `credentials` (keyed by the raw credential id). A user holds many credentials; the add/list/remove flows under `/v1/auth/credentials/*` manage them, always scoped to the authenticated `UserId` from the token.
_Avoid_: passkey (the marketing term), key, device
