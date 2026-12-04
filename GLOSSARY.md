# Glossary

Canonical domain vocabulary for `rs-auth`. Use these terms in code, docs, and specs; avoid the listed synonyms.

- **UserId**: Cross-context user identifier owned by `domain-shared`. _Avoid_: User (that is `domain-auth`'s entity).
- **Session**: A single active refresh-token grant bound to `(UserId, client_id)` or central `sso`. _Avoid_: token, JTI.
- **Family**: The rotation chain of refresh tokens minted from one login or OAuth grant. _Avoid_: chain, lineage.
- **Reuse detection**: Verifying that a presented refresh token matches its active session and family head, revoking the entire `Family` on replay or client mismatch. _Avoid_: replay check.
- **Credential**: A single WebAuthn passkey bound to a user. _Avoid_: passkey (marketing term), key, device.
