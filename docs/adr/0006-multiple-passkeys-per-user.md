# Multiple passkeys per user, managed by the account owner

Users may hold multiple WebAuthn credentials. Key design choices:

1. **Token-scoped management on dedicated endpoints**: add, list, and remove operations live under `/v1/auth/credentials/*` (not overloaded onto unauthenticated `/v1/auth/register/*`) and derive user identity strictly from Bearer token claims, never the request body, closing username-only account-takeover paths.
2. **Last-credential removal is refused (`Conflict`)**: an active user with zero credentials cannot log in or re-register, so the repository locks the user row inside a transaction before checking the remaining count and deleting.
3. **Removing a credential does not revoke active sessions**: sessions are independent JWT grants ([ADR-0003](0003-auth-token-strategy.md)); credential removal governs future logins only.
4. **No cap on credentials per user**: credential enrollment requires an authenticated Bearer token, so an artificial per-user cap is deliberately omitted.
