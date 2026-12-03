# GDPR backup erasure via zero-PII erasure ledger, not per-user DEK crypto-shredding

GDPR Art. 17 erasure across PostgreSQL backups is guaranteed by combining retention-bounded AEAD-encrypted dumps with a durable, zero-PII erasure ledger (`ErasureLedger`) stored outside PostgreSQL and automatically replayed on restore, rather than encrypting rows with per-user data-encryption keys (DEKs).

## Why crypto-shredding was rejected

- **Hot-path overhead:** `rs-auth` optimizes token verification, OAuth/SSO refresh (`get_oauth_refresh_context`), and passkey login. Encrypting every PII field (`users.username`, `credentials.name`, `credentials.passkey`) with a per-user DEK would require blind-indexed username lookups plus extra key fetches and AEAD decryptions on every login and refresh (since `username` is minted into JWT claims). Encrypting only `credentials.passkey` (the original Issue #10 proposal) leaves the actual human-identifying PII (`username` and passkey labels) in plaintext in backups.
- **Disaster-recovery fragility:** Crypto-shredding requires a second, un-versioned key backup stream with no historical retention (otherwise older key backups resurrect erased DEKs). Corrupting or losing that single key snapshot locks out every living user even when intact database dumps exist.

## Constraints and accepted consequences

- **Fail-closed write order:** Account erasure revokes all active Redis sessions, fsync-appends `(user_id, deleted_at)` to `ErasureLedger` outside PostgreSQL, and only then hard-deletes the `users` row (cascading `credentials`, `recovery_codes`, `recovery_state`, and `user_app_access`). If the ledger write fails, the database delete aborts.
- **Safe pruning invariant:** Backup retention prunes expired dumps first and only removes ledger entries strictly older than the oldest surviving backup (with a safety margin), eliminating dump-window and clock-skew races.
- **Redis remains unbacked:** Ephemeral TTL state is never backed up, so revoked sessions cannot resurrect.
- **Stateless JWTs:** Short-lived access tokens verified offline via JWKS expire naturally within their TTL ([ADR-0003](0003-auth-token-strategy.md)).
