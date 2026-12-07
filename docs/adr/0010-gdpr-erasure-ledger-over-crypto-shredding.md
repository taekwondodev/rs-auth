# GDPR backup erasure via zero-PII erasure ledger, not per-user DEK crypto-shredding

GDPR Art. 17 erasure across PostgreSQL backups combines retention-bounded AEAD-encrypted dumps with a durable, zero-PII `ErasureLedger` stored outside PostgreSQL and replayed automatically on restore, rather than per-user DEK crypto-shredding.

## Why per-user DEK crypto-shredding was rejected

- **Hot-path overhead and schema breakage**: encrypting PII columns (`username`, `credentials.name`, `credentials.passkey`) per user requires blind-indexed lookups plus extra key fetches and AEAD decryptions on every login and OAuth refresh. Encrypting only `credentials.passkey` leaves human-identifying PII in plaintext in backups.
- **Disaster-recovery fragility**: crypto-shredding requires a separate, un-versioned key store with no historical backups (older key snapshots resurrect erased DEKs); losing or corrupting that single key snapshot locks out all living users even when intact database dumps exist.

## Invariants and accepted consequences

- **Fail-closed erase order**: revoke Redis sessions, write an idempotent `erasure-ledger/<user_id>.json` record to the S3-compatible object store outside PostgreSQL, and only then hard-delete the `users` row (aborting the DB delete if the S3 write fails). Storing the ledger in S3 keeps `rs-auth` 100% stateless (zero mounted PVCs, enabling `RollingUpdate` even at `replicas: 1`) while surviving total PostgreSQL PVC loss.
- **Atomic restore and replay**: `rs-auth restore` pipes decrypted `pg_restore` SQL and the erasure-ledger `DELETE FROM public.users` inside one `psql --single-transaction` session so erased users can never resurrect even on crash.
- **Safe pruning order**: prune expired S3 backup archives (`backups/`) first, then delete ledger objects strictly older than the oldest surviving backup (with a 1h clock-skew safety margin).
- **Ephemeral state**: Redis is never backed up, and stateless access tokens expire naturally within their short TTL ([ADR-0003](0003-auth-token-strategy.md)).
