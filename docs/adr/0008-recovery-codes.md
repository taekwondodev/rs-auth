# Account recovery via recovery codes (lost all authenticators)

WebAuthn private keys are non-extractable by design, so losing every authenticator permanently locks out an active user ([ADR-0006](0006-multiple-passkeys-per-user.md)).

## Decisions

1. **Offline single-use recovery codes**: users opt in to generating a high-entropy batch shown once and stored only as per-code salted SHA-256 hashes. Generation and rotation require Bearer authentication (identity from claims); rotation enforces a cooldown while initial generation does not.
2. **Durable Postgres lockout, recovery path only**: brute-force lockout lives in PostgreSQL (not Redis) so restarts never reset lockout state, and applies solely to recovery without blocking normal passkey login.
3. **Non-oracle failure response**: unknown username, invalid code, missing batch, and active lockout all return a single generic `Unauthorized`.
4. **Re-enrollment only, atomic completion, full session revocation**: recovery never mints tokens directly. `/begin` validates the code and updates lockout without burning the batch; `/finish` atomically enrolls a fresh passkey, invalidates the entire remaining batch, resets lockout/cooldown state, and revokes all active user sessions/families (closing the 24h refresh window on lost devices).
5. **Ephemeral challenges in Redis**: short-lived recovery WebAuthn ceremony challenges live in Redis alongside other TTL-bounded ceremony state, while durable codes and lockout stay in PostgreSQL.
