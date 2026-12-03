-- Ephemeral 60-second WebAuthn ceremony challenges moved to Redis (SET EX / GETDEL).
DROP TABLE IF EXISTS webauthn_sessions;
