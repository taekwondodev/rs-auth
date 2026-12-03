-- Allow RFC 9964 post-quantum ML-DSA-44 and ML-DSA-65 signing algorithms on OAuth clients.

ALTER TABLE oauth_clients
    DROP CONSTRAINT IF EXISTS oauth_clients_signing_alg_check,
    ADD CONSTRAINT oauth_clients_signing_alg_check
        CHECK (signing_alg IN ('EdDSA', 'ML-DSA-44', 'ML-DSA-65'));
