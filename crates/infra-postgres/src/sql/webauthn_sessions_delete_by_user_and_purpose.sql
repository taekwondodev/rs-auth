DELETE FROM webauthn_sessions WHERE user_id = $1 AND purpose = $2;
