INSERT INTO recovery_state (user_id, attempts, locked_until, last_rotated_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (user_id) DO UPDATE SET
    attempts = EXCLUDED.attempts,
    locked_until = EXCLUDED.locked_until,
    last_rotated_at = COALESCE(EXCLUDED.last_rotated_at, recovery_state.last_rotated_at);
