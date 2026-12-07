INSERT INTO recovery_state (user_id, attempts, locked_until, last_rotated_at)
VALUES ($1, 1, NULL, NULL)
ON CONFLICT (user_id) DO UPDATE SET
    attempts = recovery_state.attempts + 1,
    locked_until = CASE
        WHEN recovery_state.attempts + 1 >= $2
        THEN NOW() + (LEAST(3600, 30 * POWER(2, LEAST(recovery_state.attempts + 1 - $2, 10)))::bigint * INTERVAL '1 second')
        ELSE recovery_state.locked_until
    END
RETURNING attempts, locked_until;
