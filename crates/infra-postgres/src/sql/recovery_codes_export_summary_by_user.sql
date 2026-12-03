SELECT
    COUNT(*)::BIGINT AS total_count,
    COUNT(*) FILTER (WHERE NOT used)::BIGINT AS remaining_count,
    (SELECT rs.last_rotated_at FROM recovery_state rs WHERE rs.user_id = $1) AS last_rotated_at
FROM recovery_codes
WHERE user_id = $1;
