redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1],
    'status', 'pending',
    'user_id', ARGV[2],
    'username', ARGV[3],
    'client_id', ARGV[4],
    'redirect_uri', ARGV[5],
    'code_challenge', ARGV[6],
    'scope', ARGV[7],
    'nonce', ARGV[8],
    'issued_at_ms', ARGV[9]
)
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
return 1
