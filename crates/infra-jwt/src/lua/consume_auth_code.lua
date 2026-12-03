local status = redis.call('HGET', KEYS[1], 'status')
if not status then
    return {'not_found'}
end
if status == 'pending' then
    local vals = redis.call('HMGET', KEYS[1],
        'user_id', 'username', 'client_id', 'redirect_uri', 'code_challenge', 'scope', 'nonce', 'issued_at_ms')
    local cutoff = redis.call('GET', 'user_revoked_before:' .. vals[1])
    if cutoff then
        local cutoff_ms = tonumber(cutoff)
        if cutoff_ms < 10000000000 then
            cutoff_ms = cutoff_ms * 1000
        end
        if tonumber(vals[8] or '0') <= cutoff_ms then
            redis.call('DEL', KEYS[1])
            return {'not_found'}
        end
    end
    redis.call('DEL', KEYS[1])
    redis.call('HSET', KEYS[1],
        'status', 'consumed',
        'user_id', vals[1],
        'minted_family_id', ARGV[1]
    )
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
    return {'consumed', vals[1], vals[2], vals[3], vals[4], vals[5], vals[6] or '', vals[7] or '', vals[8] or '0'}
else
    local vals = redis.call('HMGET', KEYS[1], 'user_id', 'minted_family_id')
    return {'replayed', vals[1] or '', vals[2] or ''}
end
