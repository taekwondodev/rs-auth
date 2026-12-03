if redis.call('EXISTS', KEYS[4]) == 1 then
    return 0
end
local cutoff = redis.call('GET', KEYS[5])
if cutoff then
    local cutoff_ms = tonumber(cutoff)
    if cutoff_ms < 10000000000 then
        cutoff_ms = cutoff_ms * 1000
    end
    if tonumber(ARGV[6]) <= cutoff_ms then
        return 0
    end
end
local ttl = tonumber(ARGV[1])
redis.call('DEL', KEYS[1], KEYS[2])
redis.call('HSET', KEYS[1], 'user_id', ARGV[4], 'client_id', ARGV[5], 'family_id', ARGV[3], 'issued_at_ms', ARGV[6])
redis.call('EXPIRE', KEYS[1], ttl)
redis.call('HSET', KEYS[2], 'jti', ARGV[2], 'user_id', ARGV[4], 'client_id', ARGV[5])
redis.call('EXPIRE', KEYS[2], ttl)
redis.call('SADD', KEYS[3], ARGV[3])
local cur_ttl = redis.call('TTL', KEYS[3])
if cur_ttl < 0 or cur_ttl < ttl then
    redis.call('EXPIRE', KEYS[3], ttl)
end
return 1
