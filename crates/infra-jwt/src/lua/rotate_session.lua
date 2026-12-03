local function revoke_current()
    local fam_type = redis.call('TYPE', KEYS[3]).ok
    local head_jti = nil
    if fam_type == 'hash' then
        head_jti = redis.call('HGET', KEYS[3], 'jti')
    elseif fam_type == 'string' then
        head_jti = redis.call('GET', KEYS[3])
    end
    if head_jti then
        redis.call('DEL', 'session:' .. head_jti)
    end
    redis.call('DEL', KEYS[1], KEYS[3])
    redis.call('SREM', KEYS[4], ARGV[3])
    redis.call('SETEX', KEYS[5], tonumber(ARGV[7]), '1')
end

if redis.call('EXISTS', KEYS[5]) == 1 then
    revoke_current()
    return 0
end
if redis.call('TYPE', KEYS[1]).ok ~= 'hash' or redis.call('TYPE', KEYS[3]).ok ~= 'hash' then
    revoke_current()
    return 0
end

local s = redis.call('HMGET', KEYS[1], 'user_id', 'client_id', 'family_id', 'issued_at_ms')
local f = redis.call('HMGET', KEYS[3], 'jti', 'user_id', 'client_id')
if not s[1] or not f[1] then
    revoke_current()
    return 0
end
if s[1] ~= ARGV[4] or s[2] ~= ARGV[5] or s[3] ~= ARGV[3] then
    revoke_current()
    return 0
end
if f[1] ~= ARGV[1] or f[2] ~= ARGV[4] or f[3] ~= ARGV[5] then
    revoke_current()
    return 0
end

local cutoff = redis.call('GET', KEYS[6])
if cutoff then
    local cutoff_ms = tonumber(cutoff)
    if cutoff_ms < 10000000000 then
        cutoff_ms = cutoff_ms * 1000
    end
    local old_issued = tonumber(s[4] or '0')
    if old_issued <= cutoff_ms then
        revoke_current()
        return 0
    end
end

local ttl = tonumber(ARGV[6])
redis.call('DEL', KEYS[1], KEYS[2])
redis.call('HSET', KEYS[2], 'user_id', ARGV[4], 'client_id', ARGV[5], 'family_id', ARGV[3], 'issued_at_ms', ARGV[8])
redis.call('EXPIRE', KEYS[2], ttl)
redis.call('HSET', KEYS[3], 'jti', ARGV[2], 'user_id', ARGV[4], 'client_id', ARGV[5])
redis.call('EXPIRE', KEYS[3], ttl)
redis.call('SADD', KEYS[4], ARGV[3])
local cur_ttl = redis.call('TTL', KEYS[4])
if cur_ttl < 0 or cur_ttl < ttl then
    redis.call('EXPIRE', KEYS[4], ttl)
end
return 1
