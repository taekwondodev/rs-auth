if redis.call('TYPE', KEYS[1]).ok ~= 'hash' then
    return 0
end
if redis.call('TYPE', KEYS[2]).ok ~= 'hash' then
    return 0
end
local s = redis.call('HMGET', KEYS[1], 'user_id', 'client_id', 'family_id', 'issued_at_ms')
if not s[1] then
    return 0
end
if s[1] ~= ARGV[1] or s[2] ~= ARGV[2] or s[3] ~= ARGV[3] then
    return 2
end
local f = redis.call('HMGET', KEYS[2], 'jti', 'user_id', 'client_id')
if not f[1] then
    return 0
end
if f[1] ~= ARGV[4] or f[2] ~= ARGV[1] or f[3] ~= ARGV[2] then
    return 2
end
local cutoff = redis.call('GET', KEYS[3])
if cutoff then
    local cutoff_ms = tonumber(cutoff)
    if cutoff_ms < 10000000000 then
        cutoff_ms = cutoff_ms * 1000
    end
    local issued = tonumber(s[4] or '0')
    if issued <= cutoff_ms then
        return 0
    end
end
return 1
