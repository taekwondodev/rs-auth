if redis.call('TYPE', KEYS[1]).ok ~= 'hash' then
    return 0
end
local f = redis.call('HMGET', KEYS[1], 'jti', 'user_id', 'client_id')
if f[2] ~= ARGV[3] or f[3] ~= ARGV[4] then
    return 0
end
if f[1] then
    redis.call('DEL', 'session:' .. f[1])
end
redis.call('DEL', KEYS[1])
redis.call('SREM', KEYS[2], ARGV[1])
redis.call('SETEX', KEYS[3], tonumber(ARGV[2]), '1')
return 1
