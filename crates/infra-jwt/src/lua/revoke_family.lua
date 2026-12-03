local fam_type = redis.call('TYPE', KEYS[1]).ok
local jti = nil
if fam_type == 'hash' then
    jti = redis.call('HGET', KEYS[1], 'jti')
elseif fam_type == 'string' then
    jti = redis.call('GET', KEYS[1])
end
if jti then
    redis.call('DEL', 'session:' .. jti)
end
redis.call('DEL', KEYS[1])
redis.call('SREM', KEYS[2], ARGV[1])
redis.call('SETEX', KEYS[3], tonumber(ARGV[2]), '1')
return 1
