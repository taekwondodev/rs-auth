local families = redis.call('SMEMBERS', KEYS[1])
for _, fid in ipairs(families) do
    local fam_key = 'family:' .. fid
    local fam_type = redis.call('TYPE', fam_key).ok
    local jti = nil
    if fam_type == 'hash' then
        jti = redis.call('HGET', fam_key, 'jti')
    elseif fam_type == 'string' then
        jti = redis.call('GET', fam_key)
    end
    if jti then
        redis.call('DEL', 'session:' .. jti)
    end
    redis.call('DEL', fam_key)
    redis.call('SETEX', 'family_revoked:' .. fid, tonumber(ARGV[1]), '1')
end
redis.call('DEL', KEYS[1])
redis.call('SETEX', KEYS[2], tonumber(ARGV[1]), ARGV[2])
return #families
