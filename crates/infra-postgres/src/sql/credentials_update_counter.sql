UPDATE credentials
SET passkey = jsonb_set(passkey, '{cred,counter}', $1::text::jsonb)
WHERE id = $2
  AND COALESCE((passkey->'cred'->>'counter')::bigint, 0) < $1::bigint;
