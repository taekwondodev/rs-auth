SELECT
    uaa.client_id,
    oc.name AS client_name,
    uaa.granted_at
FROM user_app_access uaa
INNER JOIN oauth_clients oc ON oc.client_id = uaa.client_id
WHERE uaa.user_id = $1
ORDER BY uaa.client_id;
