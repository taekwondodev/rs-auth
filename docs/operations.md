# Operations

Production configuration and monitoring for `rs-auth`. For a local quick start, see the [README](../README.md#quick-start).

## Configuration checklist

Start from [`.env.example`](../.env.example) and set at least:

| Variable | Purpose |
|---|---|
| `AUTH_PUBLIC_URL` | Public URL of the auth host. Also the token `iss` and the only allowed CORS origin. |
| `WEBAUTHN_RP_ID` | WebAuthn Relying Party ID, usually the auth host domain. |
| `WEBAUTHN_RP_NAME` | Name shown by authenticators during passkey creation. |
| `JWT_SECRET_KEY` | Root secret for all signing keys, at least 32 bytes. |
| `JWT_PREVIOUS_SECRET_KEYS` | Optional comma-separated retired secrets kept verifiable during rotation. |
| `JWT_AUDIENCE` | Audience for first-party browser sessions on the auth host. |
| `ADMIN_BOOTSTRAP_API_KEY` | Optional first Admin API key, at least 32 bytes. |
| `OAUTH_SEED_CLIENTS` / `OAUTH_SEED_CLIENTS_FILE` | Optional OAuth clients created at startup. |
| `UI_SERVICE_NAME`, `UI_LOGO_URL`, `UI_PRIMARY_COLOR` | Optional Hosted UI branding. |

**⚠️ SECURITY WARNING**: `.env.example` contains placeholder passwords (`changeme_superuser_password`, `changeme_app_password`, and `changeme_redis_password`) that **MUST** be changed before deploying.

## Migrations

`docker compose up -d` runs `/bin/server migrate` before starting the server. To apply migrations manually:

```bash
rs-auth migrate
# Adopt a pre-existing database initialized up to V5:
rs-auth migrate --baseline 5
```

## Rotate database passwords

```bash
# 1. Connect to the PostgreSQL container as superuser
docker exec -it server_postgres psql -U postgres -d server_db

# 2. Change the password for the application role
ALTER ROLE server_app WITH PASSWORD 'your_secure_app_password';

# 3. Exit psql
\q

# 4. Update your .env file with the new password
# Edit .env and change:
POSTGRES_PASSWORD=your_secure_app_password

# 5. Restart the server container to apply the new password
docker compose restart server
```

## Reverse-proxy header limits for ML-DSA tokens

When OAuth clients use `signing_alg: "ML-DSA-44"` or `"ML-DSA-65"` (FIPS 204 / RFC 9964), signed JWTs are substantially larger than classical `EdDSA` tokens (~3.5 KB for `ML-DSA-44` and ~5 KB for `ML-DSA-65` in base64url compact serialization). When carried in `Authorization: Bearer <token>` headers to downstream APIs (or in `GET /oauth/logout?id_token_hint=...` query strings), they can exceed conservative default reverse-proxy header limits (commonly 4 KB or 8 KB total).

Configure every reverse proxy, ingress controller, and API gateway in front of `rs-auth` and downstream resource servers to allow **at least 8–16 KB** per HTTP request header (16 KB recommended to leave headroom alongside cookies and other headers):

- **nginx**: `large_client_header_buffers 4 16k;` (and `client_header_buffer_size 8k;` or `16k;`)
- **Envoy / Istio**: `max_request_headers_kb: 16` (or higher; default is 60 KiB)
- **Caddy**: `max_header_bytes 16KB` (default is 1 MiB)
- **AWS ALB / API Gateway / Cloudflare**: verify single-header and total-header limits are >= 16 KB (ALB allows 16 KB per header / 64 KB total; NGINX Ingress uses `large-client-header-buffers: "4 16k"`)


## Prometheus metrics

Available at `/metrics`:
- HTTP request duration histograms
- Database pool statistics
- Redis connection health
- Circuit breaker state

## Security audit logs

All security events are emitted as structured JSON fields with `security: true` for easy filtering:

| Event | Level | Fields |
|---|---|---|
| Auth success | INFO | `user_id`, `event` |
| Auth failure | WARN | `user_id`, `event`, `reason` |
| Token rejected | WARN | `reason` |
| Token reused | ERROR | `user_id`, `family_id` |
| Unauthorized access | WARN | - |
| Credential added | INFO | `user_id` |
| Credential removed | INFO | `user_id` |
| Recovery code generated | INFO | `user_id` |
| Recovery code used | ERROR | `user_id` |
| Recovery failed | WARN | `user_id`, `reason` |

Filter in Loki:
```
{job="rs-auth"} | json | security="true"
```

Logs are persisted via Docker `json-file` driver (100 MB × 5 files per container).

## Health checks

Available at `/healthz`:
```json
{
  "timestamp": "2024-01-01T12:00:00Z",
  "checks": {
    "database": {
      "status": "healthy",
      "message": "Database connection successful",
      "response_time_ms": 5
    },
    "redis": {
      "status": "healthy",
      "message": "Redis connection successful",
      "response_time_ms": 2
    }
  }
}
```
