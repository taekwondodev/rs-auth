# Operations

Production Kubernetes deployment, TLS certificate management, and monitoring for `rs-auth`. For a local dev start on OrbStack, see the [README](../README.md#quick-start).

## Kubernetes manifests (Kustomize)

Manifests live under [`deploy/k8s/`](../deploy/k8s/):

- `deploy/k8s/base/`: `Namespace` (`pod-security.kubernetes.io/enforce: restricted`), `ConfigMap`, `postgres:18-alpine` `StatefulSet` (mounting `/var/lib/postgresql` per PG 18 layout and bootstrapping `server_app` from secret env vars), `redis:8-alpine` `StatefulSet`, `rs-auth` `Deployment` (`migrate` `initContainer`, `/healthz` probes on `9091`, `prometheus.io/*` scrape annotations), `rs-auth-backup` `CronJob`, `backup-data` `PVC`, and `NetworkPolicy` isolating Postgres, Redis, and `INTERNAL_PORT`.
- `deploy/k8s/overlays/dev/`: Local/OrbStack overlay exposing `rs-auth` on `localhost:8080` (`Service type: LoadBalancer`) and seeding the `demo` OAuth client.
- `deploy/k8s/overlays/prod/`: Production overlay adding Kubernetes Gateway API (`Gateway` + `HTTPRoute` with HTTP→HTTPS `301` redirect) and a `cert-manager` Let's Encrypt `ClusterIssuer`.
- `deploy/k8s/jobs/restore-job.yaml`: Declarative one-shot `Job` template for encrypted backup restore with automatic GDPR erasure replay (not included in Kustomize overlays so normal deploys never run a restore).

## Configuration checklist

Create `rs-auth-secrets` in the `rs-auth` namespace (never commit secrets to Git) and customize `rs-auth-config` in your overlay:

| Variable | Source | Purpose |
|---|---|---|
| `AUTH_PUBLIC_URL` | `ConfigMap` | Public URL of the auth host. Also the token `iss` and the only allowed CORS origin. |
| `WEBAUTHN_RP_ID` | `ConfigMap` | WebAuthn Relying Party ID, usually the auth host domain. |
| `WEBAUTHN_RP_NAME` | `ConfigMap` | Name shown by authenticators during passkey creation. |
| `JWT_AUDIENCE` | `ConfigMap` | Audience for first-party browser sessions on the auth host. |
| `JWT_SECRET_KEY` | `Secret` | Root secret for all signing keys, at least 32 bytes. |
| `JWT_PREVIOUS_SECRET_KEYS` | `Secret` (optional) | Comma-separated retired secrets kept verifiable during rotation. |
| `BACKUP_ENCRYPTION_KEY` | `Secret` | Independent >= 32-byte key for AES-256-GCM backups (must differ from `JWT_SECRET_KEY`). |
| `POSTGRES_SUPERUSER_PASSWORD` | `Secret` | Superuser password used by `postgres`, `migrate`, and `backup`/`restore`. |
| `POSTGRES_PASSWORD` | `Secret` | Application role (`server_app`) password used by `rs-auth`. |
| `REDIS_PASSWORD` | `Secret` | Password for Redis session/challenge storage. |
| `ADMIN_BOOTSTRAP_API_KEY` | `Secret` (optional) | First Admin API key, at least 32 bytes. |
| `OAUTH_SEED_CLIENTS` / `OAUTH_SEED_CLIENTS_FILE` | `ConfigMap` (optional) | Declarative OAuth clients created at startup. |
| `UI_SERVICE_NAME`, `UI_LOGO_URL`, `UI_PRIMARY_COLOR` | `ConfigMap` (optional) | Hosted UI branding. |

## TLS certificate management and Gateway API

`deploy/k8s/overlays/prod/` uses the Kubernetes **Gateway API** (`gateway.networking.k8s.io/v1`) and **cert-manager** (`cert-manager.io/v1`):

1. Install a Gateway API controller in your cluster (e.g. Envoy Gateway, Cilium, or Traefik) and `cert-manager` with Gateway API support enabled (`--enable-gateway-api`).
2. Update `admin@example.com`, `auth.example.com`, and `gatewayClassName` in `deploy/k8s/overlays/prod/`.
3. Apply with `kubectl apply -k deploy/k8s/overlays/prod`. `cert-manager` watches `Gateway/rs-auth-gateway` (`cert-manager.io/cluster-issuer: letsencrypt-prod`), solves Let's Encrypt HTTP-01 challenges via `gatewayHTTPRoute`, and populates `Secret/rs-auth-tls` automatically.

### Reverse-proxy header limits for ML-DSA tokens

When OAuth clients use `signing_alg: "ML-DSA-44"` or `"ML-DSA-65"` (FIPS 204 / RFC 9964), signed JWTs are substantially larger than classical `EdDSA` tokens (~3.5 KB for `ML-DSA-44` and ~5 KB for `ML-DSA-65` in base64url compact serialization). When carried in `Authorization: Bearer <token>` headers to downstream APIs (or in `GET /oauth/logout?id_token_hint=...` query strings), they can exceed conservative default proxy header limits (4–8 KB).

Configure every Gateway/reverse proxy in front of `rs-auth` and downstream resource servers to allow **at least 16 KB** per HTTP request header:

- **Envoy Gateway / Istio**: default `max_request_headers_kb` is `60 KiB` (works out of the box)
- **Caddy**: `max_header_bytes 16KB` (default is `1 MiB`)
- **NGINX**: `large_client_header_buffers 4 16k;` and `client_header_buffer_size 16k;`
- **AWS ALB / Cloudflare**: verify single-header and total-header limits are >= 16 KB

## Storage and scaling (`backup-data` PVC)

Both `rs-auth` (appending `erasure-ledger.ndjson`) and `rs-auth-backup` (writing/pruning `.pgdump.enc` and compacting the ledger) mount the `backup-data` PVC at `/var/backups/rs-auth`:

- **Single replica (default):** `ReadWriteOnce` (`RWO`) works on single-node and multi-node clusters; `rs-auth-backup` uses `podAffinity` to co-locate on the same node as `rs-auth`, and `Deployment/rs-auth` uses `strategy: Recreate`.
- **Multiple replicas (`replicas > 1`) across nodes:** Switch `backup-data` to a `ReadWriteMany` (`RWX`) StorageClass (e.g. NFS, EFS, Longhorn) before increasing `replicas` or switching to `RollingUpdate`.

## Migrations

`Deployment/rs-auth` runs `/bin/server migrate` in its `migrate` `initContainer` before starting the server. To apply migrations manually:

```bash
rs-auth migrate
# Adopt a pre-existing database initialized up to V1:
rs-auth migrate --baseline 1
```

## Rotate database passwords

```bash
# 1. Update the application role password in PostgreSQL
kubectl -n rs-auth exec -it statefulset/postgres -- \
  psql -U postgres -d server_db -c "ALTER ROLE server_app WITH PASSWORD 'your_new_app_password';"

# 2. Update POSTGRES_PASSWORD in rs-auth-secrets
kubectl -n rs-auth patch secret rs-auth-secrets \
  -p "{\"stringData\":{\"POSTGRES_PASSWORD\":\"your_new_app_password\"}}"

# 3. Restart the server deployment to pick up the new secret
kubectl -n rs-auth rollout restart deployment/rs-auth
```

## Prometheus metrics

The `rs-auth` pod template advertises scrape metadata on `INTERNAL_PORT` (`9091`) via standard annotations (`prometheus.io/scrape: "true"`, `prometheus.io/port: "9091"`, `prometheus.io/path: "/metrics"`), and `NetworkPolicy/allow-rs-auth-ingress` allows scrapes from the `monitoring` namespace.

Available at `/metrics`:
- HTTP request duration histograms
- Database pool statistics
- Redis connection health
- Circuit breaker state

## Security audit logs

All security events are emitted to stdout as structured JSON fields with `security: true` for easy collection by cluster log shippers (Loki/Promtail, Fluent Bit, Vector):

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
{namespace="rs-auth", container="server"} | json | security="true"
```

## Health checks

Available on `INTERNAL_PORT` (`9091`) at `/healthz` (wired into the Kubernetes readiness probe; liveness uses a TCP probe on `9091` so transient database or Redis restarts remove pods from Service endpoints without crash-looping):
```json
{
  "timestamp": "2026-12-04T12:00:00Z",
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
    },
    "erasure_ledger": {
      "status": "healthy",
      "message": "Writable",
      "response_time_ms": 1
    }
  }
}
```
