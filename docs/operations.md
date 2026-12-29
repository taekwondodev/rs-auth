# Operations

Production Kubernetes deployment, TLS certificate management, and monitoring for `rs-auth`. For a local dev start on OrbStack, see the [README](../README.md#quick-start).

## Kubernetes manifests (Kustomize)

Manifests live under [`deploy/k8s/`](../deploy/k8s/):

- `deploy/k8s/base/`: `Namespace` (`pod-security.kubernetes.io/enforce: restricted`), `ConfigMap`, `postgres:18-alpine` `StatefulSet` (mounting `/var/lib/postgresql` per PG 18 layout and bootstrapping `server_app` from secret env vars), `redis:8-alpine` `StatefulSet` (`--maxmemory-policy noeviction`), `dxflrs/garage` S3-compatible `StatefulSet`, stateless `rs-auth` `Deployment` (`migrate` `initContainer`, `RollingUpdate` with `maxUnavailable: 0`, `/healthz` probes on `9091`, `prometheus.io/*` scrape annotations), `rs-auth-backup` `CronJob`, and `NetworkPolicy` isolating Postgres, Redis, Garage, and `INTERNAL_PORT`.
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
| `GARAGE_RPC_SECRET`, `GARAGE_ADMIN_TOKEN` | `Secret` | Internal RPC secret (`openssl rand -hex 32`) and admin token for the local Garage S3 `StatefulSet`. |
| `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | `Secret` | S3 credentials (`GK` + 24 hex chars and 64 hex chars for Garage) shared by `rs-auth` and backup/restore jobs. |
| `S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET`, `S3_FORCE_PATH_STYLE` | `ConfigMap` | Standard S3-compatible endpoint (defaults to in-cluster `http://garage:3900`, bucket `rs-auth-backups`). |
| `POSTGRES_SUPERUSER_PASSWORD` | `Secret` | Superuser password used by `postgres`, `migrate`, and `backup`/`restore`. |
| `POSTGRES_PASSWORD` | `Secret` | Application role (`server_app`) password used by `rs-auth`. |
| `REDIS_PASSWORD` | `Secret` | Password for Redis session/challenge storage. |
| `ADMIN_BOOTSTRAP_API_KEY` | `Secret` (optional) | First Admin API key, at least 32 bytes. |
| `OAUTH_SEED_CLIENTS` / `OAUTH_SEED_CLIENTS_FILE` | `ConfigMap` (optional) | Declarative OAuth clients created at startup. |
| `UI_SERVICE_NAME`, `UI_LOGO_URL`, `UI_PRIMARY_COLOR` | `ConfigMap` (optional) | Hosted UI branding. |
| `TRUSTED_PROXY_HOPS` | `ConfigMap` (optional) | Number of trusted proxies that append to `X-Forwarded-For` in front of `rs-auth` (default `0`: key auth rate limits by TCP peer). The prod overlay sets `1` for the Gateway. |

## TLS certificate management and Gateway API

`deploy/k8s/overlays/prod/` uses the Kubernetes **Gateway API** (`gateway.networking.k8s.io/v1`) and **cert-manager** (`cert-manager.io/v1`):

1. Install a Gateway API controller in your cluster and `cert-manager` with Gateway API support enabled (`--enable-gateway-api`). The overlay targets Envoy Gateway in its default `envoy-gateway-system` namespace; other controllers (Cilium, Traefik) also need the `NetworkPolicy` change described in [Client IP for auth rate limits](#client-ip-for-auth-rate-limits), or port `8080` stays blocked.
2. Update `admin@example.com`, `auth.example.com`, and `gatewayClassName` in `deploy/k8s/overlays/prod/`.
3. Apply with `kubectl apply -k deploy/k8s/overlays/prod`. `cert-manager` watches `Gateway/rs-auth-gateway` (`cert-manager.io/cluster-issuer: letsencrypt-prod`), solves Let's Encrypt HTTP-01 challenges via `gatewayHTTPRoute`, and populates `Secret/rs-auth-tls` automatically.

### Client IP for auth rate limits

Auth routes are rate limited per client IP. Behind the Gateway the TCP peer is the proxy pod, so with the default `TRUSTED_PROXY_HOPS=0` every client would share one bucket. The prod overlay sets `TRUSTED_PROXY_HOPS=1`: `rs-auth` takes the right-most `X-Forwarded-For` entry, which Envoy Gateway appends from its downstream peer. For that entry to be the real client:

- The proxy `Service` keeps Envoy Gateway's default `externalTrafficPolicy: Local`.
- The cloud load balancer in front preserves the client source IP (for example, AWS NLB target groups of type `ip` disable client IP preservation by default for TCP/TLS). Otherwise enable PROXY protocol on the load balancer and accept it in Envoy Gateway's `ClientTrafficPolicy` (`proxyProtocol`).
- Envoy keeps appending to `X-Forwarded-For`: do not set `clientIPDetection.xForwardedFor.disableXForwardedForAppend`.

Because a direct caller could forge that header, the prod overlay also limits ingress on port `8080` to the proxy pods of `Gateway/rs-auth-gateway` in the `envoy-gateway-system` namespace (labels `gateway.envoyproxy.io/owning-gateway-name` and `gateway.envoyproxy.io/owning-gateway-namespace`). `TRUSTED_PROXY_HOPS` comes from the `ConfigMap`, so run `kubectl -n rs-auth rollout restart deployment/rs-auth` after changing it; the `NetworkPolicy` applies immediately.

Adjust both settings if you change the topology:

- **Extra L7 proxy or CDN in front of the Gateway** (for example Cloudflare or an AWS ALB): first make the Gateway accept traffic only from that proxy (its IP ranges, or a private load balancer). Then raise `TRUSTED_PROXY_HOPS` by one per proxy that appends to `X-Forwarded-For`. If clients can still reach the Gateway directly, any value above `1` lets them choose their rate-limit key. Envoy Gateway's `clientIPDetection` changes only the client IP Envoy itself uses; `rs-auth` still reads `X-Forwarded-For`.
- **Envoy proxies outside `envoy-gateway-system`**: update the `NetworkPolicy` `namespaceSelector`. In `GatewayNamespace` deploy mode the proxies run in `rs-auth`, where `default-deny-ingress` applies, so also add a `NetworkPolicy` admitting client traffic to the proxy pods' listener ports.
- **Traefik**: replace the `NetworkPolicy` peer with the Traefik pods' namespace and labels, and confirm Traefik appends to `X-Forwarded-For`.
- **Cilium**: Gateway traffic goes through a per-node Envoy with the reserved `ingress` identity, so a pod selector cannot match it. Replace the prod `NetworkPolicy` patch with a `CiliumNetworkPolicy` allowing port `8080` from `fromEntities: [ingress]`.
- **No proxy** (direct `LoadBalancer`, as in the dev overlay): keep `TRUSTED_PROXY_HOPS=0`.

### Reverse-proxy header limits for ML-DSA tokens

When OAuth clients use `signing_alg: "ML-DSA-44"` or `"ML-DSA-65"` (FIPS 204 / RFC 9964), signed JWTs are substantially larger than classical `EdDSA` tokens (~3.5 KB for `ML-DSA-44` and ~5 KB for `ML-DSA-65` in base64url compact serialization). When carried in `Authorization: Bearer <token>` headers to downstream APIs (or in `GET /oauth/logout?id_token_hint=...` query strings), they can exceed conservative default proxy header limits (4–8 KB).

Configure every Gateway/reverse proxy in front of `rs-auth` and downstream resource servers to allow **at least 16 KB** per HTTP request header:

- **Envoy Gateway / Istio**: default `max_request_headers_kb` is `60 KiB` (works out of the box)
- **Caddy**: `max_header_bytes 16KB` (default is `1 MiB`)
- **NGINX**: `large_client_header_buffers 4 16k;` and `client_header_buffer_size 16k;`
- **AWS ALB / Cloudflare**: verify single-header and total-header limits are >= 16 KB

## Storage and statelessness (local S3 via Garage)

`rs-auth` mounts zero persistent volumes and deploys with `strategy: RollingUpdate` (`maxUnavailable: 0`, `maxSurge: 1`). Both the zero-PII GDPR erasure ledger (`erasure-ledger/<user_id>.json`) and encrypted backups (`backups/rs-auth-backup-<ts>.pgdump.enc`) live in the in-cluster Garage S3 `StatefulSet` (or any S3-compatible endpoint configured via `S3_ENDPOINT`), isolated from PostgreSQL's PVC and restricted by `NetworkPolicy/allow-garage-ingress`.

Because `rs-auth` has no local disk state, scaling `replicas` or rolling out updates requires no shared PVC (`RWX`) or backup `podAffinity`.

### Migrating existing `erasure-ledger.ndjson` from `backup-data` PVC

Before removing a legacy `backup-data` PVC on an existing deployment, migrate every NDJSON line into its per-user S3 object (`erasure-ledger/<user_id>.json`) in the target bucket while `rs-auth` is scaled to 0:

1. Deploy Garage (`deploy/k8s/base/garage.yaml`) and confirm the bucket (`S3_BUCKET`) is reachable.
2. For each line `{"user_id":"<UUID>","deleted_at":"<RFC3339>"}` in `/var/backups/rs-auth/erasure-ledger.ndjson`, upload the JSON object to `erasure-ledger/<UUID>.json` (keeping the latest `deleted_at` if a UUID appears multiple times), and copy any surviving `rs-auth-backup-*.pgdump.enc` archives into `backups/`.
3. Apply the updated stateless `rs-auth` manifest and retire the old `backup-data` PVC once `rs-auth backup` succeeds against S3.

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

Available on `INTERNAL_PORT` (`9091`) at `/healthz` (wired into the Kubernetes readiness probe; liveness uses a TCP probe on `9091` so transient database or Redis restarts remove pods from Service endpoints without crash-looping). Critical auth-plane checks (`database`, `redis`) gate HTTP `200`/`503` readiness, while cold-path `erasure_ledger` health is reported in the payload without pulling login, refresh, or JWKS out of service:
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
      "message": "S3 bucket reachable",
      "response_time_ms": 1
    }
  }
}
```
