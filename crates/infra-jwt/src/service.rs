use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use chrono::Utc;
use domain_auth::{
    AccessTokenClaims, AuthCodeConsumeOutcome, AuthorizationCodeRecord, ClientContext, DomainError,
    IdTokenClaims, JwtService, OAuthTokenParams, OAuthTokenSet, PublicJwk, RefreshTokenClaims,
    RotateSessionParams, SecurityEvent, SessionAudience, SigningAlg, TokenPair, UserId,
};
use redis::aio::ConnectionManager;
use rs_repository_utils::{
    BaseRedisRepository, CircuitBreaker, HealthIndicator, RepositoryError, ServiceHealth,
};
use uuid::Uuid;

use crate::config::JwtConfig;
use crate::crypto::JwtCrypto;
use crate::queries;

/// Atomically stores a client-bound refresh session (`session:{jti}`) and its
/// family head (`family:{family_id}`) as Redis Hashes bound to `(user_id,
/// scope_binding)`, adds the family to `user_families:{user_id}`, and refuses
/// storage if `family_revoked:{family_id}` already exists or if
/// `issued_at_ms <= user_revoked_before:{user_id}` (closing concurrent
/// auth-code replay and global revocation races).
const STORE_SESSION_LUA: &str = r#"
if redis.call('EXISTS', KEYS[4]) == 1 then
    return 0
end
local cutoff = redis.call('GET', KEYS[5])
if cutoff then
    local cutoff_ms = tonumber(cutoff)
    if cutoff_ms < 10000000000 then
        cutoff_ms = cutoff_ms * 1000
    end
    if tonumber(ARGV[6]) <= cutoff_ms then
        return 0
    end
end
local ttl = tonumber(ARGV[1])
redis.call('DEL', KEYS[1], KEYS[2])
redis.call('HSET', KEYS[1], 'user_id', ARGV[4], 'client_id', ARGV[5], 'family_id', ARGV[3], 'issued_at_ms', ARGV[6])
redis.call('EXPIRE', KEYS[1], ttl)
redis.call('HSET', KEYS[2], 'jti', ARGV[2], 'user_id', ARGV[4], 'client_id', ARGV[5])
redis.call('EXPIRE', KEYS[2], ttl)
redis.call('SADD', KEYS[3], ARGV[3])
local cur_ttl = redis.call('TTL', KEYS[3])
if cur_ttl < 0 or cur_ttl < ttl then
    redis.call('EXPIRE', KEYS[3], ttl)
end
return 1
"#;

/// Atomically verifies that `session:{jti}` and `family:{family_id}` are Redis
/// Hashes (avoiding `WRONGTYPE` on legacy pre-upgrade String keys), match the
/// exact `(user_id, scope_binding, family_id, expected_jti)` tuple (confirming
/// `jti` is the current family head), and were issued after
/// `user_revoked_before:{user_id}`.
/// Returns:
/// - `1` on exact match
/// - `0` when missing, legacy non-hash, or globally revoked
/// - `2` when present with mismatched `(user_id, client_id, family_id, head jti)`
const VALIDATE_SESSION_BINDING_LUA: &str = r#"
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
"#;

/// Atomically compares-and-rotates a refresh session from `old_jti` to
/// `new_jti` without ever removing `family_id` from `user_families:{user_id}`
/// mid-flight. If `old_jti` is no longer the current head of `family:{fid}`
/// (e.g., concurrent rotation or replay), or if binding/revocation checks fail,
/// this script atomically revokes the ENTIRE family (deleting the current head
/// session and setting `family_revoked:{fid}`) and returns `0`.
const ROTATE_SESSION_LUA: &str = r#"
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
"#;

/// Atomically deletes a specific session and its family head and prunes the
/// family from `user_families:{user_id}` (used by single-session `/v1/auth/logout`).
const REVOKE_SESSION_LUA: &str = r#"
redis.call('DEL', KEYS[1], KEYS[2])
redis.call('SREM', KEYS[3], ARGV[1])
return 1
"#;

/// Atomically reads the current head `jti` of `family:{family_id}` (handling
/// both Hash and legacy String keys safely across rolling upgrades), deletes
/// both `session:{jti}` and `family:{family_id}`, prunes the family from
/// `user_families:{user_id}`, and writes `family_revoked:{family_id}` so any
/// concurrent first-exchange `store_session` for that family is rejected.
const REVOKE_FAMILY_LUA: &str = r#"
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
"#;

/// Revokes `family:{family_id}` ONLY when it is a Hash whose `(user_id,
/// client_id)` matches the expected OAuth client scope binding (`client:<cid>`),
/// preventing `/oauth/revoke` from ever touching a central SSO `Family`.
const REVOKE_SCOPED_FAMILY_LUA: &str = r#"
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
"#;

/// Atomically revokes every active `Session` and `Family` indexed under
/// `user_families:{user_id}` (safely handling both Hash and legacy String keys),
/// deletes the set, and stamps millisecond-precision `user_revoked_before:{user_id}`.
const REVOKE_USER_SESSIONS_LUA: &str = r#"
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
"#;

/// Atomically persists a pending single-use OAuth 2.1 authorization code hash
/// in Redis with `ttl_secs` expiration and `issued_at_ms` timestamp.
const STORE_AUTH_CODE_LUA: &str = r#"
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1],
    'status', 'pending',
    'user_id', ARGV[2],
    'username', ARGV[3],
    'client_id', ARGV[4],
    'redirect_uri', ARGV[5],
    'code_challenge', ARGV[6],
    'scope', ARGV[7],
    'nonce', ARGV[8],
    'issued_at_ms', ARGV[9]
)
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
return 1
"#;

/// Atomically consumes a pending authorization code, rejects codes issued at
/// or before `user_revoked_before:{user_id}`, and replaces pending codes with
/// a minimal consumed tombstone (`{status, user_id, minted_family_id}`)
/// retained for the refresh-token TTL so late replays still revoke the `Family`.
const CONSUME_AUTH_CODE_LUA: &str = r#"
local status = redis.call('HGET', KEYS[1], 'status')
if not status then
    return {'not_found'}
end
if status == 'pending' then
    local vals = redis.call('HMGET', KEYS[1],
        'user_id', 'username', 'client_id', 'redirect_uri', 'code_challenge', 'scope', 'nonce', 'issued_at_ms')
    local cutoff = redis.call('GET', 'user_revoked_before:' .. vals[1])
    if cutoff then
        local cutoff_ms = tonumber(cutoff)
        if cutoff_ms < 10000000000 then
            cutoff_ms = cutoff_ms * 1000
        end
        if tonumber(vals[8] or '0') <= cutoff_ms then
            redis.call('DEL', KEYS[1])
            return {'not_found'}
        end
    end
    redis.call('DEL', KEYS[1])
    redis.call('HSET', KEYS[1],
        'status', 'consumed',
        'user_id', vals[1],
        'minted_family_id', ARGV[1]
    )
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
    return {'consumed', vals[1], vals[2], vals[3], vals[4], vals[5], vals[6] or '', vals[7] or '', vals[8] or '0'}
else
    local vals = redis.call('HMGET', KEYS[1], 'user_id', 'minted_family_id')
    return {'replayed', vals[1] or '', vals[2] or ''}
end
"#;

/// Single boundary conversion point per public trait method — mirrors
/// `infra_postgres::classify_repo_error`. See `domain_auth::DomainError` docs for
/// why `ServiceUnavailable` exists alongside the literal spec'd variant list.
fn classify_repo_error(e: anyhow::Error) -> DomainError {
    match e.downcast::<RepositoryError>() {
        Ok(RepositoryError::CircuitBreakerOpen(msg)) => {
            DomainError::ServiceUnavailable(msg.to_string())
        }
        Ok(RepositoryError::InvalidQuery(_)) => {
            DomainError::BadRequest("Invalid query parameters".into())
        }
        Ok(other) => DomainError::Internal(anyhow::anyhow!(other)),
        Err(e) => DomainError::Internal(e),
    }
}

fn scope_binding(audience: SessionAudience<'_>) -> String {
    match audience {
        SessionAudience::CentralSso => "sso".to_owned(),
        SessionAudience::OAuthClient(client_id) => format!("client:{client_id}"),
    }
}

pub struct Jwt {
    pub(crate) crypto: JwtCrypto,
    base: BaseRedisRepository,
}

impl Jwt {
    pub fn new(
        jwt_config: &JwtConfig,
        conn_manager: ConnectionManager,
        circuit_breaker: Arc<CircuitBreaker>,
    ) -> Self {
        Self {
            crypto: JwtCrypto::from_config(jwt_config)
                .expect("Failed to initialize JWT key ring from JwtConfig"),
            base: BaseRedisRepository::new(
                conn_manager,
                circuit_breaker,
                domain_auth::metrics::prometheus_observer(),
            ),
        }
    }

    fn build_token_pair(
        &self,
        user_id: UserId,
        username: &str,
        family_id: Option<String>,
    ) -> TokenPair {
        let access_claims = AccessTokenClaims::new(
            user_id,
            username.to_string(),
            &self.crypto.issuer,
            &self.crypto.audience,
            self.crypto.access_token_duration,
        );

        let refresh_claims = RefreshTokenClaims::new(
            user_id,
            username.to_string(),
            family_id,
            &self.crypto.issuer,
            &self.crypto.audience,
            self.crypto.refresh_token_duration,
        );

        let access_token = self.crypto.encode_access(&access_claims);
        let refresh_token = self.crypto.encode_refresh(&refresh_claims);
        let refresh_jti = refresh_claims.jti;
        let refresh_family_id = refresh_claims.family_id;
        let refresh_exp = refresh_claims.exp;

        TokenPair {
            access_token,
            refresh_token,
            refresh_jti,
            refresh_family_id,
            refresh_exp,
        }
    }

    fn expected_jwt_audience<'a>(&'a self, audience: SessionAudience<'a>) -> &'a str {
        match audience {
            SessionAudience::CentralSso => &self.crypto.audience,
            SessionAudience::OAuthClient(client_id) => client_id,
        }
    }

    async fn validate_refresh_for_audience(
        &self,
        token: &str,
        audience: SessionAudience<'_>,
        client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        let claims = self
            .crypto
            .decode_refresh_unchecked_any_aud(token, true)
            .inspect_err(|_| {
                SecurityEvent::TokenRejected {
                    reason: "invalid or expired refresh token",
                    client,
                }
                .emit();
            })?;

        let user_id = *claims.sub();
        let expected_aud = self.expected_jwt_audience(audience);
        if claims.aud.as_ref() != expected_aud {
            SecurityEvent::TokenReused {
                user_id,
                family_id: claims.family_id(),
                client,
            }
            .emit();
            let _ = self.revoke_family(user_id, claims.family_id()).await;
            return Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ));
        }

        let session_key = queries::session::key(claims.jti());
        let family_key = queries::session::family_key(claims.family_id());
        let revoked_before_key = queries::session::user_revoked_before_key(user_id);
        let expected_user = user_id.to_string();
        let expected_binding = scope_binding(audience);
        let expected_family = claims.family_id().to_owned();
        let expected_jti = claims.jti().to_owned();

        let status: i32 = self
            .base
            .execute_with_circuit_breaker("eval", |mut conn| async move {
                let script = redis::Script::new(VALIDATE_SESSION_BINDING_LUA);
                let res: i32 = script
                    .key(&session_key)
                    .key(&family_key)
                    .key(&revoked_before_key)
                    .arg(&expected_user)
                    .arg(&expected_binding)
                    .arg(&expected_family)
                    .arg(&expected_jti)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(res)
            })
            .await
            .map_err(classify_repo_error)?;

        if status == 1 {
            Ok(claims)
        } else {
            SecurityEvent::TokenReused {
                user_id,
                family_id: claims.family_id(),
                client,
            }
            .emit();
            let _ = self.revoke_family(user_id, claims.family_id()).await;
            Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ))
        }
    }
}

impl HealthIndicator for Jwt {
    fn name(&self) -> &'static str {
        "redis"
    }

    fn check(&self) -> Pin<Box<dyn Future<Output = ServiceHealth> + Send + '_>> {
        Box::pin(async move {
            let breaker_u8 = match self.base.breaker_state() {
                rs_repository_utils::CircuitBreakerState::Closed => 0,
                rs_repository_utils::CircuitBreakerState::Open => 1,
            };
            domain_auth::metrics::update_circuit_breaker_state("redis", breaker_u8);
            self.base.check_health().await
        })
    }
}

impl JwtService for Jwt {
    fn generate_token_pair(&self, user_id: UserId, username: &str) -> TokenPair {
        self.build_token_pair(user_id, username, None)
    }

    fn generate_token_pair_with_family(
        &self,
        user_id: UserId,
        username: &str,
        family_id: &str,
    ) -> TokenPair {
        self.build_token_pair(user_id, username, Some(family_id.to_owned()))
    }

    fn generate_oauth_tokens(
        &self,
        params: &OAuthTokenParams<'_>,
    ) -> Result<OAuthTokenSet, DomainError> {
        self.crypto.build_oauth_tokens(params)
    }

    async fn validate_refresh(
        &self,
        token: &str,
        client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        self.validate_refresh_for_audience(token, SessionAudience::CentralSso, client)
            .await
    }

    async fn validate_oauth_refresh(
        &self,
        token: &str,
        client_id: &str,
        client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        self.validate_refresh_for_audience(token, SessionAudience::OAuthClient(client_id), client)
            .await
    }

    fn decode_refresh_for_revocation(
        &self,
        token: &str,
    ) -> Result<RefreshTokenClaims, DomainError> {
        self.crypto.decode_refresh_unchecked_any_aud(token, false)
    }

    fn decode_id_token_hint(&self, token: &str) -> Result<IdTokenClaims, DomainError> {
        self.crypto.decode_id_token_hint(token)
    }

    async fn validate_access(&self, token: &str) -> Result<AccessTokenClaims, DomainError> {
        self.crypto.decode_access(token)
    }

    async fn store_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
        audience: SessionAudience<'_>,
        exp: i64,
    ) -> Result<(), DomainError> {
        let session_key = queries::session::key(jti);
        let family_key = queries::session::family_key(family_id);
        let user_families_key = queries::session::user_families_key(user_id);
        let family_revoked_key = queries::session::family_revoked_key(family_id);
        let revoked_before_key = queries::session::user_revoked_before_key(user_id);
        let ttl = (exp - Utc::now().timestamp()).max(1) as u64;
        let issued_at_ms = Utc::now().timestamp_millis();
        let jti_owned = jti.to_owned();
        let family_id_owned = family_id.to_owned();
        let user_id_owned = user_id.to_string();
        let binding = scope_binding(audience);

        let stored: i32 = self
            .base
            .execute_with_circuit_breaker("set", |mut conn| async move {
                let script = redis::Script::new(STORE_SESSION_LUA);
                let res: i32 = script
                    .key(&session_key)
                    .key(&family_key)
                    .key(&user_families_key)
                    .key(&family_revoked_key)
                    .key(&revoked_before_key)
                    .arg(ttl)
                    .arg(&jti_owned)
                    .arg(&family_id_owned)
                    .arg(&user_id_owned)
                    .arg(&binding)
                    .arg(issued_at_ms)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(res)
            })
            .await
            .map_err(classify_repo_error)?;

        if stored == 1 {
            Ok(())
        } else {
            Err(DomainError::Unauthorized(
                "Session family was already revoked",
            ))
        }
    }

    async fn rotate_session(
        &self,
        params: &RotateSessionParams<'_>,
        client: &ClientContext,
    ) -> Result<(), DomainError> {
        let old_session_key = queries::session::key(params.old_jti);
        let new_session_key = queries::session::key(params.new_jti);
        let family_key = queries::session::family_key(params.family_id);
        let user_families_key = queries::session::user_families_key(params.user_id);
        let family_revoked_key = queries::session::family_revoked_key(params.family_id);
        let revoked_before_key = queries::session::user_revoked_before_key(params.user_id);

        let new_ttl = (params.new_exp - Utc::now().timestamp()).max(1) as u64;
        let revoke_ttl = self.crypto.refresh_token_duration().as_secs().max(1);
        let new_issued_at_ms = Utc::now().timestamp_millis();

        let old_jti = params.old_jti.to_owned();
        let new_jti = params.new_jti.to_owned();
        let family_id = params.family_id.to_owned();
        let user_id_str = params.user_id.to_string();
        let binding = scope_binding(params.audience);

        let rotated: i32 = self
            .base
            .execute_with_circuit_breaker("eval", |mut conn| async move {
                let script = redis::Script::new(ROTATE_SESSION_LUA);
                let res: i32 = script
                    .key(&old_session_key)
                    .key(&new_session_key)
                    .key(&family_key)
                    .key(&user_families_key)
                    .key(&family_revoked_key)
                    .key(&revoked_before_key)
                    .arg(&old_jti)
                    .arg(&new_jti)
                    .arg(&family_id)
                    .arg(&user_id_str)
                    .arg(&binding)
                    .arg(new_ttl)
                    .arg(revoke_ttl)
                    .arg(new_issued_at_ms)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(res)
            })
            .await
            .map_err(classify_repo_error)?;

        if rotated == 1 {
            Ok(())
        } else {
            SecurityEvent::TokenReused {
                user_id: params.user_id,
                family_id: params.family_id,
                client,
            }
            .emit();
            Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ))
        }
    }

    async fn validate_session(&self, jti: &str) -> Result<(), DomainError> {
        let session_key = queries::session::key(jti);

        let exists = self
            .base
            .execute_with_circuit_breaker("exists", |mut conn| async move {
                use redis::AsyncCommands;
                let exists: bool = conn.exists(&session_key).await?;
                Ok::<_, anyhow::Error>(exists)
            })
            .await
            .map_err(classify_repo_error)?;

        if exists {
            Ok(())
        } else {
            Err(DomainError::Unauthorized("Session not found or expired"))
        }
    }

    async fn revoke_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
    ) -> Result<(), DomainError> {
        let session_key = queries::session::key(jti);
        let family_key = queries::session::family_key(family_id);
        let user_families_key = queries::session::user_families_key(user_id);
        let family_id_owned = family_id.to_owned();

        self.base
            .execute_with_circuit_breaker("delete", |mut conn| async move {
                let script = redis::Script::new(REVOKE_SESSION_LUA);
                let _: i32 = script
                    .key(&session_key)
                    .key(&family_key)
                    .key(&user_families_key)
                    .arg(&family_id_owned)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn revoke_family(&self, user_id: UserId, family_id: &str) -> Result<(), DomainError> {
        let family_key = queries::session::family_key(family_id);
        let user_families_key = queries::session::user_families_key(user_id);
        let family_revoked_key = queries::session::family_revoked_key(family_id);
        let family_id_owned = family_id.to_owned();
        let revoke_ttl = self.crypto.refresh_token_duration().as_secs().max(1);

        self.base
            .execute_with_circuit_breaker("delete", |mut conn| async move {
                let script = redis::Script::new(REVOKE_FAMILY_LUA);
                let _: i32 = script
                    .key(&family_key)
                    .key(&user_families_key)
                    .key(&family_revoked_key)
                    .arg(&family_id_owned)
                    .arg(revoke_ttl)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn revoke_oauth_family(
        &self,
        user_id: UserId,
        family_id: &str,
        client_id: &str,
    ) -> Result<(), DomainError> {
        let family_key = queries::session::family_key(family_id);
        let user_families_key = queries::session::user_families_key(user_id);
        let family_revoked_key = queries::session::family_revoked_key(family_id);
        let family_id_owned = family_id.to_owned();
        let revoke_ttl = self.crypto.refresh_token_duration().as_secs().max(1);
        let expected_user = user_id.to_string();
        let expected_binding = scope_binding(SessionAudience::OAuthClient(client_id));

        self.base
            .execute_with_circuit_breaker("delete", |mut conn| async move {
                let script = redis::Script::new(REVOKE_SCOPED_FAMILY_LUA);
                let _: i32 = script
                    .key(&family_key)
                    .key(&user_families_key)
                    .key(&family_revoked_key)
                    .arg(&family_id_owned)
                    .arg(revoke_ttl)
                    .arg(&expected_user)
                    .arg(&expected_binding)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn revoke_user_sessions(&self, user_id: UserId) -> Result<(), DomainError> {
        let user_families_key = queries::session::user_families_key(user_id);
        let revoked_before_key = queries::session::user_revoked_before_key(user_id);
        let revoke_ttl = self.crypto.refresh_token_duration().as_secs().max(1);
        let now_ms = Utc::now().timestamp_millis();

        self.base
            .execute_with_circuit_breaker("delete", |mut conn| async move {
                let script = redis::Script::new(REVOKE_USER_SESSIONS_LUA);
                let _: i32 = script
                    .key(&user_families_key)
                    .key(&revoked_before_key)
                    .arg(revoke_ttl)
                    .arg(now_ms)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn store_authorization_code(
        &self,
        code_hash: &str,
        record: &AuthorizationCodeRecord,
        ttl_secs: u64,
    ) -> Result<(), DomainError> {
        let code_key = queries::auth_code::key(code_hash);
        let ttl = ttl_secs.max(1);
        let user_id = record.user_id.to_string();
        let username = record.username.as_ref().to_owned();
        let client_id = record.client_id.as_ref().to_owned();
        let redirect_uri = record.redirect_uri.as_ref().to_owned();
        let code_challenge = record.code_challenge.as_ref().to_owned();
        let scope = record.scope.as_deref().unwrap_or_default().to_owned();
        let nonce = record.nonce.as_deref().unwrap_or_default().to_owned();
        let issued_at_ms = record.issued_at_ms;

        self.base
            .execute_with_circuit_breaker("set", |mut conn| async move {
                let script = redis::Script::new(STORE_AUTH_CODE_LUA);
                let _: i32 = script
                    .key(&code_key)
                    .arg(ttl)
                    .arg(&user_id)
                    .arg(&username)
                    .arg(&client_id)
                    .arg(&redirect_uri)
                    .arg(&code_challenge)
                    .arg(&scope)
                    .arg(&nonce)
                    .arg(issued_at_ms)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn consume_authorization_code(
        &self,
        code_hash: &str,
        family_id: &str,
    ) -> Result<AuthCodeConsumeOutcome, DomainError> {
        let code_key = queries::auth_code::key(code_hash);
        let family_id_owned = family_id.to_owned();
        let tombstone_ttl = self.crypto.refresh_token_duration().as_secs().max(60);

        let parts: Vec<String> = self
            .base
            .execute_with_circuit_breaker("eval", |mut conn| async move {
                let script = redis::Script::new(CONSUME_AUTH_CODE_LUA);
                let res: Vec<String> = script
                    .key(&code_key)
                    .arg(&family_id_owned)
                    .arg(tombstone_ttl)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(res)
            })
            .await
            .map_err(classify_repo_error)?;

        let Some(tag) = parts.first().map(String::as_str) else {
            return Err(DomainError::Internal(anyhow::anyhow!(
                "unexpected empty response from CONSUME_AUTH_CODE_LUA"
            )));
        };

        match tag {
            "not_found" => Ok(AuthCodeConsumeOutcome::NotFound),
            "consumed" if parts.len() == 9 => {
                let user_uuid = Uuid::parse_str(&parts[1]).map_err(|e| {
                    DomainError::Internal(anyhow::anyhow!(
                        "corrupt user_id in auth_code record: {e}"
                    ))
                })?;
                let issued_at_ms = parts[8].parse::<i64>().map_err(|e| {
                    DomainError::Internal(anyhow::anyhow!(
                        "corrupt issued_at_ms in auth_code record: {e}"
                    ))
                })?;
                let scope = (!parts[6].is_empty()).then(|| parts[6].clone().into_boxed_str());
                let nonce = (!parts[7].is_empty()).then(|| parts[7].clone().into_boxed_str());
                Ok(AuthCodeConsumeOutcome::Consumed(AuthorizationCodeRecord {
                    user_id: UserId::new(user_uuid),
                    username: parts[2].clone().into_boxed_str(),
                    client_id: parts[3].clone().into_boxed_str(),
                    redirect_uri: parts[4].clone().into_boxed_str(),
                    code_challenge: parts[5].clone().into_boxed_str(),
                    scope,
                    nonce,
                    issued_at_ms,
                }))
            }
            "replayed" if parts.len() == 3 => {
                let user_uuid = Uuid::parse_str(&parts[1]).map_err(|e| {
                    DomainError::Internal(anyhow::anyhow!(
                        "corrupt user_id in consumed auth_code tombstone: {e}"
                    ))
                })?;
                Ok(AuthCodeConsumeOutcome::Replayed {
                    user_id: UserId::new(user_uuid),
                    family_id: parts[2].clone().into_boxed_str(),
                })
            }
            other => Err(DomainError::Internal(anyhow::anyhow!(
                "unexpected CONSUME_AUTH_CODE_LUA result tag '{other}' (len={})",
                parts.len()
            ))),
        }
    }

    fn sso_audience(&self) -> &str {
        self.crypto.audience()
    }

    fn public_jwks(&self) -> &[PublicJwk] {
        self.crypto.public_jwks()
    }

    fn supported_signing_algs(&self) -> &[SigningAlg] {
        self.crypto.supported_signing_algs()
    }
}
