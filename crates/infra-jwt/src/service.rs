use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use chrono::Utc;
use domain_auth::{
    AccessTokenClaims, ClientContext, DomainError, JwtService, PublicJwk, RefreshTokenClaims,
    SecurityEvent, SigningAlg, TokenPair, UserId,
};
use redis::aio::ConnectionManager;
use rs_repository_utils::{
    BaseRedisRepository, CircuitBreaker, HealthIndicator, RepositoryError, ServiceHealth,
};

use crate::config::JwtConfig;
use crate::crypto::JwtCrypto;
use crate::queries;

/// Atomically stores a refresh session, updates its family head, adds the
/// family to the user's active-families set, and ensures the set's TTL is at
/// least the new session's TTL (handling both brand-new `-1` and shorter TTLs).
const STORE_SESSION_LUA: &str = r#"
redis.call('SETEX', KEYS[1], tonumber(ARGV[1]), '1')
redis.call('SETEX', KEYS[2], tonumber(ARGV[1]), ARGV[2])
redis.call('SADD', KEYS[3], ARGV[3])
local cur_ttl = redis.call('TTL', KEYS[3])
local new_ttl = tonumber(ARGV[1])
if cur_ttl < 0 or cur_ttl < new_ttl then
    redis.call('EXPIRE', KEYS[3], new_ttl)
end
return 1
"#;

/// Atomically deletes a specific session and its family head and prunes the
/// family from `user_families:{user_id}`.
const REVOKE_SESSION_LUA: &str = r#"
redis.call('DEL', KEYS[1], KEYS[2])
redis.call('SREM', KEYS[3], ARGV[1])
return 1
"#;

/// Atomically reads the current head `jti` of `family:{family_id}`, deletes
/// both `session:{jti}` and `family:{family_id}`, and prunes the family from
/// `user_families:{user_id}`.
const REVOKE_FAMILY_LUA: &str = r#"
local jti = redis.call('GET', KEYS[1])
if jti then
    redis.call('DEL', 'session:' .. jti, KEYS[1])
else
    redis.call('DEL', KEYS[1])
end
redis.call('SREM', KEYS[2], ARGV[1])
return 1
"#;

/// Atomically revokes every active `Session` and `Family` indexed under
/// `user_families:{user_id}`, deletes the set, and stamps
/// `user_revoked_before:{user_id}` so any refresh token issued at or before
/// `now_unix` (including one currently in-flight during rotation) is rejected.
const REVOKE_USER_SESSIONS_LUA: &str = r#"
local families = redis.call('SMEMBERS', KEYS[1])
for _, fid in ipairs(families) do
    local fam_key = 'family:' .. fid
    local jti = redis.call('GET', fam_key)
    if jti then
        redis.call('DEL', 'session:' .. jti)
    end
    redis.call('DEL', fam_key)
end
redis.call('DEL', KEYS[1])
redis.call('SETEX', KEYS[2], tonumber(ARGV[1]), ARGV[2])
return #families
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

    async fn validate_refresh(
        &self,
        token: &str,
        client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        let claims = self
            .crypto
            .decode_refresh_unchecked(token)
            .inspect_err(|_| {
                SecurityEvent::TokenRejected {
                    reason: "invalid or expired refresh token",
                    client,
                }
                .emit();
            })?;

        let user_id = *claims.sub();
        let revoked_before_key = queries::session::user_revoked_before_key(user_id);
        let revoked_before: Option<i64> = self
            .base
            .execute_with_circuit_breaker("get", |mut conn| async move {
                use redis::AsyncCommands;
                let val: Option<i64> = conn.get(&revoked_before_key).await?;
                Ok::<_, anyhow::Error>(val)
            })
            .await
            .map_err(classify_repo_error)?;

        if let Some(cutoff) = revoked_before
            && claims.iat <= cutoff
        {
            SecurityEvent::TokenRejected {
                reason: "refresh token issued before global user revocation",
                client,
            }
            .emit();
            let _ = self.revoke_family(user_id, claims.family_id()).await;
            return Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ));
        }

        match self.validate_session(claims.jti()).await {
            Ok(()) => Ok(claims),
            Err(_) => {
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

    async fn validate_access(&self, token: &str) -> Result<AccessTokenClaims, DomainError> {
        self.crypto.decode_access(token)
    }

    async fn store_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
        exp: i64,
    ) -> Result<(), DomainError> {
        let session_key = queries::session::key(jti);
        let family_key = queries::session::family_key(family_id);
        let user_families_key = queries::session::user_families_key(user_id);
        let ttl = (exp - Utc::now().timestamp()).max(1) as u64;
        let jti_owned = jti.to_owned();
        let family_id_owned = family_id.to_owned();

        self.base
            .execute_with_circuit_breaker("set", |mut conn| async move {
                let script = redis::Script::new(STORE_SESSION_LUA);
                let _: i32 = script
                    .key(&session_key)
                    .key(&family_key)
                    .key(&user_families_key)
                    .arg(ttl)
                    .arg(&jti_owned)
                    .arg(&family_id_owned)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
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
        let family_id_owned = family_id.to_owned();

        self.base
            .execute_with_circuit_breaker("delete", |mut conn| async move {
                let script = redis::Script::new(REVOKE_FAMILY_LUA);
                let _: i32 = script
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

    async fn revoke_user_sessions(&self, user_id: UserId) -> Result<(), DomainError> {
        let user_families_key = queries::session::user_families_key(user_id);
        let revoked_before_key = queries::session::user_revoked_before_key(user_id);
        let revoke_ttl = self.crypto.refresh_token_duration().as_secs().max(1);
        let now_unix = Utc::now().timestamp();

        self.base
            .execute_with_circuit_breaker("delete", |mut conn| async move {
                let script = redis::Script::new(REVOKE_USER_SESSIONS_LUA);
                let _: i32 = script
                    .key(&user_families_key)
                    .key(&revoked_before_key)
                    .arg(revoke_ttl)
                    .arg(now_unix)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
    }

    fn public_jwks(&self) -> &[PublicJwk] {
        self.crypto.public_jwks()
    }

    fn supported_signing_algs(&self) -> &[SigningAlg] {
        self.crypto.supported_signing_algs()
    }
}
