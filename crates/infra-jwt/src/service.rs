use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use domain_auth::{
    AuthCodeConsumeOutcome, AuthorizationCodeRecord, ClientContext, DomainError,
    RotateSessionParams, SecurityEvent, SessionAudience, SessionStore, UserId, VerifySessionParams,
    WebAuthnChallenge,
};
use jiff::Timestamp;
use redis::aio::ConnectionManager;
use resilience::{
    BaseRedisRepository, CircuitBreaker, CircuitOpen, HealthIndicator, RepositoryObserver,
    ServiceHealth,
};
use uuid::Uuid;

use crate::queries;

static STORE_SESSION_SCRIPT: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(include_str!("lua/store_session.lua")));
static VALIDATE_SESSION_BINDING_SCRIPT: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(include_str!("lua/validate_session_binding.lua")));
static ROTATE_SESSION_SCRIPT: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(include_str!("lua/rotate_session.lua")));
static REVOKE_SESSION_SCRIPT: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(include_str!("lua/revoke_session.lua")));
static REVOKE_FAMILY_SCRIPT: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(include_str!("lua/revoke_family.lua")));
static REVOKE_SCOPED_FAMILY_SCRIPT: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(include_str!("lua/revoke_scoped_family.lua")));
static REVOKE_USER_SESSIONS_SCRIPT: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(include_str!("lua/revoke_user_sessions.lua")));
static STORE_AUTH_CODE_SCRIPT: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(include_str!("lua/store_auth_code.lua")));
static CONSUME_AUTH_CODE_SCRIPT: LazyLock<redis::Script> =
    LazyLock::new(|| redis::Script::new(include_str!("lua/consume_auth_code.lua")));

/// Single boundary conversion point per public trait method — mirrors
/// `infra_postgres::classify_repo_error`.
fn classify_repo_error(e: anyhow::Error) -> DomainError {
    match e.downcast::<CircuitOpen>() {
        Ok(open) => DomainError::ServiceUnavailable(open.to_string()),
        Err(e) => DomainError::Internal(e),
    }
}

fn scope_binding(audience: SessionAudience<'_>) -> Cow<'static, str> {
    match audience {
        SessionAudience::CentralSso => Cow::Borrowed("sso"),
        SessionAudience::OAuthClient(client_id) => Cow::Owned(format!("client:{client_id}")),
    }
}

/// Redis-backed ephemeral state store: owns refresh sessions/families,
/// single-use OAuth authorization codes, and single-use WebAuthn challenges.
/// Pure JWT cryptography lives separately in [`crate::JwtCrypto`].
pub struct RedisSessionStore {
    base: BaseRedisRepository,
    refresh_token_ttl: Duration,
}

impl RedisSessionStore {
    pub fn new(
        conn_manager: ConnectionManager,
        refresh_token_ttl: Duration,
        circuit_breaker: Arc<CircuitBreaker>,
        observer: Option<Arc<dyn RepositoryObserver>>,
    ) -> Self {
        Self {
            base: BaseRedisRepository::new(conn_manager, circuit_breaker, observer),
            refresh_token_ttl,
        }
    }
}

impl HealthIndicator for RedisSessionStore {
    fn name(&self) -> &'static str {
        "redis"
    }

    fn check(&self) -> Pin<Box<dyn Future<Output = ServiceHealth> + Send + '_>> {
        Box::pin(async move { self.base.check_health().await })
    }
}

impl SessionStore for RedisSessionStore {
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
        let ttl = (exp - Timestamp::now().as_second()).max(1) as u64;
        let issued_at_ms = Timestamp::now().as_millisecond();
        let user_id_owned = user_id.to_string();
        let binding = scope_binding(audience);

        let stored: i32 = self
            .base
            .execute_with_circuit_breaker("set", |mut conn| async move {
                let res: i32 = STORE_SESSION_SCRIPT
                    .key(&session_key)
                    .key(&family_key)
                    .key(&user_families_key)
                    .key(&family_revoked_key)
                    .key(&revoked_before_key)
                    .arg(ttl)
                    .arg(jti)
                    .arg(family_id)
                    .arg(&user_id_owned)
                    .arg(binding.as_ref())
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

    async fn verify_session_binding(
        &self,
        params: &VerifySessionParams<'_>,
        client: &ClientContext,
    ) -> Result<(), DomainError> {
        let session_key = queries::session::key(params.jti);
        let family_key = queries::session::family_key(params.family_id);
        let revoked_before_key = queries::session::user_revoked_before_key(params.user_id);
        let expected_user = params.user_id.to_string();
        let expected_binding = scope_binding(params.audience);

        let status: i32 = self
            .base
            .execute_with_circuit_breaker("eval", |mut conn| async move {
                let res: i32 = VALIDATE_SESSION_BINDING_SCRIPT
                    .key(&session_key)
                    .key(&family_key)
                    .key(&revoked_before_key)
                    .arg(&expected_user)
                    .arg(expected_binding.as_ref())
                    .arg(params.family_id)
                    .arg(params.jti)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(res)
            })
            .await
            .map_err(classify_repo_error)?;

        if status == 1 {
            Ok(())
        } else {
            SecurityEvent::TokenReused {
                user_id: params.user_id,
                family_id: params.family_id,
                client,
            }
            .emit();
            let _ = self.revoke_family(params.user_id, params.family_id).await;
            Err(DomainError::Unauthorized(
                "Session not found or token reused",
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

        let new_ttl = (params.new_exp - Timestamp::now().as_second()).max(1) as u64;
        let revoke_ttl = self.refresh_token_ttl.as_secs().max(1);
        let new_issued_at_ms = Timestamp::now().as_millisecond();

        let user_id_str = params.user_id.to_string();
        let binding = scope_binding(params.audience);

        let rotated: i32 = self
            .base
            .execute_with_circuit_breaker("eval", |mut conn| async move {
                let res: i32 = ROTATE_SESSION_SCRIPT
                    .key(&old_session_key)
                    .key(&new_session_key)
                    .key(&family_key)
                    .key(&user_families_key)
                    .key(&family_revoked_key)
                    .key(&revoked_before_key)
                    .arg(params.old_jti)
                    .arg(params.new_jti)
                    .arg(params.family_id)
                    .arg(&user_id_str)
                    .arg(binding.as_ref())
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

    async fn revoke_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
    ) -> Result<(), DomainError> {
        let session_key = queries::session::key(jti);
        let family_key = queries::session::family_key(family_id);
        let user_families_key = queries::session::user_families_key(user_id);

        self.base
            .execute_with_circuit_breaker("delete", |mut conn| async move {
                let _: i32 = REVOKE_SESSION_SCRIPT
                    .key(&session_key)
                    .key(&family_key)
                    .key(&user_families_key)
                    .arg(family_id)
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
        let revoke_ttl = self.refresh_token_ttl.as_secs().max(1);

        self.base
            .execute_with_circuit_breaker("delete", |mut conn| async move {
                let _: i32 = REVOKE_FAMILY_SCRIPT
                    .key(&family_key)
                    .key(&user_families_key)
                    .key(&family_revoked_key)
                    .arg(family_id)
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
        let revoke_ttl = self.refresh_token_ttl.as_secs().max(1);
        let expected_user = user_id.to_string();
        let expected_binding = scope_binding(SessionAudience::OAuthClient(client_id));

        self.base
            .execute_with_circuit_breaker("delete", |mut conn| async move {
                let _: i32 = REVOKE_SCOPED_FAMILY_SCRIPT
                    .key(&family_key)
                    .key(&user_families_key)
                    .key(&family_revoked_key)
                    .arg(family_id)
                    .arg(revoke_ttl)
                    .arg(&expected_user)
                    .arg(expected_binding.as_ref())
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
        let revoke_ttl = self.refresh_token_ttl.as_secs().max(1);
        let now_ms = Timestamp::now().as_millisecond();

        self.base
            .execute_with_circuit_breaker("delete", |mut conn| async move {
                let _: i32 = REVOKE_USER_SESSIONS_SCRIPT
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
        let username = record.username.as_str();
        let client_id = record.client_id.as_str();
        let redirect_uri = record.redirect_uri.as_str();
        let code_challenge = record.code_challenge.as_str();
        let scope = record.scope.as_deref().unwrap_or_default();
        let nonce = record.nonce.as_deref().unwrap_or_default();
        let issued_at_ms = record.issued_at_ms;

        self.base
            .execute_with_circuit_breaker("set", |mut conn| async move {
                let _: i32 = STORE_AUTH_CODE_SCRIPT
                    .key(&code_key)
                    .arg(ttl)
                    .arg(&user_id)
                    .arg(username)
                    .arg(client_id)
                    .arg(redirect_uri)
                    .arg(code_challenge)
                    .arg(scope)
                    .arg(nonce)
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
        let tombstone_ttl = self.refresh_token_ttl.as_secs().max(60);

        let parts: Vec<String> = self
            .base
            .execute_with_circuit_breaker("eval", |mut conn| async move {
                let res: Vec<String> = CONSUME_AUTH_CODE_SCRIPT
                    .key(&code_key)
                    .arg(family_id)
                    .arg(tombstone_ttl)
                    .invoke_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(res)
            })
            .await
            .map_err(classify_repo_error)?;

        let len = parts.len();
        let mut iter = parts.into_iter();
        let Some(tag) = iter.next() else {
            return Err(DomainError::Internal(anyhow::anyhow!(
                "unexpected empty response from consume_auth_code.lua"
            )));
        };

        match tag.as_str() {
            "not_found" => Ok(AuthCodeConsumeOutcome::NotFound),
            "consumed" if len == 9 => {
                let user_id_raw = iter.next().unwrap();
                let username = iter.next().unwrap();
                let client_id = iter.next().unwrap();
                let redirect_uri = iter.next().unwrap();
                let code_challenge = iter.next().unwrap();
                let scope_raw = iter.next().unwrap();
                let nonce_raw = iter.next().unwrap();
                let issued_at_raw = iter.next().unwrap();

                let user_uuid = Uuid::parse_str(&user_id_raw).map_err(|e| {
                    DomainError::Internal(anyhow::anyhow!(
                        "corrupt user_id in auth_code record: {e}"
                    ))
                })?;
                let issued_at_ms = issued_at_raw.parse::<i64>().map_err(|e| {
                    DomainError::Internal(anyhow::anyhow!(
                        "corrupt issued_at_ms in auth_code record: {e}"
                    ))
                })?;
                Ok(AuthCodeConsumeOutcome::Consumed(AuthorizationCodeRecord {
                    user_id: UserId::new(user_uuid),
                    username,
                    client_id,
                    redirect_uri,
                    code_challenge,
                    scope: (!scope_raw.is_empty()).then_some(scope_raw),
                    nonce: (!nonce_raw.is_empty()).then_some(nonce_raw),
                    issued_at_ms,
                }))
            }
            "replayed" if len == 3 => {
                let user_id_raw = iter.next().unwrap();
                let family_id = iter.next().unwrap();
                let user_uuid = Uuid::parse_str(&user_id_raw).map_err(|e| {
                    DomainError::Internal(anyhow::anyhow!(
                        "corrupt user_id in consumed auth_code tombstone: {e}"
                    ))
                })?;
                Ok(AuthCodeConsumeOutcome::Replayed {
                    user_id: UserId::new(user_uuid),
                    family_id,
                })
            }
            other => Err(DomainError::Internal(anyhow::anyhow!(
                "unexpected consume_auth_code.lua result tag '{other}' (len={len})"
            ))),
        }
    }

    async fn store_webauthn_challenge(
        &self,
        session_id: Uuid,
        challenge: &WebAuthnChallenge,
        ttl_secs: u64,
    ) -> Result<(), DomainError> {
        let key = queries::webauthn_challenge::key(session_id);
        let payload = serde_json::to_string(challenge).map_err(|e| {
            DomainError::Internal(anyhow::anyhow!(
                "failed to serialize webauthn challenge: {e}"
            ))
        })?;
        let ttl = ttl_secs.max(1);

        self.base
            .execute_with_circuit_breaker("set", |mut conn| async move {
                use redis::AsyncCommands;
                let _: () = conn.set_ex(&key, &payload, ttl).await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn consume_webauthn_challenge(
        &self,
        session_id: Uuid,
    ) -> Result<Option<WebAuthnChallenge>, DomainError> {
        let key = queries::webauthn_challenge::key(session_id);

        let raw: Option<String> = self
            .base
            .execute_with_circuit_breaker("getdel", |mut conn| async move {
                let value: Option<String> = redis::cmd("GETDEL")
                    .arg(&key)
                    .query_async(&mut conn)
                    .await?;
                Ok::<_, anyhow::Error>(value)
            })
            .await
            .map_err(classify_repo_error)?;

        let Some(payload) = raw else {
            return Ok(None);
        };
        let challenge = serde_json::from_str(&payload).map_err(|e| {
            DomainError::Internal(anyhow::anyhow!("corrupt webauthn challenge in Redis: {e}"))
        })?;
        Ok(Some(challenge))
    }
}

#[cfg(test)]
mod tests {
    use resilience::{CircuitBreaker, CircuitBreakerConfig};

    use super::classify_repo_error;
    use domain_auth::DomainError;

    #[tokio::test]
    async fn open_redis_circuit_maps_to_service_unavailable() {
        let cb = CircuitBreaker::new(
            "redis",
            CircuitBreakerConfig {
                failure_threshold: 1,
                ..CircuitBreakerConfig::default()
            },
        );

        let first: anyhow::Result<()> = cb
            .call(|| async { Err::<(), anyhow::Error>(anyhow::anyhow!("connection reset")) })
            .await;
        assert!(matches!(
            classify_repo_error(first.unwrap_err()),
            DomainError::Internal(_)
        ));

        let second: anyhow::Result<()> = cb.call(|| async { Ok(()) }).await;
        assert!(matches!(
            classify_repo_error(second.unwrap_err()),
            DomainError::ServiceUnavailable(ref msg)
                if msg == "service 'redis' is temporarily unavailable"
        ));
    }
}
