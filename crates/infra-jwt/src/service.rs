use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use chrono::Utc;
use domain_auth::{
    AccessTokenClaims, AuthCodeConsumeOutcome, AuthorizationCodeRecord, ClientContext, DomainError,
    IdTokenClaims, JwtService, OAuthTokenParams, OAuthTokenSet, PublicJwk, RefreshTokenClaims,
    RotateSessionParams, SecurityEvent, SessionAudience, SigningAlg, TokenPair, UserId,
};
use redis::aio::ConnectionManager;
use rs_repository_utils::{
    BaseRedisRepository, CircuitBreaker, HealthIndicator, RepositoryError, RepositoryObserver,
    ServiceHealth,
};
use uuid::Uuid;

use crate::config::JwtConfig;
use crate::crypto::JwtCrypto;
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

fn scope_binding(audience: SessionAudience<'_>) -> Cow<'static, str> {
    match audience {
        SessionAudience::CentralSso => Cow::Borrowed("sso"),
        SessionAudience::OAuthClient(client_id) => Cow::Owned(format!("client:{client_id}")),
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
        observer: Option<Arc<dyn RepositoryObserver>>,
    ) -> Self {
        Self {
            crypto: JwtCrypto::from_config(jwt_config)
                .expect("Failed to initialize JWT key ring from JwtConfig"),
            base: BaseRedisRepository::new(conn_manager, circuit_breaker, observer),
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
        if claims.aud != expected_aud {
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
        let expected_family = claims.family_id();
        let expected_jti = claims.jti();

        let status: i32 = self
            .base
            .execute_with_circuit_breaker("eval", |mut conn| async move {
                let res: i32 = VALIDATE_SESSION_BINDING_SCRIPT
                    .key(&session_key)
                    .key(&family_key)
                    .key(&revoked_before_key)
                    .arg(&expected_user)
                    .arg(expected_binding.as_ref())
                    .arg(expected_family)
                    .arg(expected_jti)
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
        Box::pin(async move { self.base.check_health().await })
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
        let revoke_ttl = self.crypto.refresh_token_duration().as_secs().max(1);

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
        let revoke_ttl = self.crypto.refresh_token_duration().as_secs().max(1);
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
        let revoke_ttl = self.crypto.refresh_token_duration().as_secs().max(1);
        let now_ms = Utc::now().timestamp_millis();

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
        let tombstone_ttl = self.crypto.refresh_token_duration().as_secs().max(60);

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
