use jiff::Timestamp;
use uuid::Uuid;

use crate::{
    admin_crypto::verify_client_secret,
    commands::{
        ExchangeAuthorizationCodeCommand, OAuthAuthorizeCommand, OAuthLogoutCommand,
        RefreshOAuthTokenCommand, RevokeOAuthTokenCommand,
    },
    dto::{OAuthAuthorizeResult, OAuthLogoutResult, OAuthTokenResult},
    error::DomainError,
    model::{
        AccessMode, AuthCodeConsumeOutcome, AuthorizationCodeRecord, ClientType, OAuthClient,
        SessionAudience,
    },
    oauth::{
        AUTH_CODE_TTL_SECS, ERR_INVALID_CLIENT, ERR_INVALID_GRANT, PKCE_METHOD_S256,
        generate_authorization_code, hash_authorization_code, validate_code_challenge_s256,
        verify_pkce_s256,
    },
    security_audit::{ClientContext, SecurityEvent},
    traits::{
        AuthRepository, ErasureLedger, OAuthTokenParams, RotateSessionParams, SessionStore,
        TokenSigner,
    },
};

use super::AuthService;

const MAX_OAUTH_PARAM_LEN: usize = 512;

impl<R, T, S, E> AuthService<R, T, S, E>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    /// Validates an OAuth 2.1 authorization request (`GET /oauth/authorize`),
    /// authenticates the central SSO browser session without rotating it,
    /// enforces `per-app-access` (`403 Forbidden` before minting any code for
    /// unlisted users on `restricted` clients), and stores a 60s single-use
    /// authorization code in Redis.
    pub async fn authorize_oauth(
        &self,
        cmd: OAuthAuthorizeCommand,
    ) -> Result<OAuthAuthorizeResult, DomainError> {
        if cmd.response_type != "code" {
            return Err(DomainError::BadRequest(
                "response_type must be 'code'".into(),
            ));
        }

        let Some(oauth_client) = self.auth_repo.get_oauth_client(&cmd.client_id).await? else {
            SecurityEvent::OAuthAuthorizeRejected {
                client_id: &cmd.client_id,
                reason: "unknown client_id",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::BadRequest("Unknown client_id".into()));
        };

        if !oauth_client.redirect_uris.contains(&cmd.redirect_uri) {
            SecurityEvent::OAuthAuthorizeRejected {
                client_id: &oauth_client.client_id,
                reason: "unregistered redirect_uri",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::BadRequest("Unregistered redirect_uri".into()));
        }

        if cmd.code_challenge_method != PKCE_METHOD_S256 {
            SecurityEvent::OAuthAuthorizeRejected {
                client_id: &oauth_client.client_id,
                reason: "unsupported code_challenge_method",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::BadRequest(
                "code_challenge_method must be S256".into(),
            ));
        }

        if !validate_code_challenge_s256(&cmd.code_challenge) {
            SecurityEvent::OAuthAuthorizeRejected {
                client_id: &oauth_client.client_id,
                reason: "invalid code_challenge",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::BadRequest(
                "Invalid S256 code_challenge".into(),
            ));
        }

        validate_oauth_param(&cmd.state, "state", false)?;
        if let Some(nonce) = cmd.nonce.as_deref() {
            validate_oauth_param(nonce, "nonce", false)?;
        }
        if let Some(scope) = cmd.scope.as_deref() {
            validate_oauth_param(scope, "scope", true)?;
        }

        let sso_token = cmd
            .sso_refresh_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or(DomainError::Unauthorized("Authentication required"))?;

        let claims = self
            .validate_sso_refresh_session(sso_token, &cmd.client)
            .await?;

        let user_id = *claims.sub();
        let active_user = self.auth_repo.get_user_by_id(user_id).await?;
        let Some(user) = active_user.filter(|u| u.is_active && &*u.status == "active") else {
            let _ = self
                .session_store
                .revoke_family(user_id, claims.family_id())
                .await;
            SecurityEvent::AuthFailure {
                user_id,
                event: "oauth_authorize",
                reason: "account disabled",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Account disabled"));
        };

        if oauth_client.access_mode == AccessMode::Restricted
            && !self
                .auth_repo
                .has_user_app_access(user.id, &oauth_client.client_id)
                .await?
        {
            SecurityEvent::OAuthAccessDenied {
                user_id: user.id,
                client_id: &oauth_client.client_id,
                stage: "authorize",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Forbidden(
                "User does not have access to this application",
            ));
        }

        let code = generate_authorization_code();
        let code_hash = hash_authorization_code(&code);
        let record = AuthorizationCodeRecord {
            user_id: user.id,
            username: user.username,
            client_id: oauth_client.client_id,
            redirect_uri: cmd.redirect_uri,
            code_challenge: cmd.code_challenge,
            scope: cmd.scope,
            nonce: cmd.nonce,
            issued_at_ms: Timestamp::now().as_millisecond(),
        };

        self.session_store
            .store_authorization_code(&code_hash, &record, AUTH_CODE_TTL_SECS)
            .await?;

        SecurityEvent::OAuthCodeIssued {
            user_id: user.id,
            client_id: &record.client_id,
            client: &cmd.client,
        }
        .emit();

        Ok(OAuthAuthorizeResult {
            redirect_uri: record.redirect_uri,
            code,
            state: cmd.state,
        })
    }

    /// Exchanges a single-use OAuth 2.1 authorization code for a client-bound
    /// `access_token` (`aud = client_id`), OIDC `id_token`, and client-bound
    /// `refresh_token`. Replaying a consumed code fails and revokes the
    /// already-minted `Family`.
    pub async fn exchange_authorization_code(
        &self,
        cmd: ExchangeAuthorizationCodeCommand,
    ) -> Result<OAuthTokenResult, DomainError> {
        let Some(oauth_client) = self.auth_repo.get_oauth_client(&cmd.client_id).await? else {
            SecurityEvent::OAuthTokenRejected {
                client_id: &cmd.client_id,
                reason: "unknown client",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized(ERR_INVALID_CLIENT));
        };

        Self::authenticate_oauth_client(&oauth_client, cmd.client_secret.as_deref(), &cmd.client)?;

        if cmd.code.is_empty() {
            return Err(DomainError::BadRequest("code is required".into()));
        }
        if cmd.redirect_uri.is_empty() {
            return Err(DomainError::BadRequest("redirect_uri is required".into()));
        }
        if cmd.code_verifier.is_empty() {
            return Err(DomainError::BadRequest("code_verifier is required".into()));
        }

        let family_id = Uuid::new_v4().to_string();
        let code_hash = hash_authorization_code(&cmd.code);

        let record = match self
            .session_store
            .consume_authorization_code(&code_hash, &family_id)
            .await?
        {
            AuthCodeConsumeOutcome::Consumed(rec) => rec,
            AuthCodeConsumeOutcome::Replayed {
                user_id,
                family_id: minted_family_id,
            } => {
                SecurityEvent::AuthCodeReplayed {
                    user_id,
                    client_id: &oauth_client.client_id,
                    family_id: &minted_family_id,
                    client: &cmd.client,
                }
                .emit();
                self.session_store
                    .revoke_family(user_id, &minted_family_id)
                    .await?;
                return Err(DomainError::Unauthorized(ERR_INVALID_GRANT));
            }
            AuthCodeConsumeOutcome::NotFound => {
                SecurityEvent::OAuthTokenRejected {
                    client_id: &oauth_client.client_id,
                    reason: "unknown or expired authorization code",
                    client: &cmd.client,
                }
                .emit();
                return Err(DomainError::Unauthorized(ERR_INVALID_GRANT));
            }
        };

        if record.client_id != oauth_client.client_id {
            SecurityEvent::OAuthTokenRejected {
                client_id: &oauth_client.client_id,
                reason: "authorization code client_id mismatch",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized(ERR_INVALID_GRANT));
        }

        if record.redirect_uri != cmd.redirect_uri {
            SecurityEvent::OAuthTokenRejected {
                client_id: &oauth_client.client_id,
                reason: "redirect_uri mismatch",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized(ERR_INVALID_GRANT));
        }

        if !verify_pkce_s256(&cmd.code_verifier, &record.code_challenge) {
            SecurityEvent::OAuthTokenRejected {
                client_id: &oauth_client.client_id,
                reason: "pkce verification failed",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized(ERR_INVALID_GRANT));
        }

        let Some(user) = self
            .auth_repo
            .get_user_by_id(record.user_id)
            .await?
            .filter(|u| u.is_active && u.status == "active")
        else {
            SecurityEvent::AuthFailure {
                user_id: record.user_id,
                event: "oauth_token_exchange",
                reason: "account disabled",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Forbidden("User account is disabled"));
        };

        if oauth_client.access_mode == AccessMode::Restricted
            && !self
                .auth_repo
                .has_user_app_access(user.id, &oauth_client.client_id)
                .await?
        {
            SecurityEvent::OAuthAccessDenied {
                user_id: user.id,
                client_id: &oauth_client.client_id,
                stage: "token",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Forbidden(
                "User does not have access to this application",
            ));
        }

        let tokens = self
            .token_signer
            .mint_oauth_tokens(&OAuthTokenParams {
                user_id: user.id,
                username: &user.username,
                client_id: &oauth_client.client_id,
                signing_alg: oauth_client.signing_alg,
                family_id: &family_id,
                nonce: record.nonce.as_deref(),
                include_id_token: true,
            })
            .await?;

        self.session_store
            .store_session(
                user.id,
                &tokens.refresh_jti,
                &tokens.refresh_family_id,
                SessionAudience::OAuthClient(&oauth_client.client_id),
                tokens.refresh_exp,
            )
            .await?;

        SecurityEvent::AuthSuccess {
            user_id: user.id,
            event: "oauth_token_exchange",
            client: &cmd.client,
        }
        .emit();

        Ok(OAuthTokenResult {
            access_token: tokens.access_token,
            token_type: "Bearer",
            expires_in: tokens.expires_in,
            id_token: tokens.id_token,
            refresh_token: tokens.refresh_token,
        })
    }

    /// Rotates a client-bound OAuth 2.1 refresh token in **2 network round-trips**
    /// on the hot path:
    /// 1. Local HS256 JWT verification (0 RTT)
    /// 2. Single indexed Postgres query (`get_oauth_refresh_context`: client + user + app access)
    /// 3. Single atomic Redis `rotate_session` Lua call (enforces binding, head `jti`,
    ///    `user_revoked_before`, and family-wide reuse detection)
    ///
    /// When the refresh token cannot be decoded, the client is still
    /// authenticated first so RFC 6749 `401 invalid_client` always takes
    /// precedence over grant errors.
    pub async fn refresh_oauth_token(
        &self,
        cmd: RefreshOAuthTokenCommand,
    ) -> Result<OAuthTokenResult, DomainError> {
        let decoded = if cmd.refresh_token.is_empty() {
            None
        } else {
            self.token_signer
                .decode_refresh(&cmd.refresh_token, true)
                .ok()
        };

        let Some(claims) = decoded else {
            let Some(oauth_client) = self.auth_repo.get_oauth_client(&cmd.client_id).await? else {
                SecurityEvent::OAuthTokenRejected {
                    client_id: &cmd.client_id,
                    reason: "unknown client",
                    client: &cmd.client,
                }
                .emit();
                return Err(DomainError::Unauthorized(ERR_INVALID_CLIENT));
            };
            Self::authenticate_oauth_client(
                &oauth_client,
                cmd.client_secret.as_deref(),
                &cmd.client,
            )?;

            if cmd.refresh_token.is_empty() {
                return Err(DomainError::BadRequest("refresh_token is required".into()));
            }
            SecurityEvent::TokenRejected {
                reason: "invalid or expired refresh token",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Invalid token"));
        };

        let user_id = *claims.sub();
        let Some(ctx) = self
            .auth_repo
            .get_oauth_refresh_context(&cmd.client_id, user_id)
            .await?
        else {
            SecurityEvent::OAuthTokenRejected {
                client_id: &cmd.client_id,
                reason: "unknown client",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized(ERR_INVALID_CLIENT));
        };

        let oauth_client = ctx.client;
        Self::authenticate_oauth_client(&oauth_client, cmd.client_secret.as_deref(), &cmd.client)?;

        if claims.aud != oauth_client.client_id {
            SecurityEvent::TokenReused {
                user_id,
                family_id: claims.family_id(),
                client: &cmd.client,
            }
            .emit();
            let _ = self
                .session_store
                .revoke_family(user_id, claims.family_id())
                .await;
            return Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ));
        }

        let Some(user) = ctx.user.filter(|u| u.is_active && u.status == "active") else {
            let _ = self
                .session_store
                .revoke_family(user_id, claims.family_id())
                .await;
            SecurityEvent::AuthFailure {
                user_id,
                event: "oauth_refresh",
                reason: "account disabled",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Forbidden("User account is disabled"));
        };

        if oauth_client.access_mode == AccessMode::Restricted && !ctx.has_app_access {
            let _ = self
                .session_store
                .revoke_family(user.id, claims.family_id())
                .await;
            SecurityEvent::OAuthAccessDenied {
                user_id: user.id,
                client_id: &oauth_client.client_id,
                stage: "refresh",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Forbidden(
                "User does not have access to this application",
            ));
        }

        let tokens = self
            .token_signer
            .mint_oauth_tokens(&OAuthTokenParams {
                user_id: user.id,
                username: &user.username,
                client_id: &oauth_client.client_id,
                signing_alg: oauth_client.signing_alg,
                family_id: claims.family_id(),
                nonce: None,
                include_id_token: false,
            })
            .await?;

        self.session_store
            .rotate_session(
                &RotateSessionParams {
                    user_id: user.id,
                    old_jti: claims.jti(),
                    new_jti: &tokens.refresh_jti,
                    family_id: claims.family_id(),
                    audience: SessionAudience::OAuthClient(&oauth_client.client_id),
                    new_exp: tokens.refresh_exp,
                },
                &cmd.client,
            )
            .await?;

        SecurityEvent::AuthSuccess {
            user_id: user.id,
            event: "oauth_refresh",
            client: &cmd.client,
        }
        .emit();

        Ok(OAuthTokenResult {
            access_token: tokens.access_token,
            token_type: "Bearer",
            expires_in: tokens.expires_in,
            id_token: tokens.id_token,
            refresh_token: tokens.refresh_token,
        })
    }

    /// RFC 7009 token revocation: revokes the entire refresh `Family` for the
    /// presented client-bound refresh token. Unknown, malformed, or already
    /// revoked tokens succeed quietly (`Ok(())`) after client authentication so
    /// the endpoint never acts as a token-validity oracle.
    ///
    /// Refresh sessions not owned by an OAuth client (central SSO sessions) are
    /// never revoked through this unauthenticated public path.
    pub async fn revoke_oauth_token(
        &self,
        cmd: RevokeOAuthTokenCommand,
    ) -> Result<(), DomainError> {
        if cmd.token.is_empty() {
            return Err(DomainError::BadRequest("token is required".into()));
        }

        let authenticated_client = if let Some(client_id) = cmd.client_id.as_deref() {
            let Some(oauth_client) = self.auth_repo.get_oauth_client(client_id).await? else {
                SecurityEvent::OAuthTokenRejected {
                    client_id,
                    reason: "unknown client",
                    client: &cmd.client,
                }
                .emit();
                return Err(DomainError::Unauthorized(ERR_INVALID_CLIENT));
            };
            Self::authenticate_oauth_client(
                &oauth_client,
                cmd.client_secret.as_deref(),
                &cmd.client,
            )?;
            Some(oauth_client)
        } else {
            if cmd.client_secret.is_some() {
                return Err(DomainError::Unauthorized(ERR_INVALID_CLIENT));
            }
            None
        };

        let Ok(claims) = self.token_signer.decode_refresh(&cmd.token, false) else {
            return Ok(());
        };

        if let Some(ref client) = authenticated_client {
            if client.client_id != claims.aud {
                SecurityEvent::OAuthTokenRejected {
                    client_id: &client.client_id,
                    reason: "revoke client_id mismatch",
                    client: &cmd.client,
                }
                .emit();
                return Ok(());
            }
        } else {
            let Some(owning_client) = self.auth_repo.get_oauth_client(&claims.aud).await? else {
                return Ok(());
            };
            if owning_client.client_type == ClientType::Confidential {
                SecurityEvent::OAuthTokenRejected {
                    client_id: &owning_client.client_id,
                    reason: "unauthenticated revoke ignored for confidential client",
                    client: &cmd.client,
                }
                .emit();
                return Ok(());
            }
        }

        let user_id = *claims.sub();
        self.session_store
            .revoke_oauth_family(user_id, claims.family_id(), &claims.aud)
            .await?;

        SecurityEvent::OAuthTokenRevoked {
            user_id,
            client_id: &claims.aud,
            family_id: claims.family_id(),
            client: &cmd.client,
        }
        .emit();

        Ok(())
    }

    /// OIDC RP-Initiated Logout (`GET /oauth/logout`): validates any requested
    /// `post_logout_redirect_uri` against the registered client's allowlist
    /// before clearing the central SSO browser session `Family`.
    pub async fn oauth_logout(
        &self,
        cmd: OAuthLogoutCommand,
    ) -> Result<OAuthLogoutResult, DomainError> {
        let hint_claims = if let Some(hint) = cmd.id_token_hint.as_deref() {
            let claims = self
                .token_signer
                .decode_id_token_hint(hint)
                .await
                .map_err(|_| DomainError::BadRequest("Invalid id_token_hint".into()))?;
            if let Some(cid) = cmd.client_id.as_deref()
                && cid != claims.aud
            {
                return Err(DomainError::BadRequest(
                    "client_id does not match id_token_hint".into(),
                ));
            }
            Some(claims)
        } else {
            None
        };

        if let Some(state) = cmd.state.as_deref() {
            validate_oauth_param(state, "state", false)?;
        }

        let effective_client_id = cmd
            .client_id
            .or_else(|| hint_claims.as_ref().map(|c| c.aud.clone()));

        if let Some(ref redirect_uri) = cmd.post_logout_redirect_uri {
            let Some(cid) = effective_client_id.as_deref() else {
                return Err(DomainError::BadRequest(
                    "client_id or id_token_hint is required with post_logout_redirect_uri".into(),
                ));
            };

            let Some(oauth_client) = self.auth_repo.get_oauth_client(cid).await? else {
                SecurityEvent::OAuthLogoutRejected {
                    client_id: cid,
                    reason: "unknown client_id",
                    client: &cmd.client,
                }
                .emit();
                return Err(DomainError::BadRequest("Unknown client_id".into()));
            };

            if !oauth_client
                .post_logout_redirect_uris
                .contains(redirect_uri)
            {
                SecurityEvent::OAuthLogoutRejected {
                    client_id: &oauth_client.client_id,
                    reason: "unregistered post_logout_redirect_uri",
                    client: &cmd.client,
                }
                .emit();
                return Err(DomainError::BadRequest(
                    "Unregistered post_logout_redirect_uri".into(),
                ));
            }
        }

        if let Some(sso_token) = cmd.sso_refresh_token.as_deref().filter(|t| !t.is_empty()) {
            match self
                .validate_sso_refresh_session(sso_token, &cmd.client)
                .await
            {
                Ok(claims) => {
                    if let Some(ref hint) = hint_claims
                        && hint.sub != *claims.sub()
                    {
                        return Err(DomainError::BadRequest(
                            "id_token_hint subject does not match active session".into(),
                        ));
                    }
                    self.session_store
                        .revoke_family(*claims.sub(), claims.family_id())
                        .await?;
                }
                Err(DomainError::Unauthorized(_)) => {}
                Err(e) => return Err(e),
            }
        }

        Ok(OAuthLogoutResult {
            redirect_uri: cmd.post_logout_redirect_uri,
            state: cmd.state,
        })
    }

    fn authenticate_oauth_client(
        oauth_client: &OAuthClient,
        presented_secret: Option<&str>,
        client: &ClientContext,
    ) -> Result<(), DomainError> {
        match oauth_client.client_type {
            ClientType::Public => {
                if presented_secret.is_some() {
                    SecurityEvent::OAuthTokenRejected {
                        client_id: &oauth_client.client_id,
                        reason: "public client supplied client_secret",
                        client,
                    }
                    .emit();
                    return Err(DomainError::Unauthorized(ERR_INVALID_CLIENT));
                }
                Ok(())
            }
            ClientType::Confidential => {
                let Some(secret) = presented_secret.filter(|s| !s.is_empty()) else {
                    SecurityEvent::OAuthTokenRejected {
                        client_id: &oauth_client.client_id,
                        reason: "missing client_secret",
                        client,
                    }
                    .emit();
                    return Err(DomainError::Unauthorized(ERR_INVALID_CLIENT));
                };
                let Some(stored_hash) = oauth_client.client_secret_hash.as_deref() else {
                    SecurityEvent::OAuthTokenRejected {
                        client_id: &oauth_client.client_id,
                        reason: "confidential client missing stored secret hash",
                        client,
                    }
                    .emit();
                    return Err(DomainError::Unauthorized(ERR_INVALID_CLIENT));
                };
                if !verify_client_secret(secret, stored_hash) {
                    SecurityEvent::OAuthTokenRejected {
                        client_id: &oauth_client.client_id,
                        reason: "invalid client_secret",
                        client,
                    }
                    .emit();
                    return Err(DomainError::Unauthorized(ERR_INVALID_CLIENT));
                }
                Ok(())
            }
        }
    }
}

fn validate_oauth_param(value: &str, name: &str, allow_spaces: bool) -> Result<(), DomainError> {
    if value.is_empty() {
        return Err(DomainError::BadRequest(format!("{name} cannot be empty")));
    }
    if value.len() > MAX_OAUTH_PARAM_LEN {
        return Err(DomainError::BadRequest(format!(
            "{name} must be at most {MAX_OAUTH_PARAM_LEN} bytes"
        )));
    }
    let has_forbidden = value
        .bytes()
        .any(|b| b.is_ascii_control() || (!allow_spaces && b.is_ascii_whitespace()));
    if has_forbidden {
        return Err(DomainError::BadRequest(format!(
            "{name} contains invalid characters"
        )));
    }
    Ok(())
}
