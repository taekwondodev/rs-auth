use std::sync::Arc;

use domain_shared::UserId;
use uuid::Uuid;
use webauthn_rs::{
    Webauthn,
    prelude::{CredentialID, Passkey, PasskeyRegistration, RegisterPublicKeyCredential},
};

use crate::{
    claims::RefreshTokenClaims,
    dto::BeginResult,
    error::DomainError,
    model::{SessionAudience, User, WebAuthnChallenge},
    security_audit::{ClientContext, SecurityEvent},
    traits::{AuthRepository, ErasureLedger, SessionStore, TokenSigner, VerifySessionParams},
};

mod account;
mod admin;
mod oauth;
mod passkey;
mod recovery;
mod session;

pub(crate) const WEBAUTHN_CHALLENGE_TTL_SECS: u64 = 60;

pub struct AuthService<R, T, S, E>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    pub(crate) webauthn: Webauthn,
    pub(crate) auth_repo: Arc<R>,
    pub(crate) token_signer: Arc<T>,
    pub(crate) session_store: Arc<S>,
    pub(crate) erasure_ledger: Arc<E>,
}

impl<R, T, S, E> AuthService<R, T, S, E>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    pub fn new(
        webauthn: Webauthn,
        auth_repo: Arc<R>,
        token_signer: Arc<T>,
        session_store: Arc<S>,
        erasure_ledger: Arc<E>,
    ) -> Self {
        Self {
            webauthn,
            auth_repo,
            token_signer,
            session_store,
            erasure_ledger,
        }
    }

    /// Verifies that `user_id` exists, has completed registration (`active`),
    /// and has not been disabled by an administrator (`is_active == true`).
    pub(crate) async fn ensure_active_user(&self, user_id: UserId) -> Result<User, DomainError> {
        let user = self
            .auth_repo
            .get_user_by_id(user_id)
            .await?
            .ok_or(DomainError::Unauthorized("Account disabled"))?;
        if !user.is_active || user.status != "active" {
            return Err(DomainError::Unauthorized("Account disabled"));
        }
        Ok(user)
    }

    /// Decodes a central SSO refresh token locally and enforces its audience
    /// binding without hitting Redis yet. On cross-audience misuse, triggers
    /// `Reuse detection` (`revoke_family`) and returns `Unauthorized`.
    pub(crate) async fn decode_sso_refresh(
        &self,
        token: &str,
        client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        let claims = self
            .token_signer
            .decode_refresh(token, true)
            .inspect_err(|_| {
                SecurityEvent::TokenRejected {
                    reason: "invalid or expired refresh token",
                    client,
                }
                .emit();
            })?;

        let user_id = *claims.sub();
        if claims.aud != self.token_signer.sso_audience() {
            SecurityEvent::TokenReused {
                user_id,
                family_id: claims.family_id(),
                client,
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

        Ok(claims)
    }

    /// Decodes a central SSO refresh token and verifies its live Redis binding
    /// without rotating it (used by `GET /oauth/authorize`, `POST /v1/auth/logout`,
    /// and `GET /oauth/logout`).
    pub(crate) async fn validate_sso_refresh_session(
        &self,
        token: &str,
        client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        let claims = self.decode_sso_refresh(token, client).await?;
        self.session_store
            .verify_session_binding(
                &VerifySessionParams {
                    user_id: *claims.sub(),
                    jti: claims.jti(),
                    family_id: claims.family_id(),
                    audience: SessionAudience::CentralSso,
                },
                client,
            )
            .await?;
        Ok(claims)
    }

    /// The user's registered credential ids, ready to hand to
    /// `start_passkey_registration` as `excludeCredentials`. Empty for users
    /// with no credentials yet.
    pub(crate) async fn existing_credential_ids(
        &self,
        user_id: UserId,
    ) -> Result<Vec<CredentialID>, DomainError> {
        let credentials = self.auth_repo.list_credentials(user_id).await?;
        Ok(credentials
            .iter()
            .map(|c| CredentialID::from(c.id.as_slice()))
            .collect())
    }

    /// The WebAuthn registration ceremony shared by first registration,
    /// add-credential, and recovery: start the challenge with the user's
    /// existing credentials excluded, persist the ephemeral challenge in Redis
    /// (60s TTL), and return the client options.
    pub(crate) async fn begin_passkey_ceremony(
        &self,
        user_id: UserId,
        username: &str,
        purpose: &str,
        exclude_credentials: Vec<CredentialID>,
    ) -> Result<BeginResult, DomainError> {
        let (ccr, passkey_registration) = self.webauthn.start_passkey_registration(
            user_id.into_inner(),
            username,
            username,
            Some(exclude_credentials),
        )?;

        let (session_data, opts) = Self::prepare_session_data(passkey_registration, ccr)?;
        self.store_challenge_response(user_id, session_data, opts, purpose)
            .await
    }

    /// Attestation verification shared by first registration, add-credential,
    /// and account recovery.
    pub(crate) async fn verify_registration_attestation(
        &self,
        user: &User,
        session_data: serde_json::Value,
        credentials: serde_json::Value,
        event: &str,
        client: &ClientContext,
    ) -> Result<Passkey, DomainError> {
        let passkey_registration = serde_json::from_value::<PasskeyRegistration>(session_data)?;
        let credentials = serde_json::from_value::<RegisterPublicKeyCredential>(credentials)?;

        self.webauthn
            .finish_passkey_registration(&credentials, &passkey_registration)
            .map_err(|e| {
                SecurityEvent::AuthFailure {
                    user_id: user.id,
                    event,
                    reason: "credential verification failed",
                    client,
                }
                .emit();
                tracing::warn!(error = %e, "credential_verification_failed");
                DomainError::BadRequest("Invalid credentials".into())
            })
    }

    pub(crate) fn prepare_session_data<A, B>(
        session_obj: A,
        options_obj: B,
    ) -> Result<(serde_json::Value, serde_json::Value), DomainError>
    where
        A: serde::Serialize,
        B: serde::Serialize,
    {
        Ok((
            serde_json::to_value(session_obj)?,
            serde_json::to_value(options_obj)?,
        ))
    }

    pub(crate) async fn store_challenge_response(
        &self,
        user_id: UserId,
        session_data: serde_json::Value,
        opts: serde_json::Value,
        purpose: &str,
    ) -> Result<BeginResult, DomainError> {
        let session_id = Uuid::new_v4();
        let challenge = WebAuthnChallenge {
            user_id,
            purpose: purpose.to_owned(),
            data: session_data,
        };
        self.session_store
            .store_webauthn_challenge(session_id, &challenge, WEBAUTHN_CHALLENGE_TTL_SECS)
            .await?;

        Ok(BeginResult {
            options: opts,
            session_id: session_id.to_string(),
        })
    }

    /// Atomically consumes a single-use WebAuthn challenge from Redis (`GETDEL`)
    /// and resolves its owning user by `username` and `purpose`.
    pub(crate) async fn consume_challenge_for_username(
        &self,
        session_id_str: &str,
        username: &str,
        expected_purpose: &str,
    ) -> Result<(User, WebAuthnChallenge), DomainError> {
        let session_id = Uuid::try_parse(session_id_str)
            .map_err(|_| DomainError::BadRequest("Invalid identifier format".into()))?;
        let Some(challenge) = self
            .session_store
            .consume_webauthn_challenge(session_id)
            .await?
        else {
            return Err(DomainError::NotFound("User or session not found"));
        };
        if challenge.purpose != expected_purpose {
            return Err(DomainError::NotFound("User or session not found"));
        }
        let Some(user) = self.auth_repo.get_user_by_id(challenge.user_id).await? else {
            return Err(DomainError::NotFound("User or session not found"));
        };
        if user.username != username {
            return Err(DomainError::NotFound("User or session not found"));
        }
        Ok((user, challenge))
    }

    /// Atomically consumes a single-use WebAuthn challenge from Redis (`GETDEL`)
    /// and verifies it belongs to the authenticated `user_id` and `purpose`.
    pub(crate) async fn consume_challenge_for_user_id(
        &self,
        session_id_str: &str,
        user_id: UserId,
        expected_purpose: &str,
    ) -> Result<(User, WebAuthnChallenge), DomainError> {
        let session_id = Uuid::try_parse(session_id_str)
            .map_err(|_| DomainError::BadRequest("Invalid identifier format".into()))?;
        let Some(challenge) = self
            .session_store
            .consume_webauthn_challenge(session_id)
            .await?
        else {
            return Err(DomainError::NotFound("User or session not found"));
        };
        if challenge.purpose != expected_purpose || challenge.user_id != user_id {
            return Err(DomainError::NotFound("User or session not found"));
        }
        let Some(user) = self.auth_repo.get_user_by_id(user_id).await? else {
            return Err(DomainError::NotFound("User or session not found"));
        };
        Ok((user, challenge))
    }
}
