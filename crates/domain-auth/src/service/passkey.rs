use domain_shared::UserId;
use webauthn_rs::prelude::{PasskeyAuthentication, PublicKeyCredential};

use crate::{
    commands::{
        AddCredentialCommand, BeginCommand, FinishAddCredentialCommand, FinishCommand,
        RemoveCredentialCommand,
    },
    dto::{BeginResult, MessageResult, RegistrationKind, TokenResult},
    error::DomainError,
    model::{Credential, RegistrationOutcome, SessionAudience},
    security_audit::SecurityEvent,
    traits::{AuthRepository, SessionStore, TokenSigner},
};

use super::AuthService;

impl<R, T, S> AuthService<R, T, S>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
{
    pub async fn begin_register(
        &self,
        cmd: BeginCommand,
    ) -> Result<(BeginResult, RegistrationKind), DomainError> {
        let (user, kind) = match self.auth_repo.create_user(&cmd.username).await? {
            RegistrationOutcome::Created(u) => (u, RegistrationKind::Fresh),
            RegistrationOutcome::Resumed(u) => {
                tracing::info!(user_id = %u.id, "registration.resumed");
                (u, RegistrationKind::Resumed)
            }
        };

        let exclude_credentials = match &kind {
            // A fresh user holds no credentials yet; skip the listing query.
            RegistrationKind::Fresh => Vec::new(),
            RegistrationKind::Resumed => self.existing_credential_ids(user.id).await?,
        };

        let result = self
            .begin_passkey_ceremony(user.id, &cmd.username, "registration", exclude_credentials)
            .await?;
        Ok((result, kind))
    }

    pub async fn finish_register(
        &self,
        cmd: FinishCommand,
    ) -> Result<(MessageResult, String), DomainError> {
        let (user, challenge) = self
            .consume_challenge_for_username(&cmd.session_id, &cmd.username, "registration")
            .await?;

        if !user.is_active {
            SecurityEvent::AuthFailure {
                user_id: user.id,
                event: "registration",
                reason: "account disabled",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Account disabled"));
        }

        if user.status != "pending" {
            SecurityEvent::AuthFailure {
                user_id: user.id,
                event: "registration",
                reason: "registration already completed",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Conflict("Registration already completed"));
        }

        let passkey = self
            .verify_registration_attestation(
                &user,
                challenge.data,
                cmd.credentials,
                "registration",
                &cmd.client,
            )
            .await?;

        self.auth_repo
            .complete_registration(user.id, &user.username, &passkey, cmd.name.as_deref())
            .await?;

        SecurityEvent::AuthSuccess {
            user_id: user.id,
            event: "registration",
            client: &cmd.client,
        }
        .emit();

        let token_pair = self
            .token_signer
            .mint_sso_pair(user.id, &user.username, None);

        self.session_store
            .store_session(
                user.id,
                &token_pair.refresh_jti,
                &token_pair.refresh_family_id,
                SessionAudience::CentralSso,
                token_pair.refresh_exp,
            )
            .await?;

        Ok((
            MessageResult {
                message: "Registration completed successfully!",
            },
            token_pair.refresh_token,
        ))
    }

    pub async fn begin_login(&self, cmd: BeginCommand) -> Result<BeginResult, DomainError> {
        let (user, passkey) = self
            .auth_repo
            .get_active_user_with_credential(&cmd.username)
            .await?;
        let (rcr, passkey_authentication) = self.webauthn.start_passkey_authentication(&passkey)?;

        let (session_data, opts) = Self::prepare_session_data(passkey_authentication, rcr)?;

        self.store_challenge_response(user.id, session_data, opts, "login")
            .await
    }

    pub async fn finish_login(
        &self,
        cmd: FinishCommand,
    ) -> Result<(TokenResult, String), DomainError> {
        let (user, challenge) = self
            .consume_challenge_for_username(&cmd.session_id, &cmd.username, "login")
            .await?;

        if !user.is_active {
            SecurityEvent::AuthFailure {
                user_id: user.id,
                event: "login",
                reason: "account disabled",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized("user or credentials not found"));
        }

        let passkey_authentication =
            serde_json::from_value::<PasskeyAuthentication>(challenge.data)?;
        let credentials = serde_json::from_value::<PublicKeyCredential>(cmd.credentials)?;

        let result = self
            .webauthn
            .finish_passkey_authentication(&credentials, &passkey_authentication)
            .map_err(|e| {
                SecurityEvent::AuthFailure {
                    user_id: user.id,
                    event: "login",
                    reason: "credential verification failed",
                    client: &cmd.client,
                }
                .emit();
                tracing::warn!(error = %e, "login.credential_verification_failed");
                DomainError::Unauthorized("user or credentials not found")
            })?;

        if result.needs_update() {
            self.auth_repo
                .update_credential(result.cred_id(), result.counter())
                .await?;
        }

        let token_pair = self
            .token_signer
            .mint_sso_pair(user.id, &user.username, None);

        self.session_store
            .store_session(
                user.id,
                &token_pair.refresh_jti,
                &token_pair.refresh_family_id,
                SessionAudience::CentralSso,
                token_pair.refresh_exp,
            )
            .await?;

        SecurityEvent::AuthSuccess {
            user_id: user.id,
            event: "login",
            client: &cmd.client,
        }
        .emit();

        Ok((
            TokenResult {
                message: "Login completed successfully!",
                access_token: token_pair.access_token,
            },
            token_pair.refresh_token,
        ))
    }

    /// Starts the ceremony for adding another passkey to an already-active
    /// account. Identity comes from the authenticated `AddCredentialCommand`
    /// (claims), and existing credential ids are passed as `excludeCredentials`.
    pub async fn begin_add_credential(
        &self,
        cmd: AddCredentialCommand,
    ) -> Result<BeginResult, DomainError> {
        self.ensure_active_user(cmd.user_id).await?;
        let exclude_credentials = self.existing_credential_ids(cmd.user_id).await?;
        self.begin_passkey_ceremony(
            cmd.user_id,
            &cmd.username,
            "credential_add",
            exclude_credentials,
        )
        .await
    }

    pub async fn finish_add_credential(
        &self,
        cmd: FinishAddCredentialCommand,
    ) -> Result<MessageResult, DomainError> {
        let (user, challenge) = self
            .consume_challenge_for_user_id(&cmd.session_id, cmd.user_id, "credential_add")
            .await?;

        if !user.is_active || user.status != "active" {
            SecurityEvent::AuthFailure {
                user_id: user.id,
                event: "credential_add",
                reason: "account disabled",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Account disabled"));
        }

        let passkey = self
            .verify_registration_attestation(
                &user,
                challenge.data,
                cmd.credentials,
                "credential_add",
                &cmd.client,
            )
            .await?;

        self.auth_repo
            .store_credential(user.id, &passkey, cmd.name.as_deref())
            .await?;

        SecurityEvent::CredentialAdded {
            user_id: user.id,
            client: &cmd.client,
        }
        .emit();

        Ok(MessageResult {
            message: "Credential added successfully!",
        })
    }

    pub async fn list_credentials(&self, user_id: UserId) -> Result<Vec<Credential>, DomainError> {
        self.ensure_active_user(user_id).await?;
        self.auth_repo.list_credentials(user_id).await
    }

    pub async fn remove_credential(
        &self,
        cmd: RemoveCredentialCommand,
    ) -> Result<MessageResult, DomainError> {
        self.ensure_active_user(cmd.user_id).await?;
        self.auth_repo
            .remove_credential(cmd.user_id, &cmd.cred_id)
            .await?;

        SecurityEvent::CredentialRemoved {
            user_id: cmd.user_id,
            client: &cmd.client,
        }
        .emit();

        Ok(MessageResult {
            message: "Credential removed successfully!",
        })
    }
}
