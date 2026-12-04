use domain_shared::UserId;
use jiff::Timestamp;
use webauthn_rs::prelude::{PasskeyAuthentication, PublicKeyCredential};

use crate::{
    commands::FinishDeleteAccountCommand,
    dto::{BeginResult, MessageResult},
    error::DomainError,
    model::AccountExport,
    security_audit::{ClientContext, SecurityEvent},
    traits::{AuthRepository, ErasureLedger, SessionStore, TokenSigner},
};

use super::AuthService;

pub(crate) const ACCOUNT_DELETE_PURPOSE: &str = "account_delete";

impl<R, T, S, E> AuthService<R, T, S, E>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    /// Exports all personal data owned by `rs-auth` for the authenticated
    /// active user (GDPR Art. 15 right of access & Art. 20 data portability).
    pub async fn export_account(
        &self,
        user_id: UserId,
        client: &ClientContext,
    ) -> Result<AccountExport, DomainError> {
        let export = self
            .auth_repo
            .get_user_export(user_id)
            .await?
            .ok_or(DomainError::Unauthorized("Account disabled"))?;
        if !export.user.is_active || export.user.status != "active" {
            return Err(DomainError::Unauthorized("Account disabled"));
        }

        SecurityEvent::AccountExported { user_id, client }.emit();
        Ok(export)
    }

    /// Starts passkey step-up confirmation for self-service account deletion,
    /// storing a 60-second single-use challenge in Redis under
    /// `purpose = "account_delete"`.
    pub async fn begin_delete_account(&self, user_id: UserId) -> Result<BeginResult, DomainError> {
        let user = self.ensure_active_user(user_id).await?;
        let (_user, passkeys) = self
            .auth_repo
            .get_active_user_with_credential(&user.username)
            .await?;
        let (rcr, passkey_authentication) =
            self.webauthn.start_passkey_authentication(&passkeys)?;

        let (session_data, opts) = Self::prepare_session_data(passkey_authentication, rcr)?;
        self.store_challenge_response(user.id, session_data, opts, ACCOUNT_DELETE_PURPOSE)
            .await
    }

    /// Completes self-service account deletion after atomically consuming the
    /// single-use `"account_delete"` challenge and verifying the user's passkey
    /// assertion.
    pub async fn finish_delete_account(
        &self,
        cmd: FinishDeleteAccountCommand,
    ) -> Result<MessageResult, DomainError> {
        let (user, challenge) = self
            .consume_challenge_for_user_id(&cmd.session_id, cmd.user_id, ACCOUNT_DELETE_PURPOSE)
            .await?;

        if !user.is_active || user.status != "active" {
            SecurityEvent::AuthFailure {
                user_id: user.id,
                event: ACCOUNT_DELETE_PURPOSE,
                reason: "account disabled",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Account disabled"));
        }

        let passkey_authentication =
            serde_json::from_value::<PasskeyAuthentication>(challenge.data)?;
        let credentials = serde_json::from_value::<PublicKeyCredential>(cmd.credentials)?;

        self.webauthn
            .finish_passkey_authentication(&credentials, &passkey_authentication)
            .map_err(|e| {
                SecurityEvent::AuthFailure {
                    user_id: user.id,
                    event: ACCOUNT_DELETE_PURPOSE,
                    reason: "credential verification failed",
                    client: &cmd.client,
                }
                .emit();
                tracing::warn!(error = %e, "account_delete.credential_verification_failed");
                DomainError::Unauthorized("Invalid credentials")
            })?;

        self.erase_user_data(user.id).await?;

        SecurityEvent::AccountDeleted {
            user_id: user.id,
            client: &cmd.client,
        }
        .emit();

        Ok(MessageResult {
            message: "Account deleted successfully",
        })
    }

    /// Fail-closed GDPR Art. 17 erasure pipeline shared by self-service and
    /// admin deletion:
    /// 1. Revoke every active SSO and OAuth session/family in Redis.
    /// 2. Record `(user_id, deleted_at)` in the durable erasure ledger *before*
    ///    touching PostgreSQL so a broken ledger mount aborts before row removal.
    /// 3. Hard-delete the `users` row (FK cascades remove credentials, recovery
    ///    codes/state, and per-app access grants).
    pub(crate) async fn erase_user_data(&self, user_id: UserId) -> Result<(), DomainError> {
        self.session_store.revoke_user_sessions(user_id).await?;
        self.erasure_ledger
            .record_erasure(user_id, Timestamp::now())
            .await?;
        let deleted = self.auth_repo.delete_user(user_id).await?;
        if !deleted {
            return Err(DomainError::NotFound("User not found"));
        }
        Ok(())
    }
}
