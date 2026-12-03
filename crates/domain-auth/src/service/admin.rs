use domain_shared::UserId;
use uuid::Uuid;

use crate::{
    admin_crypto::{
        MIN_SECRET_LEN, generate_client_secret, hash_api_key, hash_client_secret, verify_api_key,
    },
    commands::{CreateOAuthClientCommand, SeedOAuthClientCommand, UpdateOAuthClientCommand},
    dto::{CreatedOAuthClientResult, MessageResult},
    error::DomainError,
    model::{AdminApiKey, ClientType, NewOAuthClient, OAuthClient, OAuthClientPatch, admin_scopes},
    security_audit::{ClientContext, SecurityEvent},
    traits::{AuthRepository, ErasureLedger, SessionStore, TokenSigner},
};

use super::AuthService;

impl<R, T, S, E> AuthService<R, T, S, E>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    /// Authenticates a presented private Admin API Bearer key in constant time
    /// and verifies it is active (not revoked) and carries `required_scope`.
    pub async fn authenticate_admin_key(
        &self,
        raw_key: &str,
        required_scope: &str,
        client: &ClientContext,
    ) -> Result<AdminApiKey, DomainError> {
        if raw_key.is_empty() {
            SecurityEvent::AdminAuthRejected {
                reason: "empty api key",
                client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Unauthorized"));
        }

        let key_hash = hash_api_key(raw_key);
        let Some(key) = self.auth_repo.get_admin_api_key_by_hash(&key_hash).await? else {
            SecurityEvent::AdminAuthRejected {
                reason: "unknown api key",
                client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Unauthorized"));
        };

        if !verify_api_key(raw_key, &key.key_hash) {
            SecurityEvent::AdminAuthRejected {
                reason: "key digest mismatch",
                client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Unauthorized"));
        }

        if !key.is_active() {
            SecurityEvent::AdminAuthRejected {
                reason: "revoked api key",
                client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Unauthorized"));
        }

        if !key.has_scope(required_scope) {
            SecurityEvent::AdminAuthRejected {
                reason: "insufficient scope",
                client,
            }
            .emit();
            return Err(DomainError::Forbidden("Insufficient API key scope"));
        }

        Ok(key)
    }

    pub async fn create_oauth_client(
        &self,
        admin_key_id: Uuid,
        cmd: CreateOAuthClientCommand,
    ) -> Result<CreatedOAuthClientResult, DomainError> {
        if cmd.client_id == self.token_signer.sso_audience() {
            return Err(DomainError::BadRequest(
                "client_id is reserved for the central SSO audience".into(),
            ));
        }

        let (client_secret_hash, returned_secret) = match (cmd.client_type, cmd.client_secret) {
            (ClientType::Public, Some(_)) => {
                return Err(DomainError::BadRequest(
                    "Public clients cannot have a client secret".into(),
                ));
            }
            (ClientType::Public, None) => (None, None),
            (ClientType::Confidential, Some(secret)) => {
                if secret.len() < MIN_SECRET_LEN {
                    return Err(DomainError::BadRequest(format!(
                        "Client secret must be at least {MIN_SECRET_LEN} bytes"
                    )));
                }
                (Some(hash_client_secret(&secret)), None)
            }
            (ClientType::Confidential, None) => {
                let generated = generate_client_secret();
                let hash = hash_client_secret(&generated);
                (Some(hash), Some(generated))
            }
        };

        let new_client = NewOAuthClient {
            client_id: cmd.client_id,
            name: cmd.name,
            redirect_uris: cmd.redirect_uris,
            post_logout_redirect_uris: cmd.post_logout_redirect_uris,
            access_mode: cmd.access_mode,
            client_type: cmd.client_type,
            signing_alg: cmd.signing_alg,
            client_secret_hash,
        };

        let created = self.auth_repo.create_oauth_client(&new_client).await?;

        SecurityEvent::AdminClientCreated {
            admin_key_id,
            client_id: &created.client_id,
            client: &cmd.client,
        }
        .emit();

        Ok(CreatedOAuthClientResult {
            client: created,
            client_secret: returned_secret,
        })
    }

    pub async fn list_oauth_clients(&self) -> Result<Vec<OAuthClient>, DomainError> {
        self.auth_repo.list_oauth_clients().await
    }

    pub async fn get_oauth_client(&self, client_id: &str) -> Result<OAuthClient, DomainError> {
        self.auth_repo
            .get_oauth_client(client_id)
            .await?
            .ok_or(DomainError::NotFound("OAuth client not found"))
    }

    pub async fn update_oauth_client(
        &self,
        admin_key_id: Uuid,
        cmd: UpdateOAuthClientCommand,
    ) -> Result<OAuthClient, DomainError> {
        let patch = OAuthClientPatch {
            name: cmd.name,
            redirect_uris: cmd.redirect_uris,
            post_logout_redirect_uris: cmd.post_logout_redirect_uris,
            access_mode: cmd.access_mode,
            signing_alg: cmd.signing_alg,
        };
        if patch.is_empty() {
            return Err(DomainError::BadRequest(
                "At least one field must be provided".into(),
            ));
        }

        let updated = self
            .auth_repo
            .update_oauth_client(&cmd.client_id, &patch)
            .await?
            .ok_or(DomainError::NotFound("OAuth client not found"))?;

        SecurityEvent::AdminClientUpdated {
            admin_key_id,
            client_id: &updated.client_id,
            client: &cmd.client,
        }
        .emit();

        Ok(updated)
    }

    pub async fn delete_oauth_client(
        &self,
        admin_key_id: Uuid,
        client_id: &str,
        client: &ClientContext,
    ) -> Result<MessageResult, DomainError> {
        let deleted = self.auth_repo.delete_oauth_client(client_id).await?;
        if !deleted {
            return Err(DomainError::NotFound("OAuth client not found"));
        }

        SecurityEvent::AdminClientDeleted {
            admin_key_id,
            client_id,
            client,
        }
        .emit();

        Ok(MessageResult {
            message: "OAuth client deleted successfully",
        })
    }

    pub async fn grant_user_app_access(
        &self,
        admin_key_id: Uuid,
        client_id: &str,
        user_id: UserId,
        client: &ClientContext,
    ) -> Result<MessageResult, DomainError> {
        if self.auth_repo.get_oauth_client(client_id).await?.is_none() {
            return Err(DomainError::NotFound("OAuth client not found"));
        }
        if self.auth_repo.get_user_by_id(user_id).await?.is_none() {
            return Err(DomainError::NotFound("User not found"));
        }

        self.auth_repo
            .grant_user_app_access(user_id, client_id)
            .await?;

        SecurityEvent::AdminAppAccessGranted {
            admin_key_id,
            client_id,
            user_id,
            client,
        }
        .emit();

        Ok(MessageResult {
            message: "Application access granted",
        })
    }

    pub async fn revoke_user_app_access(
        &self,
        admin_key_id: Uuid,
        client_id: &str,
        user_id: UserId,
        client: &ClientContext,
    ) -> Result<MessageResult, DomainError> {
        if self.auth_repo.get_oauth_client(client_id).await?.is_none() {
            return Err(DomainError::NotFound("OAuth client not found"));
        }
        if self.auth_repo.get_user_by_id(user_id).await?.is_none() {
            return Err(DomainError::NotFound("User not found"));
        }

        self.auth_repo
            .revoke_user_app_access(user_id, client_id)
            .await?;

        SecurityEvent::AdminAppAccessRevoked {
            admin_key_id,
            client_id,
            user_id,
            client,
        }
        .emit();

        Ok(MessageResult {
            message: "Application access revoked",
        })
    }

    /// Disables a user account (`is_active = false`), revokes every active
    /// Redis `Session` and `Family` for that `UserId`, and emits audit events.
    pub async fn disable_user(
        &self,
        admin_key_id: Uuid,
        user_id: UserId,
        client: &ClientContext,
    ) -> Result<MessageResult, DomainError> {
        self.auth_repo
            .set_user_active(user_id, false)
            .await?
            .ok_or(DomainError::NotFound("User not found"))?;

        self.session_store.revoke_user_sessions(user_id).await?;

        SecurityEvent::AdminUserDisabled {
            admin_key_id,
            user_id,
            client,
        }
        .emit();
        SecurityEvent::AdminUserSessionsRevoked {
            admin_key_id,
            user_id,
            client,
        }
        .emit();

        Ok(MessageResult {
            message: "User disabled and sessions revoked",
        })
    }

    pub async fn enable_user(
        &self,
        admin_key_id: Uuid,
        user_id: UserId,
        client: &ClientContext,
    ) -> Result<MessageResult, DomainError> {
        self.auth_repo
            .set_user_active(user_id, true)
            .await?
            .ok_or(DomainError::NotFound("User not found"))?;

        SecurityEvent::AdminUserEnabled {
            admin_key_id,
            user_id,
            client,
        }
        .emit();

        Ok(MessageResult {
            message: "User enabled",
        })
    }

    /// Forces global revocation of every active Redis `Session` and `Family`
    /// for `user_id` without disabling the account.
    pub async fn revoke_user_sessions(
        &self,
        admin_key_id: Uuid,
        user_id: UserId,
        client: &ClientContext,
    ) -> Result<MessageResult, DomainError> {
        if self.auth_repo.get_user_by_id(user_id).await?.is_none() {
            return Err(DomainError::NotFound("User not found"));
        }

        self.session_store.revoke_user_sessions(user_id).await?;

        SecurityEvent::AdminUserSessionsRevoked {
            admin_key_id,
            user_id,
            client,
        }
        .emit();

        Ok(MessageResult {
            message: "User sessions revoked",
        })
    }

    /// Permanently erases a user account on operator request (GDPR Art. 17
    /// support fallback when a user has lost all passkeys and recovery codes).
    /// Verifies user existence before touching Redis or the erasure ledger so
    /// 404 probes cannot bloat the ledger.
    pub async fn admin_delete_user(
        &self,
        admin_key_id: Uuid,
        user_id: UserId,
        client: &ClientContext,
    ) -> Result<MessageResult, DomainError> {
        if self.auth_repo.get_user_by_id(user_id).await?.is_none() {
            return Err(DomainError::NotFound("User not found"));
        }

        self.erase_user_data(user_id).await?;

        SecurityEvent::AdminUserDeleted {
            admin_key_id,
            user_id,
            client,
        }
        .emit();

        Ok(MessageResult {
            message: "User deleted successfully",
        })
    }

    /// Idempotently seeds the bootstrap Admin API key from operator startup
    /// configuration.
    pub async fn seed_bootstrap_admin_key(
        &self,
        raw_key: &str,
    ) -> Result<AdminApiKey, DomainError> {
        if raw_key.len() < MIN_SECRET_LEN {
            return Err(DomainError::BadRequest(format!(
                "ADMIN_BOOTSTRAP_API_KEY must be at least {MIN_SECRET_LEN} bytes"
            )));
        }
        if raw_key
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(DomainError::BadRequest(
                "ADMIN_BOOTSTRAP_API_KEY must not contain ASCII whitespace or control characters"
                    .into(),
            ));
        }
        let key_hash = hash_api_key(raw_key);
        let scopes = [admin_scopes::ALL.to_owned()];
        self.auth_repo
            .upsert_bootstrap_admin_key("bootstrap", &key_hash, &scopes)
            .await
    }

    /// Idempotently seeds an OAuth client from declarative startup config.
    pub async fn seed_oauth_client(
        &self,
        cmd: SeedOAuthClientCommand,
    ) -> Result<OAuthClient, DomainError> {
        if cmd.client_id == self.token_signer.sso_audience() {
            return Err(DomainError::BadRequest(
                "client_id is reserved for the central SSO audience".into(),
            ));
        }

        let client_secret_hash = match (cmd.client_type, cmd.client_secret) {
            (ClientType::Public, Some(_)) => {
                return Err(DomainError::BadRequest(
                    "Public seed client cannot specify client_secret".into(),
                ));
            }
            (ClientType::Public, None) => None,
            (ClientType::Confidential, None) => {
                return Err(DomainError::BadRequest(
                    "Confidential seed client must specify client_secret".into(),
                ));
            }
            (ClientType::Confidential, Some(secret)) => {
                if secret.len() < MIN_SECRET_LEN {
                    return Err(DomainError::BadRequest(format!(
                        "Confidential seed client secret must be at least {MIN_SECRET_LEN} bytes"
                    )));
                }
                Some(hash_client_secret(&secret))
            }
        };

        let new_client = NewOAuthClient {
            client_id: cmd.client_id,
            name: cmd.name,
            redirect_uris: cmd.redirect_uris,
            post_logout_redirect_uris: cmd.post_logout_redirect_uris,
            access_mode: cmd.access_mode,
            client_type: cmd.client_type,
            signing_alg: cmd.signing_alg,
            client_secret_hash,
        };

        self.auth_repo.upsert_seed_oauth_client(&new_client).await
    }
}
