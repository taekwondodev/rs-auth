use std::borrow::Cow;
use std::sync::Arc;

use chrono::Utc;
use domain_shared::UserId;
use uuid::Uuid;
use webauthn_rs::{
    Webauthn,
    prelude::{
        CredentialID, Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
        RegisterPublicKeyCredential,
    },
};

use crate::{
    admin_crypto::{
        MIN_SECRET_LEN, generate_client_secret, hash_api_key, hash_client_secret, verify_api_key,
    },
    commands::{
        AddCredentialCommand, BeginCommand, CreateOAuthClientCommand, FinishAddCredentialCommand,
        FinishCommand, ManageRecoveryCodesCommand, RemoveCredentialCommand, SeedOAuthClientCommand,
        UpdateOAuthClientCommand, VerifyRecoveryCodeCommand,
    },
    dto::{
        BeginResult, CreatedOAuthClientResult, MessageResult, RecoveryCodesResult,
        RegistrationKind, TokenResult,
    },
    error::DomainError,
    model::{
        AccessMode, AdminApiKey, ClientType, Credential, NewOAuthClient, OAuthClient,
        OAuthClientPatch, RegistrationOutcome, User, WebAuthnSession, admin_scopes,
    },
    recovery::crypto::{generate_recovery_codes, generate_salt, hash_code, verify_code},
    recovery::{CODES_PER_BATCH, LOCKOUT_THRESHOLD, RecoveryCodeRecord, RecoveryLockout},
    security_audit::{ClientContext, SecurityEvent},
    traits::{AuthRepository, JwtService},
};

pub struct AuthService<R, J>
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
{
    webauthn: Webauthn,
    auth_repo: Arc<R>,
    jwt_service: Arc<J>,
}

impl<R, J> AuthService<R, J>
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
{
    pub fn new(webauthn: Webauthn, auth_repo: Arc<R>, jwt_service: Arc<J>) -> Self {
        Self {
            webauthn,
            auth_repo,
            jwt_service,
        }
    }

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

    pub async fn finish_register(&self, cmd: FinishCommand) -> Result<MessageResult, DomainError> {
        let (session_id, user, session) = self
            .get_user_and_session(&cmd.session_id, &cmd.username, "registration")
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

        let passkey = self
            .verify_registration_attestation(
                &user,
                session.data,
                cmd.credentials,
                "registration",
                &cmd.client,
            )
            .await?;

        self.auth_repo
            .complete_registration(user.id, &user.username, &passkey, cmd.name.as_deref())
            .await?;
        self.cleanup_session(session_id);

        SecurityEvent::AuthSuccess {
            user_id: user.id,
            event: "registration",
            client: &cmd.client,
        }
        .emit();

        Ok(MessageResult {
            message: Cow::Borrowed("Registration completed successfully!"),
        })
    }

    pub async fn begin_login(&self, cmd: BeginCommand) -> Result<BeginResult, DomainError> {
        let (user, passkey) = self
            .auth_repo
            .get_active_user_with_credential(&cmd.username)
            .await?;
        let (rcr, passkey_authentication) = self.webauthn.start_passkey_authentication(&passkey)?;

        let (session_data, opts) = Self::prepare_session_data(passkey_authentication, rcr)?;

        self.create_session_response(user.id, session_data, opts, "login")
            .await
    }

    pub async fn finish_login(
        &self,
        cmd: FinishCommand,
    ) -> Result<(TokenResult, Box<str>), DomainError> {
        let (session_id, user, session) = self
            .get_user_and_session(&cmd.session_id, &cmd.username, "login")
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

        let passkey_authentication = serde_json::from_value::<PasskeyAuthentication>(session.data)?;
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

        self.cleanup_session(session_id);

        let token_pair = self
            .jwt_service
            .generate_token_pair(user.id, &user.username);

        self.jwt_service
            .store_session(
                user.id,
                &token_pair.refresh_jti,
                &token_pair.refresh_family_id,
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
                message: Cow::Borrowed("Login completed successfully!"),
                access_token: token_pair.access_token,
            },
            token_pair.refresh_token,
        ))
    }

    /// Starts the ceremony for adding another passkey to an already-active
    /// account. Identity comes from the authenticated `AddCredentialCommand`
    /// (claims), and the existing credential ids are passed as
    /// `excludeCredentials` so the same authenticator cannot be re-enrolled.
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
        let (session_id, user, session) = self
            .get_user_and_session_by_id(&cmd.session_id, cmd.user_id, "credential_add")
            .await?;

        if !user.is_active || &*user.status != "active" {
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
                session.data,
                cmd.credentials,
                "credential_add",
                &cmd.client,
            )
            .await?;

        self.auth_repo
            .store_credential(user.id, &passkey, cmd.name.as_deref())
            .await?;
        self.cleanup_session(session_id);

        SecurityEvent::CredentialAdded {
            user_id: user.id,
            client: &cmd.client,
        }
        .emit();

        Ok(MessageResult {
            message: Cow::Borrowed("Credential added successfully!"),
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
            message: Cow::Borrowed("Credential removed successfully!"),
        })
    }

    // ---------------------------------------------------------------------
    // Recovery codes — batch management (T2) and verification (T3)
    // ---------------------------------------------------------------------

    /// First-time generation of a recovery-code batch. Refuses if a batch
    /// already exists for the user (`Conflict`) — an authenticated user must
    /// use the rotate path to replace a batch, which enforces the cooldown.
    /// Returns the plaintext codes exactly once; only salted hashes are stored.
    pub async fn generate_recovery_codes(
        &self,
        cmd: ManageRecoveryCodesCommand,
    ) -> Result<RecoveryCodesResult, DomainError> {
        self.ensure_active_user(cmd.user_id).await?;
        let state = self.auth_repo.get_recovery_state(cmd.user_id).await?;
        if state.is_some() {
            return Err(DomainError::Conflict("Recovery codes already exist"));
        }

        let (codes, records) = Self::make_batch();
        self.auth_repo
            .replace_recovery_batch(cmd.user_id, &records, Utc::now())
            .await?;

        SecurityEvent::RecoveryCodeGenerated {
            user_id: cmd.user_id,
            client: &cmd.client,
        }
        .emit();

        Ok(RecoveryCodesResult {
            codes: codes.into_iter().map(Into::into).collect(),
        })
    }

    /// Rotates the recovery-code batch: generates a fresh one and invalidates
    /// the previous batch. Enforces a 24h cooldown since the last rotation so
    /// a stolen session cannot burn through fresh batches in a loop. Returns
    /// the new plaintext codes exactly once.
    pub async fn rotate_recovery_codes(
        &self,
        cmd: ManageRecoveryCodesCommand,
    ) -> Result<RecoveryCodesResult, DomainError> {
        self.ensure_active_user(cmd.user_id).await?;
        let state = self.auth_repo.get_recovery_state(cmd.user_id).await?;
        if let Some(state) = state
            && let Some(last) = state.last_rotated_at
            && Utc::now() < last + chrono::Duration::hours(24)
        {
            return Err(DomainError::Conflict(
                "Recovery codes cannot be rotated yet",
            ));
        }

        let (codes, records) = Self::make_batch();
        self.auth_repo
            .replace_recovery_batch(cmd.user_id, &records, Utc::now())
            .await?;

        SecurityEvent::RecoveryCodeGenerated {
            user_id: cmd.user_id,
            client: &cmd.client,
        }
        .emit();

        Ok(RecoveryCodesResult {
            codes: codes.into_iter().map(Into::into).collect(),
        })
    }

    /// Verifies a presented recovery code for a user identified by username
    /// (the one flow without a passkey or token). On success the code is NOT
    /// consumed here — consumption happens atomically in `complete_recovery`
    /// once the re-registration succeeds, so a failed attestation does not burn
    /// a code. On failure the attempt counter grows and trips the lockout after
    /// `LOCKOUT_THRESHOLD` consecutive failures; a locked account rejects
    /// without consulting the hash. Returns the recovered user on success.
    pub async fn verify_recovery_code(
        &self,
        cmd: VerifyRecoveryCodeCommand,
    ) -> Result<User, DomainError> {
        let user = self
            .auth_repo
            .get_active_user_by_username(&cmd.username)
            .await?
            .ok_or(DomainError::Unauthorized("invalid recovery code"))?;

        let state = self
            .auth_repo
            .get_recovery_state(user.id)
            .await?
            .ok_or(DomainError::Unauthorized("invalid recovery code"))?;

        // Locked? Reject without hashing — no oracle, no wasted work.
        if let Some(locked_until) = state.lockout.locked_until
            && Utc::now() < locked_until
        {
            SecurityEvent::RecoveryFailed {
                user_id: user.id,
                reason: "recovery path locked",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized("invalid recovery code"));
        }

        let matched = state
            .codes
            .iter()
            .find(|c| !c.used && verify_code(&cmd.code, &c.salt, &c.hash));

        match matched {
            Some(_) => {
                // Success clears the failed-attempt counter. The code itself is
                // consumed only in `complete_recovery`, atomically with the
                // re-registration.
                self.auth_repo
                    .set_recovery_lockout(user.id, &RecoveryLockout::default())
                    .await?;
                Ok(user)
            }
            None => {
                let attempts = state.lockout.attempts + 1;
                let lockout = if attempts >= LOCKOUT_THRESHOLD {
                    RecoveryLockout {
                        attempts,
                        locked_until: Some(Utc::now() + Self::lockout_duration(attempts)),
                    }
                } else {
                    RecoveryLockout {
                        attempts,
                        locked_until: None,
                    }
                };
                self.auth_repo
                    .set_recovery_lockout(user.id, &lockout)
                    .await?;

                SecurityEvent::RecoveryFailed {
                    user_id: user.id,
                    reason: "invalid recovery code",
                    client: &cmd.client,
                }
                .emit();

                Err(DomainError::Unauthorized("invalid recovery code"))
            }
        }
    }

    /// Generates a batch of `CODES_PER_BATCH` codes and their salted-hash
    /// records. Pure — no repo/audit side effects; the caller stores the
    /// records and returns the plaintext.
    fn make_batch() -> (Vec<String>, Vec<RecoveryCodeRecord>) {
        let codes = generate_recovery_codes(CODES_PER_BATCH);
        let records = codes
            .iter()
            .enumerate()
            .map(|(i, code)| {
                let salt = generate_salt();
                RecoveryCodeRecord {
                    position: i as u32,
                    salt: salt.clone(),
                    hash: hash_code(code, &salt),
                    used: false,
                }
            })
            .collect();
        (codes, records)
    }

    /// Growing lockout cooldown: 30s for the first trip past the threshold,
    /// doubling per additional failed attempt, capped at 1h. The `attempts`
    /// counter is not reset while locked, so each extra failure extends the
    /// window instead of re-triggering a flat 30s lock.
    fn lockout_duration(attempts: u32) -> chrono::Duration {
        let beyond_threshold = attempts.saturating_sub(LOCKOUT_THRESHOLD);
        let secs = 30u32
            .checked_shl(beyond_threshold)
            .unwrap_or(u32::MAX)
            .min(3600);
        chrono::Duration::seconds(secs as i64)
    }

    /// Starts the recovery ceremony: verifies the presented recovery code,
    /// then begins a `recovery`-purpose passkey registration so the user can
    /// re-enroll a fresh authenticator. Returns the registration options and
    /// the recovered user (the finish step needs the user id to complete the
    /// enrollment and invalidate the batch).
    pub async fn begin_recovery(
        &self,
        cmd: VerifyRecoveryCodeCommand,
    ) -> Result<(BeginResult, User), DomainError> {
        let user = self.verify_recovery_code(cmd).await?;
        let exclude_credentials = self.existing_credential_ids(user.id).await?;
        let result = self
            .begin_passkey_ceremony(user.id, &user.username, "recovery", exclude_credentials)
            .await?;
        Ok((result, user))
    }

    /// Completes the recovery ceremony: verifies the re-registration
    /// attestation, then atomically enrolls the fresh passkey and invalidates
    /// the user's entire recovery-code batch (every remaining code is consumed
    /// in the same transaction). The user's recovery state is reset to a clean
    /// slate so they can generate a fresh batch afterwards.
    pub async fn finish_recovery(&self, cmd: FinishCommand) -> Result<MessageResult, DomainError> {
        let (session_id, user, session) = self
            .get_user_and_session(&cmd.session_id, &cmd.username, "recovery")
            .await?;

        if !user.is_active {
            SecurityEvent::RecoveryFailed {
                user_id: user.id,
                reason: "account disabled",
                client: &cmd.client,
            }
            .emit();
            return Err(DomainError::Unauthorized("invalid recovery code"));
        }

        let passkey = self
            .verify_registration_attestation(
                &user,
                session.data,
                cmd.credentials,
                "recovery",
                &cmd.client,
            )
            .await?;

        // Atomic: enroll the passkey + consume every remaining code + reset
        // recovery state in one transaction, so a code is never "half used".
        self.auth_repo
            .complete_recovery(user.id, &user.username, &passkey, cmd.name.as_deref())
            .await?;
        self.cleanup_session(session_id);

        SecurityEvent::RecoveryCodeUsed {
            user_id: user.id,
            client: &cmd.client,
        }
        .emit();

        Ok(MessageResult {
            message: Cow::Borrowed("Account recovery completed successfully!"),
        })
    }

    pub async fn refresh(
        &self,
        refresh_token: &str,
        client: &ClientContext,
    ) -> Result<(TokenResult, Box<str>), DomainError> {
        let claims = self
            .jwt_service
            .validate_refresh(refresh_token, client)
            .await?;

        let user_id = *claims.sub();
        let active_user = self.auth_repo.get_user_by_id(user_id).await?;
        if !active_user
            .as_ref()
            .is_some_and(|u| u.is_active && &*u.status == "active")
        {
            let _ = self
                .jwt_service
                .revoke_family(user_id, claims.family_id())
                .await;
            SecurityEvent::AuthFailure {
                user_id,
                event: "refresh",
                reason: "account disabled",
                client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Account disabled"));
        }

        self.jwt_service
            .revoke_session(user_id, claims.jti(), claims.family_id())
            .await?;

        let token_pair = self.jwt_service.generate_token_pair_with_family(
            user_id,
            claims.username(),
            claims.family_id(),
        );

        self.jwt_service
            .store_session(
                user_id,
                &token_pair.refresh_jti,
                claims.family_id(),
                token_pair.refresh_exp,
            )
            .await?;

        Ok((
            TokenResult {
                message: Cow::Borrowed("Refresh completed successfully!"),
                access_token: token_pair.access_token,
            },
            token_pair.refresh_token,
        ))
    }

    pub async fn logout(
        &self,
        refresh_token: &str,
        client: &ClientContext,
    ) -> Result<MessageResult, DomainError> {
        if refresh_token.is_empty() {
            return Ok(MessageResult {
                message: Cow::Borrowed("Logout completed successfully!"),
            });
        }

        match self
            .jwt_service
            .validate_refresh(refresh_token, client)
            .await
        {
            Ok(claims) => {
                self.jwt_service
                    .revoke_session(*claims.sub(), claims.jti(), claims.family_id())
                    .await?;
            }
            Err(DomainError::Unauthorized(_)) => {}
            Err(e) => return Err(e),
        }

        Ok(MessageResult {
            message: Cow::Borrowed("Logout completed successfully!"),
        })
    }

    // ---------------------------------------------------------------------
    // Admin API authentication, OAuth client registry, per-app access, and
    // global user lifecycle / session revocation
    // ---------------------------------------------------------------------

    /// Authenticates a presented private Admin API Bearer key in constant time
    /// and verifies it is active (not revoked) and carries `required_scope`.
    /// Unknown and revoked keys both map to the identical external `401`
    /// error without leaking key existence or revocation state.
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
                (Some(hash), Some(generated.into_boxed_str()))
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
            message: Cow::Borrowed("OAuth client deleted successfully"),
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
            message: Cow::Borrowed("Application access granted"),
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
            message: Cow::Borrowed("Application access revoked"),
        })
    }

    /// Evaluates whether `user_id` is allowed to obtain tokens for `client_id`.
    /// Active users pass `open` clients unconditionally; `restricted` clients
    /// require an explicit `user_app_access` grant, returning `Forbidden`
    /// otherwise. Disabled or pending users are always rejected.
    pub async fn check_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> Result<OAuthClient, DomainError> {
        let user = self
            .auth_repo
            .get_user_by_id(user_id)
            .await?
            .ok_or(DomainError::Unauthorized("User not found"))?;
        if !user.is_active || &*user.status != "active" {
            return Err(DomainError::Forbidden("User account is disabled"));
        }

        let oauth_client = self
            .auth_repo
            .get_oauth_client(client_id)
            .await?
            .ok_or(DomainError::NotFound("OAuth client not found"))?;

        match oauth_client.access_mode {
            AccessMode::Open => Ok(oauth_client),
            AccessMode::Restricted => {
                if self
                    .auth_repo
                    .has_user_app_access(user_id, client_id)
                    .await?
                {
                    Ok(oauth_client)
                } else {
                    Err(DomainError::Forbidden(
                        "User does not have access to this application",
                    ))
                }
            }
        }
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

        self.jwt_service.revoke_user_sessions(user_id).await?;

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
            message: Cow::Borrowed("User disabled and sessions revoked"),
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
            message: Cow::Borrowed("User enabled"),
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

        self.jwt_service.revoke_user_sessions(user_id).await?;

        SecurityEvent::AdminUserSessionsRevoked {
            admin_key_id,
            user_id,
            client,
        }
        .emit();

        Ok(MessageResult {
            message: Cow::Borrowed("User sessions revoked"),
        })
    }

    /// Idempotently seeds the bootstrap Admin API key from operator startup
    /// configuration. Rejects weak keys shorter than `MIN_SECRET_LEN` bytes or
    /// containing ASCII whitespace/control bytes (e.g. stray trailing newline)
    /// that the Bearer auth parser would reject at runtime.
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
        let scopes: [Box<str>; 1] = [admin_scopes::ALL.into()];
        self.auth_repo
            .upsert_bootstrap_admin_key("bootstrap", &key_hash, &scopes)
            .await
    }

    /// Idempotently seeds an OAuth client from declarative startup config.
    pub async fn seed_oauth_client(
        &self,
        cmd: SeedOAuthClientCommand,
    ) -> Result<OAuthClient, DomainError> {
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

    /// Verifies that `user_id` exists, has completed registration (`active`),
    /// and has not been disabled by an administrator (`is_active == true`).
    async fn ensure_active_user(&self, user_id: UserId) -> Result<User, DomainError> {
        let user = self
            .auth_repo
            .get_user_by_id(user_id)
            .await?
            .ok_or(DomainError::Unauthorized("Account disabled"))?;
        if !user.is_active || &*user.status != "active" {
            return Err(DomainError::Unauthorized("Account disabled"));
        }
        Ok(user)
    }

    /// The user's registered credential ids, ready to hand to
    /// `start_passkey_registration` as `excludeCredentials`. Empty for users
    /// with no credentials yet.
    async fn existing_credential_ids(
        &self,
        user_id: UserId,
    ) -> Result<Vec<CredentialID>, DomainError> {
        let credentials = self.auth_repo.list_credentials(user_id).await?;
        Ok(credentials
            .iter()
            .map(|c| CredentialID::from(c.id.as_slice()))
            .collect())
    }

    /// The WebAuthn registration ceremony shared by first registration and
    /// add-credential: start the challenge with the user's existing
    /// credentials excluded, persist the server-side state as a session of
    /// the given `purpose`, and hand the client options back.
    async fn begin_passkey_ceremony(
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
        self.create_session_response(user_id, session_data, opts, purpose)
            .await
    }

    /// The attestation-verification step shared by first registration and
    /// add-credential: deserialize the stored ceremony state and the client
    /// credential, verify them, and map verification failure to the same
    /// audit event + `BadRequest` both flows already used.
    async fn verify_registration_attestation(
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

    fn prepare_session_data<T, U>(
        session_obj: T,
        options_obj: U,
    ) -> Result<(serde_json::Value, serde_json::Value), DomainError>
    where
        T: serde::Serialize,
        U: serde::Serialize,
    {
        Ok((
            serde_json::to_value(session_obj)?,
            serde_json::to_value(options_obj)?,
        ))
    }

    async fn create_session_response(
        &self,
        user_id: UserId,
        session_data: serde_json::Value,
        opts: serde_json::Value,
        session_type: &str,
    ) -> Result<BeginResult, DomainError> {
        let session_id = self
            .auth_repo
            .create_webauthn_session(user_id, session_data, session_type)
            .await?;

        Ok(BeginResult {
            options: opts,
            session_id: session_id.to_string().into_boxed_str(),
        })
    }

    async fn get_user_and_session(
        &self,
        session_id_str: &str,
        username: &str,
        session_type: &str,
    ) -> Result<(Uuid, crate::model::User, WebAuthnSession), DomainError> {
        let session_id = Uuid::try_parse(session_id_str)
            .map_err(|_| DomainError::BadRequest("Invalid identifier format".into()))?;
        let (user, session) = self
            .auth_repo
            .get_user_and_session(session_id, username, session_type)
            .await?;
        Ok((session_id, user, session))
    }

    async fn get_user_and_session_by_id(
        &self,
        session_id_str: &str,
        user_id: UserId,
        session_type: &str,
    ) -> Result<(Uuid, crate::model::User, WebAuthnSession), DomainError> {
        let session_id = Uuid::try_parse(session_id_str)
            .map_err(|_| DomainError::BadRequest("Invalid identifier format".into()))?;
        let (user, session) = self
            .auth_repo
            .get_user_and_session_by_id(session_id, user_id, session_type)
            .await?;
        Ok((session_id, user, session))
    }

    fn cleanup_session(&self, session_id: Uuid) {
        let auth_repo = Arc::clone(&self.auth_repo);
        tokio::spawn(async move {
            if let Err(e) = auth_repo.delete_webauthn_session(session_id).await {
                tracing::error!("Failed to delete webauthn session {}: {}", session_id, e);
            }
        });
    }
}
