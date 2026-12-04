use jiff::{SignedDuration, Timestamp};

use crate::{
    commands::{FinishCommand, ManageRecoveryCodesCommand, VerifyRecoveryCodeCommand},
    dto::{BeginResult, MessageResult, RecoveryCodesResult},
    error::DomainError,
    model::User,
    recovery::{
        CODES_PER_BATCH, LOCKOUT_THRESHOLD, RecoveryCodeRecord, RecoveryLockout,
        crypto::{generate_recovery_codes, generate_salt, hash_code, verify_code},
    },
    security_audit::SecurityEvent,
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
    /// First-time generation of a recovery-code batch. Refuses if a batch
    /// already exists for the user (`Conflict`). Returns plaintext codes once.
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
            .replace_recovery_batch(cmd.user_id, &records, Timestamp::now())
            .await?;

        SecurityEvent::RecoveryCodeGenerated {
            user_id: cmd.user_id,
            client: &cmd.client,
        }
        .emit();

        Ok(RecoveryCodesResult { codes })
    }

    /// Rotates the recovery-code batch, enforcing a 24h cooldown since the last
    /// rotation. Returns the new plaintext codes once.
    pub async fn rotate_recovery_codes(
        &self,
        cmd: ManageRecoveryCodesCommand,
    ) -> Result<RecoveryCodesResult, DomainError> {
        self.ensure_active_user(cmd.user_id).await?;
        let state = self.auth_repo.get_recovery_state(cmd.user_id).await?;
        if let Some(state) = state
            && let Some(last) = state.last_rotated_at
            && Timestamp::now() < last + SignedDuration::from_hours(24)
        {
            return Err(DomainError::Conflict(
                "Recovery codes cannot be rotated yet",
            ));
        }

        let (codes, records) = Self::make_batch();
        self.auth_repo
            .replace_recovery_batch(cmd.user_id, &records, Timestamp::now())
            .await?;

        SecurityEvent::RecoveryCodeGenerated {
            user_id: cmd.user_id,
            client: &cmd.client,
        }
        .emit();

        Ok(RecoveryCodesResult { codes })
    }

    /// Verifies a presented recovery code for a user identified by username.
    ///
    /// A locked-out user is rejected before any hashing, so the lockout window
    /// offers neither a verification oracle nor wasted work.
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

        let locked_out = state
            .lockout
            .locked_until
            .is_some_and(|locked_until| Timestamp::now() < locked_until);
        if locked_out {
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
                        locked_until: Some(Timestamp::now() + Self::lockout_duration(attempts)),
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

    fn lockout_duration(attempts: u32) -> SignedDuration {
        let beyond_threshold = attempts.saturating_sub(LOCKOUT_THRESHOLD);
        let secs = 30u32
            .checked_shl(beyond_threshold)
            .unwrap_or(u32::MAX)
            .min(3600);
        SignedDuration::from_secs(secs as i64)
    }

    /// Starts the recovery ceremony: verifies the presented recovery code,
    /// then begins a `recovery`-purpose passkey registration.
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
    /// attestation, atomically enrolls the fresh passkey and invalidates the
    /// user's entire recovery-code batch, and revokes every active session so
    /// lost-device refresh tokens cannot remain valid after recovery.
    pub async fn finish_recovery(&self, cmd: FinishCommand) -> Result<MessageResult, DomainError> {
        let (user, challenge) = self
            .consume_challenge_for_username(&cmd.session_id, &cmd.username, "recovery")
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
                challenge.data,
                cmd.credentials,
                "recovery",
                &cmd.client,
            )
            .await?;

        self.auth_repo
            .complete_recovery(user.id, &user.username, &passkey, cmd.name.as_deref())
            .await?;

        self.session_store.revoke_user_sessions(user.id).await?;

        SecurityEvent::RecoveryCodeUsed {
            user_id: user.id,
            client: &cmd.client,
        }
        .emit();

        Ok(MessageResult {
            message: "Account recovery completed successfully!",
        })
    }
}
