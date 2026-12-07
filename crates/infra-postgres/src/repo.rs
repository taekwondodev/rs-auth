use std::sync::Arc;

use std::future::Future;
use std::pin::Pin;

use deadpool_postgres::Pool;
use domain_auth::{
    AccountExport, AdminApiKey, AdminKeyStore, Credential, DomainError, NewOAuthClient,
    OAuthClient, OAuthClientPatch, OAuthClientStore, OAuthRefreshContext, RecoveryCodeRecord,
    RecoveryLockout, RecoveryState, RegistrationOutcome, User, UserId, UserStore,
};
use jiff::Timestamp;
use resilience::{
    BaseRepository, CircuitBreaker, CircuitOpen, HealthIndicator, RepositoryObserver, ServiceHealth,
};
use webauthn_rs::prelude::Passkey;

use crate::queries::recovery_codes as rc_queries;
use crate::queries::recovery_state as rs_queries;
use crate::{queries, row};

/// Postgres constraint errors reflect client state (409/404), not a database
/// outage; handling them inside the closure keeps them from tripping the
/// circuit breaker or inflating `db_errors_total`.
fn is_pg_unique_violation(e: &tokio_postgres::Error) -> bool {
    e.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
}

fn is_pg_foreign_key_violation(e: &tokio_postgres::Error) -> bool {
    e.code() == Some(&tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION)
}

enum CredentialWriteOutcome {
    Stored,
    NotFound,
    Duplicate,
}

enum RegistrationWriteOutcome {
    Completed,
    AlreadyCompleted,
    DuplicateCredential,
}

/// Internal (never crosses a trait boundary) decision of a removal attempt;
/// the public method converts it to `DomainError` right here at the boundary.
enum RemoveOutcome {
    Removed,
    NotFound,
    LastCredential,
}

/// Single boundary conversion point per public trait method (see module docs
/// on `DomainError`): infra method bodies use `anyhow::Result` internally so
/// every infra error (tokio-postgres, deadpool, CircuitOpen, serde_json)
/// converts via anyhow's blanket `From`, then this classifies the
/// handful of cases that need a specific `DomainError` variant instead of a
/// generic `Internal`.
fn classify_repo_error(e: anyhow::Error) -> DomainError {
    match e.downcast::<CircuitOpen>() {
        Ok(open) => DomainError::ServiceUnavailable(open.to_string()),
        Err(e) => DomainError::Internal(e),
    }
}

pub struct Repository {
    base: BaseRepository,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    pub active: usize,
    pub idle: usize,
    pub max: usize,
}

impl Repository {
    pub fn new(
        db: Pool,
        circuit_breaker: Arc<CircuitBreaker>,
        observer: Option<Arc<dyn RepositoryObserver>>,
    ) -> Self {
        Self {
            base: BaseRepository::new(db, circuit_breaker, observer),
        }
    }

    pub fn pool_stats(&self) -> PoolStats {
        let status = self.base.pool().status();
        PoolStats {
            active: status.size - status.available,
            idle: status.available,
            max: status.max_size,
        }
    }

    /// Takes a row lock on the user so concurrent credential mutations for the
    /// same user run one at a time. Returns the number of locked rows (0 when
    /// the user does not exist).
    async fn lock_user_for_update(
        tx: &tokio_postgres::Transaction<'_>,
        user_id: uuid::Uuid,
    ) -> anyhow::Result<u64> {
        Ok(tx.execute(queries::users::LOCK_BY_ID, &[&user_id]).await?)
    }

    async fn activate_user(
        tx: &tokio_postgres::Transaction<'_>,
        username: &str,
    ) -> anyhow::Result<()> {
        tx.execute(queries::users::UPDATE_STATUS_ACTIVE, &[&username])
            .await?;
        Ok(())
    }

    /// Returns `Ok(false)` on a duplicate credential (SQLSTATE `23505`) so the
    /// caller can roll back cleanly without counting it as a backend outage.
    async fn create_credential(
        tx: &tokio_postgres::Transaction<'_>,
        user_id: UserId,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> anyhow::Result<bool> {
        let passkey_json = serde_json::to_value(passkey)?;
        let user_id = user_id.into_inner();
        match tx
            .execute(
                queries::credentials::INSERT,
                &[
                    &passkey.cred_id().as_slice(),
                    &user_id,
                    &passkey_json,
                    &name,
                ],
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if is_pg_unique_violation(&e) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

impl HealthIndicator for Repository {
    fn name(&self) -> &'static str {
        "database"
    }

    fn check(&self) -> Pin<Box<dyn Future<Output = ServiceHealth> + Send + '_>> {
        Box::pin(async move { self.base.check_health().await })
    }
}

impl UserStore for Repository {
    async fn create_user(&self, username: &str) -> Result<RegistrationOutcome, DomainError> {
        let outcome: Option<(bool, User)> = self
            .base
            .execute_with_circuit_breaker("insert", "users", |db| async move {
                let client = db.get().await?;
                let upsert_stmt = client.prepare_cached(queries::users::UPSERT).await?;
                if let Some(row) = client.query_opt(&upsert_stmt, &[&username]).await? {
                    return Ok::<_, anyhow::Error>(Some((false, row::user_from_row(&row)?)));
                }
                let select_stmt = client
                    .prepare_cached(queries::users::SELECT_BY_USERNAME)
                    .await?;
                let existing = client.query_opt(&select_stmt, &[&username]).await?;
                match existing {
                    Some(row) => Ok(Some((true, row::user_from_row(&row)?))),
                    None => Ok(None),
                }
            })
            .await
            .map_err(classify_repo_error)?;

        let Some((conflicted, user)) = outcome else {
            return Err(DomainError::Conflict("Username already exists"));
        };

        if conflicted {
            if user.status == "active" {
                return Err(DomainError::Conflict("Username already exists"));
            }
            return Ok(RegistrationOutcome::Resumed(user));
        }

        Ok(RegistrationOutcome::Created(user))
    }

    async fn get_user_by_id(&self, user_id: UserId) -> Result<Option<User>, DomainError> {
        let user_id = user_id.into_inner();
        self.base
            .execute_with_circuit_breaker("select", "users", |db| async move {
                let db_client = db.get().await?;
                let stmt = db_client
                    .prepare_cached(queries::users::SELECT_BY_ID)
                    .await?;
                let row = db_client.query_opt(&stmt, &[&user_id]).await?;
                let mapped = row.as_ref().map(row::user_from_row).transpose()?;
                Ok::<_, anyhow::Error>(mapped)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn get_active_user_with_credential(
        &self,
        username: &str,
    ) -> Result<(User, Vec<Passkey>), DomainError> {
        let found = self
            .base
            .execute_with_circuit_breaker("select", "users", |db| async move {
                let client = db.get().await?;
                let stmt = client
                    .prepare_cached(queries::users::SELECT_ACTIVE_WITH_CREDENTIALS)
                    .await?;
                let rows = client.query(&stmt, &[&username]).await?;

                if rows.is_empty() {
                    return Ok::<_, anyhow::Error>(None);
                }

                let user = row::user_from_row(&rows[0])?;

                let passkeys = rows
                    .iter()
                    .map(|row| {
                        let passkey_json: serde_json::Value = row.try_get("passkey")?;
                        let passkey: Passkey = serde_json::from_value(passkey_json)?;
                        Ok::<_, anyhow::Error>(passkey)
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;

                Ok(Some((user, passkeys)))
            })
            .await
            .map_err(classify_repo_error)?;

        found.ok_or(DomainError::Unauthorized("user or credentials not found"))
    }

    async fn get_active_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<User>, DomainError> {
        self.base
            .execute_with_circuit_breaker("select", "users", |db| async move {
                let client = db.get().await?;
                let stmt = client
                    .prepare_cached(queries::users::SELECT_ACTIVE_BY_USERNAME)
                    .await?;
                let row = client.query_opt(&stmt, &[&username]).await?;
                let mapped = row.as_ref().map(row::user_from_row).transpose()?;
                Ok::<_, anyhow::Error>(mapped)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn set_user_active(
        &self,
        user_id: UserId,
        is_active: bool,
    ) -> Result<Option<User>, DomainError> {
        let user_id = user_id.into_inner();
        self.base
            .execute_with_circuit_breaker("update", "users", |db| async move {
                let db_client = db.get().await?;
                let row = db_client
                    .query_opt(queries::users::SET_ACTIVE, &[&user_id, &is_active])
                    .await?;
                let mapped = row.as_ref().map(row::user_from_row).transpose()?;
                Ok::<_, anyhow::Error>(mapped)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn list_credentials(&self, user_id: UserId) -> Result<Vec<Credential>, DomainError> {
        self.base
            .execute_with_circuit_breaker("select", "credentials", |db| async move {
                let client = db.get().await?;
                let user_id = user_id.into_inner();
                let stmt = client
                    .prepare_cached(queries::credentials::SELECT_BY_USER)
                    .await?;
                let rows = client.query(&stmt, &[&user_id]).await?;

                let credentials = rows
                    .iter()
                    .map(row::credential_from_row)
                    .collect::<anyhow::Result<Vec<_>>>()?;

                Ok::<_, anyhow::Error>(credentials)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn store_credential(
        &self,
        user_id: UserId,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> Result<(), DomainError> {
        let outcome: anyhow::Result<CredentialWriteOutcome> = self
            .base
            .execute_with_circuit_breaker("insert", "credentials", |db| async move {
                let client = db.get().await?;
                let passkey_json = serde_json::to_value(passkey)?;
                let user_id = user_id.into_inner();

                match client
                    .execute(
                        queries::credentials::INSERT_OWNED_ACTIVE,
                        &[
                            &passkey.cred_id().as_slice(),
                            &user_id,
                            &passkey_json,
                            &name,
                        ],
                    )
                    .await
                {
                    Ok(0) => Ok(CredentialWriteOutcome::NotFound),
                    Ok(_) => Ok(CredentialWriteOutcome::Stored),
                    Err(e) if is_pg_unique_violation(&e) => Ok(CredentialWriteOutcome::Duplicate),
                    Err(e) => Err(e.into()),
                }
            })
            .await;

        match outcome.map_err(classify_repo_error)? {
            CredentialWriteOutcome::Stored => Ok(()),
            CredentialWriteOutcome::NotFound => {
                Err(DomainError::NotFound("User not found or inactive"))
            }
            CredentialWriteOutcome::Duplicate => {
                Err(DomainError::Conflict("Credential already exists"))
            }
        }
    }

    /// The user row lock keeps the last-credential guard and the delete from
    /// interleaving with a concurrent removal; without it two removals could
    /// both observe more than one credential and delete down to zero.
    ///
    /// Ownership is checked before the last-credential guard so an id that was
    /// never the user's is always `NotFound`, regardless of how many
    /// credentials the user holds.
    async fn remove_credential(&self, user_id: UserId, cred_id: &[u8]) -> Result<(), DomainError> {
        let outcome: anyhow::Result<RemoveOutcome> = self
            .base
            .with_transaction("delete", "credentials", |mut client| async move {
                let tx = client.transaction().await?;

                let locked = Repository::lock_user_for_update(&tx, user_id.into_inner()).await?;
                if locked == 0 {
                    return Ok(RemoveOutcome::NotFound);
                }

                let row = tx
                    .query_one(
                        queries::credentials::EXISTS_COUNT_BY_USER,
                        &[&cred_id, &user_id.into_inner()],
                    )
                    .await?;
                let owned: bool = row.get("owned");
                if !owned {
                    return Ok(RemoveOutcome::NotFound);
                }

                let remaining: i64 = row.get("remaining");
                if remaining <= 1 {
                    return Ok(RemoveOutcome::LastCredential);
                }

                let deleted = tx
                    .execute(
                        queries::credentials::DELETE_BY_ID_AND_USER,
                        &[&cred_id, &user_id.into_inner()],
                    )
                    .await?;

                debug_assert_eq!(deleted, 1, "ownership was just confirmed");

                tx.commit().await?;
                Ok(RemoveOutcome::Removed)
            })
            .await;

        match outcome.map_err(classify_repo_error)? {
            RemoveOutcome::Removed => Ok(()),
            RemoveOutcome::NotFound => Err(DomainError::NotFound("Credential not found")),
            RemoveOutcome::LastCredential => {
                Err(DomainError::Conflict("Cannot remove the last credential"))
            }
        }
    }

    async fn update_credential(&self, cred_id: &[u8], new_counter: u32) -> Result<(), DomainError> {
        self.base
            .execute_with_circuit_breaker("update", "credentials", |db| async move {
                let client = db.get().await?;
                let stmt = client
                    .prepare_cached(queries::credentials::UPDATE_COUNTER)
                    .await?;
                client
                    .execute(&stmt, &[&(new_counter as i64), &cred_id])
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
    }

    /// Locks the user and activates it only while still `pending` and active,
    /// so concurrent `finish_register` calls enroll at most one credential.
    async fn complete_registration(
        &self,
        user_id: UserId,
        _username: &str,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> Result<(), DomainError> {
        let uid = user_id.into_inner();
        let outcome: anyhow::Result<RegistrationWriteOutcome> = self
            .base
            .with_transaction("insert", "credentials", |mut client| async move {
                let tx = client.transaction().await?;
                Repository::lock_user_for_update(&tx, uid).await?;
                let activated = tx
                    .execute(queries::users::ACTIVATE_PENDING, &[&uid])
                    .await?;
                if activated == 0 {
                    return Ok(RegistrationWriteOutcome::AlreadyCompleted);
                }
                if !Repository::create_credential(&tx, user_id, passkey, name).await? {
                    return Ok(RegistrationWriteOutcome::DuplicateCredential);
                }
                tx.commit().await?;
                Ok::<_, anyhow::Error>(RegistrationWriteOutcome::Completed)
            })
            .await;

        match outcome.map_err(classify_repo_error)? {
            RegistrationWriteOutcome::Completed => Ok(()),
            RegistrationWriteOutcome::AlreadyCompleted => {
                Err(DomainError::Conflict("Registration already completed"))
            }
            RegistrationWriteOutcome::DuplicateCredential => {
                Err(DomainError::Conflict("Credential already exists"))
            }
        }
    }

    /// Atomically swaps the whole batch and records the rotation timestamp used
    /// for the cooldown.
    ///
    /// The lockout counters are reset as well: generating or rotating codes is
    /// an action authenticated by a passkey, not part of a recovery-code
    /// failure sequence.
    async fn replace_recovery_batch(
        &self,
        user_id: UserId,
        codes: &[RecoveryCodeRecord],
        last_rotated_at: Timestamp,
    ) -> Result<(), DomainError> {
        let user_id = user_id.into_inner();
        let active: bool = self
            .base
            .with_transaction("insert", "recovery_codes", |mut client| async move {
                let tx = client.transaction().await?;

                let Some(locked) = tx
                    .query_opt(queries::users::LOCK_BY_ID, &[&user_id])
                    .await?
                else {
                    tx.commit().await?;
                    return Ok::<bool, anyhow::Error>(false);
                };
                let is_active: bool = locked.try_get("is_active")?;
                if !is_active {
                    tx.commit().await?;
                    return Ok(false);
                }

                tx.execute(rc_queries::DELETE_BY_USER, &[&user_id]).await?;
                for code in codes {
                    tx.execute(
                        rc_queries::INSERT,
                        &[&user_id, &(code.position as i32), &code.salt, &code.hash],
                    )
                    .await?;
                }
                let reset_lockout = RecoveryLockout::default();
                tx.execute(
                    rs_queries::UPSERT,
                    &[
                        &user_id,
                        &(reset_lockout.attempts as i32),
                        &reset_lockout.locked_until,
                        &last_rotated_at,
                    ],
                )
                .await?;

                tx.commit().await?;
                Ok::<bool, anyhow::Error>(true)
            })
            .await
            .map_err(classify_repo_error)?;

        if active {
            Ok(())
        } else {
            Err(DomainError::Unauthorized("Account is disabled"))
        }
    }

    /// Returns `None` when the user has neither recovery codes nor a rotation
    /// timestamp (including unknown users), meaning recovery codes were never
    /// configured.
    async fn get_recovery_state(
        &self,
        user_id: UserId,
    ) -> Result<Option<RecoveryState>, DomainError> {
        let user_id = user_id.into_inner();
        self.base
            .execute_with_circuit_breaker("select", "recovery", |db| async move {
                let client = db.get().await?;

                let state_row = client
                    .query_opt(rs_queries::SELECT_BY_USER, &[&user_id])
                    .await?;

                let code_rows = client
                    .query(rc_queries::SELECT_BY_USER, &[&user_id])
                    .await?;

                let codes = code_rows
                    .iter()
                    .map(row::recovery_code_from_row)
                    .collect::<anyhow::Result<Vec<_>>>()?;

                let mut state = match state_row {
                    Some(r) => row::recovery_state_from_row(&r)?,
                    None => RecoveryState {
                        codes: Vec::new(),
                        lockout: RecoveryLockout::default(),
                        last_rotated_at: None,
                    },
                };
                state.codes = codes;

                let never_configured = state.codes.is_empty() && state.last_rotated_at.is_none();
                if never_configured {
                    Ok::<_, anyhow::Error>(None)
                } else {
                    Ok(Some(state))
                }
            })
            .await
            .map_err(classify_repo_error)
    }

    /// Enrolls the new passkey and invalidates the entire batch together with
    /// the recovery state in one transaction, so a code is never half used.
    async fn complete_recovery(
        &self,
        user_id: UserId,
        username: &str,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> Result<(), DomainError> {
        enum RecoveryWriteOutcome {
            Completed,
            InactiveOrConsumed,
            DuplicateCredential,
        }

        let user_id = user_id.into_inner();
        let outcome = self
            .base
            .with_transaction("insert", "recovery", |mut client| async move {
                let tx = client.transaction().await?;

                let Some(locked) = tx
                    .query_opt(queries::users::LOCK_BY_ID, &[&user_id])
                    .await?
                else {
                    tx.commit().await?;
                    return Ok::<_, anyhow::Error>(RecoveryWriteOutcome::InactiveOrConsumed);
                };
                let is_active: bool = locked.try_get("is_active")?;
                if !is_active {
                    tx.commit().await?;
                    return Ok(RecoveryWriteOutcome::InactiveOrConsumed);
                }

                let cleared = tx.execute(rc_queries::CLEAR_BY_USER, &[&user_id]).await?;
                if cleared == 0 {
                    tx.commit().await?;
                    return Ok(RecoveryWriteOutcome::InactiveOrConsumed);
                }

                if !Repository::create_credential(&tx, user_id.into(), passkey, name).await? {
                    return Ok(RecoveryWriteOutcome::DuplicateCredential);
                }
                Repository::activate_user(&tx, username).await?;
                tx.execute(rs_queries::DELETE_BY_USER, &[&user_id]).await?;

                tx.commit().await?;
                Ok(RecoveryWriteOutcome::Completed)
            })
            .await
            .map_err(classify_repo_error)?;

        match outcome {
            RecoveryWriteOutcome::Completed => Ok(()),
            RecoveryWriteOutcome::InactiveOrConsumed => {
                Err(DomainError::Unauthorized("invalid recovery code"))
            }
            RecoveryWriteOutcome::DuplicateCredential => {
                Err(DomainError::Conflict("Credential already exists"))
            }
        }
    }

    /// Leaves `last_rotated_at` untouched: it is owned by
    /// [`Self::replace_recovery_batch`].
    async fn set_recovery_lockout(
        &self,
        user_id: UserId,
        lockout: &RecoveryLockout,
    ) -> Result<(), DomainError> {
        let user_id = user_id.into_inner();
        self.base
            .execute_with_circuit_breaker("update", "recovery_state", |db| async move {
                let preserve_last_rotated_at = Option::<Timestamp>::None;
                let client = db.get().await?;
                client
                    .execute(
                        rs_queries::UPSERT,
                        &[
                            &user_id,
                            &(lockout.attempts as i32),
                            &lockout.locked_until,
                            &preserve_last_rotated_at,
                        ],
                    )
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn record_failed_recovery_attempt(
        &self,
        user_id: UserId,
    ) -> Result<RecoveryLockout, DomainError> {
        let user_id = user_id.into_inner();
        let threshold = domain_auth::recovery::LOCKOUT_THRESHOLD as i32;
        self.base
            .execute_with_circuit_breaker("update", "recovery_state", |db| async move {
                let client = db.get().await?;
                let row = client
                    .query_one(rs_queries::RECORD_FAILURE, &[&user_id, &threshold])
                    .await?;
                let attempts: i32 = row.try_get("attempts")?;
                let locked_until: Option<Timestamp> = row.try_get("locked_until")?;
                Ok::<_, anyhow::Error>(RecoveryLockout {
                    attempts: u32::try_from(attempts).unwrap_or(0),
                    locked_until,
                })
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn get_user_export(&self, user_id: UserId) -> Result<Option<AccountExport>, DomainError> {
        let uid = user_id.into_inner();
        self.base
            .with_transaction("select", "users", |mut client| async move {
                let tx = client
                    .build_transaction()
                    .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
                    .read_only(true)
                    .start()
                    .await?;

                let Some(user_row) = tx.query_opt(queries::users::SELECT_BY_ID, &[&uid]).await?
                else {
                    return Ok::<_, anyhow::Error>(None);
                };
                let user = row::user_from_row(&user_row)?;

                let cred_rows = tx
                    .query(queries::credentials::SELECT_BY_USER, &[&uid])
                    .await?;
                let credentials = cred_rows
                    .iter()
                    .map(row::credential_from_row)
                    .collect::<anyhow::Result<Vec<_>>>()?;

                let summary_row = tx
                    .query_one(rc_queries::EXPORT_SUMMARY_BY_USER, &[&uid])
                    .await?;
                let recovery_codes = row::recovery_export_summary_from_row(&summary_row)?;

                let app_rows = tx
                    .query(queries::user_app_access::SELECT_BY_USER, &[&uid])
                    .await?;
                let connected_apps = app_rows
                    .iter()
                    .map(row::connected_app_from_row)
                    .collect::<anyhow::Result<Vec<_>>>()?;

                tx.commit().await?;
                Ok(Some(AccountExport {
                    user,
                    credentials,
                    recovery_codes,
                    connected_apps,
                    exported_at: Timestamp::now(),
                }))
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn delete_user(&self, user_id: UserId) -> Result<bool, DomainError> {
        let uid = user_id.into_inner();
        self.base
            .execute_with_circuit_breaker("delete", "users", |db| async move {
                let client = db.get().await?;
                let affected = client
                    .execute(queries::users::DELETE_BY_ID, &[&uid])
                    .await?;
                Ok::<_, anyhow::Error>(affected > 0)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn prune_expired_pending_users(&self, max_age_secs: i64) -> Result<u64, DomainError> {
        self.base
            .execute_with_circuit_breaker("delete", "users", |db| async move {
                let client = db.get().await?;
                let deleted = client
                    .execute(queries::users::DELETE_EXPIRED_PENDING, &[&max_age_secs])
                    .await?;
                Ok::<_, anyhow::Error>(deleted)
            })
            .await
            .map_err(classify_repo_error)
    }
}

impl OAuthClientStore for Repository {
    async fn create_oauth_client(
        &self,
        new_client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        let access_mode = new_client.access_mode.as_str();
        let client_type = new_client.client_type.as_str();
        let signing_alg = new_client.signing_alg.as_str();

        let inserted: Option<OAuthClient> = self
            .base
            .execute_with_circuit_breaker("insert", "oauth_clients", |db| async move {
                let db_client = db.get().await?;
                match db_client
                    .query_one(
                        queries::oauth_clients::INSERT,
                        &[
                            &new_client.client_id,
                            &new_client.name,
                            &new_client.redirect_uris,
                            &new_client.post_logout_redirect_uris,
                            &access_mode,
                            &client_type,
                            &signing_alg,
                            &new_client.client_secret_hash,
                        ],
                    )
                    .await
                {
                    Ok(row) => Ok::<_, anyhow::Error>(Some(row::oauth_client_from_row(&row)?)),
                    Err(e) if is_pg_unique_violation(&e) => Ok(None),
                    Err(e) => Err(e.into()),
                }
            })
            .await
            .map_err(classify_repo_error)?;

        inserted.ok_or(DomainError::Conflict("OAuth client already exists"))
    }

    async fn upsert_seed_oauth_client(
        &self,
        new_client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        let access_mode = new_client.access_mode.as_str();
        let client_type = new_client.client_type.as_str();
        let signing_alg = new_client.signing_alg.as_str();

        self.base
            .execute_with_circuit_breaker("upsert", "oauth_clients", |db| async move {
                let db_client = db.get().await?;
                let row = db_client
                    .query_one(
                        queries::oauth_clients::UPSERT_SEED,
                        &[
                            &new_client.client_id,
                            &new_client.name,
                            &new_client.redirect_uris,
                            &new_client.post_logout_redirect_uris,
                            &access_mode,
                            &client_type,
                            &signing_alg,
                            &new_client.client_secret_hash,
                        ],
                    )
                    .await?;
                let mapped = row::oauth_client_from_row(&row)?;
                Ok::<_, anyhow::Error>(mapped)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn get_oauth_client(&self, client_id: &str) -> Result<Option<OAuthClient>, DomainError> {
        self.base
            .execute_with_circuit_breaker("select", "oauth_clients", |db| async move {
                let db_client = db.get().await?;
                let stmt = db_client
                    .prepare_cached(queries::oauth_clients::SELECT_BY_ID)
                    .await?;
                let row = db_client.query_opt(&stmt, &[&client_id]).await?;
                let mapped = row.as_ref().map(row::oauth_client_from_row).transpose()?;
                Ok::<_, anyhow::Error>(mapped)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn list_oauth_clients(&self) -> Result<Vec<OAuthClient>, DomainError> {
        self.base
            .execute_with_circuit_breaker("select", "oauth_clients", |db| async move {
                let db_client = db.get().await?;
                let rows = db_client
                    .query(queries::oauth_clients::SELECT_ALL, &[])
                    .await?;
                let clients = rows
                    .iter()
                    .map(row::oauth_client_from_row)
                    .collect::<anyhow::Result<Vec<_>>>()?;
                Ok::<_, anyhow::Error>(clients)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn update_oauth_client(
        &self,
        client_id: &str,
        patch: &OAuthClientPatch,
    ) -> Result<Option<OAuthClient>, DomainError> {
        let access_mode: Option<&'static str> =
            patch.access_mode.map(domain_auth::AccessMode::as_str);
        let signing_alg: Option<&'static str> =
            patch.signing_alg.map(domain_auth::SigningAlg::as_str);

        self.base
            .execute_with_circuit_breaker("update", "oauth_clients", |db| async move {
                let db_client = db.get().await?;
                let row = db_client
                    .query_opt(
                        queries::oauth_clients::UPDATE,
                        &[
                            &client_id,
                            &patch.name,
                            &patch.redirect_uris,
                            &patch.post_logout_redirect_uris,
                            &access_mode,
                            &signing_alg,
                        ],
                    )
                    .await?;
                let mapped = row.as_ref().map(row::oauth_client_from_row).transpose()?;
                Ok::<_, anyhow::Error>(mapped)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn delete_oauth_client(&self, client_id: &str) -> Result<bool, DomainError> {
        self.base
            .execute_with_circuit_breaker("delete", "oauth_clients", |db| async move {
                let db_client = db.get().await?;
                let affected = db_client
                    .execute(queries::oauth_clients::DELETE, &[&client_id])
                    .await?;
                Ok::<_, anyhow::Error>(affected > 0)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn grant_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> Result<(), DomainError> {
        let user_id = user_id.into_inner();
        let granted: bool = self
            .base
            .execute_with_circuit_breaker("insert", "user_app_access", |db| async move {
                let db_client = db.get().await?;
                match db_client
                    .execute(queries::user_app_access::GRANT, &[&user_id, &client_id])
                    .await
                {
                    Ok(_) => Ok::<_, anyhow::Error>(true),
                    Err(e) if is_pg_foreign_key_violation(&e) => Ok(false),
                    Err(e) => Err(e.into()),
                }
            })
            .await
            .map_err(classify_repo_error)?;

        if granted {
            Ok(())
        } else {
            Err(DomainError::NotFound("User or OAuth client not found"))
        }
    }

    async fn revoke_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> Result<(), DomainError> {
        let user_id = user_id.into_inner();
        self.base
            .execute_with_circuit_breaker("delete", "user_app_access", |db| async move {
                let db_client = db.get().await?;
                db_client
                    .execute(queries::user_app_access::REVOKE, &[&user_id, &client_id])
                    .await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn has_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> Result<bool, DomainError> {
        let user_id = user_id.into_inner();
        self.base
            .execute_with_circuit_breaker("select", "user_app_access", |db| async move {
                let db_client = db.get().await?;
                let stmt = db_client
                    .prepare_cached(queries::user_app_access::EXISTS)
                    .await?;
                let row = db_client.query_one(&stmt, &[&user_id, &client_id]).await?;
                let granted: bool = row.try_get("granted")?;
                Ok::<_, anyhow::Error>(granted)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn get_oauth_refresh_context(
        &self,
        client_id: &str,
        user_id: UserId,
    ) -> Result<Option<OAuthRefreshContext>, DomainError> {
        let user_id = user_id.into_inner();
        self.base
            .execute_with_circuit_breaker("select", "oauth_clients", |db| async move {
                let db_client = db.get().await?;
                let stmt = db_client
                    .prepare_cached(queries::oauth_clients::SELECT_REFRESH_CONTEXT)
                    .await?;
                let row = db_client.query_opt(&stmt, &[&client_id, &user_id]).await?;
                let mapped = row
                    .as_ref()
                    .map(row::oauth_refresh_context_from_row)
                    .transpose()?;
                Ok::<_, anyhow::Error>(mapped)
            })
            .await
            .map_err(classify_repo_error)
    }
}

impl AdminKeyStore for Repository {
    async fn get_admin_api_key_by_hash(
        &self,
        key_hash: &[u8],
    ) -> Result<Option<AdminApiKey>, DomainError> {
        self.base
            .execute_with_circuit_breaker("select", "admin_api_keys", |db| async move {
                let db_client = db.get().await?;
                let stmt = db_client
                    .prepare_cached(queries::admin_api_keys::SELECT_BY_HASH)
                    .await?;
                let row = db_client.query_opt(&stmt, &[&key_hash]).await?;
                let mapped = row.as_ref().map(row::admin_api_key_from_row).transpose()?;
                Ok::<_, anyhow::Error>(mapped)
            })
            .await
            .map_err(classify_repo_error)
    }

    async fn upsert_bootstrap_admin_key(
        &self,
        name: &str,
        key_hash: &[u8],
        scopes: &[String],
    ) -> Result<AdminApiKey, DomainError> {
        self.base
            .execute_with_circuit_breaker("upsert", "admin_api_keys", |db| async move {
                let db_client = db.get().await?;
                let row = db_client
                    .query_one(
                        queries::admin_api_keys::UPSERT_BOOTSTRAP,
                        &[&name, &key_hash, &scopes],
                    )
                    .await?;
                let mapped = row::admin_api_key_from_row(&row)?;
                Ok::<_, anyhow::Error>(mapped)
            })
            .await
            .map_err(classify_repo_error)
    }
}
