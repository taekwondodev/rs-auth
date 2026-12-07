pub mod users {
    /// Inserts a `pending` user with `ON CONFLICT DO NOTHING` so duplicate
    /// registration attempts for active users never fire `trigger_user_updated_at`.
    pub const UPSERT: &str = include_str!("sql/users_upsert.sql");
    pub const SELECT_BY_USERNAME: &str = include_str!("sql/users_select_by_username.sql");
    pub const UPDATE_STATUS_ACTIVE: &str = include_str!("sql/users_update_status_active.sql");
    pub const ACTIVATE_PENDING: &str = include_str!("sql/users_activate_pending.sql");
    pub const SELECT_ACTIVE_WITH_CREDENTIALS: &str =
        include_str!("sql/users_select_active_with_credentials.sql");
    pub const SELECT_ACTIVE_BY_USERNAME: &str =
        include_str!("sql/users_select_active_by_username.sql");
    pub const LOCK_BY_ID: &str = include_str!("sql/users_lock_by_id.sql");
    pub const SELECT_BY_ID: &str = include_str!("sql/users_select_by_id.sql");
    pub const SET_ACTIVE: &str = include_str!("sql/users_set_active.sql");
    /// Hard-deletes a user row; foreign-key `ON DELETE CASCADE` removes all
    /// owned credentials, recovery codes/state, and per-app access grants.
    pub const DELETE_BY_ID: &str = include_str!("sql/users_delete_by_id.sql");
    /// Removes abandoned `status = 'pending'` users older than `$1` seconds.
    pub const DELETE_EXPIRED_PENDING: &str = include_str!("sql/users_delete_expired_pending.sql");
}

pub mod credentials {
    pub const INSERT: &str = include_str!("sql/credentials_insert.sql");
    /// Add-credential ceremony only: refuses to store a credential for a user
    /// that is missing or no longer active (defense in depth on top of the
    /// access-token check, since the token may outlive a deactivation by its TTL).
    pub const INSERT_OWNED_ACTIVE: &str = include_str!("sql/credentials_insert_owned_active.sql");
    pub const UPDATE_COUNTER: &str = include_str!("sql/credentials_update_counter.sql");
    pub const SELECT_BY_USER: &str = include_str!("sql/credentials_select_by_user.sql");
    pub const EXISTS_COUNT_BY_USER: &str = include_str!("sql/credentials_exists_count_by_user.sql");
    pub const DELETE_BY_ID_AND_USER: &str =
        include_str!("sql/credentials_delete_by_id_and_user.sql");
}

pub mod recovery_codes {
    /// Removes the user's whole batch; `replace_recovery_batch` runs it in the
    /// same transaction as the inserts and the state upsert.
    pub const DELETE_BY_USER: &str = include_str!("sql/recovery_codes_delete_by_user.sql");
    pub const INSERT: &str = include_str!("sql/recovery_codes_insert.sql");
    pub const SELECT_BY_USER: &str = include_str!("sql/recovery_codes_select_by_user.sql");
    pub const CLEAR_BY_USER: &str = include_str!("sql/recovery_codes_clear_by_user.sql");
    /// Aggregates recovery-code counts and last rotation timestamp for GDPR
    /// Art. 15/20 export without ever selecting salted hashes.
    pub const EXPORT_SUMMARY_BY_USER: &str =
        include_str!("sql/recovery_codes_export_summary_by_user.sql");
}

pub mod recovery_state {
    /// Upserts the per-user lockout and rotation-cooldown state. `attempts` and
    /// `locked_until` are always overwritten; `last_rotated_at` is kept when
    /// NULL is passed (lockout writes) and updated only when a timestamp is
    /// supplied (batch replacement), so a lockout never resets the cooldown.
    pub const UPSERT: &str = include_str!("sql/recovery_state_upsert.sql");
    /// Atomically increments `attempts` and computes exponential `locked_until`
    /// in SQL so concurrent invalid recovery guesses cannot lose updates.
    pub const RECORD_FAILURE: &str = include_str!("sql/recovery_state_record_failure.sql");
    pub const SELECT_BY_USER: &str = include_str!("sql/recovery_state_select_by_user.sql");
    /// Resets recovery to a clean slate after a successful recovery: no
    /// lockout and no rotation cooldown, so a fresh batch can be generated.
    pub const DELETE_BY_USER: &str = include_str!("sql/recovery_state_delete_by_user.sql");
}

pub mod oauth_clients {
    pub const INSERT: &str = include_str!("sql/oauth_clients_insert.sql");
    pub const UPSERT_SEED: &str = include_str!("sql/oauth_clients_upsert_seed.sql");
    pub const SELECT_BY_ID: &str = include_str!("sql/oauth_clients_select_by_id.sql");
    pub const SELECT_ALL: &str = include_str!("sql/oauth_clients_select_all.sql");
    pub const SELECT_REFRESH_CONTEXT: &str =
        include_str!("sql/oauth_clients_select_refresh_context.sql");
    pub const UPDATE: &str = include_str!("sql/oauth_clients_update.sql");
    pub const DELETE: &str = include_str!("sql/oauth_clients_delete.sql");
}

pub mod user_app_access {
    pub const GRANT: &str = include_str!("sql/user_app_access_grant.sql");
    pub const REVOKE: &str = include_str!("sql/user_app_access_revoke.sql");
    pub const EXISTS: &str = include_str!("sql/user_app_access_exists.sql");
    /// Lists applications explicitly granted to a user for GDPR data export.
    pub const SELECT_BY_USER: &str = include_str!("sql/user_app_access_select_by_user.sql");
}

pub mod admin_api_keys {
    pub const SELECT_BY_HASH: &str = include_str!("sql/admin_api_keys_select_by_hash.sql");
    pub const UPSERT_BOOTSTRAP: &str = include_str!("sql/admin_api_keys_upsert_bootstrap.sql");
}
