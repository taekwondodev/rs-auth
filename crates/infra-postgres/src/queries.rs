pub mod users {
    pub const UPSERT: &str = include_str!("sql/users_upsert.sql");
    pub const UPDATE_STATUS_ACTIVE: &str = include_str!("sql/users_update_status_active.sql");
    pub const ACTIVATE_PENDING: &str = include_str!("sql/users_activate_pending.sql");
    pub const SELECT_WITH_SESSION: &str = include_str!("sql/users_select_with_session.sql");
    pub const SELECT_WITH_SESSION_BY_ID: &str =
        include_str!("sql/users_select_with_session_by_id.sql");
    pub const SELECT_ACTIVE_WITH_CREDENTIALS: &str =
        include_str!("sql/users_select_active_with_credentials.sql");
    pub const SELECT_ACTIVE_BY_USERNAME: &str =
        include_str!("sql/users_select_active_by_username.sql");
    pub const LOCK_BY_ID: &str = include_str!("sql/users_lock_by_id.sql");
    pub const SELECT_BY_ID: &str = include_str!("sql/users_select_by_id.sql");
    pub const SET_ACTIVE: &str = include_str!("sql/users_set_active.sql");
}

pub mod credentials {
    pub const INSERT: &str = include_str!("sql/credentials_insert.sql");
    pub const INSERT_OWNED_ACTIVE: &str = include_str!("sql/credentials_insert_owned_active.sql");
    pub const UPDATE_COUNTER: &str = include_str!("sql/credentials_update_counter.sql");
    pub const SELECT_BY_USER: &str = include_str!("sql/credentials_select_by_user.sql");
    pub const EXISTS_COUNT_BY_USER: &str = include_str!("sql/credentials_exists_count_by_user.sql");
    pub const DELETE_BY_ID_AND_USER: &str =
        include_str!("sql/credentials_delete_by_id_and_user.sql");
}

pub mod webauthn_sessions {
    pub const INSERT: &str = include_str!("sql/webauthn_sessions_insert.sql");
    pub const DELETE_BY_ID: &str = include_str!("sql/webauthn_sessions_delete_by_id.sql");
    pub const DELETE_BY_USER_AND_PURPOSE: &str =
        include_str!("sql/webauthn_sessions_delete_by_user_and_purpose.sql");
    pub const DELETE_EXPIRED: &str = include_str!("sql/webauthn_sessions_delete_expired.sql");
}

pub mod recovery_codes {
    pub const DELETE_BY_USER: &str = include_str!("sql/recovery_codes_delete_by_user.sql");
    pub const INSERT: &str = include_str!("sql/recovery_codes_insert.sql");
    pub const SELECT_BY_USER: &str = include_str!("sql/recovery_codes_select_by_user.sql");
    pub const CLEAR_BY_USER: &str = include_str!("sql/recovery_codes_clear_by_user.sql");
}

pub mod recovery_state {
    pub const UPSERT: &str = include_str!("sql/recovery_state_upsert.sql");
    pub const SELECT_BY_USER: &str = include_str!("sql/recovery_state_select_by_user.sql");
    pub const DELETE_BY_USER: &str = include_str!("sql/recovery_state_delete_by_user.sql");
}

pub mod oauth_clients {
    pub const INSERT: &str = include_str!("sql/oauth_clients_insert.sql");
    pub const UPSERT_SEED: &str = include_str!("sql/oauth_clients_upsert_seed.sql");
    pub const SELECT_BY_ID: &str = include_str!("sql/oauth_clients_select_by_id.sql");
    pub const SELECT_ALL: &str = include_str!("sql/oauth_clients_select_all.sql");
    pub const UPDATE: &str = include_str!("sql/oauth_clients_update.sql");
    pub const DELETE: &str = include_str!("sql/oauth_clients_delete.sql");
}

pub mod user_app_access {
    pub const GRANT: &str = include_str!("sql/user_app_access_grant.sql");
    pub const REVOKE: &str = include_str!("sql/user_app_access_revoke.sql");
    pub const EXISTS: &str = include_str!("sql/user_app_access_exists.sql");
}

pub mod admin_api_keys {
    pub const SELECT_BY_HASH: &str = include_str!("sql/admin_api_keys_select_by_hash.sql");
    pub const UPSERT_BOOTSTRAP: &str = include_str!("sql/admin_api_keys_upsert_bootstrap.sql");
}
