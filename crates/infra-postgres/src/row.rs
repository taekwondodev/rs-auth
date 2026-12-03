use std::str::FromStr;

use domain_auth::{
    AccessMode, AdminApiKey, ClientType, ConnectedApp, Credential, OAuthClient,
    OAuthRefreshContext, RecoveryCodeRecord, RecoveryExportSummary, RecoveryLockout, RecoveryState,
    SigningAlg, User,
};
use tokio_postgres::Row;
use uuid::Uuid;

pub fn user_from_row(row: &Row) -> anyhow::Result<User> {
    Ok(User {
        id: row.try_get::<_, Uuid>("id")?.into(),
        username: row.try_get("username")?,
        status: row.try_get("status")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        is_active: row.try_get("is_active")?,
    })
}

pub fn credential_from_row(row: &Row) -> anyhow::Result<Credential> {
    Ok(Credential {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        created_at: row.try_get("created_at")?,
        last_used_at: row.try_get("last_used_at")?,
    })
}

pub fn recovery_code_from_row(row: &Row) -> anyhow::Result<RecoveryCodeRecord> {
    Ok(RecoveryCodeRecord {
        position: row.try_get::<_, i32>("position")? as u32,
        salt: row.try_get("salt")?,
        hash: row.try_get("hash")?,
        used: row.try_get("used")?,
    })
}

/// Maps a `recovery_state` row into `RecoveryState` with an empty `codes` vec;
/// `codes` is populated separately by the repository.
pub fn recovery_state_from_row(row: &Row) -> anyhow::Result<RecoveryState> {
    Ok(RecoveryState {
        codes: Vec::new(),
        lockout: RecoveryLockout {
            attempts: row.try_get::<_, i32>("attempts")? as u32,
            locked_until: row.try_get("locked_until")?,
        },
        last_rotated_at: row.try_get("last_rotated_at")?,
    })
}

pub fn oauth_client_from_row(row: &Row) -> anyhow::Result<OAuthClient> {
    let access_mode_raw: String = row.try_get("access_mode")?;
    let client_type_raw: String = row.try_get("client_type")?;
    let signing_alg_raw: String = row.try_get("signing_alg")?;

    let access_mode = AccessMode::from_str(&access_mode_raw)
        .map_err(|_| anyhow::anyhow!("unknown access_mode in database: {access_mode_raw}"))?;
    let client_type = ClientType::from_str(&client_type_raw)
        .map_err(|_| anyhow::anyhow!("unknown client_type in database: {client_type_raw}"))?;
    let signing_alg = SigningAlg::from_str(&signing_alg_raw)
        .map_err(|_| anyhow::anyhow!("unknown signing_alg in database: {signing_alg_raw}"))?;

    Ok(OAuthClient {
        client_id: row.try_get("client_id")?,
        name: row.try_get("name")?,
        redirect_uris: row.try_get("redirect_uris")?,
        post_logout_redirect_uris: row.try_get("post_logout_redirect_uris")?,
        access_mode,
        client_type,
        signing_alg,
        client_secret_hash: row.try_get("client_secret_hash")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

pub fn oauth_refresh_context_from_row(row: &Row) -> anyhow::Result<OAuthRefreshContext> {
    let client = oauth_client_from_row(row)?;
    let user_id: Option<Uuid> = row.try_get("user_id")?;
    let user = match user_id {
        Some(id) => Some(User {
            id: id.into(),
            username: row.try_get("user_username")?,
            status: row.try_get("user_status")?,
            created_at: row.try_get("user_created_at")?,
            updated_at: row.try_get("user_updated_at")?,
            is_active: row.try_get("user_is_active")?,
        }),
        None => None,
    };
    let has_app_access: bool = row.try_get("has_app_access")?;
    Ok(OAuthRefreshContext {
        client,
        user,
        has_app_access,
    })
}

pub fn admin_api_key_from_row(row: &Row) -> anyhow::Result<AdminApiKey> {
    Ok(AdminApiKey {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        key_hash: row.try_get("key_hash")?,
        scopes: row.try_get("scopes")?,
        revoked_at: row.try_get("revoked_at")?,
        created_at: row.try_get("created_at")?,
    })
}

pub fn recovery_export_summary_from_row(row: &Row) -> anyhow::Result<RecoveryExportSummary> {
    let total_count = usize::try_from(row.try_get::<_, i64>("total_count")?)?;
    let remaining_count = usize::try_from(row.try_get::<_, i64>("remaining_count")?)?;
    Ok(RecoveryExportSummary {
        configured: total_count > 0,
        remaining_count,
        total_count,
        last_rotated_at: row.try_get("last_rotated_at")?,
    })
}

pub fn connected_app_from_row(row: &Row) -> anyhow::Result<ConnectedApp> {
    Ok(ConnectedApp {
        client_id: row.try_get("client_id")?,
        client_name: row.try_get("client_name")?,
        granted_at: row.try_get("granted_at")?,
    })
}
