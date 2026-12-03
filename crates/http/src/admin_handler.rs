use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Json;
use domain_auth::{
    AuthRepository, ClientContext, CreateOAuthClientCommand, ErasureLedger, SessionStore,
    TokenSigner, UpdateOAuthClientCommand, UserId,
};
use uuid::Uuid;

use crate::{
    dto::{
        CreateOAuthClientRequest, CreatedOAuthClientResponse, MessageResponse, OAuthClientResponse,
        UpdateOAuthClientRequest,
    },
    error::HttpError,
    middleware::admin_auth::{AdminClientsRead, AdminClientsWrite, AdminUsersWrite},
    state::AppState,
    validation::validate_client_id,
};

fn parse_user_id(raw: &str) -> Result<UserId, HttpError> {
    Uuid::try_parse(raw)
        .map(UserId::new)
        .map_err(|_| HttpError::bad_request("Invalid user_id format"))
}

pub async fn create_client<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminClientsWrite(admin_key): AdminClientsWrite,
    client: ClientContext,
    request: CreateOAuthClientRequest,
) -> Result<(StatusCode, Json<CreatedOAuthClientResponse>), HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let mut cmd: CreateOAuthClientCommand = request.into();
    cmd.client = client;

    let result = state
        .auth_service
        .create_oauth_client(admin_key.id, cmd)
        .await?;
    Ok((StatusCode::CREATED, Json(result.into())))
}

pub async fn list_clients<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminClientsRead(_admin_key): AdminClientsRead,
) -> Result<Json<Vec<OAuthClientResponse>>, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let clients = state.auth_service.list_oauth_clients().await?;
    Ok(Json(clients.into_iter().map(Into::into).collect()))
}

pub async fn get_client<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminClientsRead(_admin_key): AdminClientsRead,
    Path(client_id): Path<String>,
) -> Result<OAuthClientResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    validate_client_id(&client_id)?;
    let client = state.auth_service.get_oauth_client(&client_id).await?;
    Ok(client.into())
}

pub async fn update_client<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminClientsWrite(admin_key): AdminClientsWrite,
    client: ClientContext,
    Path(client_id): Path<String>,
    request: UpdateOAuthClientRequest,
) -> Result<OAuthClientResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    validate_client_id(&client_id)?;
    let cmd = UpdateOAuthClientCommand {
        client_id,
        name: request.name,
        redirect_uris: request.redirect_uris,
        post_logout_redirect_uris: request.post_logout_redirect_uris,
        access_mode: request.access_mode,
        signing_alg: request.signing_alg,
        client,
    };

    let updated = state
        .auth_service
        .update_oauth_client(admin_key.id, cmd)
        .await?;
    Ok(updated.into())
}

pub async fn delete_client<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminClientsWrite(admin_key): AdminClientsWrite,
    client: ClientContext,
    Path(client_id): Path<String>,
) -> Result<MessageResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    validate_client_id(&client_id)?;
    let result = state
        .auth_service
        .delete_oauth_client(admin_key.id, &client_id, &client)
        .await?;
    Ok(result.into())
}

pub async fn grant_user_app_access<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminClientsWrite(admin_key): AdminClientsWrite,
    client: ClientContext,
    Path((client_id, user_id)): Path<(String, String)>,
) -> Result<MessageResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    validate_client_id(&client_id)?;
    let user_id = parse_user_id(&user_id)?;
    let result = state
        .auth_service
        .grant_user_app_access(admin_key.id, &client_id, user_id, &client)
        .await?;
    Ok(result.into())
}

pub async fn revoke_user_app_access<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminClientsWrite(admin_key): AdminClientsWrite,
    client: ClientContext,
    Path((client_id, user_id)): Path<(String, String)>,
) -> Result<MessageResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    validate_client_id(&client_id)?;
    let user_id = parse_user_id(&user_id)?;
    let result = state
        .auth_service
        .revoke_user_app_access(admin_key.id, &client_id, user_id, &client)
        .await?;
    Ok(result.into())
}

pub async fn disable_user<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminUsersWrite(admin_key): AdminUsersWrite,
    client: ClientContext,
    Path(user_id): Path<String>,
) -> Result<MessageResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let user_id = parse_user_id(&user_id)?;
    let result = state
        .auth_service
        .disable_user(admin_key.id, user_id, &client)
        .await?;
    Ok(result.into())
}

pub async fn enable_user<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminUsersWrite(admin_key): AdminUsersWrite,
    client: ClientContext,
    Path(user_id): Path<String>,
) -> Result<MessageResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let user_id = parse_user_id(&user_id)?;
    let result = state
        .auth_service
        .enable_user(admin_key.id, user_id, &client)
        .await?;
    Ok(result.into())
}

pub async fn revoke_user_sessions<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminUsersWrite(admin_key): AdminUsersWrite,
    client: ClientContext,
    Path(user_id): Path<String>,
) -> Result<MessageResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let user_id = parse_user_id(&user_id)?;
    let result = state
        .auth_service
        .revoke_user_sessions(admin_key.id, user_id, &client)
        .await?;
    Ok(result.into())
}

pub async fn delete_user<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    AdminUsersWrite(admin_key): AdminUsersWrite,
    client: ClientContext,
    Path(user_id): Path<String>,
) -> Result<MessageResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let user_id = parse_user_id(&user_id)?;
    let result = state
        .auth_service
        .admin_delete_user(admin_key.id, user_id, &client)
        .await?;
    Ok(result.into())
}
