use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Json};
use axum_extra::extract::CookieJar;
use domain_auth::{
    AccessTokenClaims, AuthRepository, ClientContext, DomainError, ErasureLedger, RegistrationKind,
    SessionStore, TokenSigner,
};

#[cfg(feature = "openapi")]
use crate::dto::{JwksResponse, OidcConfigurationResponse};
use crate::{
    dto::{
        AccountExportResponse, BeginRequest, BeginResponse, CredentialResponse,
        FinishCredentialRequest, FinishDeleteAccountRequest, FinishRequest, HealthResponse,
        MessageResponse, RecoveryCodesResponse, RecoveryVerifyRequest, TokenResponse,
    },
    error::HttpError,
    middleware::metrics,
    state::AppState,
    validation::decode_credential_id,
};

/// Begin user registration
///
/// Initiates the WebAuthn registration process for a new user.
/// Returns challenge options that the client needs to use for credential creation.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/register/begin",
    tag = "Authentication",
    request_body = BeginRequest,
    responses(
        (status = 200, description = "Registration process started successfully", body = BeginResponse),
        (status = 400, description = "Invalid request data", body = crate::error::ErrorResponse),
        (status = 409, description = "Username already exists", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn begin_register<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    request: BeginRequest,
) -> Result<BeginResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    match state.auth_service.begin_register(request.into()).await {
        Ok((result, kind)) => {
            if kind == RegistrationKind::Resumed {
                metrics::track_registration_conflict("resumed");
            }
            metrics::track_registration_attempt(true);
            Ok(result.into())
        }
        Err(e) => {
            if let DomainError::Conflict(_) = e {
                metrics::track_registration_conflict("taken");
            }
            metrics::track_registration_attempt(false);
            Err(e.into())
        }
    }
}

/// Finish user registration
///
/// Completes the WebAuthn registration process by verifying the client's credential,
/// storing it in the database, and establishing the central SSO refresh cookie.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/register/finish",
    tag = "Authentication",
    request_body = FinishRequest,
    responses(
        (status = 200, description = "Registration completed successfully!", body = MessageResponse),
        (status = 400, description = "Invalid request data or credentials", body = crate::error::ErrorResponse),
        (status = 404, description = "User or session not found", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn finish_register<R, T, S, E>(
    jar: CookieJar,
    State(state): State<AppState<R, T, S, E>>,
    client: ClientContext,
    request: FinishRequest,
) -> Result<(CookieJar, MessageResponse), HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let mut cmd: domain_auth::FinishCommand = request.into();
    cmd.client = client;

    let result = state.auth_service.finish_register(cmd).await;
    metrics::track_registration_attempt(result.is_ok());
    let (response, refresh_token) = result?;

    let cookie = state
        .cookie_service
        .create_refresh_token_cookie(&refresh_token);
    let updated_jar = jar.add(cookie);

    Ok((updated_jar, response.into()))
}

/// Begin user login
///
/// Initiates the WebAuthn authentication process for an existing user.
/// Returns challenge options for credential verification.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/login/begin",
    tag = "Authentication",
    request_body = BeginRequest,
    responses(
        (status = 200, description = "Login process started successfully", body = BeginResponse),
        (status = 400, description = "Invalid request data", body = crate::error::ErrorResponse),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn begin_login<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    request: BeginRequest,
) -> Result<BeginResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let response = state.auth_service.begin_login(request.into()).await;
    metrics::track_login_attempt(response.is_ok());
    Ok(response?.into())
}

/// Finish user login
///
/// Completes the WebAuthn authentication process and returns access tokens.
/// Sets a refresh token cookie for subsequent token refresh operations.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/login/finish",
    tag = "Authentication",
    request_body = FinishRequest,
    responses(
        (status = 200, description = "Login completed successfully!", body = TokenResponse),
        (status = 400, description = "Invalid credentials", body = crate::error::ErrorResponse),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponse),
        (status = 404, description = "User or session not found", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn finish_login<R, T, S, E>(
    jar: CookieJar,
    State(state): State<AppState<R, T, S, E>>,
    client: ClientContext,
    request: FinishRequest,
) -> Result<(CookieJar, TokenResponse), HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let mut cmd: domain_auth::FinishCommand = request.into();
    cmd.client = client;

    let result = state.auth_service.finish_login(cmd).await;
    metrics::track_login_attempt(result.is_ok());
    let (response, refresh_token) = result?;

    let cookie = state
        .cookie_service
        .create_refresh_token_cookie(&refresh_token);
    let updated_jar = jar.add(cookie);

    Ok((updated_jar, response.into()))
}

/// Begin adding a passkey to the authenticated user's account.
///
/// Starts a WebAuthn registration ceremony scoped to the account identified
/// by the Bearer token. Existing credential ids are returned as
/// `excludeCredentials`, so the same authenticator cannot be enrolled twice.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/credentials/begin",
    tag = "Authentication",
    responses(
        (status = 200, description = "Add-credential ceremony started successfully", body = BeginResponse),
        (status = 400, description = "Invalid request data", body = crate::error::ErrorResponse),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn begin_add_credential<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    claims: AccessTokenClaims,
) -> Result<BeginResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let cmd = domain_auth::AddCredentialCommand {
        user_id: claims.sub,
        username: claims.username,
    };
    let response = state.auth_service.begin_add_credential(cmd).await;
    metrics::track_credential_operation("add_begin", response.is_ok());
    Ok(response?.into())
}

/// Finish adding a passkey to the authenticated user's account.
///
/// Completes the ceremony started by `begin_add_credential` and stores the
/// new passkey (with an optional human-readable name) on the account.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/credentials/finish",
    tag = "Authentication",
    request_body = FinishCredentialRequest,
    responses(
        (status = 200, description = "Credential added successfully!", body = MessageResponse),
        (status = 400, description = "Invalid request data or credentials", body = crate::error::ErrorResponse),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponse),
        (status = 404, description = "User or session not found", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn finish_add_credential<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    client: ClientContext,
    claims: AccessTokenClaims,
    request: FinishCredentialRequest,
) -> Result<MessageResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let cmd = domain_auth::FinishAddCredentialCommand {
        user_id: claims.sub,
        session_id: request.session_id,
        credentials: request.credentials,
        name: request.name,
        client,
    };

    let response = state.auth_service.finish_add_credential(cmd).await;
    metrics::track_credential_operation("add_finish", response.is_ok());
    Ok(response?.into())
}

/// List the authenticated user's passkeys.
///
/// Returns the credential ids (base64url-encoded), optional names, and
/// timestamps. No identifier of any other user is ever visible.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/auth/credentials",
    tag = "Authentication",
    responses(
        (status = 200, description = "List of passkeys for the authenticated user", body = Vec<CredentialResponse>),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn list_credentials<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    claims: AccessTokenClaims,
) -> Result<Json<Vec<CredentialResponse>>, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let response = state.auth_service.list_credentials(claims.sub).await;
    metrics::track_credential_operation("list", response.is_ok());
    Ok(Json(
        response?
            .into_iter()
            .map(CredentialResponse::from)
            .collect(),
    ))
}

/// Remove one of the authenticated user's passkeys.
///
/// Refuses to remove the last remaining credential — that would lock the
/// account out permanently (login needs a credential, re-registration is
/// only possible before activation).
#[cfg_attr(feature = "openapi", utoipa::path(
    delete,
    path = "/v1/auth/credentials/{cred_id}",
    tag = "Authentication",
    params(
        ("cred_id" = String, Path, description = "Base64url-encoded credential id"),
    ),
    responses(
        (status = 200, description = "Credential removed successfully!", body = MessageResponse),
        (status = 400, description = "Invalid credential id", body = crate::error::ErrorResponse),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponse),
        (status = 404, description = "Credential not found", body = crate::error::ErrorResponse),
        (status = 409, description = "Cannot remove the last credential", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn remove_credential<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    client: ClientContext,
    claims: AccessTokenClaims,
    Path(encoded_id): Path<String>,
) -> Result<MessageResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let cred_id = decode_credential_id(&encoded_id)?;
    let cmd = domain_auth::RemoveCredentialCommand {
        user_id: claims.sub,
        cred_id,
        client,
    };

    let response = state.auth_service.remove_credential(cmd).await;
    metrics::track_credential_operation("remove", response.is_ok());
    Ok(response?.into())
}

/// Generate a recovery-code batch for the authenticated user.
///
/// Returns 10 plaintext codes exactly once; only salted hashes are stored.
/// Refuses with 409 if a batch already exists (use rotate to replace it).
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/recovery/generate",
    tag = "Authentication",
    responses(
        (status = 200, description = "Recovery codes generated", body = RecoveryCodesResponse),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponse),
        (status = 409, description = "Recovery codes already exist", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn generate_recovery_codes<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    claims: AccessTokenClaims,
) -> Result<RecoveryCodesResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let cmd = domain_auth::ManageRecoveryCodesCommand {
        user_id: claims.sub,
        client: ClientContext::default(),
    };
    let response = state.auth_service.generate_recovery_codes(cmd).await;
    metrics::track_recovery_operation("generate", response.is_ok());
    Ok(response?.into())
}

/// Rotate the authenticated user's recovery-code batch.
///
/// Generates a fresh 10-code batch and invalidates the previous one. Enforces
/// a 24h cooldown since the last rotation (409 within it).
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/recovery/rotate",
    tag = "Authentication",
    responses(
        (status = 200, description = "Recovery codes rotated", body = RecoveryCodesResponse),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponse),
        (status = 409, description = "Cannot rotate within cooldown", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn rotate_recovery_codes<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    claims: AccessTokenClaims,
) -> Result<RecoveryCodesResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let cmd = domain_auth::ManageRecoveryCodesCommand {
        user_id: claims.sub,
        client: ClientContext::default(),
    };
    let response = state.auth_service.rotate_recovery_codes(cmd).await;
    metrics::track_recovery_operation("rotate", response.is_ok());
    Ok(response?.into())
}

/// Begin account recovery (no authentication).
///
/// The one flow where identity is username + a presented recovery code, not a
/// passkey or token. On a valid code, returns the registration options for
/// re-enrolling a fresh passkey. Failed/locked verifications return a generic
/// 401 (no oracle on which condition fired).
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/recovery/begin",
    tag = "Authentication",
    request_body = RecoveryVerifyRequest,
    responses(
        (status = 200, description = "Recovery started; register a new passkey", body = BeginResponse),
        (status = 400, description = "Invalid request data", body = crate::error::ErrorResponse),
        (status = 401, description = "Invalid recovery code or locked", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn begin_recovery<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    client: ClientContext,
    request: RecoveryVerifyRequest,
) -> Result<BeginResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let mut cmd: domain_auth::VerifyRecoveryCodeCommand = request.into();
    cmd.client = client;
    let response = state.auth_service.begin_recovery(cmd).await;
    metrics::track_recovery_operation("begin", response.is_ok());
    let (begin, _user) = response?;
    Ok(begin.into())
}

/// Finish account recovery (no authentication).
///
/// Completes the re-registration of a fresh passkey and invalidates the user's
/// entire recovery-code batch, so an old code can no longer recover the account.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/recovery/finish",
    tag = "Authentication",
    request_body = FinishRequest,
    responses(
        (status = 200, description = "Account recovery completed", body = MessageResponse),
        (status = 400, description = "Invalid request data or credentials", body = crate::error::ErrorResponse),
        (status = 401, description = "Invalid recovery session", body = crate::error::ErrorResponse),
        (status = 404, description = "User or session not found", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn finish_recovery<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    client: ClientContext,
    request: FinishRequest,
) -> Result<MessageResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let mut cmd: domain_auth::FinishCommand = request.into();
    cmd.client = client;
    let response = state.auth_service.finish_recovery(cmd).await;
    metrics::track_recovery_operation("finish", response.is_ok());
    Ok(response?.into())
}

/// Refresh access token
///
/// Uses the refresh token from cookies to generate a new access token.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/refresh",
    tag = "Authentication",
    responses(
        (status = 200, description = "Refresh completed successfully!", body = TokenResponse),
        (status = 401, description = "Invalid or expired refresh token", body = crate::error::ErrorResponse),
        (status = 403, description = "Cross-origin request rejected", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn refresh<R, T, S, E>(
    jar: CookieJar,
    State(state): State<AppState<R, T, S, E>>,
    client: ClientContext,
) -> Result<(CookieJar, TokenResponse), HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let refresh_token = state.cookie_service.get_refresh_token_from_jar(&jar)?;
    let result = state.auth_service.refresh(&refresh_token, &client).await;
    metrics::track_token_operation("refresh", result.is_ok());
    let (response, new_refresh_token) = result?;

    let cookie = state
        .cookie_service
        .create_refresh_token_cookie(&new_refresh_token);
    let updated_jar = jar.add(cookie);

    Ok((updated_jar, response.into()))
}

/// Logout user
///
/// Invalidates the current refresh token and clears authentication cookies.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/logout",
    tag = "Authentication",
    responses(
        (status = 200, description = "Logout completed successfully!", body = MessageResponse),
        (status = 403, description = "Cross-origin request rejected", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn logout<R, T, S, E>(
    jar: CookieJar,
    State(state): State<AppState<R, T, S, E>>,
    client: ClientContext,
) -> Result<(CookieJar, MessageResponse), HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let refresh_token = state
        .cookie_service
        .get_refresh_token_from_jar(&jar)
        .unwrap_or_default();
    let response = state.auth_service.logout(&refresh_token, &client).await;
    metrics::track_token_operation("logout", response.is_ok());

    let clear_cookie = state.cookie_service.clear_refresh_token_cookie();
    let updated_jar = jar.add(clear_cookie);

    Ok((updated_jar, response?.into()))
}

/// Export the authenticated user's personal data (GDPR Art. 15 / Art. 20).
///
/// Returns machine-readable JSON with `Cache-Control: no-store` so proxies and
/// browsers never cache exported personal data.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/v1/auth/account/export",
    tag = "Authentication",
    responses(
        (status = 200, description = "Personal data export for the authenticated user", body = AccountExportResponse),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn export_account<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    client: ClientContext,
    claims: AccessTokenClaims,
) -> Result<impl IntoResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let export = state
        .auth_service
        .export_account(claims.sub, &client)
        .await?;
    Ok((
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::PRAGMA, HeaderValue::from_static("no-cache")),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"rs-auth-account-export.json\""),
            ),
        ],
        Json(AccountExportResponse::from(export)),
    ))
}

/// Begin self-service account deletion with passkey step-up confirmation.
///
/// Issues a single-use 60-second WebAuthn authentication challenge scoped to
/// the authenticated user (`purpose = "account_delete"`).
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/account/delete/begin",
    tag = "Authentication",
    responses(
        (status = 200, description = "Passkey step-up challenge for account deletion", body = BeginResponse),
        (status = 401, description = "Authentication failed", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn begin_delete_account<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    claims: AccessTokenClaims,
) -> Result<BeginResponse, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let response = state.auth_service.begin_delete_account(claims.sub).await?;
    Ok(response.into())
}

/// Complete self-service account deletion after passkey step-up verification.
///
/// Revokes all active SSO and OAuth sessions, records the user ID in the
/// durable erasure ledger, hard-deletes the account, and clears the SSO cookie.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/v1/auth/account/delete/finish",
    tag = "Authentication",
    request_body = FinishDeleteAccountRequest,
    responses(
        (status = 200, description = "Account permanently deleted", body = MessageResponse),
        (status = 400, description = "Invalid request data", body = crate::error::ErrorResponse),
        (status = 401, description = "Authentication or passkey verification failed", body = crate::error::ErrorResponse),
        (status = 404, description = "User or deletion challenge not found", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn finish_delete_account<R, T, S, E>(
    jar: CookieJar,
    State(state): State<AppState<R, T, S, E>>,
    client: ClientContext,
    claims: AccessTokenClaims,
    request: FinishDeleteAccountRequest,
) -> Result<(CookieJar, MessageResponse), HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let cmd = domain_auth::FinishDeleteAccountCommand {
        user_id: claims.sub,
        session_id: request.session_id,
        credentials: request.credentials,
        client,
    };
    let response = state.auth_service.finish_delete_account(cmd).await?;
    let clear_cookie = state.cookie_service.clear_refresh_token_cookie();
    let updated_jar = jar.add(clear_cookie);
    Ok((updated_jar, response.into()))
}

/// Comprehensive health check
///
/// Checks the health of all critical services including database, Redis, and
/// the GDPR erasure ledger. Returns detailed status information and
/// appropriate HTTP status codes.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/healthz",
    tag = "Health",
    responses(
        (status = 200, description = "All services are healthy", body = HealthResponse),
        (status = 503, description = "One or more services are unhealthy", body = HealthResponse),
    )
))]
pub async fn healthz<R, T, S, E>(State(state): State<AppState<R, T, S, E>>) -> impl IntoResponse
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let report = rs_repository_utils::check_all(&state.health_indicators).await;
    let healthy = report.is_healthy();
    metrics::track_health_check(healthy);

    let status = if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, HealthResponse::from_report(report))
}

/// JSON Web Key Set (`GET /.well-known/jwks.json`)
///
/// Publishes all active signing keys and retained previous verification keys
/// so downstream resource servers can verify access tokens statelessly.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/.well-known/jwks.json",
    tag = "OIDC Discovery",
    responses(
        (status = 200, description = "Active and retained public signing keys", body = JwksResponse),
    )
))]
pub async fn jwks<R, T, S, E>(State(state): State<AppState<R, T, S, E>>) -> impl IntoResponse
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300, stale-while-revalidate=60"),
            ),
        ],
        state.jwks_json.clone(),
    )
}

/// OpenID Connect Discovery metadata (`GET /.well-known/openid-configuration`)
///
/// Publishes standard OIDC provider metadata derived from `AUTH_PUBLIC_URL`
/// and the active signing algorithms configured in the JWT key ring.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/.well-known/openid-configuration",
    tag = "OIDC Discovery",
    responses(
        (status = 200, description = "OIDC provider discovery metadata", body = OidcConfigurationResponse),
    )
))]
pub async fn openid_configuration<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
) -> impl IntoResponse
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=3600"),
            ),
        ],
        state.openid_config_json.clone(),
    )
}
