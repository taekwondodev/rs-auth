use std::sync::Arc;

use axum::{
    extract::DefaultBodyLimit,
    http::StatusCode,
    routing::{delete, get, post, put},
};
use domain_auth::{AuthRepository, ErasureLedger, SessionStore, TokenSigner};
use tower::ServiceBuilder;
use tower_http::timeout::TimeoutLayer;
#[cfg(feature = "openapi")]
use utoipa::OpenApi;
#[cfg(feature = "openapi")]
use utoipa_swagger_ui::SwaggerUi;

use crate::{
    admin_handler, handler,
    middleware::{
        csrf, metrics,
        rate_limit::{AuthRouteGuard, HttpLimitsConfig, enforce_auth_limits},
        tracing::http_trace_layer,
        ui_security,
    },
    oauth_handler,
    state::AppState,
    ui_handler,
};

#[cfg(feature = "openapi")]
#[derive(OpenApi)]
#[openapi(
    paths(
        handler::begin_register,
        handler::finish_register,
        handler::begin_login,
        handler::finish_login,
        handler::begin_add_credential,
        handler::finish_add_credential,
        handler::list_credentials,
        handler::remove_credential,
        handler::generate_recovery_codes,
        handler::rotate_recovery_codes,
        handler::begin_recovery,
        handler::finish_recovery,
        handler::refresh,
        handler::logout,
        handler::export_account,
        handler::begin_delete_account,
        handler::finish_delete_account,
        handler::jwks,
        handler::openid_configuration,
        oauth_handler::authorize,
        oauth_handler::token,
        oauth_handler::revoke,
        oauth_handler::logout,
    ),
    components(
        schemas(
            crate::dto::BeginRequest,
            crate::dto::FinishRequest,
            crate::dto::FinishCredentialRequest,
            crate::dto::FinishDeleteAccountRequest,
            crate::dto::RecoveryVerifyRequest,
            crate::dto::BeginResponse,
            crate::dto::CredentialResponse,
            crate::dto::AccountExportResponse,
            crate::dto::AccountExportUserResponse,
            crate::dto::RecoveryExportSummaryResponse,
            crate::dto::ConnectedAppExportResponse,
            crate::dto::RecoveryCodesResponse,
            crate::dto::MessageResponse,
            crate::dto::TokenResponse,
            crate::dto::JwksResponse,
            crate::dto::JwkResponse,
            crate::dto::OidcConfigurationResponse,
            crate::dto::OAuthTokenResponse,
            crate::dto::OAuthErrorResponse,
            crate::error::ErrorResponse,
        )
    ),
    tags(
        (name = "Authentication", description = "WebAuthn-based authentication endpoints"),
        (name = "OIDC Discovery", description = "OpenID Connect provider metadata and JWKS endpoints"),
        (name = "OAuth 2.1", description = "OAuth 2.1 Authorization Code + PKCE (S256), token, revocation, and logout endpoints"),
    ),
    info(
        title = "server API",
        description = "A secure service using WebAuthn passkeys and JWT tokens",
        version = "0.1.0",
        license(
            name = "MIT",
            url = "https://opensource.org/licenses/MIT",
        ),
    )
)]
struct ApiDoc;

pub fn create_router<R, T, S, E>(state: AppState<R, T, S, E>) -> axum::Router
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    create_router_with_limits(state, HttpLimitsConfig::from_env())
}

pub fn create_router_with_limits<R, T, S, E>(
    state: AppState<R, T, S, E>,
    limits: HttpLimitsConfig,
) -> axum::Router
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let ui_csp = ui_security::build_ui_csp(&state.ui_branding);
    let ui_router = axum::Router::new()
        .route("/login", get(ui_handler::login_page))
        .route("/register", get(ui_handler::register_page))
        .route("/recovery", get(ui_handler::recovery_page))
        .route("/account", get(ui_handler::credentials_page))
        .route("/account/credentials", get(ui_handler::credentials_page))
        .route("/assets/ui.css", get(ui_handler::ui_css))
        .route("/assets/theme.css", get(ui_handler::theme_css))
        .route("/assets/ui.js", get(ui_handler::ui_js))
        .layer(axum::middleware::from_fn_with_state(
            ui_csp,
            ui_security::apply_ui_security_headers,
        ));

    let expected_origin: Arc<str> = Arc::from(state.auth_host.issuer());
    let cookie_post_router = axum::Router::new()
        .route("/v1/auth/refresh", post(handler::refresh))
        .route("/v1/auth/logout", post(handler::logout))
        .layer(axum::middleware::from_fn_with_state(
            expected_origin,
            csrf::require_same_origin,
        ));

    let auth_guard = AuthRouteGuard::new(limits);
    let rate_limited_auth_router = axum::Router::new()
        .route("/v1/auth/register/begin", post(handler::begin_register))
        .route("/v1/auth/login/begin", post(handler::begin_login))
        .route(
            "/v1/auth/recovery/generate",
            post(handler::generate_recovery_codes),
        )
        .route(
            "/v1/auth/recovery/rotate",
            post(handler::rotate_recovery_codes),
        )
        .route("/v1/auth/recovery/begin", post(handler::begin_recovery))
        .route("/v1/auth/recovery/finish", post(handler::finish_recovery))
        .route("/oauth/token", post(oauth_handler::token))
        .layer(axum::middleware::from_fn_with_state(
            auth_guard,
            enforce_auth_limits,
        ));

    let router = axum::Router::new()
        .route("/v1/auth/register/finish", post(handler::finish_register))
        .route("/v1/auth/login/finish", post(handler::finish_login))
        .route(
            "/v1/auth/credentials/begin",
            post(handler::begin_add_credential),
        )
        .route(
            "/v1/auth/credentials/finish",
            post(handler::finish_add_credential),
        )
        .route("/v1/auth/credentials", get(handler::list_credentials))
        .route(
            "/v1/auth/credentials/{cred_id}",
            delete(handler::remove_credential),
        )
        .route("/v1/auth/account/export", get(handler::export_account))
        .route(
            "/v1/auth/account/delete/begin",
            post(handler::begin_delete_account),
        )
        .route(
            "/v1/auth/account/delete/finish",
            post(handler::finish_delete_account),
        )
        .route("/.well-known/jwks.json", get(handler::jwks))
        .route(
            "/.well-known/openid-configuration",
            get(handler::openid_configuration),
        )
        .route("/oauth/authorize", get(oauth_handler::authorize))
        .route("/oauth/revoke", post(oauth_handler::revoke))
        .route("/oauth/logout", get(oauth_handler::logout))
        .merge(rate_limited_auth_router)
        .merge(cookie_post_router)
        .merge(ui_router)
        .with_state(state);

    #[cfg(feature = "openapi")]
    let router = router
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()));

    let service_builder = ServiceBuilder::new()
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(http_trace_layer())
        .layer(axum::middleware::from_fn(metrics::track_http_metrics));

    router
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            limits.public_timeout,
        ))
        .layer(service_builder)
}

/// `/healthz`, `/metrics`, and the private `/v1/admin/*` API on their own
/// internal-only router, served exclusively on `INTERNAL_PORT` (see `rs-auth`'s
/// `main.rs`/`server.rs`) and never reachable on the publicly-published port.
/// No `metrics::track_http_metrics` layer here: that would make `/metrics`
/// scrape requests show up in `/metrics`'s own output. `/v1/admin/*` gets an
/// while `/healthz` and `/metrics` remain bodyless and unauthenticated.
pub fn create_internal_router<R, T, S, E>(state: AppState<R, T, S, E>) -> axum::Router
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    create_internal_router_with_limits(state, HttpLimitsConfig::from_env())
}

pub fn create_internal_router_with_limits<R, T, S, E>(
    state: AppState<R, T, S, E>,
    limits: HttpLimitsConfig,
) -> axum::Router
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let admin_router = axum::Router::new()
        .route(
            "/v1/admin/clients",
            post(admin_handler::create_client).get(admin_handler::list_clients),
        )
        .route(
            "/v1/admin/clients/{client_id}",
            get(admin_handler::get_client)
                .patch(admin_handler::update_client)
                .delete(admin_handler::delete_client),
        )
        .route(
            "/v1/admin/clients/{client_id}/users/{user_id}",
            put(admin_handler::grant_user_app_access).delete(admin_handler::revoke_user_app_access),
        )
        .route(
            "/v1/admin/users/{user_id}",
            delete(admin_handler::delete_user),
        )
        .route(
            "/v1/admin/users/{user_id}/disable",
            post(admin_handler::disable_user),
        )
        .route(
            "/v1/admin/users/{user_id}/enable",
            post(admin_handler::enable_user),
        )
        .route(
            "/v1/admin/users/{user_id}/revoke-sessions",
            post(admin_handler::revoke_user_sessions),
        )
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(http_trace_layer());

    axum::Router::new()
        .route("/healthz", get(handler::healthz))
        .route("/metrics", get(metrics::metrics_handler))
        .merge(admin_router)
        .with_state(state)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            limits.internal_timeout,
        ))
}
