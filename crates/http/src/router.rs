use axum::{
    extract::DefaultBodyLimit,
    routing::{delete, get, post, put},
};
use domain_auth::{AuthRepository, JwtService};
use tower::ServiceBuilder;
#[cfg(feature = "openapi")]
use utoipa::OpenApi;
#[cfg(feature = "openapi")]
use utoipa_axum::router::OpenApiRouter;
#[cfg(feature = "openapi")]
use utoipa_swagger_ui::SwaggerUi;

use crate::{
    admin_handler, handler, http_trace_layer, middleware::metrics, oauth_handler, state::AppState,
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
            crate::dto::RecoveryVerifyRequest,
            crate::dto::BeginResponse,
            crate::dto::CredentialResponse,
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

#[cfg(feature = "openapi")]
pub fn create_router<R, J>(state: AppState<R, J>) -> axum::Router
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
{
    let (router, api) = OpenApiRouter::with_openapi(ApiDoc::openapi())
        .route("/v1/auth/register/begin", post(handler::begin_register))
        .route("/v1/auth/register/finish", post(handler::finish_register))
        .route("/v1/auth/login/begin", post(handler::begin_login))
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
        .route("/v1/auth/refresh", post(handler::refresh))
        .route("/v1/auth/logout", post(handler::logout))
        .route("/.well-known/jwks.json", get(handler::jwks))
        .route(
            "/.well-known/openid-configuration",
            get(handler::openid_configuration),
        )
        .route("/oauth/authorize", get(oauth_handler::authorize))
        .route("/oauth/token", post(oauth_handler::token))
        .route("/oauth/revoke", post(oauth_handler::revoke))
        .route("/oauth/logout", get(oauth_handler::logout))
        .with_state(state)
        .split_for_parts();

    let router = router.merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", api));

    finalize_router(router)
}

#[cfg(not(feature = "openapi"))]
pub fn create_router<R, J>(state: AppState<R, J>) -> axum::Router
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
{
    let router = axum::Router::new()
        .route("/v1/auth/register/begin", post(handler::begin_register))
        .route("/v1/auth/register/finish", post(handler::finish_register))
        .route("/v1/auth/login/begin", post(handler::begin_login))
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
        .route("/v1/auth/refresh", post(handler::refresh))
        .route("/v1/auth/logout", post(handler::logout))
        .route("/.well-known/jwks.json", get(handler::jwks))
        .route(
            "/.well-known/openid-configuration",
            get(handler::openid_configuration),
        )
        .route("/oauth/authorize", get(oauth_handler::authorize))
        .route("/oauth/token", post(oauth_handler::token))
        .route("/oauth/revoke", post(oauth_handler::revoke))
        .route("/oauth/logout", get(oauth_handler::logout))
        .with_state(state);

    finalize_router(router)
}

fn finalize_router(router: axum::Router) -> axum::Router {
    let service_builder = ServiceBuilder::new()
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(http_trace_layer!())
        .layer(metrics::create_prometheus_layer());

    router.layer(service_builder)
}

/// `/healthz`, `/metrics`, and the private `/v1/admin/*` API on their own
/// internal-only router, served exclusively on `INTERNAL_PORT` (see `rs-server`'s
/// `main.rs`/`server.rs`) and never reachable on the publicly-published port.
/// No `PrometheusMetricLayer` here: that would make `/metrics` scrape requests
/// show up in `/metrics`'s own output. `/v1/admin/*` gets an explicit body limit
/// while `/healthz` and `/metrics` remain bodyless and unauthenticated.
pub fn create_internal_router<R, J>(state: AppState<R, J>) -> axum::Router
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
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
        .layer(DefaultBodyLimit::max(64 * 1024));

    axum::Router::new()
        .route("/healthz", get(handler::healthz))
        .route("/metrics", get(metrics::metrics_handler))
        .merge(admin_router)
        .with_state(state)
        .layer(http_trace_layer!())
}
