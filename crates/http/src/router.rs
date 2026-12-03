use axum::{
    extract::DefaultBodyLimit,
    routing::{delete, get, post},
};
use domain_auth::{AuthRepository, JwtService};
use tower::ServiceBuilder;
#[cfg(feature = "openapi")]
use utoipa::OpenApi;
#[cfg(feature = "openapi")]
use utoipa_axum::router::OpenApiRouter;
#[cfg(feature = "openapi")]
use utoipa_swagger_ui::SwaggerUi;

use crate::{handler, http_trace_layer, middleware::metrics, state::AppState};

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
            crate::error::ErrorResponse,
        )
    ),
    tags(
        (name = "Authentication", description = "WebAuthn-based authentication endpoints"),
        (name = "OIDC Discovery", description = "OpenID Connect provider metadata and JWKS endpoints"),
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

/// `/healthz` + `/metrics` on their own router, meant to be served on a
/// separate internal-only listener (see `rs-server`'s `main.rs`/`server.rs`)
/// rather than merged into the public router — neither endpoint should be
/// reachable on the publicly-published port. No `PrometheusMetricLayer` here:
/// that would make `/metrics` scrape requests show up in `/metrics`'s own
/// output. No `DefaultBodyLimit` either: both routes are GET with no body.
pub fn create_internal_router<R, J>(state: AppState<R, J>) -> axum::Router
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
{
    axum::Router::new()
        .route("/healthz", get(handler::healthz))
        .route("/metrics", get(metrics::metrics_handler))
        .with_state(state)
        .layer(http_trace_layer!())
}
