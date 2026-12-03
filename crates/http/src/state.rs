use std::sync::Arc;

use axum::body::Bytes;
use domain_auth::{AuthRepository, AuthService, ErasureLedger, SessionStore, TokenSigner};
use rs_repository_utils::HealthIndicator;

use crate::{
    config::{AuthHostConfig, UiBrandingConfig},
    cookie::CookieService,
    dto::{JwkResponse, JwksResponse, OidcConfigurationResponse},
};

/// Generic over the port implementations — `http` never names
/// `infra_postgres::Repository` or `infra_jwt::{JwtCrypto, RedisSessionStore}`
/// concretely. Only `rs-auth`'s `main.rs` picks the concrete types and
/// monomorphizes.
///
/// Immutable discovery payloads (`/.well-known/jwks.json` and
/// `/.well-known/openid-configuration`) are serialized once in [`AppState::new`]
/// into ref-counted [`Bytes`] so serving them performs zero JSON serialization
/// or heap allocation per request.
pub struct AppState<R, T, S, E>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    pub auth_service: Arc<AuthService<R, T, S, E>>,
    pub token_signer: Arc<T>,
    pub cookie_service: Arc<CookieService>,
    pub auth_host: Arc<AuthHostConfig>,
    pub ui_branding: Arc<UiBrandingConfig>,
    /// Open-ended set of checkable dependencies for `/healthz` — not tied to
    /// `R`/`T`/`S`/`E` on purpose (ADR-0001).
    pub health_indicators: Vec<Arc<dyn HealthIndicator>>,
    pub(crate) jwks_json: Bytes,
    pub(crate) openid_config_json: Bytes,
}

impl<R, T, S, E> AppState<R, T, S, E>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    pub fn new(
        auth_service: Arc<AuthService<R, T, S, E>>,
        token_signer: Arc<T>,
        cookie_service: Arc<CookieService>,
        auth_host: Arc<AuthHostConfig>,
        ui_branding: Arc<UiBrandingConfig>,
        health_indicators: Vec<Arc<dyn HealthIndicator>>,
    ) -> Self {
        let jwks_payload = JwksResponse {
            keys: token_signer
                .public_jwks()
                .iter()
                .map(JwkResponse::from)
                .collect(),
        };
        let jwks_json = Bytes::from(
            serde_json::to_vec(&jwks_payload).expect("JWKS response serialization is infallible"),
        );

        let oidc_payload = OidcConfigurationResponse::from_host_and_algs(
            &auth_host,
            token_signer.supported_signing_algs(),
        );
        let openid_config_json = Bytes::from(
            serde_json::to_vec(&oidc_payload)
                .expect("OIDC discovery metadata serialization is infallible"),
        );

        Self {
            auth_service,
            token_signer,
            cookie_service,
            auth_host,
            ui_branding,
            health_indicators,
            jwks_json,
            openid_config_json,
        }
    }
}

impl<R, T, S, E> Clone for AppState<R, T, S, E>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    fn clone(&self) -> Self {
        Self {
            auth_service: Arc::clone(&self.auth_service),
            token_signer: Arc::clone(&self.token_signer),
            cookie_service: Arc::clone(&self.cookie_service),
            auth_host: Arc::clone(&self.auth_host),
            ui_branding: Arc::clone(&self.ui_branding),
            health_indicators: self.health_indicators.clone(),
            jwks_json: self.jwks_json.clone(),
            openid_config_json: self.openid_config_json.clone(),
        }
    }
}
