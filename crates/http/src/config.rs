use std::env;

use axum::http::{self, HeaderValue, Method};
use tower_http::cors::CorsLayer;
use url::Url;

const ALLOWED_METHODS: [Method; 4] = [Method::GET, Method::POST, Method::DELETE, Method::OPTIONS];
const ALLOWED_HEADERS: [http::HeaderName; 2] =
    [http::header::CONTENT_TYPE, http::header::AUTHORIZATION];
const ALLOW_CREDENTIALS: bool = true;
const MAX_AGE: std::time::Duration = std::time::Duration::from_secs(86400);
const VARY_HEADERS: [http::HeaderName; 1] = [http::header::ORIGIN];

/// Central auth host configuration (`AUTH_PUBLIC_URL` + `WEBAUTHN_RP_ID`).
///
/// The standalone passkey SSO service owns a single public origin (e.g.
/// `https://auth.example.com`) that serves both `/v1/auth/*` and the embedded
/// Hosted UI, so WebAuthn's `rp_origin` is `AUTH_PUBLIC_URL` and `rp_id` is
/// `WEBAUTHN_RP_ID` (either the exact host or a registrable domain suffix).
#[derive(Debug, Clone)]
pub struct AuthHostConfig {
    pub public_url: Url,
    pub rp_id: Box<str>,
}

impl AuthHostConfig {
    pub fn from_env() -> Self {
        let public_url = env::var("AUTH_PUBLIC_URL").expect("AUTH_PUBLIC_URL must be set");
        let rp_id = env::var("WEBAUTHN_RP_ID").expect("WEBAUTHN_RP_ID must be set");
        Self::new(&public_url, &rp_id).expect("Invalid central auth host configuration")
    }

    pub fn new(public_url: &str, rp_id: &str) -> Result<Self, String> {
        let public_url =
            Url::parse(public_url).map_err(|e| format!("Invalid AUTH_PUBLIC_URL: {e}"))?;

        if !matches!(public_url.scheme(), "http" | "https") {
            return Err("AUTH_PUBLIC_URL must use http or https scheme".into());
        }

        if !public_url.username().is_empty()
            || public_url.password().is_some()
            || public_url.path() != "/"
            || public_url.query().is_some()
            || public_url.fragment().is_some()
        {
            return Err(
                "AUTH_PUBLIC_URL must be an origin without userinfo, path, query, or fragment"
                    .into(),
            );
        }

        let domain = public_url.domain().ok_or_else(|| {
            "AUTH_PUBLIC_URL must use a domain name (IP literals are unsupported by WebAuthn)"
                .to_string()
        })?;
        let domain_lower = domain.to_ascii_lowercase();

        let is_localhost = domain_lower == "localhost" || domain_lower.ends_with(".localhost");
        if public_url.scheme() == "http" && !is_localhost {
            return Err(
                "AUTH_PUBLIC_URL must use https for non-localhost hosts to keep SSO cookies Secure"
                    .into(),
            );
        }

        let rp_id = rp_id.trim().to_ascii_lowercase();
        if rp_id.is_empty() {
            return Err("WEBAUTHN_RP_ID cannot be empty".into());
        }

        let valid_rp_id = domain_lower == rp_id
            || domain_lower
                .strip_suffix(&rp_id)
                .is_some_and(|prefix| prefix.ends_with('.'));
        if !valid_rp_id {
            return Err(format!(
                "WEBAUTHN_RP_ID ({rp_id}) must match or be a domain suffix of AUTH_PUBLIC_URL host ({domain_lower})"
            ));
        }

        Ok(Self {
            public_url,
            rp_id: rp_id.into_boxed_str(),
        })
    }

    pub fn public_url(&self) -> &Url {
        &self.public_url
    }

    /// Canonical OIDC issuer URL derived from `AUTH_PUBLIC_URL` (origin without
    /// trailing slash, e.g. `https://auth.example.com`).
    pub fn issuer(&self) -> String {
        self.public_url.origin().ascii_serialization()
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn rp_origin(&self) -> &Url {
        &self.public_url
    }

    pub fn is_https(&self) -> bool {
        self.public_url.scheme() == "https"
    }

    pub fn create_cors_layer(&self) -> CorsLayer {
        let origin = self
            .public_url
            .origin()
            .ascii_serialization()
            .parse::<HeaderValue>()
            .expect("AUTH_PUBLIC_URL origin must be a valid HTTP header value");

        CorsLayer::new()
            .allow_origin(origin)
            .allow_methods(ALLOWED_METHODS)
            .allow_headers(ALLOWED_HEADERS)
            .allow_credentials(ALLOW_CREDENTIALS)
            .max_age(MAX_AGE)
            .vary(VARY_HEADERS)
    }
}
