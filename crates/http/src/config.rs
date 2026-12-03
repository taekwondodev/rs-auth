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
    pub rp_id: String,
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

        Ok(Self { public_url, rp_id })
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

pub const DEFAULT_UI_SERVICE_NAME: &str = "rs-server";
pub const DEFAULT_UI_PRIMARY_COLOR: &str = "#2563eb";
const MAX_UI_SERVICE_NAME_CHARS: usize = 128;
const MAX_UI_LOGO_URL_BYTES: usize = 2048;

/// Minimal branding configuration for the embedded Hosted UI.
///
/// Configured exclusively via environment variables (`UI_SERVICE_NAME`,
/// `UI_LOGO_URL`, `UI_PRIMARY_COLOR`) with safe defaults so deployments can
/// customize appearance without rebuilding the binary. All values are validated
/// at startup and HTML-escaped when rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiBrandingConfig {
    pub service_name: String,
    pub logo_url: Option<String>,
    pub primary_color: String,
}

impl Default for UiBrandingConfig {
    fn default() -> Self {
        Self {
            service_name: DEFAULT_UI_SERVICE_NAME.to_owned(),
            logo_url: None,
            primary_color: DEFAULT_UI_PRIMARY_COLOR.to_owned(),
        }
    }
}

impl UiBrandingConfig {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|key| env::var(key).ok())
    }

    pub(crate) fn from_lookup<F>(mut lookup: F) -> Result<Self, String>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let service_name = lookup("UI_SERVICE_NAME")
            .filter(|v| !v.trim().is_empty())
            .or_else(|| lookup("WEBAUTHN_RP_NAME").filter(|v| !v.trim().is_empty()))
            .unwrap_or_else(|| DEFAULT_UI_SERVICE_NAME.to_owned());

        let logo_url = lookup("UI_LOGO_URL").filter(|v| !v.trim().is_empty());

        let primary_color = lookup("UI_PRIMARY_COLOR")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_UI_PRIMARY_COLOR.to_owned());

        Self::new(&service_name, logo_url.as_deref(), &primary_color)
    }

    pub fn new(
        service_name: &str,
        logo_url: Option<&str>,
        primary_color: &str,
    ) -> Result<Self, String> {
        let service_name = validate_service_name(service_name)?;
        let logo_url = match logo_url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(validate_logo_url(raw)?),
            None => None,
        };
        let primary_color = validate_primary_color(primary_color)?;

        Ok(Self {
            service_name,
            logo_url,
            primary_color,
        })
    }

    /// Returns the serialized `scheme://host[:port]` origin of an absolute
    /// `logo_url` so the Hosted UI's `Content-Security-Policy` can permit only
    /// that exact origin in `img-src` (relative paths are already covered by
    /// `'self'`).
    pub fn logo_csp_origin(&self) -> Option<String> {
        let logo = self.logo_url.as_deref()?;
        if logo.starts_with('/') {
            return None;
        }
        let parsed = Url::parse(logo).ok()?;
        Some(parsed.origin().ascii_serialization())
    }
}

fn validate_service_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("UI_SERVICE_NAME cannot be empty".into());
    }
    if trimmed.chars().count() > MAX_UI_SERVICE_NAME_CHARS {
        return Err(format!(
            "UI_SERVICE_NAME must be at most {MAX_UI_SERVICE_NAME_CHARS} characters"
        ));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err("UI_SERVICE_NAME must not contain control characters".into());
    }
    Ok(trimmed.to_owned())
}

fn validate_logo_url(raw: &str) -> Result<String, String> {
    if raw.len() > MAX_UI_LOGO_URL_BYTES {
        return Err(format!(
            "UI_LOGO_URL must be at most {MAX_UI_LOGO_URL_BYTES} bytes"
        ));
    }
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("UI_LOGO_URL must not contain whitespace or control characters".into());
    }
    if raw.starts_with('/') {
        if raw.starts_with("//") || raw.starts_with("/\\") {
            return Err("UI_LOGO_URL must not be a protocol-relative URL".into());
        }
        return Ok(raw.to_owned());
    }

    let parsed = Url::parse(raw).map_err(|e| format!("Invalid UI_LOGO_URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("UI_LOGO_URL must not contain userinfo".into());
    }
    match parsed.host() {
        Some(url::Host::Domain(domain)) => {
            if !is_valid_dns_hostname(domain) {
                return Err("UI_LOGO_URL host must be a valid DNS hostname".into());
            }
        }
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => {}
        None => return Err("UI_LOGO_URL must include a host".into()),
    }
    match parsed.scheme() {
        "https" => Ok(parsed.into()),
        "http" => {
            let is_localhost = parsed.domain().is_some_and(|d| {
                let lower = d.to_ascii_lowercase();
                lower == "localhost" || lower.ends_with(".localhost")
            });
            if !is_localhost {
                return Err(
                    "UI_LOGO_URL must use https (http is allowed only for localhost)".into(),
                );
            }
            Ok(parsed.into())
        }
        _ => Err("UI_LOGO_URL must use https, http (localhost only), or a relative path".into()),
    }
}

fn is_valid_dns_hostname(domain: &str) -> bool {
    !domain.is_empty()
        && domain.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn validate_primary_color(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix('#')
        .ok_or_else(|| "UI_PRIMARY_COLOR must be a hex color (#RGB or #RRGGBB)".to_string())?;
    if !matches!(hex.len(), 3 | 6) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("UI_PRIMARY_COLOR must be a hex color (#RGB or #RRGGBB)".into());
    }
    Ok(trimmed.to_ascii_lowercase())
}
