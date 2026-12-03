use axum::{
    extract::{Request, State},
    http::{HeaderName, HeaderValue, header},
    middleware::Next,
    response::Response,
};

use crate::config::UiBrandingConfig;

const X_FRAME_OPTIONS_DENY: HeaderValue = HeaderValue::from_static("DENY");
const REFERRER_POLICY_NO_REFERRER: HeaderValue = HeaderValue::from_static("no-referrer");
const X_CONTENT_TYPE_OPTIONS_NOSNIFF: HeaderValue = HeaderValue::from_static("nosniff");

/// Builds the strict `Content-Security-Policy` header for all Hosted UI routes.
///
/// Inline scripts/styles and third-party scripts are blocked unconditionally
/// (`script-src 'self'`, `style-src 'self'`). If an external `UI_LOGO_URL` is
/// configured, only its exact origin is added to `img-src`.
pub fn build_ui_csp(branding: &UiBrandingConfig) -> HeaderValue {
    let policy = match branding.logo_csp_origin() {
        Some(origin) => format!(
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' {origin}; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
        ),
        None => "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'".to_owned(),
    };

    HeaderValue::from_str(&policy).expect("strict Hosted UI CSP must be a valid HTTP header value")
}

/// Applies strict clickjacking, CSP, MIME-sniffing, and referrer headers to
/// every Hosted UI page and static asset response.
pub async fn apply_ui_security_headers(
    State(csp): State<HeaderValue>,
    req: Request,
    next: Next,
) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();

    headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    headers.insert(header::X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY);
    headers.insert(header::REFERRER_POLICY, REFERRER_POLICY_NO_REFERRER);
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        X_CONTENT_TYPE_OPTIONS_NOSNIFF,
    );

    response
}
