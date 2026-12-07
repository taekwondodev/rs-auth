use std::fmt::Write as _;
use std::sync::LazyLock;

use axum::{
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use domain_auth::{AuthRepository, ErasureLedger, SessionStore, TokenSigner};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{config::UiBrandingConfig, state::AppState};

const EMBEDDED_UI_CSS: &str = include_str!("../assets/ui.css");
const EMBEDDED_UI_JS: &str = include_str!("../assets/ui.js");
const MAX_RETURN_TO_BYTES: usize = 4096;
const MAX_PREFILL_USERNAME_BYTES: usize = 64;

#[derive(Debug, Default, Deserialize)]
pub struct UiPageQuery {
    pub return_to: Option<String>,
    pub registered: Option<String>,
    pub recovered: Option<String>,
    pub deleted: Option<String>,
    pub username: Option<String>,
}

/// Escapes HTML text and quoted attribute values (`&`, `<`, `>`, `"`, `'`).
pub(crate) fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Allowlists same-origin return destinations so Hosted UI navigation can never
/// be abused as an open redirect.
pub(crate) fn sanitize_return_to(raw: Option<&str>) -> Option<&str> {
    let value = raw?.trim();
    if value.is_empty() || value.len() > MAX_RETURN_TO_BYTES {
        return None;
    }
    if value.bytes().any(|b| b.is_ascii_control() || b == b'\\') {
        return None;
    }
    if value == "/account"
        || value == "/account/credentials"
        || value.starts_with("/oauth/authorize?")
    {
        Some(value)
    } else {
        None
    }
}

fn sanitize_username_prefill(raw: Option<&str>) -> Option<&str> {
    let value = raw?.trim();
    if value.is_empty()
        || value.len() > MAX_PREFILL_USERNAME_BYTES
        || value.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    Some(value)
}

fn build_nav_href(path: &str, return_to: Option<&str>) -> String {
    match return_to {
        Some(target) => {
            let encoded = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("return_to", target)
                .finish();
            format!("{path}?{encoded}")
        }
        None => path.to_owned(),
    }
}

fn html_response(body: String) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::PRAGMA, HeaderValue::from_static("no-cache")),
        ],
        body,
    )
        .into_response()
}

fn render_shell(
    branding: &UiBrandingConfig,
    page_id: &str,
    page_title: &str,
    wide_card: bool,
    return_to: Option<&str>,
    initial_status: Option<(&str, &str)>,
    body_html: &str,
) -> String {
    let escaped_service = escape_html(&branding.service_name);
    let escaped_title = escape_html(page_title);
    let logo_html = match branding.logo_url.as_deref() {
        Some(url) => format!(
            r#"<img class="brand-logo" src="{}" alt="{}">"#,
            escape_html(url),
            escaped_service
        ),
        None => String::new(),
    };
    let card_class = if wide_card { "card card-wide" } else { "card" };
    let return_to_attr = match return_to {
        Some(target) => format!(r#" data-return-to="{}""#, escape_html(target)),
        None => String::new(),
    };
    let (status_class, status_text) = match initial_status {
        Some((kind, msg)) => (format!("status status-{kind}"), escape_html(msg)),
        None => ("status".to_owned(), String::new()),
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escaped_title} · {escaped_service}</title>
  <link rel="stylesheet" href="/assets/ui.css">
  <link rel="stylesheet" href="/assets/theme.css">
  <script src="/assets/ui.js" defer></script>
</head>
<body>
  <main class="{card_class}" data-page="{page_id}"{return_to_attr}>
    <header class="brand">
      {logo_html}
      <h1 class="brand-name">{escaped_service}</h1>
    </header>
    <div id="ui-status" class="{status_class}" role="status" aria-live="polite">{status_text}</div>
    {body_html}
  </main>
</body>
</html>
"#
    )
}

pub async fn login_page<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    query: Result<Query<UiPageQuery>, QueryRejection>,
) -> Response
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let params = query.map_or_else(|_| UiPageQuery::default(), |Query(q)| q);
    let return_to = sanitize_return_to(params.return_to.as_deref());
    let username =
        sanitize_username_prefill(params.username.as_deref()).map_or_else(String::new, escape_html);

    let initial_status = if params.deleted.as_deref() == Some("1") {
        Some(("success", "Your account has been permanently deleted."))
    } else if params.recovered.as_deref() == Some("1") {
        Some((
            "success",
            "Account recovered. Sign in with your new passkey.",
        ))
    } else if params.registered.as_deref() == Some("1") {
        Some(("success", "Passkey created. Sign in to continue."))
    } else {
        None
    };

    let register_href = escape_html(&build_nav_href("/register", return_to));
    let recovery_href = escape_html(&build_nav_href("/recovery", return_to));

    let body = format!(
        r#"<h2 class="page-title">Sign in</h2>
    <p class="page-subtitle">Use your passkey to continue.</p>
    <form id="login-form" novalidate>
      <div class="field">
        <label for="username">Username</label>
        <input id="username" name="username" type="text" autocomplete="username webauthn" value="{username}" required>
      </div>
      <button type="submit" class="btn btn-primary">Sign in with passkey</button>
    </form>
    <nav class="nav-links" aria-label="Authentication options">
      <a href="{register_href}">Create an account</a>
      <a href="{recovery_href}">Recover account</a>
    </nav>"#
    );

    html_response(render_shell(
        &state.ui_branding,
        "login",
        "Sign in",
        false,
        return_to,
        initial_status,
        &body,
    ))
}

pub async fn register_page<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    query: Result<Query<UiPageQuery>, QueryRejection>,
) -> Response
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let params = query.map_or_else(|_| UiPageQuery::default(), |Query(q)| q);
    let return_to = sanitize_return_to(params.return_to.as_deref());
    let login_href = escape_html(&build_nav_href("/login", return_to));

    let body = format!(
        r#"<h2 class="page-title">Create an account</h2>
    <p class="page-subtitle">Register a new passkey for passwordless sign-in.</p>
    <form id="register-form" novalidate>
      <div class="field">
        <label for="username">Username</label>
        <input id="username" name="username" type="text" autocomplete="username" required>
      </div>
      <div class="field">
        <label for="passkey-name">Passkey label (optional)</label>
        <input id="passkey-name" name="passkey_name" type="text" placeholder="e.g. MacBook Pro">
      </div>
      <button type="submit" class="btn btn-primary">Create passkey</button>
    </form>
    <nav class="nav-links" aria-label="Authentication options">
      <a href="{login_href}">Already have an account? Sign in</a>
    </nav>"#
    );

    html_response(render_shell(
        &state.ui_branding,
        "register",
        "Create an account",
        false,
        return_to,
        None,
        &body,
    ))
}

pub async fn recovery_page<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    query: Result<Query<UiPageQuery>, QueryRejection>,
) -> Response
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let params = query.map_or_else(|_| UiPageQuery::default(), |Query(q)| q);
    let return_to = sanitize_return_to(params.return_to.as_deref());
    let login_href = escape_html(&build_nav_href("/login", return_to));

    let body = format!(
        r#"<h2 class="page-title">Recover account</h2>
    <p class="page-subtitle">Enter an unused recovery code to enroll a new passkey.</p>
    <form id="recovery-form" novalidate>
      <div class="field">
        <label for="username">Username</label>
        <input id="username" name="username" type="text" autocomplete="username" required>
      </div>
      <div class="field">
        <label for="recovery-code">Recovery code</label>
        <input id="recovery-code" name="recovery_code" type="text" autocomplete="one-time-code" required>
      </div>
      <div class="field">
        <label for="passkey-name">New passkey label (optional)</label>
        <input id="passkey-name" name="passkey_name" type="text" placeholder="e.g. Replacement phone">
      </div>
      <button type="submit" class="btn btn-primary">Recover and enroll passkey</button>
    </form>
    <nav class="nav-links" aria-label="Authentication options">
      <a href="{login_href}">Back to sign in</a>
    </nav>"#
    );

    html_response(render_shell(
        &state.ui_branding,
        "recovery",
        "Recover account",
        false,
        return_to,
        None,
        &body,
    ))
}

pub async fn credentials_page<R, T, S, E>(State(state): State<AppState<R, T, S, E>>) -> Response
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let body = r#"<div class="section-header">
      <h2 class="page-title">Account</h2>
      <button id="logout-btn" type="button" class="btn btn-secondary">Sign out</button>
    </div>
    <p class="page-subtitle">Manage passkeys, offline recovery codes, and your personal data.</p>

    <section aria-labelledby="passkeys-heading">
      <h3 id="passkeys-heading" class="section-title">Registered passkeys</h3>
      <ul id="credentials-list" class="cred-list"></ul>
    </section>

    <section class="section" aria-labelledby="add-passkey-heading">
      <h3 id="add-passkey-heading" class="section-title">Add another passkey</h3>
      <form id="add-credential-form" novalidate>
        <div class="field">
          <label for="new-passkey-name">Passkey label (optional)</label>
          <input id="new-passkey-name" name="passkey_name" type="text" placeholder="e.g. YubiKey">
        </div>
        <button type="submit" class="btn btn-primary">Add passkey</button>
      </form>
    </section>

    <section class="section" aria-labelledby="recovery-heading">
      <h3 id="recovery-heading" class="section-title">Recovery codes</h3>
      <p class="hint">Recovery codes let you enroll a new passkey if you lose access to all existing passkeys.</p>
      <div class="actions-row">
        <button id="generate-recovery-btn" type="button" class="btn btn-secondary">Generate codes</button>
        <button id="rotate-recovery-btn" type="button" class="btn btn-secondary">Rotate codes</button>
      </div>
      <div id="recovery-codes-panel" class="codes-panel" hidden>
        <p class="hint">Store these one-time codes somewhere safe. They are shown only once.</p>
        <ul id="recovery-codes-list" class="codes-grid"></ul>
        <button id="copy-codes-btn" type="button" class="btn btn-secondary">Copy all codes</button>
      </div>
    </section>

    <section class="section" aria-labelledby="privacy-heading">
      <h3 id="privacy-heading" class="section-title">Privacy &amp; Data</h3>
      <p class="hint">Download a machine-readable JSON copy of your profile, passkey metadata, recovery status, and connected apps.</p>
      <button id="export-account-btn" type="button" class="btn btn-secondary">Download my data (JSON)</button>
    </section>

    <section class="section danger-zone" aria-labelledby="danger-heading">
      <h3 id="danger-heading" class="section-title danger-title">Danger Zone</h3>
      <p class="hint">Permanently deletes your account, passkeys, recovery codes, and signs you out of all apps immediately. This cannot be undone.</p>
      <button id="delete-account-open-btn" type="button" class="btn btn-danger">Delete account</button>
      <div id="delete-account-confirm-panel" class="danger-panel" hidden>
        <p class="hint danger-warning">This action is immediate and irreversible. You will be asked to confirm with your passkey.</p>
        <div class="actions-row">
          <button id="delete-account-confirm-btn" type="button" class="btn btn-danger-solid">Confirm with passkey &amp; delete</button>
          <button id="delete-account-cancel-btn" type="button" class="btn btn-secondary">Cancel</button>
        </div>
      </div>
    </section>"#;

    html_response(render_shell(
        &state.ui_branding,
        "credentials",
        "Account",
        true,
        None,
        None,
        body,
    ))
}

static UI_CSS_ETAG: LazyLock<HeaderValue> =
    LazyLock::new(|| strong_etag(EMBEDDED_UI_CSS.as_bytes()));
static UI_JS_ETAG: LazyLock<HeaderValue> = LazyLock::new(|| strong_etag(EMBEDDED_UI_JS.as_bytes()));

fn strong_etag(bytes: &[u8]) -> HeaderValue {
    let digest = Sha256::digest(bytes);
    let mut tag = String::with_capacity(2 + 32);
    tag.push('"');
    for byte in &digest[..16] {
        let _ = write!(tag, "{byte:02x}");
    }
    tag.push('"');
    HeaderValue::from_str(&tag).expect("hex ETag is valid ASCII")
}

fn if_none_match_matches(headers: &HeaderMap, etag: &HeaderValue) -> bool {
    let Ok(target) = etag.to_str() else {
        return false;
    };
    let Some(raw) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    raw.split(',').any(|candidate| {
        let trimmed = candidate.trim();
        trimmed == "*" || trimmed == target || trimmed.strip_prefix("W/") == Some(target)
    })
}

fn serve_static_asset(
    headers: &HeaderMap,
    content_type: &'static str,
    etag: HeaderValue,
    body: impl IntoResponse,
) -> Response {
    if if_none_match_matches(headers, &etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
            ],
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
        ],
        body,
    )
        .into_response()
}

pub async fn ui_css(headers: HeaderMap) -> Response {
    serve_static_asset(
        &headers,
        "text/css; charset=utf-8",
        UI_CSS_ETAG.clone(),
        EMBEDDED_UI_CSS,
    )
}

pub async fn theme_css<R, T, S, E>(
    State(state): State<AppState<R, T, S, E>>,
    headers: HeaderMap,
) -> Response
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let css = format!(
        ":root{{--ui-primary:{};}}\n",
        state.ui_branding.primary_color
    );
    let etag = strong_etag(css.as_bytes());
    serve_static_asset(&headers, "text/css; charset=utf-8", etag, css)
}

pub async fn ui_js(headers: HeaderMap) -> Response {
    serve_static_asset(
        &headers,
        "application/javascript; charset=utf-8",
        UI_JS_ETAG.clone(),
        EMBEDDED_UI_JS,
    )
}

#[cfg(test)]
mod etag_tests {
    use super::*;

    #[tokio::test]
    async fn static_assets_emit_etag_and_return_304_on_if_none_match() {
        let initial = ui_css(HeaderMap::new()).await;
        assert_eq!(initial.status(), StatusCode::OK);
        let etag = initial
            .headers()
            .get(header::ETAG)
            .expect("ETag header present")
            .clone();

        let mut conditional = HeaderMap::new();
        conditional.insert(header::IF_NONE_MATCH, etag.clone());
        let not_modified = ui_css(conditional).await;
        assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(not_modified.headers().get(header::ETAG), Some(&etag));
    }
}
