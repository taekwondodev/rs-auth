use std::fmt;

use crate::model::OAuthClient;

/// Plain result of `AuthService::begin_register`/`begin_login`. `http` maps
/// this into its own axum/utoipa-flavored `BeginResponse` wire type.
#[derive(Debug)]
pub struct BeginResult {
    pub options: serde_json::Value,
    pub session_id: String,
}

/// Distinguishes a fresh registration from one resuming an incomplete
/// registration attempt, without `AuthService` reaching into Prometheus
/// itself. `http::handler::begin_register` reads this to call
/// `metrics::track_registration_conflict` at the HTTP boundary, matching how
/// every other track_* call already happens at the handler layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationKind {
    Fresh,
    Resumed,
}

#[derive(Debug)]
pub struct MessageResult {
    pub message: &'static str,
}

#[derive(Debug)]
pub struct TokenResult {
    pub message: &'static str,
    pub access_token: String,
}

/// The plaintext recovery-code batch, returned to the caller exactly once at
/// generation/rotation time. The codes are never stored and never retrievable
/// again — `http` maps these into the wire response and discards them.
#[derive(Debug)]
pub struct RecoveryCodesResult {
    pub codes: Vec<String>,
}

/// Result of creating a new OAuth client via the Admin API. When the client is
/// confidential and no secret was supplied by the caller, `client_secret` holds
/// the one-time generated plaintext secret.
pub struct CreatedOAuthClientResult {
    pub client: OAuthClient,
    pub client_secret: Option<String>,
}

impl fmt::Debug for CreatedOAuthClientResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedOAuthClientResult")
            .field("client", &self.client)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Result of `AuthService::authorize_oauth`: validated redirect destination and
/// single-use authorization code to emit in the `302 Found` `Location` query.
pub struct OAuthAuthorizeResult {
    pub redirect_uri: String,
    pub code: String,
    pub state: String,
}

impl fmt::Debug for OAuthAuthorizeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthAuthorizeResult")
            .field("redirect_uri", &self.redirect_uri)
            .field("code", &"[REDACTED]")
            .field("state", &self.state)
            .finish()
    }
}

/// Result of `POST /oauth/token` (`authorization_code` or `refresh_token` grant).
pub struct OAuthTokenResult {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    /// Present on `grant_type=authorization_code`; omitted on `grant_type=refresh_token`
    /// per OIDC Core 1.0 §12.2.
    pub id_token: Option<String>,
    pub refresh_token: String,
}

impl fmt::Debug for OAuthTokenResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenResult")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("access_token", &"[REDACTED]")
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("refresh_token", &"[REDACTED]")
            .finish()
    }
}

/// Result of `AuthService::oauth_logout`: optional validated post-logout
/// redirect URI (and optional `state` to echo back).
#[derive(Debug)]
pub struct OAuthLogoutResult {
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
}
