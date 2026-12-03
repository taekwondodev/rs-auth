use std::borrow::Cow;
use std::fmt;

use crate::model::OAuthClient;

/// Plain result of `AuthService::begin_register`/`begin_login`. `http` maps
/// this into its own axum/utoipa-flavored `BeginResponse` wire type.
#[derive(Debug)]
pub struct BeginResult {
    pub options: serde_json::Value,
    pub session_id: Box<str>,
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
    pub message: Cow<'static, str>,
}

#[derive(Debug)]
pub struct TokenResult {
    pub message: Cow<'static, str>,
    pub access_token: Box<str>,
}

/// The plaintext recovery-code batch, returned to the caller exactly once at
/// generation/rotation time. The codes are never stored and never retrievable
/// again — `http` maps these into the wire response and discards them.
#[derive(Debug)]
pub struct RecoveryCodesResult {
    pub codes: Vec<Box<str>>,
}

/// Result of creating a new OAuth client via the Admin API. When the client is
/// confidential and no secret was supplied by the caller, `client_secret` holds
/// the one-time generated plaintext secret.
pub struct CreatedOAuthClientResult {
    pub client: OAuthClient,
    pub client_secret: Option<Box<str>>,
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
