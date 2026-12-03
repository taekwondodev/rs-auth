use std::fmt;

use domain_shared::UserId;

use crate::{
    model::{AccessMode, ClientType, SigningAlg},
    security_audit::ClientContext,
};

/// Plain domain command, mapped from `http`'s `BeginRequest` (the axum
/// extractor/wire type) before calling into `AuthService`. Reused for both
/// `begin_register` and `begin_login` since both accept the same username
/// shape.
#[derive(Debug, Clone)]
pub struct BeginCommand {
    pub username: String,
}

/// Plain domain command, mapped from `http`'s `FinishRequest`.
#[derive(Debug, Clone)]
pub struct FinishCommand {
    pub username: String,
    pub session_id: String,
    pub credentials: serde_json::Value,
    /// Optional human-readable label for the freshly registered passkey.
    pub name: Option<String>,
    pub client: ClientContext,
}

/// Add-credential ceremony, authenticated: identity comes from the access
/// token claims, never from the request body.
#[derive(Debug, Clone)]
pub struct AddCredentialCommand {
    pub user_id: UserId,
    pub username: String,
}

#[derive(Debug, Clone)]
pub struct FinishAddCredentialCommand {
    pub user_id: UserId,
    pub session_id: String,
    pub credentials: serde_json::Value,
    pub name: Option<String>,
    pub client: ClientContext,
}

#[derive(Debug, Clone)]
pub struct RemoveCredentialCommand {
    pub user_id: UserId,
    pub cred_id: Vec<u8>,
    pub client: ClientContext,
}

/// Step-up passkey confirmation for self-service account deletion
/// (`POST /v1/auth/account/delete/finish`). Identity comes strictly from the
/// authenticated SSO access-token claims.
#[derive(Debug, Clone)]
pub struct FinishDeleteAccountCommand {
    pub user_id: UserId,
    pub session_id: String,
    pub credentials: serde_json::Value,
    pub client: ClientContext,
}

/// Generate-or-rotate recovery codes. Identity comes from the authenticated
/// access-token claims (`user_id`), never the request body. The same command
/// serves first generation and rotation; the service distinguishes them by
/// whether a batch already exists / how recent the last rotation was.
#[derive(Debug, Clone)]
pub struct ManageRecoveryCodesCommand {
    pub user_id: UserId,
    pub client: ClientContext,
}

/// Present a recovery code to start the recovery ceremony. This is the one
/// flow where identity is not a passkey or token — it is username + code, the
/// only path back into an account whose every authenticator is lost.
#[derive(Debug, Clone)]
pub struct VerifyRecoveryCodeCommand {
    pub username: String,
    pub code: String,
    pub client: ClientContext,
}

#[derive(Clone)]
pub struct CreateOAuthClientCommand {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub access_mode: AccessMode,
    pub client_type: ClientType,
    pub signing_alg: SigningAlg,
    pub client_secret: Option<String>,
    pub client: ClientContext,
}

impl fmt::Debug for CreateOAuthClientCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateOAuthClientCommand")
            .field("client_id", &self.client_id)
            .field("name", &self.name)
            .field("redirect_uris", &self.redirect_uris)
            .field("post_logout_redirect_uris", &self.post_logout_redirect_uris)
            .field("access_mode", &self.access_mode)
            .field("client_type", &self.client_type)
            .field("signing_alg", &self.signing_alg)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client", &self.client)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct UpdateOAuthClientCommand {
    pub client_id: String,
    pub name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    pub access_mode: Option<AccessMode>,
    pub signing_alg: Option<SigningAlg>,
    pub client: ClientContext,
}

#[derive(Clone)]
pub struct SeedOAuthClientCommand {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub access_mode: AccessMode,
    pub client_type: ClientType,
    pub signing_alg: SigningAlg,
    pub client_secret: Option<String>,
}

impl fmt::Debug for SeedOAuthClientCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeedOAuthClientCommand")
            .field("client_id", &self.client_id)
            .field("name", &self.name)
            .field("redirect_uris", &self.redirect_uris)
            .field("post_logout_redirect_uris", &self.post_logout_redirect_uris)
            .field("access_mode", &self.access_mode)
            .field("client_type", &self.client_type)
            .field("signing_alg", &self.signing_alg)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Domain command for `GET /oauth/authorize`.
#[derive(Clone)]
pub struct OAuthAuthorizeCommand {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: String,
    pub scope: Option<String>,
    pub nonce: Option<String>,
    pub sso_refresh_token: Option<String>,
    pub client: ClientContext,
}

impl fmt::Debug for OAuthAuthorizeCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthAuthorizeCommand")
            .field("response_type", &self.response_type)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("code_challenge_method", &self.code_challenge_method)
            .field("scope", &self.scope)
            .field("has_nonce", &self.nonce.is_some())
            .field("has_sso_cookie", &self.sso_refresh_token.is_some())
            .field("client", &self.client)
            .finish()
    }
}

/// Domain command for `POST /oauth/token` (`grant_type=authorization_code`).
#[derive(Clone)]
pub struct ExchangeAuthorizationCodeCommand {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_verifier: String,
    pub client_secret: Option<String>,
    pub client: ClientContext,
}

impl fmt::Debug for ExchangeAuthorizationCodeCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExchangeAuthorizationCodeCommand")
            .field("code", &"[REDACTED]")
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("code_verifier", &"[REDACTED]")
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client", &self.client)
            .finish()
    }
}

/// Domain command for `POST /oauth/token` (`grant_type=refresh_token`).
#[derive(Clone)]
pub struct RefreshOAuthTokenCommand {
    pub refresh_token: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client: ClientContext,
}

impl fmt::Debug for RefreshOAuthTokenCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshOAuthTokenCommand")
            .field("refresh_token", &"[REDACTED]")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client", &self.client)
            .finish()
    }
}

/// Domain command for `POST /oauth/revoke` (RFC 7009).
#[derive(Clone)]
pub struct RevokeOAuthTokenCommand {
    pub token: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client: ClientContext,
}

impl fmt::Debug for RevokeOAuthTokenCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokeOAuthTokenCommand")
            .field("token", &"[REDACTED]")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client", &self.client)
            .finish()
    }
}

/// Domain command for `GET /oauth/logout` (OIDC RP-Initiated Logout 1.0).
#[derive(Clone)]
pub struct OAuthLogoutCommand {
    pub post_logout_redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub id_token_hint: Option<String>,
    pub state: Option<String>,
    pub sso_refresh_token: Option<String>,
    pub client: ClientContext,
}

impl fmt::Debug for OAuthLogoutCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthLogoutCommand")
            .field("post_logout_redirect_uri", &self.post_logout_redirect_uri)
            .field("client_id", &self.client_id)
            .field("has_id_token_hint", &self.id_token_hint.is_some())
            .field("has_state", &self.state.is_some())
            .field("has_sso_cookie", &self.sso_refresh_token.is_some())
            .field("client", &self.client)
            .finish()
    }
}
