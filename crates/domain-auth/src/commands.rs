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
    pub username: Box<str>,
}

/// Plain domain command, mapped from `http`'s `FinishRequest`.
#[derive(Debug, Clone)]
pub struct FinishCommand {
    pub username: Box<str>,
    pub session_id: Box<str>,
    pub credentials: serde_json::Value,
    /// Optional human-readable label for the freshly registered passkey.
    pub name: Option<Box<str>>,
    pub client: ClientContext,
}

/// Add-credential ceremony, authenticated: identity comes from the access
/// token claims, never from the request body.
#[derive(Debug, Clone)]
pub struct AddCredentialCommand {
    pub user_id: UserId,
    pub username: Box<str>,
}

#[derive(Debug, Clone)]
pub struct FinishAddCredentialCommand {
    pub user_id: UserId,
    pub session_id: Box<str>,
    pub credentials: serde_json::Value,
    pub name: Option<Box<str>>,
    pub client: ClientContext,
}

#[derive(Debug, Clone)]
pub struct RemoveCredentialCommand {
    pub user_id: UserId,
    pub cred_id: Vec<u8>,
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
    pub username: Box<str>,
    pub code: Box<str>,
    pub client: ClientContext,
}

#[derive(Clone)]
pub struct CreateOAuthClientCommand {
    pub client_id: Box<str>,
    pub name: Box<str>,
    pub redirect_uris: Vec<Box<str>>,
    pub post_logout_redirect_uris: Vec<Box<str>>,
    pub access_mode: AccessMode,
    pub client_type: ClientType,
    pub signing_alg: SigningAlg,
    pub client_secret: Option<Box<str>>,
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
    pub client_id: Box<str>,
    pub name: Option<Box<str>>,
    pub redirect_uris: Option<Vec<Box<str>>>,
    pub post_logout_redirect_uris: Option<Vec<Box<str>>>,
    pub access_mode: Option<AccessMode>,
    pub signing_alg: Option<SigningAlg>,
    pub client: ClientContext,
}

#[derive(Clone)]
pub struct SeedOAuthClientCommand {
    pub client_id: Box<str>,
    pub name: Box<str>,
    pub redirect_uris: Vec<Box<str>>,
    pub post_logout_redirect_uris: Vec<Box<str>>,
    pub access_mode: AccessMode,
    pub client_type: ClientType,
    pub signing_alg: SigningAlg,
    pub client_secret: Option<Box<str>>,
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
