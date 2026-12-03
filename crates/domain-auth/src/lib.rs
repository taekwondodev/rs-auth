pub mod admin_crypto;
pub mod claims;
pub mod commands;
pub mod dto;
pub mod error;
pub mod metrics;
pub mod model;
pub mod oauth;
pub mod recovery;
pub mod security_audit;
pub mod service;
pub mod traits;

pub use domain_shared::UserId;

pub use claims::{AccessTokenClaims, IdTokenClaims, RefreshTokenClaims};
pub use commands::{
    AddCredentialCommand, BeginCommand, CreateOAuthClientCommand, ExchangeAuthorizationCodeCommand,
    FinishAddCredentialCommand, FinishCommand, ManageRecoveryCodesCommand, OAuthAuthorizeCommand,
    OAuthLogoutCommand, RefreshOAuthTokenCommand, RemoveCredentialCommand, RevokeOAuthTokenCommand,
    SeedOAuthClientCommand, UpdateOAuthClientCommand, VerifyRecoveryCodeCommand,
};
pub use dto::{
    BeginResult, CreatedOAuthClientResult, MessageResult, OAuthAuthorizeResult, OAuthLogoutResult,
    OAuthTokenResult, RecoveryCodesResult, RegistrationKind, TokenResult,
};
pub use error::DomainError;
pub use model::{
    AccessMode, AdminApiKey, AuthCodeConsumeOutcome, AuthorizationCodeRecord, ClientType,
    Credential, NewOAuthClient, OAuthClient, OAuthClientPatch, PublicJwk, RegistrationOutcome,
    SessionAudience, SigningAlg, User, WebAuthnSession, admin_scopes,
};
pub use recovery::{RecoveryCodeRecord, RecoveryLockout, RecoveryState};
pub use security_audit::{ClientContext, SecurityEvent};
pub use service::AuthService;
pub use traits::{
    AuthRepository, JwtService, OAuthTokenParams, OAuthTokenSet, RotateSessionParams, TokenPair,
};

#[cfg(test)]
mod tests;
