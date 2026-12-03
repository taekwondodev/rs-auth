pub mod admin_crypto;
pub mod claims;
pub mod commands;
pub mod dto;
pub mod error;
pub mod model;
pub mod oauth;
pub mod recovery;
pub mod security_audit;
pub mod service;
pub mod traits;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_support;

pub use domain_shared::UserId;

pub use claims::{AccessTokenClaims, IdTokenClaims, RefreshTokenClaims};
pub use commands::{
    AddCredentialCommand, BeginCommand, CreateOAuthClientCommand, ExchangeAuthorizationCodeCommand,
    FinishAddCredentialCommand, FinishCommand, FinishDeleteAccountCommand,
    ManageRecoveryCodesCommand, OAuthAuthorizeCommand, OAuthLogoutCommand,
    RefreshOAuthTokenCommand, RemoveCredentialCommand, RevokeOAuthTokenCommand,
    SeedOAuthClientCommand, UpdateOAuthClientCommand, VerifyRecoveryCodeCommand,
};
pub use dto::{
    BeginResult, CreatedOAuthClientResult, MessageResult, OAuthAuthorizeResult, OAuthLogoutResult,
    OAuthTokenResult, RecoveryCodesResult, RegistrationKind, TokenResult,
};
pub use error::DomainError;
pub use model::{
    AccessMode, AccountExport, AdminApiKey, AuthCodeConsumeOutcome, AuthorizationCodeRecord,
    ClientType, ConnectedApp, Credential, NewOAuthClient, OAuthClient, OAuthClientPatch,
    OAuthRefreshContext, PublicJwk, RecoveryExportSummary, RegistrationOutcome, SessionAudience,
    SigningAlg, User, WebAuthnChallenge, admin_scopes,
};
pub use recovery::{RecoveryCodeRecord, RecoveryLockout, RecoveryState};
pub use security_audit::{ClientContext, SecurityEvent};
pub use service::AuthService;
pub use traits::{
    AdminKeyStore, AuthRepository, ErasureLedger, OAuthClientStore, OAuthTokenParams,
    OAuthTokenSet, RotateSessionParams, SessionStore, TokenPair, TokenSigner, UserStore,
    VerifySessionParams,
};

#[cfg(test)]
mod tests;
