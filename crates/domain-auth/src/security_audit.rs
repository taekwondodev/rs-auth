use std::net::IpAddr;

use domain_shared::UserId;
use uuid::Uuid;

/// Plain audit metadata attached to `SecurityEvent`s — no infra/HTTP types
/// (just `std::net::IpAddr` and `String`), so it can be threaded through
/// `domain-auth`'s ports/commands without pulling axum into this crate.
/// `http` is the only place that knows how to extract it from a real request
/// (see `http::client_context`); everywhere else it's just data. `Clone` is
/// for `FinishCommand`'s sake (it derives `Clone`), not `SecurityEvent`'s —
/// `emit()` below borrows it instead.
#[derive(Debug, Clone, Default)]
pub struct ClientContext {
    pub ip: Option<IpAddr>,
    pub user_agent: Option<String>,
}

/// Pure tracing-based security audit trail. No infra dependency (tracing only),
/// so it lives in `domain-auth` and is shared by both `http` (auth extractors)
/// and `domain_auth::AuthService` itself.
pub enum SecurityEvent<'a> {
    AuthSuccess {
        user_id: UserId,
        event: &'a str,
        client: &'a ClientContext,
    },
    AuthFailure {
        user_id: UserId,
        event: &'a str,
        reason: &'a str,
        client: &'a ClientContext,
    },
    TokenRejected {
        reason: &'a str,
        client: &'a ClientContext,
    },
    /// A crypto-valid refresh token whose `jti` is missing from the Redis
    /// whitelist — either a harmless resubmit of an already-rotated token, or
    /// a replayed stolen token. Can't tell which from this signal alone, so
    /// `revoke_family` kills the whole chain either way; this event is what
    /// makes that decision visible for forensics.
    TokenReused {
        user_id: UserId,
        family_id: &'a str,
        client: &'a ClientContext,
    },
    Unauthorized {
        client: &'a ClientContext,
    },
    /// An authenticated user added a new passkey to their account. Distinct
    /// from `AuthSuccess { event: "registration" }` — this is a credential
    /// management action on an already-active account, not a first registration.
    CredentialAdded {
        user_id: UserId,
        client: &'a ClientContext,
    },
    /// An authenticated user removed one of their passkeys.
    CredentialRemoved {
        user_id: UserId,
        client: &'a ClientContext,
    },
    /// A user generated or rotated their recovery-code batch. The batch is
    /// shown exactly once and never logged, so this event only records that a
    /// new batch exists (setup or rotation).
    RecoveryCodeGenerated {
        user_id: UserId,
        client: &'a ClientContext,
    },
    /// A successful account recovery: the user presented a valid recovery code
    /// and re-enrolled a passkey. High priority — this is a no-hardware access
    /// to the account.
    RecoveryCodeUsed {
        user_id: UserId,
        client: &'a ClientContext,
    },
    /// A failed recovery-code verification, or the anti-brute-force lockout
    /// tripping. Every failed attempt and every lockout is audited.
    RecoveryFailed {
        user_id: UserId,
        reason: &'a str,
        client: &'a ClientContext,
    },
    /// Rejected request on the private Admin API (missing/malformed/unknown/
    /// revoked key, or missing required scope). Never logs raw key material.
    AdminAuthRejected {
        reason: &'a str,
        client: &'a ClientContext,
    },
    AdminClientCreated {
        admin_key_id: Uuid,
        client_id: &'a str,
        client: &'a ClientContext,
    },
    AdminClientUpdated {
        admin_key_id: Uuid,
        client_id: &'a str,
        client: &'a ClientContext,
    },
    AdminClientDeleted {
        admin_key_id: Uuid,
        client_id: &'a str,
        client: &'a ClientContext,
    },
    AdminAppAccessGranted {
        admin_key_id: Uuid,
        client_id: &'a str,
        user_id: UserId,
        client: &'a ClientContext,
    },
    AdminAppAccessRevoked {
        admin_key_id: Uuid,
        client_id: &'a str,
        user_id: UserId,
        client: &'a ClientContext,
    },
    AdminUserDisabled {
        admin_key_id: Uuid,
        user_id: UserId,
        client: &'a ClientContext,
    },
    AdminUserEnabled {
        admin_key_id: Uuid,
        user_id: UserId,
        client: &'a ClientContext,
    },
    AdminUserSessionsRevoked {
        admin_key_id: Uuid,
        user_id: UserId,
        client: &'a ClientContext,
    },
    /// An authenticated user exported their personal data (GDPR Art. 15 / 20).
    AccountExported {
        user_id: UserId,
        client: &'a ClientContext,
    },
    /// An authenticated user permanently deleted their account after passkey
    /// step-up confirmation (GDPR Art. 17).
    AccountDeleted {
        user_id: UserId,
        client: &'a ClientContext,
    },
    /// An operator permanently deleted a user via the private Admin API.
    AdminUserDeleted {
        admin_key_id: Uuid,
        user_id: UserId,
        client: &'a ClientContext,
    },
    OAuthCodeIssued {
        user_id: UserId,
        client_id: &'a str,
        client: &'a ClientContext,
    },
    OAuthAuthorizeRejected {
        client_id: &'a str,
        reason: &'a str,
        client: &'a ClientContext,
    },
    OAuthAccessDenied {
        user_id: UserId,
        client_id: &'a str,
        stage: &'a str,
        client: &'a ClientContext,
    },
    OAuthTokenRejected {
        client_id: &'a str,
        reason: &'a str,
        client: &'a ClientContext,
    },
    /// A previously consumed authorization code was replayed at `POST /oauth/token`.
    /// Triggers revocation of the entire `Family` minted on the first exchange.
    AuthCodeReplayed {
        user_id: UserId,
        client_id: &'a str,
        family_id: &'a str,
        client: &'a ClientContext,
    },
    OAuthTokenRevoked {
        user_id: UserId,
        client_id: &'a str,
        family_id: &'a str,
        client: &'a ClientContext,
    },
    OAuthLogoutRejected {
        client_id: &'a str,
        reason: &'a str,
        client: &'a ClientContext,
    },
}

impl SecurityEvent<'_> {
    pub fn emit(&self) {
        match self {
            Self::AuthSuccess {
                user_id,
                event,
                client,
            } => {
                tracing::info!(security = true, %user_id, event, ip = ?client.ip, user_agent = ?client.user_agent, "auth.success");
            }
            Self::AuthFailure {
                user_id,
                event,
                reason,
                client,
            } => {
                tracing::warn!(security = true, %user_id, event, reason, ip = ?client.ip, user_agent = ?client.user_agent, "auth.failure");
            }
            Self::TokenRejected { reason, client } => {
                tracing::warn!(security = true, reason, ip = ?client.ip, user_agent = ?client.user_agent, "token.rejected");
            }
            Self::TokenReused {
                user_id,
                family_id,
                client,
            } => {
                tracing::error!(security = true, %user_id, family_id, ip = ?client.ip, user_agent = ?client.user_agent, "token.reused");
            }
            Self::Unauthorized { client } => {
                tracing::warn!(security = true, ip = ?client.ip, user_agent = ?client.user_agent, "access.unauthorized");
            }
            Self::CredentialAdded { user_id, client } => {
                tracing::info!(security = true, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "credential.added");
            }
            Self::CredentialRemoved { user_id, client } => {
                tracing::info!(security = true, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "credential.removed");
            }
            Self::RecoveryCodeGenerated { user_id, client } => {
                tracing::info!(security = true, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "recovery.code_generated");
            }
            Self::RecoveryCodeUsed { user_id, client } => {
                tracing::error!(security = true, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "recovery.code_used");
            }
            Self::RecoveryFailed {
                user_id,
                reason,
                client,
            } => {
                tracing::warn!(security = true, %user_id, reason, ip = ?client.ip, user_agent = ?client.user_agent, "recovery.failed");
            }
            Self::AdminAuthRejected { reason, client } => {
                tracing::warn!(security = true, reason, ip = ?client.ip, user_agent = ?client.user_agent, "admin.auth_rejected");
            }
            Self::AdminClientCreated {
                admin_key_id,
                client_id,
                client,
            } => {
                tracing::info!(security = true, %admin_key_id, client_id, ip = ?client.ip, user_agent = ?client.user_agent, "admin.client_created");
            }
            Self::AdminClientUpdated {
                admin_key_id,
                client_id,
                client,
            } => {
                tracing::info!(security = true, %admin_key_id, client_id, ip = ?client.ip, user_agent = ?client.user_agent, "admin.client_updated");
            }
            Self::AdminClientDeleted {
                admin_key_id,
                client_id,
                client,
            } => {
                tracing::info!(security = true, %admin_key_id, client_id, ip = ?client.ip, user_agent = ?client.user_agent, "admin.client_deleted");
            }
            Self::AdminAppAccessGranted {
                admin_key_id,
                client_id,
                user_id,
                client,
            } => {
                tracing::info!(security = true, %admin_key_id, client_id, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "admin.app_access_granted");
            }
            Self::AdminAppAccessRevoked {
                admin_key_id,
                client_id,
                user_id,
                client,
            } => {
                tracing::info!(security = true, %admin_key_id, client_id, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "admin.app_access_revoked");
            }
            Self::AdminUserDisabled {
                admin_key_id,
                user_id,
                client,
            } => {
                tracing::warn!(security = true, %admin_key_id, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "admin.user_disabled");
            }
            Self::AdminUserEnabled {
                admin_key_id,
                user_id,
                client,
            } => {
                tracing::info!(security = true, %admin_key_id, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "admin.user_enabled");
            }
            Self::AdminUserSessionsRevoked {
                admin_key_id,
                user_id,
                client,
            } => {
                tracing::warn!(security = true, %admin_key_id, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "admin.user_sessions_revoked");
            }
            Self::AccountExported { user_id, client } => {
                tracing::info!(security = true, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "account.exported");
            }
            Self::AccountDeleted { user_id, client } => {
                tracing::warn!(security = true, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "account.deleted");
            }
            Self::AdminUserDeleted {
                admin_key_id,
                user_id,
                client,
            } => {
                tracing::warn!(security = true, %admin_key_id, %user_id, ip = ?client.ip, user_agent = ?client.user_agent, "admin.user_deleted");
            }
            Self::OAuthCodeIssued {
                user_id,
                client_id,
                client,
            } => {
                tracing::info!(security = true, %user_id, client_id, ip = ?client.ip, user_agent = ?client.user_agent, "oauth.code_issued");
            }
            Self::OAuthAuthorizeRejected {
                client_id,
                reason,
                client,
            } => {
                tracing::warn!(security = true, client_id, reason, ip = ?client.ip, user_agent = ?client.user_agent, "oauth.authorize_rejected");
            }
            Self::OAuthAccessDenied {
                user_id,
                client_id,
                stage,
                client,
            } => {
                tracing::warn!(security = true, %user_id, client_id, stage, ip = ?client.ip, user_agent = ?client.user_agent, "oauth.access_denied");
            }
            Self::OAuthTokenRejected {
                client_id,
                reason,
                client,
            } => {
                tracing::warn!(security = true, client_id, reason, ip = ?client.ip, user_agent = ?client.user_agent, "oauth.token_rejected");
            }
            Self::AuthCodeReplayed {
                user_id,
                client_id,
                family_id,
                client,
            } => {
                tracing::error!(security = true, %user_id, client_id, family_id, ip = ?client.ip, user_agent = ?client.user_agent, "oauth.code_replayed");
            }
            Self::OAuthTokenRevoked {
                user_id,
                client_id,
                family_id,
                client,
            } => {
                tracing::info!(security = true, %user_id, client_id, family_id, ip = ?client.ip, user_agent = ?client.user_agent, "oauth.token_revoked");
            }
            Self::OAuthLogoutRejected {
                client_id,
                reason,
                client,
            } => {
                tracing::warn!(security = true, client_id, reason, ip = ?client.ip, user_agent = ?client.user_agent, "oauth.logout_rejected");
            }
        }
    }
}
