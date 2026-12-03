use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use domain_shared::UserId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Asymmetric signing algorithm for tokens minted by the key ring.
/// Supports classical `EdDSA` (Ed25519) alongside FIPS 204 / RFC 9964
/// post-quantum `ML-DSA-44` and `ML-DSA-65`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigningAlg {
    #[default]
    #[serde(rename = "EdDSA")]
    EdDsa,
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
}

impl SigningAlg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }
}

impl fmt::Display for SigningAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<&str> for SigningAlg {
    type Error = &'static str;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "EdDSA" => Ok(Self::EdDsa),
            "ML-DSA-44" => Ok(Self::MlDsa44),
            "ML-DSA-65" => Ok(Self::MlDsa65),
            _ => Err("invalid signing_alg"),
        }
    }
}

impl FromStr for SigningAlg {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

/// Pure-data public JSON Web Key exposed via `GET /.well-known/jwks.json`.
///
/// Keyed by JWK `kty` so `OKP` (`Ed25519`) and RFC 9964 `AKP` (`ML-DSA`)
/// carry only the parameters valid for their key type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicJwk {
    /// Octet Key Pair (RFC 8037) — e.g. `Ed25519` for `EdDSA`.
    Okp {
        kid: String,
        alg: SigningAlg,
        crv: &'static str,
        x: String,
    },
    /// Algorithm Key Pair (RFC 9964) — `ML-DSA-44` / `ML-DSA-65`.
    Akp {
        kid: String,
        alg: SigningAlg,
        pub_key: String,
    },
}

/// Plain domain entity with no persistence-layer concerns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub is_active: bool,
}

pub enum RegistrationOutcome {
    Created(User),
    Resumed(User),
}

/// A passkey credential registered to a user. `id` is the raw WebAuthn
/// credential id (binary); the http layer base64url-encodes it on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub id: Vec<u8>,
    pub name: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// An OAuth 2.1 application explicitly granted to a user in `user_app_access`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedApp {
    pub client_id: String,
    pub client_name: String,
    pub granted_at: DateTime<Utc>,
}

/// Safe metadata summary of a user's recovery-code batch for GDPR Art. 15/20
/// export. Never holds salted hashes or secret code material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryExportSummary {
    pub configured: bool,
    pub remaining_count: usize,
    pub total_count: usize,
    pub last_rotated_at: Option<DateTime<Utc>>,
}

/// Complete personal-data export owned by `rs-auth` for a single user
/// (GDPR Art. 15 right of access & Art. 20 data portability).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountExport {
    pub user: User,
    pub credentials: Vec<Credential>,
    pub recovery_codes: RecoveryExportSummary,
    pub connected_apps: Vec<ConnectedApp>,
    pub exported_at: DateTime<Utc>,
}

/// Ephemeral single-use WebAuthn ceremony challenge persisted in Redis (60s TTL).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnChallenge {
    pub user_id: UserId,
    pub purpose: String,
    pub data: serde_json::Value,
}

/// Controls whether any active user may authenticate to an OAuth client or only
/// users explicitly granted access in `user_app_access`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    #[default]
    Open,
    Restricted,
}

impl AccessMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Restricted => "restricted",
        }
    }
}

impl fmt::Display for AccessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AccessMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "restricted" => Ok(Self::Restricted),
            _ => Err("invalid access_mode"),
        }
    }
}

/// OAuth 2.1 client confidentiality profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientType {
    #[default]
    Public,
    Confidential,
}

impl ClientType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Confidential => "confidential",
        }
    }
}

impl fmt::Display for ClientType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ClientType {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "public" => Ok(Self::Public),
            "confidential" => Ok(Self::Confidential),
            _ => Err("invalid client_type"),
        }
    }
}

/// Registered OAuth 2.1 / OIDC client application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthClient {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub access_mode: AccessMode,
    pub client_type: ClientType,
    pub signing_alg: SigningAlg,
    pub client_secret_hash: Option<Vec<u8>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Data payload used when persisting a new or seeded `OAuthClient`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOAuthClient {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub access_mode: AccessMode,
    pub client_type: ClientType,
    pub signing_alg: SigningAlg,
    pub client_secret_hash: Option<Vec<u8>>,
}

/// Combined authorization snapshot for `POST /oauth/token` (`grant_type=refresh_token`),
/// loaded in a single indexed PostgreSQL query instead of 3 sequential round-trips.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthRefreshContext {
    pub client: OAuthClient,
    pub user: Option<User>,
    pub has_app_access: bool,
}

/// Partial update payload for `PATCH /v1/admin/clients/{client_id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OAuthClientPatch {
    pub name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    pub access_mode: Option<AccessMode>,
    pub signing_alg: Option<SigningAlg>,
}

impl OAuthClientPatch {
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.redirect_uris.is_none()
            && self.post_logout_redirect_uris.is_none()
            && self.access_mode.is_none()
            && self.signing_alg.is_none()
    }
}

/// Coarse scope identifiers checked on Admin API keys.
pub mod admin_scopes {
    pub const ALL: &str = "*";
    pub const CLIENTS_READ: &str = "clients:read";
    pub const CLIENTS_WRITE: &str = "clients:write";
    pub const USERS_WRITE: &str = "users:write";
}

/// Hashed private Admin API key stored in PostgreSQL (`admin_api_keys`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminApiKey {
    pub id: Uuid,
    pub name: String,
    pub key_hash: Vec<u8>,
    pub scopes: Vec<String>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl AdminApiKey {
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }

    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes
            .iter()
            .any(|s| s == admin_scopes::ALL || s == required)
    }
}

/// Identifies the refresh-session binding scope in Redis so central SSO
/// browser cookies and per-client OAuth refresh tokens can never be cross-used,
/// even if a registered `client_id` equals `JWT_AUDIENCE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAudience<'a> {
    CentralSso,
    OAuthClient(&'a str),
}

/// Ephemeral single-use OAuth 2.1 authorization code payload persisted in
/// Redis for 60 seconds between `GET /oauth/authorize` and `POST /oauth/token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationCodeRecord {
    pub user_id: UserId,
    pub username: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub scope: Option<String>,
    pub nonce: Option<String>,
    /// Issuance timestamp in Unix milliseconds, checked against
    /// `user_revoked_before:{user_id}` so pre-revocation codes cannot bypass
    /// global session revocation.
    pub issued_at_ms: i64,
}

/// Outcome of atomically consuming an authorization code in Redis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthCodeConsumeOutcome {
    /// First-time atomic consumption; `family_id` has been recorded on the
    /// consumed tombstone for replay detection.
    Consumed(AuthorizationCodeRecord),
    /// The authorization code was already consumed earlier; caller MUST revoke
    /// `family_id` and reject the token exchange.
    Replayed { user_id: UserId, family_id: String },
    /// Unknown or expired authorization code.
    NotFound,
}
