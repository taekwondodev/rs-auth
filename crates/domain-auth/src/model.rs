use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use domain_shared::UserId;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Asymmetric signing algorithm for tokens minted by the key ring.
/// Designed crypto-agile from day one so post-quantum algorithms (ML-DSA-44 /
/// ML-DSA-65) can be added cleanly alongside `EdDSA`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SigningAlg {
    #[default]
    #[serde(rename = "EdDSA")]
    EdDsa,
}

impl SigningAlg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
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
/// Keyed by JWK `kty` so future key types (such as RFC 9964 `AKP` for ML-DSA)
/// carry only the parameters valid for their key type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicJwk {
    /// Octet Key Pair (RFC 8037) — e.g. `Ed25519` for `EdDSA`.
    Okp {
        kid: Box<str>,
        alg: SigningAlg,
        crv: Box<str>,
        x: Box<str>,
    },
}

/// Plain domain entity — no row-mapping concerns. See `infra_postgres::UserRow`
/// for the persistence-layer shadow struct that maps into this type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub username: Box<str>,
    pub status: Box<str>,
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
    pub name: Option<Box<str>>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// Plain domain entity — no row-mapping concerns. See
/// `infra_postgres::WebAuthnSessionRow` for the persistence-layer shadow struct.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnSession {
    pub id: Uuid,
    pub user_id: UserId,
    pub data: serde_json::Value,
    pub purpose: Box<str>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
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
    pub client_id: Box<str>,
    pub name: Box<str>,
    pub redirect_uris: Vec<Box<str>>,
    pub post_logout_redirect_uris: Vec<Box<str>>,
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
    pub client_id: Box<str>,
    pub name: Box<str>,
    pub redirect_uris: Vec<Box<str>>,
    pub post_logout_redirect_uris: Vec<Box<str>>,
    pub access_mode: AccessMode,
    pub client_type: ClientType,
    pub signing_alg: SigningAlg,
    pub client_secret_hash: Option<Vec<u8>>,
}

/// Partial update payload for `PATCH /v1/admin/clients/{client_id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OAuthClientPatch {
    pub name: Option<Box<str>>,
    pub redirect_uris: Option<Vec<Box<str>>>,
    pub post_logout_redirect_uris: Option<Vec<Box<str>>>,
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
    pub name: Box<str>,
    pub key_hash: Vec<u8>,
    pub scopes: Vec<Box<str>>,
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
            .any(|s| &**s == admin_scopes::ALL || &**s == required)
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
    pub username: Box<str>,
    pub client_id: Box<str>,
    pub redirect_uri: Box<str>,
    pub code_challenge: Box<str>,
    pub scope: Option<Box<str>>,
    pub nonce: Option<Box<str>>,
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
    Replayed {
        user_id: UserId,
        family_id: Box<str>,
    },
    /// Unknown or expired authorization code.
    NotFound,
}
