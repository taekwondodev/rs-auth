use std::fmt;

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
