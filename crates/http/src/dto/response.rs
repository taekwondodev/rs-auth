use std::borrow::Cow;

use axum::{Json, response::IntoResponse};
use domain_auth::{AccessMode, ClientType, SigningAlg};
use serde::Serialize;
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct BeginResponse {
    #[cfg_attr(
        feature = "openapi",
        schema(example = json!({"challenge": "Y2hhbGxlbmdl", "rp": {"name": "Example", "id": "example.com"}}))
    )]
    pub options: serde_json::Value,
    #[cfg_attr(
        feature = "openapi",
        schema(example = "550e8400-e29b-41d4-a716-446655440000")
    )]
    pub session_id: String,
}

impl From<domain_auth::BeginResult> for BeginResponse {
    fn from(r: domain_auth::BeginResult) -> Self {
        Self {
            options: r.options,
            session_id: r.session_id,
        }
    }
}

impl IntoResponse for BeginResponse {
    fn into_response(self) -> axum::response::Response {
        Json(self).into_response()
    }
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct MessageResponse {
    #[cfg_attr(
        feature = "openapi",
        schema(example = "Operation completed successfully")
    )]
    pub message: &'static str,
}

impl From<domain_auth::MessageResult> for MessageResponse {
    fn from(r: domain_auth::MessageResult) -> Self {
        Self { message: r.message }
    }
}

/// The plaintext recovery-code batch, returned exactly once from
/// `/v1/auth/recovery/generate` and `/v1/auth/recovery/rotate`. The user saves
/// these offline; they are never stored and never retrievable again.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RecoveryCodesResponse {
    #[cfg_attr(
        feature = "openapi",
        schema(example = json!(["7WkP2s9fB4qXcD6e", "H3mRqZ8wT5yUaV2b"]))
    )]
    pub codes: Vec<String>,
}

impl From<domain_auth::RecoveryCodesResult> for RecoveryCodesResponse {
    fn from(r: domain_auth::RecoveryCodesResult) -> Self {
        Self { codes: r.codes }
    }
}

impl IntoResponse for RecoveryCodesResponse {
    fn into_response(self) -> axum::response::Response {
        Json(self).into_response()
    }
}

impl IntoResponse for MessageResponse {
    fn into_response(self) -> axum::response::Response {
        Json(self).into_response()
    }
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct TokenResponse {
    #[cfg_attr(feature = "openapi", schema(example = "Login completed successfully"))]
    pub message: &'static str,
    #[cfg_attr(
        feature = "openapi",
        schema(
            example = "v4.public.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
        )
    )]
    pub access_token: String,
}

impl From<domain_auth::TokenResult> for TokenResponse {
    fn from(r: domain_auth::TokenResult) -> Self {
        Self {
            message: r.message,
            access_token: r.access_token,
        }
    }
}

impl IntoResponse for TokenResponse {
    fn into_response(self) -> axum::response::Response {
        Json(self).into_response()
    }
}

/// One entry of `GET /v1/auth/credentials`. The credential id is binary on the
/// wire, so it is base64url-encoded (URL-safe, unpadded) here.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct CredentialResponse {
    #[cfg_attr(feature = "openapi", schema(example = "AQIDBAUGBwgJCgsMDQ4PEA"))]
    pub id: String,
    #[cfg_attr(feature = "openapi", schema(example = "MacBook Pro"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[cfg_attr(feature = "openapi", schema(example = "2026-08-17T12:00:00Z"))]
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[cfg_attr(feature = "openapi", schema(example = "2026-08-17T12:00:00Z"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<domain_auth::Credential> for CredentialResponse {
    fn from(c: domain_auth::Credential) -> Self {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        Self {
            id: URL_SAFE_NO_PAD.encode(&c.id),
            name: c.name,
            created_at: c.created_at,
            last_used_at: c.last_used_at,
        }
    }
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HealthResponse {
    #[cfg_attr(feature = "openapi", schema(example = "2024-01-01T12:00:00Z"))]
    pub timestamp: String,
    pub checks: HealthChecks,
}

/// Fixed three-field shape on purpose: the `/healthz` wire contract is
/// deliberately explicit rather than mirroring `HealthReport`'s open
/// `BTreeMap` — external monitors want a stable schema, not one that grows a
/// field silently whenever a new `HealthIndicator` is registered. Adding an
/// indicator that should be surfaced over HTTP means adding a field here by
/// hand; that's a feature, not friction.
///
/// Not a `From` impl: `rs_repository_utils::HealthReport` deliberately carries
/// no timestamp (that's a presentation concern, not something the aggregation
/// library should need a time-formatting dependency for), so this stamps one
/// at the point the response is actually built.
impl HealthResponse {
    pub fn from_report(mut r: rs_repository_utils::HealthReport) -> Self {
        fn missing() -> rs_repository_utils::ServiceHealth {
            rs_repository_utils::ServiceHealth {
                status: rs_repository_utils::HealthStatus::Unhealthy,
                message: "indicator not registered".into(),
                response_time_ms: None,
            }
        }

        let database = r.checks.remove("database").unwrap_or_else(missing);
        let redis = r.checks.remove("redis").unwrap_or_else(missing);
        let erasure_ledger = r.checks.remove("erasure_ledger").unwrap_or_else(missing);

        Self {
            timestamp: chrono::Utc::now().to_rfc3339(),
            checks: HealthChecks {
                database: database.into(),
                redis: redis.into(),
                erasure_ledger: erasure_ledger.into(),
            },
        }
    }
}

impl IntoResponse for HealthResponse {
    fn into_response(self) -> axum::response::Response {
        Json(self).into_response()
    }
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HealthChecks {
    pub database: ServiceHealth,
    pub redis: ServiceHealth,
    pub erasure_ledger: ServiceHealth,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ServiceHealth {
    #[cfg_attr(feature = "openapi", schema(example = "healthy"))]
    pub status: HealthStatus,
    #[cfg_attr(feature = "openapi", schema(example = "Connected successfully"))]
    pub message: String,
    #[cfg_attr(feature = "openapi", schema(example = 150))]
    pub response_time_ms: Option<u64>,
}

impl From<rs_repository_utils::ServiceHealth> for ServiceHealth {
    fn from(s: rs_repository_utils::ServiceHealth) -> Self {
        Self {
            status: s.status.into(),
            message: s.message.into_string(),
            response_time_ms: s.response_time_ms,
        }
    }
}

#[derive(Debug, Serialize, PartialEq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    Healthy,
    Unhealthy,
}

impl From<rs_repository_utils::HealthStatus> for HealthStatus {
    fn from(s: rs_repository_utils::HealthStatus) -> Self {
        match s {
            rs_repository_utils::HealthStatus::Healthy => Self::Healthy,
            rs_repository_utils::HealthStatus::Unhealthy => Self::Unhealthy,
        }
    }
}

/// JSON Web Key Set returned by `GET /.well-known/jwks.json`.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct JwksResponse {
    pub keys: Vec<JwkResponse>,
}

/// Public JWK entry serialized for `GET /.well-known/jwks.json`.
///
/// Internally tagged by `kty` so `OKP` (`Ed25519`) and RFC 9964 `AKP`
/// (`ML-DSA-44` / `ML-DSA-65`) entries serialize with their exact RFC field sets.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(tag = "kty")]
pub enum JwkResponse {
    #[serde(rename = "OKP")]
    Okp {
        #[cfg_attr(feature = "openapi", schema(example = "Ed25519"))]
        crv: &'static str,
        #[serde(rename = "use")]
        #[cfg_attr(feature = "openapi", schema(example = "sig"))]
        key_use: &'static str,
        #[cfg_attr(feature = "openapi", schema(example = "EdDSA"))]
        alg: &'static str,
        #[cfg_attr(
            feature = "openapi",
            schema(example = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k")
        )]
        kid: String,
        #[cfg_attr(
            feature = "openapi",
            schema(example = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        )]
        x: String,
    },
    #[serde(rename = "AKP")]
    Akp {
        #[serde(rename = "use")]
        #[cfg_attr(feature = "openapi", schema(example = "sig"))]
        key_use: &'static str,
        #[cfg_attr(feature = "openapi", schema(example = "ML-DSA-65"))]
        alg: &'static str,
        #[cfg_attr(
            feature = "openapi",
            schema(example = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k")
        )]
        kid: String,
        #[serde(rename = "pub")]
        #[cfg_attr(feature = "openapi", schema(example = "AQIDBAUGBwgJCgsMDQ4PEA"))]
        pub_key: String,
    },
}

impl From<&domain_auth::PublicJwk> for JwkResponse {
    fn from(jwk: &domain_auth::PublicJwk) -> Self {
        match jwk {
            domain_auth::PublicJwk::Okp { kid, alg, crv, x } => Self::Okp {
                crv,
                key_use: "sig",
                alg: alg.as_str(),
                kid: kid.clone(),
                x: x.clone(),
            },
            domain_auth::PublicJwk::Akp { kid, alg, pub_key } => Self::Akp {
                key_use: "sig",
                alg: alg.as_str(),
                kid: kid.clone(),
                pub_key: pub_key.clone(),
            },
        }
    }
}

/// OpenID Connect Discovery 1.0 metadata returned by
/// `GET /.well-known/openid-configuration`.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct OidcConfigurationResponse {
    #[cfg_attr(feature = "openapi", schema(example = "https://auth.example.com"))]
    pub issuer: String,
    #[cfg_attr(
        feature = "openapi",
        schema(example = "https://auth.example.com/.well-known/jwks.json")
    )]
    pub jwks_uri: String,
    #[cfg_attr(
        feature = "openapi",
        schema(example = "https://auth.example.com/oauth/authorize")
    )]
    pub authorization_endpoint: String,
    #[cfg_attr(
        feature = "openapi",
        schema(example = "https://auth.example.com/oauth/token")
    )]
    pub token_endpoint: String,
    #[cfg_attr(
        feature = "openapi",
        schema(example = "https://auth.example.com/oauth/revoke")
    )]
    pub revocation_endpoint: String,
    #[cfg_attr(
        feature = "openapi",
        schema(example = "https://auth.example.com/oauth/logout")
    )]
    pub end_session_endpoint: String,
    #[cfg_attr(feature = "openapi", schema(example = json!(["code"])))]
    pub response_types_supported: Vec<&'static str>,
    #[cfg_attr(
        feature = "openapi",
        schema(example = json!(["authorization_code", "refresh_token"]))
    )]
    pub grant_types_supported: Vec<&'static str>,
    #[cfg_attr(feature = "openapi", schema(example = json!(["public"])))]
    pub subject_types_supported: Vec<&'static str>,
    #[cfg_attr(feature = "openapi", schema(example = json!(["S256"])))]
    pub code_challenge_methods_supported: Vec<&'static str>,
    #[cfg_attr(
        feature = "openapi",
        schema(example = json!(["EdDSA", "ML-DSA-44", "ML-DSA-65"]))
    )]
    pub id_token_signing_alg_values_supported: Vec<&'static str>,
}

impl OidcConfigurationResponse {
    pub fn from_host_and_algs(
        auth_host: &crate::AuthHostConfig,
        signing_algs: &[SigningAlg],
    ) -> Self {
        let issuer = auth_host.issuer();
        Self {
            jwks_uri: format!("{issuer}/.well-known/jwks.json"),
            authorization_endpoint: format!("{issuer}/oauth/authorize"),
            token_endpoint: format!("{issuer}/oauth/token"),
            revocation_endpoint: format!("{issuer}/oauth/revoke"),
            end_session_endpoint: format!("{issuer}/oauth/logout"),
            issuer,
            response_types_supported: vec!["code"],
            grant_types_supported: vec!["authorization_code", "refresh_token"],
            subject_types_supported: vec!["public"],
            code_challenge_methods_supported: vec!["S256"],
            id_token_signing_alg_values_supported: signing_algs
                .iter()
                .map(|alg| alg.as_str())
                .collect(),
        }
    }
}

/// Wire representation of a registered OAuth 2.1 client returned by the private
/// Admin API. Never includes `client_secret_hash`.
#[derive(Debug, Serialize)]
pub struct OAuthClientResponse {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub access_mode: AccessMode,
    pub client_type: ClientType,
    pub signing_alg: SigningAlg,
    pub has_client_secret: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl From<domain_auth::OAuthClient> for OAuthClientResponse {
    fn from(c: domain_auth::OAuthClient) -> Self {
        Self {
            client_id: c.client_id,
            name: c.name,
            redirect_uris: c.redirect_uris,
            post_logout_redirect_uris: c.post_logout_redirect_uris,
            access_mode: c.access_mode,
            client_type: c.client_type,
            signing_alg: c.signing_alg,
            has_client_secret: c.client_secret_hash.is_some(),
            created_at: c.created_at,
            updated_at: c.updated_at,
        }
    }
}

impl IntoResponse for OAuthClientResponse {
    fn into_response(self) -> axum::response::Response {
        Json(self).into_response()
    }
}

/// Response of `POST /v1/admin/clients`. Includes the one-time generated
/// `client_secret` only when a confidential client is created without an
/// operator-supplied secret.
#[derive(Debug, Serialize)]
pub struct CreatedOAuthClientResponse {
    #[serde(flatten)]
    pub client: OAuthClientResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

impl From<domain_auth::CreatedOAuthClientResult> for CreatedOAuthClientResponse {
    fn from(r: domain_auth::CreatedOAuthClientResult) -> Self {
        Self {
            client: r.client.into(),
            client_secret: r.client_secret,
        }
    }
}

/// Standard OAuth 2.1 / OIDC token response returned by `POST /oauth/token`.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct OAuthTokenResponse {
    pub access_token: String,
    #[cfg_attr(feature = "openapi", schema(example = "Bearer"))]
    pub token_type: &'static str,
    #[cfg_attr(feature = "openapi", schema(example = 300))]
    pub expires_in: u64,
    /// OIDC ID token (present on `grant_type=authorization_code`; omitted on
    /// `grant_type=refresh_token` per OIDC Core 1.0 §12.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    pub refresh_token: String,
}

impl From<domain_auth::OAuthTokenResult> for OAuthTokenResponse {
    fn from(r: domain_auth::OAuthTokenResult) -> Self {
        Self {
            access_token: r.access_token,
            token_type: r.token_type,
            expires_in: r.expires_in,
            id_token: r.id_token,
            refresh_token: r.refresh_token,
        }
    }
}

/// Standard OAuth 2.1 error body (RFC 6749 §5.2) returned by `/oauth/token`
/// and `/oauth/revoke`.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct OAuthErrorResponse {
    #[cfg_attr(feature = "openapi", schema(example = "invalid_grant"))]
    pub error: &'static str,
    #[cfg_attr(feature = "openapi", schema(example = "Invalid or expired grant"))]
    pub error_description: Cow<'static, str>,
}

/// User profile section of `GET /v1/auth/account/export` (GDPR Art. 15 / 20).
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AccountExportUserResponse {
    pub id: uuid::Uuid,
    pub username: String,
    pub status: String,
    pub is_active: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Recovery-code status summary in `GET /v1/auth/account/export`. Never exposes
/// salted hashes or plaintext codes.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RecoveryExportSummaryResponse {
    pub configured: bool,
    pub remaining_count: usize,
    pub total_count: usize,
    pub last_rotated_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Connected OAuth application entry in `GET /v1/auth/account/export`.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ConnectedAppExportResponse {
    pub client_id: String,
    pub client_name: String,
    pub granted_at: chrono::DateTime<chrono::Utc>,
}

/// Machine-readable personal-data export returned by `GET /v1/auth/account/export`.
#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AccountExportResponse {
    pub user: AccountExportUserResponse,
    pub credentials: Vec<CredentialResponse>,
    pub recovery_codes: RecoveryExportSummaryResponse,
    pub connected_apps: Vec<ConnectedAppExportResponse>,
    pub exported_at: chrono::DateTime<chrono::Utc>,
}

impl From<domain_auth::AccountExport> for AccountExportResponse {
    fn from(export: domain_auth::AccountExport) -> Self {
        Self {
            user: AccountExportUserResponse {
                id: export.user.id.into_inner(),
                username: export.user.username,
                status: export.user.status,
                is_active: export.user.is_active,
                created_at: export.user.created_at,
                updated_at: export.user.updated_at,
            },
            credentials: export
                .credentials
                .into_iter()
                .map(CredentialResponse::from)
                .collect(),
            recovery_codes: RecoveryExportSummaryResponse {
                configured: export.recovery_codes.configured,
                remaining_count: export.recovery_codes.remaining_count,
                total_count: export.recovery_codes.total_count,
                last_rotated_at: export.recovery_codes.last_rotated_at,
            },
            connected_apps: export
                .connected_apps
                .into_iter()
                .map(|app| ConnectedAppExportResponse {
                    client_id: app.client_id,
                    client_name: app.client_name,
                    granted_at: app.granted_at,
                })
                .collect(),
            exported_at: export.exported_at,
        }
    }
}
