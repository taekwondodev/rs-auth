use std::fmt;

use domain_auth::{AccessMode, ClientType, SigningAlg};
use serde::Deserialize;
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::{
    impl_validated_json_request,
    validation::{
        Validatable, validate_client_id, validate_client_name, validate_json_credentials,
        validate_optional_credential_name, validate_recovery_code, validate_redirect_uris,
        validate_text, validate_username,
    },
};

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(deny_unknown_fields)]
pub struct BeginRequest {
    #[cfg_attr(
        feature = "openapi",
        schema(example = "john_doe", min_length = 3, max_length = 64)
    )]
    pub username: String,
}

impl Validatable for BeginRequest {
    fn validate(&self) -> Result<(), crate::error::HttpError> {
        validate_username(&self.username)?;
        Ok(())
    }
}

impl From<BeginRequest> for domain_auth::BeginCommand {
    fn from(req: BeginRequest) -> Self {
        domain_auth::BeginCommand {
            username: req.username,
        }
    }
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(deny_unknown_fields)]
pub struct FinishRequest {
    #[cfg_attr(feature = "openapi", schema(example = "john_doe"))]
    pub username: String,
    #[cfg_attr(
        feature = "openapi",
        schema(example = "550e8400-e29b-41d4-a716-446655440000")
    )]
    pub session_id: String,
    #[cfg_attr(
        feature = "openapi",
        schema(example = json!({"id": "AQIDBAUGBwgJCgsMDQ4PEA", "rawId": "AQIDBAUGBwgJCgsMDQ4PEA", "type": "public-key"}))
    )]
    pub credentials: serde_json::Value,
    #[cfg_attr(feature = "openapi", schema(example = "MacBook Pro"))]
    pub name: Option<String>,
}

impl Validatable for FinishRequest {
    fn validate(&self) -> Result<(), crate::error::HttpError> {
        validate_username(&self.username)?;
        validate_text(&self.session_id, "Session ID")?;
        validate_json_credentials(&self.credentials)?;
        validate_optional_credential_name(self.name.as_deref())?;
        Ok(())
    }
}

impl From<FinishRequest> for domain_auth::FinishCommand {
    fn from(req: FinishRequest) -> Self {
        domain_auth::FinishCommand {
            username: req.username,
            session_id: req.session_id,
            credentials: req.credentials,
            name: req.name,
            client: domain_auth::ClientContext::default(),
        }
    }
}

impl_validated_json_request!(BeginRequest);
impl_validated_json_request!(FinishRequest);

/// Body of `POST /v1/auth/recovery/begin`. This is the one flow where identity is
/// NOT a passkey or a Bearer token: the user presents their username plus a
/// single unused recovery code. `deny_unknown_fields` keeps the surface tight.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(deny_unknown_fields)]
pub struct RecoveryVerifyRequest {
    #[cfg_attr(
        feature = "openapi",
        schema(example = "john_doe", min_length = 3, max_length = 64)
    )]
    pub username: String,
    #[cfg_attr(
        feature = "openapi",
        schema(example = "7WkP2s9fB4qXcD6e", min_length = 16, max_length = 16)
    )]
    pub recovery_code: String,
}

impl Validatable for RecoveryVerifyRequest {
    fn validate(&self) -> Result<(), crate::error::HttpError> {
        validate_username(&self.username)?;
        validate_recovery_code(&self.recovery_code)?;
        Ok(())
    }
}

impl From<RecoveryVerifyRequest> for domain_auth::VerifyRecoveryCodeCommand {
    fn from(req: RecoveryVerifyRequest) -> Self {
        domain_auth::VerifyRecoveryCodeCommand {
            username: req.username,
            code: req.recovery_code,
            client: domain_auth::ClientContext::default(),
        }
    }
}

impl_validated_json_request!(RecoveryVerifyRequest);

/// Body of `POST /v1/auth/credentials/finish`. Unlike `FinishRequest` there is
/// no username: the authenticated user is derived from the Bearer token, so
/// the body carries only the ceremony artifacts plus the optional name.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(deny_unknown_fields)]
pub struct FinishCredentialRequest {
    #[cfg_attr(
        feature = "openapi",
        schema(example = "550e8400-e29b-41d4-a716-446655440000")
    )]
    pub session_id: String,
    #[cfg_attr(
        feature = "openapi",
        schema(example = json!({"id": "AQIDBAUGBwgJCgsMDQ4PEA", "rawId": "AQIDBAUGBwgJCgsMDQ4PEA", "type": "public-key"}))
    )]
    pub credentials: serde_json::Value,
    #[cfg_attr(feature = "openapi", schema(example = "MacBook Pro"))]
    pub name: Option<String>,
}

impl Validatable for FinishCredentialRequest {
    fn validate(&self) -> Result<(), crate::error::HttpError> {
        validate_text(&self.session_id, "Session ID")?;
        validate_json_credentials(&self.credentials)?;
        validate_optional_credential_name(self.name.as_deref())?;
        Ok(())
    }
}

impl_validated_json_request!(FinishCredentialRequest);

/// Body of `POST /v1/auth/account/delete/finish`. Identity comes strictly from
/// the authenticated Bearer access token; the body carries only the WebAuthn
/// step-up assertion.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(deny_unknown_fields)]
pub struct FinishDeleteAccountRequest {
    #[cfg_attr(
        feature = "openapi",
        schema(example = "550e8400-e29b-41d4-a716-446655440000")
    )]
    pub session_id: String,
    #[cfg_attr(
        feature = "openapi",
        schema(example = json!({"id": "AQIDBAUGBwgJCgsMDQ4PEA", "rawId": "AQIDBAUGBwgJCgsMDQ4PEA", "type": "public-key"}))
    )]
    pub credentials: serde_json::Value,
}

impl Validatable for FinishDeleteAccountRequest {
    fn validate(&self) -> Result<(), crate::error::HttpError> {
        validate_text(&self.session_id, "Session ID")?;
        validate_json_credentials(&self.credentials)?;
        Ok(())
    }
}

impl_validated_json_request!(FinishDeleteAccountRequest);

/// Body of `POST /v1/admin/clients`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateOAuthClientRequest {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub access_mode: AccessMode,
    #[serde(default)]
    pub client_type: ClientType,
    #[serde(default)]
    pub signing_alg: SigningAlg,
    #[serde(default)]
    pub client_secret: Option<String>,
}

impl fmt::Debug for CreateOAuthClientRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateOAuthClientRequest")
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

impl Validatable for CreateOAuthClientRequest {
    fn validate(&self) -> Result<(), crate::error::HttpError> {
        validate_client_id(&self.client_id)?;
        validate_client_name(&self.name)?;
        validate_redirect_uris(&self.redirect_uris, "redirect_uris", false)?;
        validate_redirect_uris(
            &self.post_logout_redirect_uris,
            "post_logout_redirect_uris",
            true,
        )?;
        Ok(())
    }
}

impl From<CreateOAuthClientRequest> for domain_auth::CreateOAuthClientCommand {
    fn from(req: CreateOAuthClientRequest) -> Self {
        Self {
            client_id: req.client_id,
            name: req.name,
            redirect_uris: req.redirect_uris,
            post_logout_redirect_uris: req.post_logout_redirect_uris,
            access_mode: req.access_mode,
            client_type: req.client_type,
            signing_alg: req.signing_alg,
            client_secret: req.client_secret,
            client: domain_auth::ClientContext::default(),
        }
    }
}

impl_validated_json_request!(CreateOAuthClientRequest);

/// Body of `PATCH /v1/admin/clients/{client_id}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateOAuthClientRequest {
    pub name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    pub access_mode: Option<AccessMode>,
    pub signing_alg: Option<SigningAlg>,
}

impl Validatable for UpdateOAuthClientRequest {
    fn validate(&self) -> Result<(), crate::error::HttpError> {
        if let Some(name) = &self.name {
            validate_client_name(name)?;
        }
        if let Some(uris) = &self.redirect_uris {
            validate_redirect_uris(uris, "redirect_uris", false)?;
        }
        if let Some(uris) = &self.post_logout_redirect_uris {
            validate_redirect_uris(uris, "post_logout_redirect_uris", true)?;
        }
        Ok(())
    }
}

impl_validated_json_request!(UpdateOAuthClientRequest);
