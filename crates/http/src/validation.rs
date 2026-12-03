use crate::error::HttpError;

use axum::{
    Json,
    extract::{FromRequest, Request},
};

pub trait Validatable {
    fn validate(&self) -> Result<(), HttpError>;
}

pub async fn extract_and_validate<T, S>(req: Request, state: &S) -> Result<T, HttpError>
where
    T: Validatable + serde::de::DeserializeOwned,
    S: Send + Sync,
{
    let Json(request) = Json::<T>::from_request(req, state).await?;
    request.validate()?;
    Ok(request)
}

#[macro_export]
macro_rules! impl_validated_json_request {
    ($type:ty) => {
        impl<S> axum::extract::FromRequest<S> for $type
        where
            S: Send + Sync,
        {
            type Rejection = $crate::error::HttpError;

            fn from_request(
                req: axum::extract::Request,
                state: &S,
            ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
                $crate::validation::extract_and_validate(req, state)
            }
        }
    };
}

// ============================================================================
// Validation Helpers
// ============================================================================

const MAX_USERNAME_LEN: usize = 64;
const MAX_CREDENTIAL_NAME_LEN: usize = 64;

#[inline]
pub fn validate_text(text: &str, field: &str) -> Result<(), HttpError> {
    if text.trim().is_empty() {
        return Err(HttpError::bad_request(format!("{} cannot be empty", field)));
    }
    Ok(())
}

#[inline]
pub fn validate_username(username: &str) -> Result<(), HttpError> {
    if username.trim().is_empty() {
        return Err(HttpError::bad_request("Username cannot be empty"));
    }
    if username.len() > MAX_USERNAME_LEN {
        return Err(HttpError::bad_request(format!(
            "Username must be at most {MAX_USERNAME_LEN} characters"
        )));
    }
    if username.trim().len() < 3 {
        return Err(HttpError::bad_request(
            "Username must be at least 3 characters",
        ));
    }
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(HttpError::bad_request(
            "Username contains invalid characters",
        ));
    }
    Ok(())
}

#[inline]
pub fn validate_json_credentials(credentials: &serde_json::Value) -> Result<(), HttpError> {
    if credentials.is_null() {
        return Err(HttpError::bad_request("Invalid credentials"));
    }
    if !credentials.is_object() {
        return Err(HttpError::bad_request("Invalid credentials"));
    }
    if let Some(obj) = credentials.as_object()
        && obj.is_empty()
    {
        return Err(HttpError::bad_request("Invalid credentials"));
    }
    Ok(())
}

/// Recovery codes are exactly 16 characters from a fixed alphabet, no
/// ambiguous characters. We validate the length and charset at the boundary so
/// an obviously malformed code fails fast as a 400 rather than reaching the
/// constant-time hash comparison.
const MAX_RECOVERY_CODE_LEN: usize = 16;

#[inline]
pub fn validate_recovery_code(code: &str) -> Result<(), HttpError> {
    if code.len() != MAX_RECOVERY_CODE_LEN {
        return Err(HttpError::bad_request(
            "Recovery code must be exactly 16 characters",
        ));
    }
    const ALPHABET: &str = "23456789ABCDEFGHJKMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz";
    if !code.chars().all(|c| ALPHABET.contains(c)) {
        return Err(HttpError::bad_request(
            "Recovery code contains invalid characters",
        ));
    }
    Ok(())
}

#[inline]
pub fn validate_credential_name(name: &str) -> Result<(), HttpError> {
    if name.trim().is_empty() {
        return Err(HttpError::bad_request("Credential name cannot be empty"));
    }
    if name.len() > MAX_CREDENTIAL_NAME_LEN {
        return Err(HttpError::bad_request(format!(
            "Credential name must be at most {MAX_CREDENTIAL_NAME_LEN} characters"
        )));
    }
    Ok(())
}

/// Optional variant for request bodies where the name is never required.
#[inline]
pub fn validate_optional_credential_name(name: Option<&str>) -> Result<(), HttpError> {
    if let Some(name) = name {
        validate_credential_name(name)?;
    }
    Ok(())
}

/// Decodes a base64url (URL-safe, unpadded) credential id from a path
/// parameter. Credential ids are raw bytes (BYTEA) on the DB side, so they
/// must be encoded to travel in a URI. Empty input is refused: WebAuthn
/// credential ids are never empty.
#[inline]
pub fn decode_credential_id(encoded: &str) -> Result<Vec<u8>, HttpError> {
    if encoded.is_empty() {
        return Err(HttpError::bad_request("Invalid credential id"));
    }
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| HttpError::bad_request("Invalid credential id"))
}

const MAX_CLIENT_ID_LEN: usize = 128;
const MAX_CLIENT_NAME_LEN: usize = 128;
const MAX_REDIRECT_URIS: usize = 32;

pub fn validate_client_id(client_id: &str) -> Result<(), HttpError> {
    if client_id.is_empty() {
        return Err(HttpError::bad_request("client_id cannot be empty"));
    }
    if client_id.len() > MAX_CLIENT_ID_LEN {
        return Err(HttpError::bad_request(format!(
            "client_id must be at most {MAX_CLIENT_ID_LEN} characters"
        )));
    }
    if !client_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(HttpError::bad_request(
            "client_id may only contain ASCII letters, digits, '-', '_', and '.'",
        ));
    }
    Ok(())
}

pub fn validate_client_name(name: &str) -> Result<(), HttpError> {
    if name.trim().is_empty() {
        return Err(HttpError::bad_request("name cannot be empty"));
    }
    if name.len() > MAX_CLIENT_NAME_LEN {
        return Err(HttpError::bad_request(format!(
            "name must be at most {MAX_CLIENT_NAME_LEN} characters"
        )));
    }
    Ok(())
}

fn is_reverse_dns_custom_scheme(scheme: &str) -> bool {
    if !scheme.contains('.') {
        return false;
    }
    let mut segments = scheme.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    if first.is_empty() || !first.as_bytes()[0].is_ascii_alphabetic() {
        return false;
    }
    let valid_seg = |seg: &str| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'+')
    };
    valid_seg(first) && segments.all(valid_seg)
}

/// Validates an OAuth 2.1 redirect or post-logout redirect URI:
/// - must contain no ASCII control or whitespace characters (preventing WHATWG
///   stripping of CR/LF/TAB/NUL/leading-trailing spaces)
/// - must parse as an absolute URI with no fragment (OAuth 2.1 §2.3.1) and no
///   embedded userinfo
/// - strict scheme allowlist:
///   - `https` with a host
///   - `http` only for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`) per
///     RFC 8252 §7.3
///   - RFC 8252 §7.1 private-use reverse-DNS custom schemes (e.g.
///     `com.example.app://callback`)
pub fn validate_redirect_uri(uri: &str, field: &str) -> Result<(), HttpError> {
    if uri.is_empty()
        || uri
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(HttpError::bad_request(format!(
            "{field} must not be empty or contain control/whitespace characters"
        )));
    }

    let parsed = url::Url::parse(uri)
        .map_err(|_| HttpError::bad_request(format!("{field} contains invalid URI")))?;

    if parsed.fragment().is_some() {
        return Err(HttpError::bad_request(format!(
            "{field} must not contain a URI fragment"
        )));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(HttpError::bad_request(format!(
            "{field} must not contain userinfo"
        )));
    }

    let scheme = parsed.scheme();
    match scheme {
        "https" => {
            if parsed.host_str().is_none() {
                return Err(HttpError::bad_request(format!(
                    "{field} https URI must include a host"
                )));
            }
        }
        "http" => {
            let is_loopback = matches!(
                parsed.host_str(),
                Some("localhost") | Some("127.0.0.1") | Some("[::1]")
            );
            if !is_loopback {
                return Err(HttpError::bad_request(format!(
                    "{field} must use https unless targeting a loopback host"
                )));
            }
        }
        other if is_reverse_dns_custom_scheme(other) => {}
        other => {
            return Err(HttpError::bad_request(format!(
                "{field} uses disallowed scheme: {other}"
            )));
        }
    }

    Ok(())
}

pub fn validate_redirect_uris(
    uris: &[Box<str>],
    field: &str,
    allow_empty: bool,
) -> Result<(), HttpError> {
    if !allow_empty && uris.is_empty() {
        return Err(HttpError::bad_request(format!(
            "{field} must contain at least one URI"
        )));
    }
    if uris.len() > MAX_REDIRECT_URIS {
        return Err(HttpError::bad_request(format!(
            "{field} may contain at most {MAX_REDIRECT_URIS} URIs"
        )));
    }
    let mut seen = std::collections::HashSet::with_capacity(uris.len());
    for uri in uris {
        validate_redirect_uri(uri, field)?;
        if !seen.insert(uri.as_ref()) {
            return Err(HttpError::bad_request(format!(
                "{field} contains duplicate URI: {uri}"
            )));
        }
    }
    Ok(())
}
