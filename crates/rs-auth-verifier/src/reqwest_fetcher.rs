use std::time::Duration;

use url::Url;

use crate::{Jwks, JwksFetcher, VerifierError};

const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_JWKS_RESPONSE_BYTES: usize = 1024 * 1024; // 1 MiB safety cap

/// Production [`JwksFetcher`] backed by `reqwest` over `rustls`.
#[derive(Debug, Clone)]
pub struct ReqwestJwksFetcher {
    client: reqwest::Client,
    jwks_uri: Url,
}

impl ReqwestJwksFetcher {
    /// Builds a fetcher targeting `jwks_uri` with a 5-second request timeout,
    /// redirects disabled, and HTTPS-only enforcement when `jwks_uri` is HTTPS.
    pub fn new(jwks_uri: &str) -> Result<Self, VerifierError> {
        let parsed = parse_jwks_uri(jwks_uri)?;
        let client = reqwest::Client::builder()
            .timeout(DEFAULT_HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(parsed.scheme() == "https")
            .build()
            .map_err(|e| VerifierError::JwksFetch(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            client,
            jwks_uri: parsed,
        })
    }

    /// Builds a fetcher using a caller-supplied [`reqwest::Client`].
    pub fn with_client(jwks_uri: &str, client: reqwest::Client) -> Result<Self, VerifierError> {
        let parsed = parse_jwks_uri(jwks_uri)?;
        Ok(Self {
            client,
            jwks_uri: parsed,
        })
    }

    pub fn jwks_uri(&self) -> &Url {
        &self.jwks_uri
    }
}

fn parse_jwks_uri(jwks_uri: &str) -> Result<Url, VerifierError> {
    let parsed = Url::parse(jwks_uri)
        .map_err(|_| VerifierError::InvalidConfig("jwks_uri must be a valid URL"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(VerifierError::InvalidConfig(
            "jwks_uri must use http or https scheme",
        ));
    }
    Ok(parsed)
}

impl JwksFetcher for ReqwestJwksFetcher {
    async fn fetch_jwks(&self) -> Result<Jwks, VerifierError> {
        let mut response = self
            .client
            .get(self.jwks_uri.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| VerifierError::JwksFetch(format!("HTTP request failed: {e}")))?;

        let status = response.status();
        if !status.is_success() {
            return Err(VerifierError::JwksFetch(format!(
                "JWKS endpoint returned HTTP {}",
                status.as_u16()
            )));
        }

        if let Some(len) = response.content_length()
            && len > MAX_JWKS_RESPONSE_BYTES as u64
        {
            return Err(VerifierError::InvalidJwks(
                "JWKS response exceeds maximum allowed size".to_owned(),
            ));
        }

        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| VerifierError::JwksFetch(format!("failed reading JWKS body: {e}")))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_JWKS_RESPONSE_BYTES {
                return Err(VerifierError::InvalidJwks(
                    "JWKS response exceeds maximum allowed size".to_owned(),
                ));
            }
            body.extend_from_slice(&chunk);
        }

        Jwks::from_json_slice(&body)
    }
}
