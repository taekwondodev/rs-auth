use std::env;
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use aws_lc_rs::hmac;
use jiff::Timestamp;
use reqwest::{Body, Client, Method, StatusCode};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use url::Url;

pub const S3_ENDPOINT_ENV: &str = "S3_ENDPOINT";
pub const S3_REGION_ENV: &str = "S3_REGION";
pub const S3_BUCKET_ENV: &str = "S3_BUCKET";
pub const S3_ACCESS_KEY_ID_ENV: &str = "S3_ACCESS_KEY_ID";
pub const S3_SECRET_ACCESS_KEY_ENV: &str = "S3_SECRET_ACCESS_KEY";
pub const S3_FORCE_PATH_STYLE_ENV: &str = "S3_FORCE_PATH_STYLE";

pub const DEFAULT_S3_REGION: &str = "garage";
pub const DEFAULT_S3_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_S3_TRANSFER_TIMEOUT: Duration = Duration::from_secs(300);

const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_LIST_PAGES: usize = 10_000;

/// Configuration for a standard S3-compatible object store (such as Garage,
/// SeaweedFS, RustFS, or AWS S3) addressed with SigV4 authentication.
#[derive(Clone, PartialEq, Eq)]
pub struct S3Config {
    pub endpoint: Url,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub force_path_style: bool,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint.as_str())
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("force_path_style", &self.force_path_style)
            .finish()
    }
}

impl S3Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|key| env::var(key).ok())
    }

    pub(crate) fn from_lookup<F>(get: F) -> anyhow::Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_endpoint = get(S3_ENDPOINT_ENV).context("S3_ENDPOINT must be set")?;
        let trimmed_endpoint = raw_endpoint.trim();
        if trimmed_endpoint.is_empty() {
            bail!("{S3_ENDPOINT_ENV} must not be empty");
        }
        let endpoint = Url::parse(trimmed_endpoint)
            .with_context(|| format!("{S3_ENDPOINT_ENV} must be a valid HTTP(S) URL"))?;
        if !matches!(endpoint.scheme(), "http" | "https") {
            bail!("{S3_ENDPOINT_ENV} must use http or https scheme");
        }
        if endpoint.host_str().is_none() {
            bail!("{S3_ENDPOINT_ENV} must include a host");
        }
        if endpoint.query().is_some() || endpoint.fragment().is_some() {
            bail!("{S3_ENDPOINT_ENV} must not include query parameters or a fragment");
        }

        let region = get(S3_REGION_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_S3_REGION.to_owned());

        let bucket = require_non_empty(&get, S3_BUCKET_ENV)?;
        validate_bucket_name(&bucket)?;

        let access_key_id = require_non_empty(&get, S3_ACCESS_KEY_ID_ENV)?;
        let secret_access_key = require_non_empty(&get, S3_SECRET_ACCESS_KEY_ENV)?;

        let force_path_style = match get(S3_FORCE_PATH_STYLE_ENV) {
            None => true,
            Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "" | "true" | "1" => true,
                "false" | "0" => false,
                other => {
                    bail!("{S3_FORCE_PATH_STYLE_ENV} must be 'true' or 'false', found '{other}'")
                }
            },
        };

        Ok(Self {
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            force_path_style,
        })
    }
}

fn require_non_empty<F>(get: &F, name: &str) -> anyhow::Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = get(name).with_context(|| format!("{name} must be set"))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{name} must not be empty");
    }
    Ok(trimmed.to_owned())
}

fn validate_bucket_name(bucket: &str) -> anyhow::Result<()> {
    if bucket.len() < 3 || bucket.len() > 63 {
        bail!("{S3_BUCKET_ENV} must be between 3 and 63 characters");
    }
    if !bucket
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        bail!("{S3_BUCKET_ENV} may contain only lowercase ASCII letters, digits, '-', and '.'");
    }
    Ok(())
}

/// Minimal SigV4 S3 client covering the five object operations required by
/// `rs-auth` (`HeadBucket`, `PutObject`, `GetObject`, `ListObjectsV2`,
/// `DeleteObject`).
#[derive(Debug, Clone)]
pub struct S3Client {
    config: S3Config,
    http: Client,
}

impl S3Client {
    pub fn new(config: S3Config) -> anyhow::Result<Self> {
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build S3 HTTP client")?;
        Ok(Self { config, http })
    }

    pub fn config(&self) -> &S3Config {
        &self.config
    }

    /// Probes bucket reachability and credentials via `HeadBucket` with an
    /// explicit timeout.
    pub async fn head_bucket(&self, timeout: Duration) -> anyhow::Result<()> {
        let response = self
            .send_signed(Method::HEAD, None, &[], Vec::new(), None, timeout)
            .await?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        bail!(
            "S3 HeadBucket failed for bucket '{}' with HTTP {}",
            self.config.bucket,
            status.as_u16()
        );
    }

    /// Uploads an object to `key` with SigV4 payload integrity verification.
    pub async fn put_object(
        &self,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let response = self
            .send_signed(
                Method::PUT,
                Some(key),
                &[],
                body,
                Some(content_type),
                timeout,
            )
            .await?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let body_text = response.text().await.unwrap_or_default();
        bail!(
            "S3 PutObject failed for '{}' with HTTP {}: {}",
            key,
            status.as_u16(),
            truncate_error_body(&body_text)
        );
    }

    /// Uploads a file on disk to `key` by streaming it without buffering the
    /// full archive in memory, authenticating the stream with a precomputed
    /// `payload_sha256` hex digest and `content_len`.
    pub async fn put_object_from_file(
        &self,
        key: &str,
        path: &Path,
        content_type: &str,
        payload_sha256: &str,
        content_len: u64,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let now = Timestamp::now();
        let signed = build_signed_request_with_hash(
            &self.config,
            &Method::PUT,
            Some(key),
            &[],
            payload_sha256,
            now,
        )?;
        let file = tokio::fs::File::open(path)
            .await
            .with_context(|| format!("failed opening upload source '{}'", path.display()))?;

        let response = self
            .http
            .request(Method::PUT, signed.url)
            .timeout(timeout)
            .header("x-amz-date", signed.amz_date)
            .header("x-amz-content-sha256", signed.payload_sha256)
            .header("authorization", signed.authorization)
            .header("content-type", content_type)
            .header("content-length", content_len)
            .body(Body::from(file))
            .send()
            .await
            .context("S3 streaming PutObject transport error")?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let body_text = response.text().await.unwrap_or_default();
        bail!(
            "S3 PutObject failed for '{}' with HTTP {}: {}",
            key,
            status.as_u16(),
            truncate_error_body(&body_text)
        );
    }

    /// Downloads `key` directly to `dest_path` chunk-by-chunk without buffering
    /// the full archive in memory.
    pub async fn get_object_to_file(
        &self,
        key: &str,
        dest_path: &Path,
        timeout: Duration,
    ) -> anyhow::Result<u64> {
        let mut response = self
            .send_signed(Method::GET, Some(key), &[], Vec::new(), None, timeout)
            .await?;
        let status = response.status();
        if !status.is_success() {
            let body_text = response.text().await.unwrap_or_default();
            bail!(
                "S3 GetObject failed for '{}' with HTTP {}: {}",
                key,
                status.as_u16(),
                truncate_error_body(&body_text)
            );
        }

        let mut options = tokio::fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options
            .open(dest_path)
            .await
            .with_context(|| format!("failed opening download target '{}'", dest_path.display()))?;

        let mut total = 0u64;
        while let Some(chunk) = response
            .chunk()
            .await
            .with_context(|| format!("failed streaming S3 GetObject chunk for '{key}'"))?
        {
            file.write_all(&chunk).await.with_context(|| {
                format!(
                    "failed writing downloaded archive '{}'",
                    dest_path.display()
                )
            })?;
            total = total.saturating_add(chunk.len() as u64);
        }
        file.flush().await.with_context(|| {
            format!(
                "failed flushing downloaded archive '{}'",
                dest_path.display()
            )
        })?;
        Ok(total)
    }

    /// Downloads the full body of `key`.
    pub async fn get_object(&self, key: &str, timeout: Duration) -> anyhow::Result<Vec<u8>> {
        let response = self
            .send_signed(Method::GET, Some(key), &[], Vec::new(), None, timeout)
            .await?;
        let status = response.status();
        if status.is_success() {
            let bytes = response
                .bytes()
                .await
                .with_context(|| format!("failed reading S3 GetObject body for '{key}'"))?;
            return Ok(bytes.to_vec());
        }
        let body_text = response.text().await.unwrap_or_default();
        bail!(
            "S3 GetObject failed for '{}' with HTTP {}: {}",
            key,
            status.as_u16(),
            truncate_error_body(&body_text)
        );
    }

    /// Deletes `key` idempotently (accepts `200`, `204`, and `404`).
    pub async fn delete_object(&self, key: &str, timeout: Duration) -> anyhow::Result<()> {
        let response = self
            .send_signed(Method::DELETE, Some(key), &[], Vec::new(), None, timeout)
            .await?;
        let status = response.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        let body_text = response.text().await.unwrap_or_default();
        bail!(
            "S3 DeleteObject failed for '{}' with HTTP {}: {}",
            key,
            status.as_u16(),
            truncate_error_body(&body_text)
        );
    }

    /// Lists all object keys under `prefix` via paginated `ListObjectsV2`.
    pub async fn list_objects(
        &self,
        prefix: &str,
        timeout: Duration,
    ) -> anyhow::Result<Vec<String>> {
        let mut keys = Vec::new();
        let mut continuation: Option<String> = None;

        for _ in 0..MAX_LIST_PAGES {
            let mut query: Vec<(&str, &str)> = vec![("list-type", "2"), ("prefix", prefix)];
            if let Some(token) = continuation.as_deref() {
                query.push(("continuation-token", token));
            }

            let response = self
                .send_signed(Method::GET, None, &query, Vec::new(), None, timeout)
                .await?;
            let status = response.status();
            let xml = response
                .text()
                .await
                .context("failed reading S3 ListObjectsV2 XML response")?;
            if !status.is_success() {
                bail!(
                    "S3 ListObjectsV2 failed for prefix '{}' with HTTP {}: {}",
                    prefix,
                    status.as_u16(),
                    truncate_error_body(&xml)
                );
            }

            let page = parse_list_objects_v2(&xml)?;
            keys.extend(page.keys);

            if !page.is_truncated {
                return Ok(keys);
            }
            let Some(next) = page.next_continuation_token.filter(|t| !t.is_empty()) else {
                bail!("S3 ListObjectsV2 response truncated without NextContinuationToken");
            };
            if continuation.as_deref() == Some(next.as_str()) {
                bail!("S3 ListObjectsV2 returned repeated NextContinuationToken");
            }
            continuation = Some(next);
        }

        bail!("S3 ListObjectsV2 exceeded maximum page limit ({MAX_LIST_PAGES})");
    }

    async fn send_signed(
        &self,
        method: Method,
        key: Option<&str>,
        query: &[(&str, &str)],
        body: Vec<u8>,
        content_type: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<reqwest::Response> {
        let now = Timestamp::now();
        let signed = build_signed_request(&self.config, &method, key, query, &body, now)?;

        let mut builder = self
            .http
            .request(method, signed.url)
            .timeout(timeout)
            .header("x-amz-date", signed.amz_date)
            .header("x-amz-content-sha256", signed.payload_sha256)
            .header("authorization", signed.authorization);

        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        if !body.is_empty() {
            builder = builder.body(body);
        }

        builder
            .send()
            .await
            .context("S3 HTTP request transport error")
    }
}

#[derive(Debug)]
struct SignedRequest {
    url: Url,
    amz_date: String,
    payload_sha256: String,
    authorization: String,
}

fn build_signed_request(
    config: &S3Config,
    method: &Method,
    key: Option<&str>,
    query: &[(&str, &str)],
    body: &[u8],
    now: Timestamp,
) -> anyhow::Result<SignedRequest> {
    let payload_sha256 = if body.is_empty() {
        EMPTY_PAYLOAD_SHA256.to_owned()
    } else {
        hex_encode(&Sha256::digest(body))
    };
    build_signed_request_with_hash(config, method, key, query, &payload_sha256, now)
}

fn build_signed_request_with_hash(
    config: &S3Config,
    method: &Method,
    key: Option<&str>,
    query: &[(&str, &str)],
    payload_sha256: &str,
    now: Timestamp,
) -> anyhow::Result<SignedRequest> {
    let (mut url, canonical_uri) = build_object_url(config, key)?;
    let canonical_query = build_canonical_query(query);
    if !canonical_query.is_empty() {
        url.set_query(Some(&canonical_query));
    }

    let host_header = format_host_header(&url)?;
    let amz_date = now.strftime("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.strftime("%Y%m%d").to_string();

    let canonical_headers = format!(
        "host:{host_header}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}",
        method.as_str()
    );

    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", config.region);
    let canonical_request_hash = hex_encode(&Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let signing_key = derive_signing_key(&config.secret_access_key, &date_stamp, &config.region);
    let signature = hex_encode(
        hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, &signing_key),
            string_to_sign.as_bytes(),
        )
        .as_ref(),
    );

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        config.access_key_id
    );

    Ok(SignedRequest {
        url,
        amz_date,
        payload_sha256: payload_sha256.to_owned(),
        authorization,
    })
}

fn build_object_url(config: &S3Config, key: Option<&str>) -> anyhow::Result<(Url, String)> {
    let mut url = config.endpoint.clone();
    if !config.force_path_style {
        let base_host = config
            .endpoint
            .host_str()
            .context("S3 endpoint missing host")?;
        url.set_host(Some(&format!("{}.{base_host}", config.bucket)))
            .context("failed to apply virtual-hosted bucket name")?;
    }

    let base_path = config.endpoint.path().trim_matches('/');
    let mut raw_segments: Vec<&str> = Vec::new();
    if !base_path.is_empty() {
        raw_segments.extend(base_path.split('/').filter(|s| !s.is_empty()));
    }
    if config.force_path_style {
        raw_segments.push(&config.bucket);
    }
    if let Some(k) = key {
        let trimmed = k.trim_start_matches('/');
        if trimmed.is_empty() {
            bail!("S3 object key must not be empty");
        }
        raw_segments.extend(trimmed.split('/'));
    }

    let canonical_uri = if raw_segments.is_empty() {
        "/".to_owned()
    } else {
        let mut encoded = String::new();
        for seg in raw_segments {
            encoded.push('/');
            encoded.push_str(&aws_uri_encode(seg));
        }
        encoded
    };

    url.set_path(&canonical_uri);
    Ok((url, canonical_uri))
}

fn build_canonical_query(query: &[(&str, &str)]) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (aws_uri_encode(k), aws_uri_encode(v)))
        .collect();
    encoded.sort();
    let mut out = String::new();
    for (idx, (k, v)) in encoded.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        let _ = write!(out, "{k}={v}");
    }
    out
}

fn format_host_header(url: &Url) -> anyhow::Result<String> {
    let host = url.host_str().context("S3 URL missing host")?;
    match url.port() {
        Some(port) => Ok(format!("{host}:{port}")),
        None => Ok(host.to_owned()),
    }
}

fn derive_signing_key(secret: &str, date_stamp: &str, region: &str) -> [u8; 32] {
    let mut initial = Vec::with_capacity(4 + secret.len());
    initial.extend_from_slice(b"AWS4");
    initial.extend_from_slice(secret.as_bytes());

    let k_date = hmac_sha256(&initial, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    hmac_sha256(&k_service, b"aws4_request")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn aws_uri_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn truncate_error_body(body: &str) -> String {
    let trimmed = body.trim();
    let mut chars = trimmed.chars();
    let prefix: String = chars.by_ref().take(256).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ListObjectsPage {
    keys: Vec<String>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

fn parse_list_objects_v2(xml: &str) -> anyhow::Result<ListObjectsPage> {
    let is_truncated = extract_first_tag(xml, "IsTruncated")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let next_continuation_token =
        extract_first_tag(xml, "NextContinuationToken").map(|v| unescape_xml(v.trim()));

    let mut keys = Vec::new();
    let mut cursor = xml;
    while let Some(start) = cursor.find("<Contents>") {
        let after_start = &cursor[start + "<Contents>".len()..];
        let Some(end) = after_start.find("</Contents>") else {
            bail!("malformed ListObjectsV2 XML: unclosed <Contents> element");
        };
        let block = &after_start[..end];
        let Some(raw_key) = extract_first_tag(block, "Key") else {
            bail!("malformed ListObjectsV2 XML: <Contents> missing <Key>");
        };
        keys.push(unescape_xml(raw_key));
        cursor = &after_start[end + "</Contents>".len()..];
    }

    Ok(ListObjectsPage {
        keys,
        is_truncated,
        next_continuation_token,
    })
}

fn extract_first_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(&xml[start..start + end])
}

fn unescape_xml(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn valid_s3_env() -> HashMap<&'static str, &'static str> {
        HashMap::from([
            ("S3_ENDPOINT", "http://garage:3900"),
            ("S3_REGION", "garage"),
            ("S3_BUCKET", "rs-auth-backups"),
            ("S3_ACCESS_KEY_ID", "GK0123456789abcdef01234567"),
            (
                "S3_SECRET_ACCESS_KEY",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
        ])
    }

    #[test]
    fn s3_config_parses_defaults_and_rejects_invalid_inputs() {
        let env_map = valid_s3_env();
        let cfg = S3Config::from_lookup(|k| env_map.get(k).map(|v| (*v).to_owned())).unwrap();
        assert_eq!(cfg.endpoint.as_str(), "http://garage:3900/");
        assert_eq!(cfg.region, "garage");
        assert_eq!(cfg.bucket, "rs-auth-backups");
        assert!(cfg.force_path_style);
        assert!(format!("{cfg:?}").contains("[REDACTED]"));

        let mut bad_scheme = valid_s3_env();
        bad_scheme.insert("S3_ENDPOINT", "ftp://garage:3900");
        assert!(S3Config::from_lookup(|k| bad_scheme.get(k).map(|v| (*v).to_owned())).is_err());

        let mut bad_bucket = valid_s3_env();
        bad_bucket.insert("S3_BUCKET", "UPPERCASE_INVALID");
        assert!(S3Config::from_lookup(|k| bad_bucket.get(k).map(|v| (*v).to_owned())).is_err());
    }

    #[test]
    fn sigv4_matches_official_aws_list_objects_test_vector_and_path_style_url() {
        let aws_cfg = S3Config {
            endpoint: Url::parse("https://s3.amazonaws.com").unwrap(),
            region: "us-east-1".to_owned(),
            bucket: "examplebucket".to_owned(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            force_path_style: false,
        };
        let aws_ts: Timestamp = "2013-05-24T00:00:00Z".parse().unwrap();
        let aws_signed = build_signed_request(
            &aws_cfg,
            &Method::GET,
            None,
            &[("prefix", "J"), ("max-keys", "2")],
            &[],
            aws_ts,
        )
        .unwrap();
        assert_eq!(
            aws_signed.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        );

        let env_map = valid_s3_env();
        let cfg = S3Config::from_lookup(|k| env_map.get(k).map(|v| (*v).to_owned())).unwrap();
        let ts: Timestamp = "2026-12-07T12:00:00Z".parse().unwrap();

        let signed = build_signed_request(
            &cfg,
            &Method::PUT,
            Some("erasure-ledger/550e8400-e29b-41d4-a716-446655440000.json"),
            &[],
            br#"{"ok":true}"#,
            ts,
        )
        .unwrap();

        assert_eq!(
            signed.url.as_str(),
            "http://garage:3900/rs-auth-backups/erasure-ledger/550e8400-e29b-41d4-a716-446655440000.json"
        );
        assert_eq!(signed.amz_date, "20261207T120000Z");
        assert!(signed.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=GK0123456789abcdef01234567/20261207/garage/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
    }

    #[test]
    fn list_objects_v2_xml_parser_handles_truncation_and_entities() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>rs-auth-backups</Name>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok&amp;1</NextContinuationToken>
  <Contents><Key>backups/rs-auth-backup-20261207T020000Z.pgdump.enc</Key></Contents>
  <Contents><Key>erasure-ledger/a&amp;b.json</Key></Contents>
</ListBucketResult>"#;

        let page = parse_list_objects_v2(xml).unwrap();
        assert!(page.is_truncated);
        assert_eq!(page.next_continuation_token.as_deref(), Some("tok&1"));
        assert_eq!(
            page.keys,
            vec![
                "backups/rs-auth-backup-20261207T020000Z.pgdump.enc",
                "erasure-ledger/a&b.json",
            ]
        );
    }
}
