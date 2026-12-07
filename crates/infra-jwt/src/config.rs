use std::{env, fmt};

use redis::{Client, aio::ConnectionManager};

const MIN_SECRET_LEN: usize = 32;

#[derive(Debug)]
pub struct RedisConfig {
    pub url: String,
}

impl RedisConfig {
    pub fn from_env() -> Self {
        Self {
            url: format!(
                "redis://:{}@{}:{}",
                env::var("REDIS_PASSWORD").unwrap(),
                env::var("REDIS_HOST").unwrap(),
                env::var("REDIS_PORT").unwrap()
            ),
        }
    }

    pub async fn try_create_conn_manager(&self) -> Result<ConnectionManager, redis::RedisError> {
        let client = Client::open(self.url.as_str())?;
        ConnectionManager::new(client).await
    }

    pub async fn create_conn_manager(&self) -> ConnectionManager {
        self.try_create_conn_manager()
            .await
            .expect("Failed to connect to Redis")
    }
}

/// Env-parsing lives here rather than in the `rs-auth` bin crate because
/// `JwtConfig` is consumed exclusively by `JwtCrypto::from_config`
/// — matches the placement principle (env-parsing + concrete-resource
/// construction lives in the crate consuming that resource).
///
/// The JWT issuer (`iss`) is derived from `AUTH_PUBLIC_URL` (via
/// `AuthHostConfig::issuer()`) rather than a separate `JWT_ISSUER` env var so
/// minted tokens and `/.well-known/openid-configuration` cannot drift apart.
pub struct JwtConfig {
    secret_key: String,
    previous_secret_keys: Vec<String>,
    issuer: String,
    audience: String,
}

impl fmt::Debug for JwtConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtConfig")
            .field("secret_key", &"<redacted>")
            .field(
                "previous_secret_keys_count",
                &self.previous_secret_keys.len(),
            )
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .finish()
    }
}

impl JwtConfig {
    pub fn from_env(issuer: impl Into<String>) -> Self {
        let secret_key = env::var("JWT_SECRET_KEY").expect("JWT_SECRET_KEY must be set");
        let previous_secret_keys = match env::var("JWT_PREVIOUS_SECRET_KEYS") {
            Ok(raw) => parse_previous_secret_keys(&raw)
                .expect("Invalid JWT_PREVIOUS_SECRET_KEYS configuration"),
            Err(env::VarError::NotPresent) => Vec::new(),
            Err(env::VarError::NotUnicode(_)) => {
                panic!("JWT_PREVIOUS_SECRET_KEYS must be valid UTF-8")
            }
        };
        let audience = env::var("JWT_AUDIENCE").expect("JWT_AUDIENCE must be set");

        Self::new(secret_key, previous_secret_keys, issuer, audience)
            .expect("Invalid JWT configuration")
    }

    pub fn new(
        secret_key: impl Into<String>,
        previous_secret_keys: Vec<String>,
        issuer: impl Into<String>,
        audience: impl Into<String>,
    ) -> Result<Self, String> {
        let secret_key = secret_key.into();
        if secret_key.len() < MIN_SECRET_LEN {
            return Err(format!(
                "JWT_SECRET_KEY must be at least {MIN_SECRET_LEN} bytes"
            ));
        }

        let issuer = issuer.into();
        if issuer.trim().is_empty() {
            return Err("JWT issuer cannot be empty".into());
        }

        let audience = audience.into();
        if audience.trim().is_empty() {
            return Err("JWT_AUDIENCE cannot be empty".into());
        }

        for (idx, prev) in previous_secret_keys.iter().enumerate() {
            if prev.len() < MIN_SECRET_LEN {
                return Err(format!(
                    "JWT_PREVIOUS_SECRET_KEYS entry #{idx} must be at least {MIN_SECRET_LEN} bytes"
                ));
            }
            if prev == &secret_key {
                return Err(
                    "JWT_PREVIOUS_SECRET_KEYS must not repeat the active JWT_SECRET_KEY".into(),
                );
            }
            if previous_secret_keys[..idx]
                .iter()
                .any(|other| other == prev)
            {
                return Err("JWT_PREVIOUS_SECRET_KEYS contains duplicate entries".into());
            }
        }

        Ok(Self {
            secret_key,
            previous_secret_keys,
            issuer,
            audience,
        })
    }

    pub fn secret_key(&self) -> &[u8] {
        self.secret_key.as_bytes()
    }

    pub fn previous_secret_keys(&self) -> &[String] {
        &self.previous_secret_keys
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }
}

pub(crate) fn parse_previous_secret_keys(raw: &str) -> Result<Vec<String>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut keys = Vec::new();
    for (idx, part) in raw.split(',').enumerate() {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return Err(format!(
                "JWT_PREVIOUS_SECRET_KEYS entry #{idx} cannot be empty"
            ));
        }
        keys.push(trimmed.into());
    }
    Ok(keys)
}
