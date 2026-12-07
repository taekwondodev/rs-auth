use std::env;
use std::fmt;
use std::fs;

use anyhow::{Context, bail};
use domain_auth::{
    AccessMode, AuthRepository, AuthService, ClientType, ErasureLedger, SeedOAuthClientCommand,
    SessionStore, SigningAlg, TokenSigner,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedOAuthClientEntry {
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

impl fmt::Debug for SeedOAuthClientEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeedOAuthClientEntry")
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

#[derive(Clone, Default)]
pub struct StartupSeedConfig {
    pub bootstrap_admin_api_key: Option<String>,
    pub oauth_clients: Vec<SeedOAuthClientCommand>,
}

impl fmt::Debug for StartupSeedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartupSeedConfig")
            .field(
                "bootstrap_admin_api_key",
                &self.bootstrap_admin_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("oauth_clients", &self.oauth_clients)
            .finish()
    }
}

impl StartupSeedConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(
            |key| env::var(key).ok(),
            |path| {
                fs::read_to_string(path)
                    .with_context(|| format!("Failed to read OAUTH_SEED_CLIENTS_FILE '{path}'"))
            },
        )
    }

    pub(crate) fn from_lookup<F, R>(get_env: F, read_file: R) -> anyhow::Result<Self>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> anyhow::Result<String>,
    {
        let bootstrap_admin_api_key = get_env("ADMIN_BOOTSTRAP_API_KEY").filter(|v| !v.is_empty());

        let inline_json = get_env("OAUTH_SEED_CLIENTS").filter(|v| !v.trim().is_empty());
        let file_path = get_env("OAUTH_SEED_CLIENTS_FILE").filter(|v| !v.trim().is_empty());

        let raw_clients_json = match (inline_json, file_path) {
            (Some(_), Some(_)) => {
                bail!("Set either OAUTH_SEED_CLIENTS or OAUTH_SEED_CLIENTS_FILE, not both")
            }
            (Some(inline), None) => Some(inline),
            (None, Some(path)) => Some(read_file(&path)?),
            (None, None) => None,
        };

        let oauth_clients = match raw_clients_json {
            Some(json) => parse_seed_clients(&json)?,
            None => Vec::new(),
        };

        Ok(Self {
            bootstrap_admin_api_key,
            oauth_clients,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.bootstrap_admin_api_key.is_none() && self.oauth_clients.is_empty()
    }
}

pub fn parse_seed_clients(json: &str) -> anyhow::Result<Vec<SeedOAuthClientCommand>> {
    let entries: Vec<SeedOAuthClientEntry> =
        serde_json::from_str(json).context("Invalid OAuth client seed JSON")?;
    let mut commands = Vec::with_capacity(entries.len());

    for entry in entries {
        http::validation::validate_client_id(&entry.client_id)
            .map_err(|e| anyhow::anyhow!("Invalid seed client_id '{}': {e}", entry.client_id))?;
        http::validation::validate_client_name(&entry.name)
            .map_err(|e| anyhow::anyhow!("Invalid seed name for '{}': {e}", entry.client_id))?;
        http::validation::validate_redirect_uris(&entry.redirect_uris, "redirect_uris", false)
            .map_err(|e| {
                anyhow::anyhow!("Invalid seed redirect_uris for '{}': {e}", entry.client_id)
            })?;
        http::validation::validate_redirect_uris(
            &entry.post_logout_redirect_uris,
            "post_logout_redirect_uris",
            true,
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "Invalid seed post_logout_redirect_uris for '{}': {e}",
                entry.client_id
            )
        })?;

        commands.push(SeedOAuthClientCommand {
            client_id: entry.client_id,
            name: entry.name,
            redirect_uris: entry.redirect_uris,
            post_logout_redirect_uris: entry.post_logout_redirect_uris,
            access_mode: entry.access_mode,
            client_type: entry.client_type,
            signing_alg: entry.signing_alg,
            client_secret: entry.client_secret,
        });
    }

    Ok(commands)
}

pub async fn apply_startup_seed<R, T, S, E>(
    auth_service: &AuthService<R, T, S, E>,
    seed: StartupSeedConfig,
) -> anyhow::Result<()>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    if seed.is_empty() {
        return Ok(());
    }

    if let Some(raw_key) = seed.bootstrap_admin_api_key {
        let key = auth_service
            .seed_bootstrap_admin_key(&raw_key)
            .await
            .context("Failed to seed bootstrap Admin API key")?;
        if key.is_active() {
            tracing::info!(admin_key_id = %key.id, name = %key.name, "seed.admin_api_key_ready");
        } else {
            tracing::warn!(
                admin_key_id = %key.id,
                name = %key.name,
                revoked_at = ?key.revoked_at,
                "seed.admin_api_key_revoked"
            );
        }
    }

    let client_count = seed.oauth_clients.len();
    for cmd in seed.oauth_clients {
        let client_id = cmd.client_id.clone();
        let seeded = auth_service
            .seed_oauth_client(cmd)
            .await
            .with_context(|| format!("Failed to seed OAuth client '{client_id}'"))?;
        tracing::info!(
            client_id = %seeded.client_id,
            access_mode = %seeded.access_mode,
            client_type = %seeded.client_type,
            signing_alg = %seeded.signing_alg,
            "seed.oauth_client_ready"
        );
    }

    if client_count > 0 {
        tracing::info!(count = client_count, "seed.oauth_clients_completed");
    }

    Ok(())
}

#[cfg(test)]
mod tests;
