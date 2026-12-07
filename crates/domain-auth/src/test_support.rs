//! Shared in-memory test fakes for `domain-auth`, `http`, and composition-root
//! integration tests. Eliminates duplicated 40+ method stubs across test files.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use domain_shared::UserId;
use jiff::Timestamp;
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use crate::{
    AccessMode, AccessTokenClaims, AccountExport, AdminApiKey, AdminKeyStore,
    AuthCodeConsumeOutcome, AuthService, AuthorizationCodeRecord, ClientContext, ClientType,
    ConnectedApp, Credential, DomainError, ErasureLedger, IdTokenClaims, NewOAuthClient,
    OAuthClient, OAuthClientPatch, OAuthClientStore, OAuthRefreshContext, OAuthTokenParams,
    OAuthTokenSet, PublicJwk, RecoveryCodeRecord, RecoveryExportSummary, RecoveryLockout,
    RecoveryState, RefreshTokenClaims, RegistrationOutcome, RotateSessionParams, SessionAudience,
    SessionStore, SigningAlg, TokenPair, TokenSigner, User, UserStore, VerifySessionParams,
    WebAuthnChallenge,
    admin_crypto::{hash_api_key, hash_client_secret},
};

/// Shorthand for an `AuthService` wired with the shared in-memory test fakes.
pub type TestAuthService =
    AuthService<InMemoryRepo, FakeTokenSigner, InMemorySessionStore, FakeErasureLedger>;

/// Shared operation log for asserting exact cross-port call ordering.
#[derive(Default)]
pub struct CallLog {
    events: Mutex<Vec<&'static str>>,
}

impl CallLog {
    pub fn push(&self, event: &'static str) {
        self.events.lock().unwrap().push(event);
    }

    pub fn snapshot(&self) -> Vec<&'static str> {
        self.events.lock().unwrap().clone()
    }
}

/// Recorded entry stored in [`FakeErasureLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedErasure {
    pub user_id: UserId,
    pub deleted_at: Timestamp,
}

/// In-memory `ErasureLedger` fake supporting failure injection and cross-port
/// call-order tracking.
#[derive(Default)]
pub struct FakeErasureLedger {
    pub records: Mutex<Vec<RecordedErasure>>,
    pub fail_writes: Mutex<bool>,
    pub call_log: Option<Arc<CallLog>>,
}

impl FakeErasureLedger {
    pub fn with_call_log(call_log: Arc<CallLog>) -> Self {
        Self {
            call_log: Some(call_log),
            ..Self::default()
        }
    }

    pub fn recorded_user_ids(&self) -> Vec<UserId> {
        self.records
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.user_id)
            .collect()
    }
}

impl ErasureLedger for FakeErasureLedger {
    async fn record_erasure(
        &self,
        user_id: UserId,
        deleted_at: Timestamp,
    ) -> Result<(), DomainError> {
        if let Some(log) = &self.call_log {
            log.push("record_erasure");
        }
        if *self.fail_writes.lock().unwrap() {
            return Err(DomainError::Internal(anyhow::anyhow!(
                "simulated erasure ledger write failure"
            )));
        }
        self.records.lock().unwrap().push(RecordedErasure {
            user_id,
            deleted_at,
        });
        Ok(())
    }
}

/// Faithful in-memory implementation of `UserStore` + `OAuthClientStore` +
/// `AdminKeyStore` (`AuthRepository`) for fast unit and router tests.
#[derive(Default)]
pub struct InMemoryRepo {
    pub users: Mutex<HashMap<UserId, User>>,
    pub credentials: Mutex<HashMap<UserId, Vec<Credential>>>,
    pub passkeys: Mutex<HashMap<UserId, Vec<Passkey>>>,
    pub recovery: Mutex<HashMap<UserId, RecoveryState>>,
    pub clients: Mutex<HashMap<String, OAuthClient>>,
    pub app_access: Mutex<HashSet<(UserId, String)>>,
    pub app_access_granted_at: Mutex<HashMap<(UserId, String), Timestamp>>,
    pub admin_keys: Mutex<HashMap<Vec<u8>, AdminApiKey>>,
    pub get_user_by_id_calls: AtomicUsize,
    pub get_oauth_client_calls: AtomicUsize,
    pub has_user_app_access_calls: AtomicUsize,
    pub get_oauth_refresh_context_calls: AtomicUsize,
    pub call_log: Option<Arc<CallLog>>,
}

impl InMemoryRepo {
    pub fn seed_user(&self, username: &str, is_active: bool) -> User {
        let now = Timestamp::now();
        let user = User {
            id: UserId::new(Uuid::new_v4()),
            username: username.to_owned(),
            status: "active".into(),
            created_at: now,
            updated_at: now,
            is_active,
        };
        self.users.lock().unwrap().insert(user.id, user.clone());
        user
    }

    pub fn total_credentials(&self) -> usize {
        self.credentials
            .lock()
            .unwrap()
            .values()
            .map(Vec::len)
            .sum()
    }

    pub fn insert_user(&self, user: User) {
        self.users.lock().unwrap().insert(user.id, user);
    }

    pub fn insert_admin_key(&self, raw_key: &str, scopes: &[&str], revoked: bool) -> AdminApiKey {
        let now = Timestamp::now();
        let hash = hash_api_key(raw_key);
        let key = AdminApiKey {
            id: Uuid::new_v4(),
            name: "test-key".into(),
            key_hash: hash.clone(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            revoked_at: revoked.then_some(now),
            created_at: now,
        };
        self.admin_keys.lock().unwrap().insert(hash, key.clone());
        key
    }

    pub fn seed_client(
        &self,
        client_id: &str,
        redirect_uri: &str,
        post_logout_uri: Option<&str>,
        access_mode: AccessMode,
        client_type: ClientType,
        secret: Option<&str>,
    ) -> OAuthClient {
        let now = Timestamp::now();
        let client = OAuthClient {
            client_id: client_id.to_owned(),
            name: format!("Client {client_id}"),
            redirect_uris: vec![redirect_uri.to_owned()],
            post_logout_redirect_uris: post_logout_uri.into_iter().map(str::to_owned).collect(),
            access_mode,
            client_type,
            signing_alg: SigningAlg::EdDsa,
            client_secret_hash: secret.map(hash_client_secret),
            created_at: now,
            updated_at: now,
        };
        self.clients
            .lock()
            .unwrap()
            .insert(client_id.to_owned(), client.clone());
        client
    }
}

impl UserStore for InMemoryRepo {
    async fn create_user(&self, username: &str) -> Result<RegistrationOutcome, DomainError> {
        let mut users = self.users.lock().unwrap();
        if let Some(existing) = users.values().find(|u| u.username == username).cloned() {
            if existing.status == "active" {
                return Err(DomainError::Conflict("Username already exists"));
            }
            return Ok(RegistrationOutcome::Resumed(existing));
        }
        let now = Timestamp::now();
        let user = User {
            id: UserId::new(Uuid::new_v4()),
            username: username.to_owned(),
            status: "pending".into(),
            created_at: now,
            updated_at: now,
            is_active: true,
        };
        users.insert(user.id, user.clone());
        Ok(RegistrationOutcome::Created(user))
    }

    async fn get_user_by_id(&self, user_id: UserId) -> Result<Option<User>, DomainError> {
        self.get_user_by_id_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.users.lock().unwrap().get(&user_id).cloned())
    }

    async fn get_active_user_with_credential(
        &self,
        username: &str,
    ) -> Result<(User, Vec<Passkey>), DomainError> {
        let user = self
            .users
            .lock()
            .unwrap()
            .values()
            .find(|u| u.username == username && u.is_active && u.status == "active")
            .cloned()
            .ok_or(DomainError::Unauthorized("user or credentials not found"))?;
        let passkeys = self
            .passkeys
            .lock()
            .unwrap()
            .get(&user.id)
            .cloned()
            .unwrap_or_default();
        if passkeys.is_empty() {
            return Err(DomainError::Unauthorized("user or credentials not found"));
        }
        Ok((user, passkeys))
    }

    async fn get_active_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<User>, DomainError> {
        Ok(self
            .users
            .lock()
            .unwrap()
            .values()
            .find(|u| u.username == username && u.is_active && u.status == "active")
            .cloned())
    }

    async fn set_user_active(
        &self,
        user_id: UserId,
        is_active: bool,
    ) -> Result<Option<User>, DomainError> {
        let mut users = self.users.lock().unwrap();
        let Some(user) = users.get_mut(&user_id) else {
            return Ok(None);
        };
        user.is_active = is_active;
        user.updated_at = Timestamp::now();
        Ok(Some(user.clone()))
    }

    async fn list_credentials(&self, user_id: UserId) -> Result<Vec<Credential>, DomainError> {
        Ok(self
            .credentials
            .lock()
            .unwrap()
            .get(&user_id)
            .cloned()
            .unwrap_or_default())
    }

    async fn store_credential(
        &self,
        user_id: UserId,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> Result<(), DomainError> {
        self.credentials
            .lock()
            .unwrap()
            .entry(user_id)
            .or_default()
            .push(Credential {
                id: passkey.cred_id().as_slice().to_vec(),
                name: name.map(str::to_owned),
                created_at: Timestamp::now(),
                last_used_at: None,
            });
        self.passkeys
            .lock()
            .unwrap()
            .entry(user_id)
            .or_default()
            .push(passkey.clone());
        Ok(())
    }

    async fn remove_credential(&self, user_id: UserId, cred_id: &[u8]) -> Result<(), DomainError> {
        let mut creds = self.credentials.lock().unwrap();
        let Some(list) = creds.get_mut(&user_id) else {
            return Err(DomainError::NotFound("Credential not found"));
        };
        let Some(pos) = list.iter().position(|c| c.id.as_slice() == cred_id) else {
            return Err(DomainError::NotFound("Credential not found"));
        };
        if list.len() <= 1 {
            return Err(DomainError::Conflict("Cannot remove the last credential"));
        }
        list.remove(pos);
        Ok(())
    }

    async fn update_credential(
        &self,
        _cred_id: &[u8],
        _new_counter: u32,
    ) -> Result<(), DomainError> {
        Ok(())
    }

    async fn complete_registration(
        &self,
        user_id: UserId,
        _username: &str,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> Result<(), DomainError> {
        {
            let mut users = self.users.lock().unwrap();
            let Some(user) = users.get_mut(&user_id) else {
                return Err(DomainError::Conflict("Registration already completed"));
            };
            if user.status != "pending" || !user.is_active {
                return Err(DomainError::Conflict("Registration already completed"));
            }
            user.status = "active".into();
        }
        self.store_credential(user_id, passkey, name).await
    }

    async fn replace_recovery_batch(
        &self,
        user_id: UserId,
        codes: &[RecoveryCodeRecord],
        last_rotated_at: Timestamp,
    ) -> Result<(), DomainError> {
        self.recovery.lock().unwrap().insert(
            user_id,
            RecoveryState {
                codes: codes.to_vec(),
                lockout: RecoveryLockout::default(),
                last_rotated_at: Some(last_rotated_at),
            },
        );
        Ok(())
    }

    async fn get_recovery_state(
        &self,
        user_id: UserId,
    ) -> Result<Option<RecoveryState>, DomainError> {
        Ok(self.recovery.lock().unwrap().get(&user_id).cloned())
    }

    async fn complete_recovery(
        &self,
        user_id: UserId,
        _username: &str,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> Result<(), DomainError> {
        let active = self
            .users
            .lock()
            .unwrap()
            .get(&user_id)
            .is_some_and(|u| u.is_active);
        if !active {
            return Err(DomainError::Unauthorized("invalid recovery code"));
        }
        let had_codes = self
            .recovery
            .lock()
            .unwrap()
            .remove(&user_id)
            .is_some_and(|state| !state.codes.is_empty());
        if !had_codes {
            return Err(DomainError::Unauthorized("invalid recovery code"));
        }
        self.store_credential(user_id, passkey, name).await?;
        Ok(())
    }

    async fn set_recovery_lockout(
        &self,
        user_id: UserId,
        lockout: &RecoveryLockout,
    ) -> Result<(), DomainError> {
        if let Some(state) = self.recovery.lock().unwrap().get_mut(&user_id) {
            state.lockout = lockout.clone();
        }
        Ok(())
    }

    async fn record_failed_recovery_attempt(
        &self,
        user_id: UserId,
    ) -> Result<RecoveryLockout, DomainError> {
        let mut recovery = self.recovery.lock().unwrap();
        let Some(state) = recovery.get_mut(&user_id) else {
            return Ok(RecoveryLockout::default());
        };
        state.lockout.attempts += 1;
        let attempts = state.lockout.attempts;
        if attempts >= crate::recovery::LOCKOUT_THRESHOLD {
            let beyond = attempts.saturating_sub(crate::recovery::LOCKOUT_THRESHOLD);
            let secs = 30u32.checked_shl(beyond).unwrap_or(u32::MAX).min(3600);
            state.lockout.locked_until =
                Some(Timestamp::now() + jiff::SignedDuration::from_secs(i64::from(secs)));
        }
        Ok(state.lockout.clone())
    }

    async fn get_user_export(&self, user_id: UserId) -> Result<Option<AccountExport>, DomainError> {
        let Some(user) = self.users.lock().unwrap().get(&user_id).cloned() else {
            return Ok(None);
        };
        let credentials = self
            .credentials
            .lock()
            .unwrap()
            .get(&user_id)
            .cloned()
            .unwrap_or_default();
        let recovery_codes = match self.recovery.lock().unwrap().get(&user_id) {
            Some(state) => {
                let total_count = state.codes.len();
                let remaining_count = state.codes.iter().filter(|c| !c.used).count();
                RecoveryExportSummary {
                    configured: total_count > 0,
                    remaining_count,
                    total_count,
                    last_rotated_at: state.last_rotated_at,
                }
            }
            None => RecoveryExportSummary {
                configured: false,
                remaining_count: 0,
                total_count: 0,
                last_rotated_at: None,
            },
        };
        let clients = self.clients.lock().unwrap();
        let granted_at_map = self.app_access_granted_at.lock().unwrap();
        let mut connected_apps: Vec<ConnectedApp> = self
            .app_access
            .lock()
            .unwrap()
            .iter()
            .filter(|(uid, _)| *uid == user_id)
            .filter_map(|(_, cid)| {
                let client = clients.get(cid)?;
                let granted_at = granted_at_map
                    .get(&(user_id, cid.clone()))
                    .copied()
                    .unwrap_or(user.created_at);
                Some(ConnectedApp {
                    client_id: client.client_id.clone(),
                    client_name: client.name.clone(),
                    granted_at,
                })
            })
            .collect();
        connected_apps.sort_by(|a, b| a.client_id.cmp(&b.client_id));

        Ok(Some(AccountExport {
            user,
            credentials,
            recovery_codes,
            connected_apps,
            exported_at: Timestamp::now(),
        }))
    }

    async fn delete_user(&self, user_id: UserId) -> Result<bool, DomainError> {
        if let Some(log) = &self.call_log {
            log.push("delete_user");
        }
        let removed = self.users.lock().unwrap().remove(&user_id).is_some();
        if removed {
            self.credentials.lock().unwrap().remove(&user_id);
            self.passkeys.lock().unwrap().remove(&user_id);
            self.recovery.lock().unwrap().remove(&user_id);
            self.app_access
                .lock()
                .unwrap()
                .retain(|(uid, _)| *uid != user_id);
            self.app_access_granted_at
                .lock()
                .unwrap()
                .retain(|(uid, _), _| *uid != user_id);
        }
        Ok(removed)
    }

    async fn prune_expired_pending_users(&self, max_age_secs: i64) -> Result<u64, DomainError> {
        let cutoff = Timestamp::now() - jiff::SignedDuration::from_secs(max_age_secs);
        let mut users = self.users.lock().unwrap();
        let before = users.len();
        users.retain(|_, u| !(u.status == "pending" && u.created_at < cutoff));
        Ok((before - users.len()) as u64)
    }
}

impl OAuthClientStore for InMemoryRepo {
    async fn create_oauth_client(
        &self,
        client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        let mut clients = self.clients.lock().unwrap();
        if clients.contains_key(&client.client_id) {
            return Err(DomainError::Conflict("OAuth client already exists"));
        }
        let now = Timestamp::now();
        let created = OAuthClient {
            client_id: client.client_id.clone(),
            name: client.name.clone(),
            redirect_uris: client.redirect_uris.clone(),
            post_logout_redirect_uris: client.post_logout_redirect_uris.clone(),
            access_mode: client.access_mode,
            client_type: client.client_type,
            signing_alg: client.signing_alg,
            client_secret_hash: client.client_secret_hash.clone(),
            created_at: now,
            updated_at: now,
        };
        clients.insert(created.client_id.clone(), created.clone());
        Ok(created)
    }

    async fn upsert_seed_oauth_client(
        &self,
        client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        let mut clients = self.clients.lock().unwrap();
        let now = Timestamp::now();
        let created_at = clients
            .get(&client.client_id)
            .map_or(now, |existing| existing.created_at);
        let upserted = OAuthClient {
            client_id: client.client_id.clone(),
            name: client.name.clone(),
            redirect_uris: client.redirect_uris.clone(),
            post_logout_redirect_uris: client.post_logout_redirect_uris.clone(),
            access_mode: client.access_mode,
            client_type: client.client_type,
            signing_alg: client.signing_alg,
            client_secret_hash: client.client_secret_hash.clone(),
            created_at,
            updated_at: now,
        };
        clients.insert(upserted.client_id.clone(), upserted.clone());
        Ok(upserted)
    }

    async fn get_oauth_client(&self, client_id: &str) -> Result<Option<OAuthClient>, DomainError> {
        self.get_oauth_client_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.clients.lock().unwrap().get(client_id).cloned())
    }

    async fn list_oauth_clients(&self) -> Result<Vec<OAuthClient>, DomainError> {
        let mut items: Vec<_> = self.clients.lock().unwrap().values().cloned().collect();
        items.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        Ok(items)
    }

    async fn update_oauth_client(
        &self,
        client_id: &str,
        patch: &OAuthClientPatch,
    ) -> Result<Option<OAuthClient>, DomainError> {
        let mut clients = self.clients.lock().unwrap();
        let Some(existing) = clients.get_mut(client_id) else {
            return Ok(None);
        };
        if let Some(ref name) = patch.name {
            existing.name = name.clone();
        }
        if let Some(ref uris) = patch.redirect_uris {
            existing.redirect_uris = uris.clone();
        }
        if let Some(ref uris) = patch.post_logout_redirect_uris {
            existing.post_logout_redirect_uris = uris.clone();
        }
        if let Some(mode) = patch.access_mode {
            existing.access_mode = mode;
        }
        if let Some(alg) = patch.signing_alg {
            existing.signing_alg = alg;
        }
        existing.updated_at = Timestamp::now();
        Ok(Some(existing.clone()))
    }

    async fn delete_oauth_client(&self, client_id: &str) -> Result<bool, DomainError> {
        let removed = self.clients.lock().unwrap().remove(client_id).is_some();
        if removed {
            self.app_access
                .lock()
                .unwrap()
                .retain(|(_, cid)| cid != client_id);
        }
        Ok(removed)
    }

    async fn grant_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> Result<(), DomainError> {
        let key = (user_id, client_id.to_owned());
        self.app_access.lock().unwrap().insert(key.clone());
        self.app_access_granted_at
            .lock()
            .unwrap()
            .entry(key)
            .or_insert_with(Timestamp::now);
        Ok(())
    }

    async fn revoke_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> Result<(), DomainError> {
        let key = (user_id, client_id.to_owned());
        self.app_access.lock().unwrap().remove(&key);
        self.app_access_granted_at.lock().unwrap().remove(&key);
        Ok(())
    }

    async fn has_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> Result<bool, DomainError> {
        self.has_user_app_access_calls
            .fetch_add(1, Ordering::Relaxed);
        Ok(self
            .app_access
            .lock()
            .unwrap()
            .contains(&(user_id, client_id.to_owned())))
    }

    async fn get_oauth_refresh_context(
        &self,
        client_id: &str,
        user_id: UserId,
    ) -> Result<Option<OAuthRefreshContext>, DomainError> {
        self.get_oauth_refresh_context_calls
            .fetch_add(1, Ordering::Relaxed);
        let Some(client) = self.clients.lock().unwrap().get(client_id).cloned() else {
            return Ok(None);
        };
        let user = self.users.lock().unwrap().get(&user_id).cloned();
        let has_app_access = self
            .app_access
            .lock()
            .unwrap()
            .contains(&(user_id, client_id.to_owned()));
        Ok(Some(OAuthRefreshContext {
            client,
            user,
            has_app_access,
        }))
    }
}

impl AdminKeyStore for InMemoryRepo {
    async fn get_admin_api_key_by_hash(
        &self,
        key_hash: &[u8],
    ) -> Result<Option<AdminApiKey>, DomainError> {
        Ok(self.admin_keys.lock().unwrap().get(key_hash).cloned())
    }

    async fn upsert_bootstrap_admin_key(
        &self,
        name: &str,
        key_hash: &[u8],
        scopes: &[String],
    ) -> Result<AdminApiKey, DomainError> {
        let mut keys = self.admin_keys.lock().unwrap();
        if let Some(existing) = keys.get(key_hash).cloned() {
            return Ok(existing);
        }
        let key = AdminApiKey {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            key_hash: key_hash.to_vec(),
            scopes: scopes.to_vec(),
            revoked_at: None,
            created_at: Timestamp::now(),
        };
        keys.insert(key_hash.to_vec(), key.clone());
        Ok(key)
    }
}

/// Deterministic JSON-backed `TokenSigner` for tests that do not need real
/// cryptographic signatures (e.g., `domain-auth` and `http` unit tests).
pub struct FakeTokenSigner {
    pub issuer: String,
    pub sso_aud: String,
    pub jwks: Vec<PublicJwk>,
    pub algs: Vec<SigningAlg>,
}

impl Default for FakeTokenSigner {
    fn default() -> Self {
        Self {
            issuer: "https://auth.example.com".into(),
            sso_aud: "https://auth.example.com".into(),
            jwks: vec![PublicJwk::Okp {
                kid: "test-kid".into(),
                alg: SigningAlg::EdDsa,
                crv: "Ed25519",
                x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            }],
            algs: vec![SigningAlg::EdDsa],
        }
    }
}

impl FakeTokenSigner {
    pub fn encode_access_token(&self, claims: &AccessTokenClaims) -> String {
        format!("at:{}", serde_json::to_string(claims).unwrap())
    }

    pub fn encode_refresh_token(&self, claims: &RefreshTokenClaims) -> String {
        format!("rt:{}", serde_json::to_string(claims).unwrap())
    }

    pub fn encode_id_token(&self, claims: &IdTokenClaims) -> String {
        format!("id:{}", serde_json::to_string(claims).unwrap())
    }
}

impl TokenSigner for FakeTokenSigner {
    fn mint_sso_pair(&self, user_id: UserId, username: &str, family_id: Option<&str>) -> TokenPair {
        let access_claims = AccessTokenClaims::new(
            user_id,
            username.to_owned(),
            &self.issuer,
            &self.sso_aud,
            Duration::from_secs(300),
        );
        let refresh_claims = RefreshTokenClaims::new(
            user_id,
            username.to_owned(),
            family_id.map(str::to_owned),
            &self.issuer,
            &self.sso_aud,
            Duration::from_secs(86_400),
        );
        let access_token = self.encode_access_token(&access_claims);
        let refresh_token = self.encode_refresh_token(&refresh_claims);
        TokenPair {
            access_token,
            refresh_token,
            refresh_jti: refresh_claims.jti,
            refresh_family_id: refresh_claims.family_id,
            refresh_exp: refresh_claims.exp,
        }
    }

    async fn mint_oauth_tokens(
        &self,
        params: &OAuthTokenParams<'_>,
    ) -> Result<OAuthTokenSet, DomainError> {
        let access_claims = AccessTokenClaims::new(
            params.user_id,
            params.username.to_owned(),
            &self.issuer,
            params.client_id,
            Duration::from_secs(300),
        );
        let id_token = params.include_id_token.then(|| {
            let id_claims = IdTokenClaims::new(
                params.user_id,
                params.username.to_owned(),
                &self.issuer,
                params.client_id,
                Duration::from_secs(300),
                params.nonce.map(str::to_owned),
            );
            self.encode_id_token(&id_claims)
        });
        let refresh_claims = RefreshTokenClaims::new(
            params.user_id,
            params.username.to_owned(),
            Some(params.family_id.to_owned()),
            &self.issuer,
            params.client_id,
            Duration::from_secs(86_400),
        );
        Ok(OAuthTokenSet {
            access_token: format!(
                "oauth_at:{}",
                serde_json::to_string(&access_claims).unwrap()
            ),
            id_token,
            refresh_token: self.encode_refresh_token(&refresh_claims),
            expires_in: 300,
            refresh_jti: refresh_claims.jti,
            refresh_family_id: refresh_claims.family_id,
            refresh_exp: refresh_claims.exp,
        })
    }

    async fn verify_access(&self, token: &str) -> Result<AccessTokenClaims, DomainError> {
        let raw = token
            .strip_prefix("at:")
            .ok_or(DomainError::Unauthorized("Invalid token"))?;
        let claims: AccessTokenClaims =
            serde_json::from_str(raw).map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        if claims.exp <= Timestamp::now().as_second() {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        Ok(claims)
    }

    fn decode_refresh(
        &self,
        token: &str,
        validate_exp: bool,
    ) -> Result<RefreshTokenClaims, DomainError> {
        let raw = token
            .strip_prefix("rt:")
            .ok_or(DomainError::Unauthorized("Invalid token"))?;
        let claims: RefreshTokenClaims =
            serde_json::from_str(raw).map_err(|_| DomainError::Unauthorized("Invalid token"))?;
        if validate_exp && claims.exp <= Timestamp::now().as_second() {
            return Err(DomainError::Unauthorized("Invalid token"));
        }
        Ok(claims)
    }

    async fn decode_id_token_hint(&self, token: &str) -> Result<IdTokenClaims, DomainError> {
        let raw = token
            .strip_prefix("id:")
            .ok_or(DomainError::Unauthorized("Invalid token"))?;
        serde_json::from_str(raw).map_err(|_| DomainError::Unauthorized("Invalid token"))
    }

    fn sso_audience(&self) -> &str {
        &self.sso_aud
    }

    fn public_jwks(&self) -> &[PublicJwk] {
        &self.jwks
    }

    fn supported_signing_algs(&self) -> &[SigningAlg] {
        &self.algs
    }
}

#[derive(Clone)]
struct StoredSession {
    user_id: UserId,
    binding: String,
    family_id: String,
    issued_at_ms: i64,
}

#[derive(Clone)]
enum StoredAuthCode {
    Pending {
        record: AuthorizationCodeRecord,
        ttl_secs: u64,
    },
    Consumed {
        user_id: UserId,
        family_id: String,
    },
}

/// Faithful in-memory implementation of `SessionStore` mirroring the Redis Lua
/// semantics (family head tracking, reuse detection, scoped revocation, auth
/// code tombstones, and single-use WebAuthn challenges).
#[derive(Default)]
pub struct InMemorySessionStore {
    sessions: Mutex<HashMap<String, StoredSession>>,
    families: Mutex<HashMap<String, (String, UserId, String)>>,
    revoked_families_set: Mutex<HashSet<String>>,
    user_revoked_before: Mutex<HashMap<UserId, i64>>,
    auth_codes: Mutex<HashMap<String, StoredAuthCode>>,
    pub webauthn_challenges: Mutex<HashMap<Uuid, WebAuthnChallenge>>,
    pub revoked_families: Mutex<Vec<(UserId, String)>>,
    pub revoked_users: Mutex<Vec<UserId>>,
    pub verify_session_binding_calls: AtomicUsize,
    pub rotate_session_calls: AtomicUsize,
    pub call_log: Option<Arc<CallLog>>,
}

impl InMemorySessionStore {
    pub fn with_call_log(call_log: Arc<CallLog>) -> Self {
        Self {
            call_log: Some(call_log),
            ..Self::default()
        }
    }

    fn binding_str(audience: SessionAudience<'_>) -> String {
        match audience {
            SessionAudience::CentralSso => "sso".into(),
            SessionAudience::OAuthClient(cid) => format!("client:{cid}"),
        }
    }

    /// Seeds a central SSO refresh token via `signer` and stores its live
    /// session in `self`, returning the encoded refresh token.
    pub fn issue_sso_cookie(&self, signer: &impl TokenSigner, user: &User) -> String {
        let pair = signer.mint_sso_pair(user.id, &user.username, None);
        self.store_session_sync(
            user.id,
            &pair.refresh_jti,
            &pair.refresh_family_id,
            SessionAudience::CentralSso,
        );
        pair.refresh_token
    }

    pub fn store_session_sync(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
        audience: SessionAudience<'_>,
    ) {
        let binding = Self::binding_str(audience);
        self.sessions.lock().unwrap().insert(
            jti.to_owned(),
            StoredSession {
                user_id,
                binding: binding.clone(),
                family_id: family_id.to_owned(),
                issued_at_ms: Timestamp::now().as_millisecond(),
            },
        );
        self.families
            .lock()
            .unwrap()
            .insert(family_id.to_owned(), (jti.to_owned(), user_id, binding));
    }

    pub fn sso_session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.binding == "sso")
            .count()
    }

    pub fn has_any_auth_codes(&self) -> bool {
        !self.auth_codes.lock().unwrap().is_empty()
    }

    pub fn pending_auth_code(&self, code_hash: &str) -> Option<(AuthorizationCodeRecord, u64)> {
        match self.auth_codes.lock().unwrap().get(code_hash) {
            Some(StoredAuthCode::Pending { record, ttl_secs }) => Some((record.clone(), *ttl_secs)),
            _ => None,
        }
    }

    fn revoke_family_sync(&self, user_id: UserId, family_id: &str) {
        self.revoked_families
            .lock()
            .unwrap()
            .push((user_id, family_id.to_owned()));
        self.revoked_families_set
            .lock()
            .unwrap()
            .insert(family_id.to_owned());
        if let Some((head_jti, _, _)) = self.families.lock().unwrap().remove(family_id) {
            self.sessions.lock().unwrap().remove(&head_jti);
        }
    }
}

impl SessionStore for InMemorySessionStore {
    async fn store_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
        audience: SessionAudience<'_>,
        _exp: i64,
    ) -> Result<(), DomainError> {
        if self
            .revoked_families_set
            .lock()
            .unwrap()
            .contains(family_id)
        {
            return Err(DomainError::Unauthorized(
                "Session family was already revoked",
            ));
        }
        self.store_session_sync(user_id, jti, family_id, audience);
        Ok(())
    }

    async fn verify_session_binding(
        &self,
        params: &VerifySessionParams<'_>,
        _client: &ClientContext,
    ) -> Result<(), DomainError> {
        self.verify_session_binding_calls
            .fetch_add(1, Ordering::Relaxed);
        let expected_binding = Self::binding_str(params.audience);
        let valid = {
            let sessions = self.sessions.lock().unwrap();
            let families = self.families.lock().unwrap();
            let cutoffs = self.user_revoked_before.lock().unwrap();
            sessions.get(params.jti).is_some_and(|s| {
                let not_cut = cutoffs
                    .get(&params.user_id)
                    .is_none_or(|&cutoff| s.issued_at_ms > cutoff);
                let fam_ok = families.get(params.family_id).is_some_and(|(hj, uid, b)| {
                    hj == params.jti && *uid == params.user_id && b == &expected_binding
                });
                not_cut
                    && fam_ok
                    && s.user_id == params.user_id
                    && s.binding == expected_binding
                    && s.family_id == params.family_id
            })
        };

        if valid {
            Ok(())
        } else {
            self.revoke_family_sync(params.user_id, params.family_id);
            Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ))
        }
    }

    async fn rotate_session(
        &self,
        params: &RotateSessionParams<'_>,
        _client: &ClientContext,
    ) -> Result<(), DomainError> {
        self.rotate_session_calls.fetch_add(1, Ordering::Relaxed);
        let expected_binding = Self::binding_str(params.audience);
        let ok = {
            let mut sessions = self.sessions.lock().unwrap();
            let mut families = self.families.lock().unwrap();
            let revoked = self.revoked_families_set.lock().unwrap();
            let cutoffs = self.user_revoked_before.lock().unwrap();

            let valid = !revoked.contains(params.family_id)
                && sessions.get(params.old_jti).is_some_and(|s| {
                    let not_cut = cutoffs
                        .get(&params.user_id)
                        .is_none_or(|&cutoff| s.issued_at_ms > cutoff);
                    not_cut
                        && s.user_id == params.user_id
                        && s.binding == expected_binding
                        && s.family_id == params.family_id
                })
                && families
                    .get(params.family_id)
                    .is_some_and(|(head, uid, b)| {
                        head == params.old_jti && *uid == params.user_id && b == &expected_binding
                    });

            if valid {
                sessions.remove(params.old_jti);
                sessions.insert(
                    params.new_jti.to_owned(),
                    StoredSession {
                        user_id: params.user_id,
                        binding: expected_binding.clone(),
                        family_id: params.family_id.to_owned(),
                        issued_at_ms: Timestamp::now().as_millisecond(),
                    },
                );
                families.insert(
                    params.family_id.to_owned(),
                    (params.new_jti.to_owned(), params.user_id, expected_binding),
                );
                true
            } else {
                false
            }
        };

        if ok {
            Ok(())
        } else {
            self.revoke_family_sync(params.user_id, params.family_id);
            Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ))
        }
    }

    async fn revoke_session(
        &self,
        _user_id: UserId,
        jti: &str,
        family_id: &str,
    ) -> Result<(), DomainError> {
        self.sessions.lock().unwrap().remove(jti);
        self.families.lock().unwrap().remove(family_id);
        Ok(())
    }

    async fn revoke_family(&self, user_id: UserId, family_id: &str) -> Result<(), DomainError> {
        self.revoke_family_sync(user_id, family_id);
        Ok(())
    }

    async fn revoke_oauth_family(
        &self,
        user_id: UserId,
        family_id: &str,
        client_id: &str,
    ) -> Result<(), DomainError> {
        let expected_binding = Self::binding_str(SessionAudience::OAuthClient(client_id));
        let matches = self
            .families
            .lock()
            .unwrap()
            .get(family_id)
            .is_some_and(|(_, uid, b)| *uid == user_id && b == &expected_binding);
        if matches {
            self.revoke_family_sync(user_id, family_id);
        }
        Ok(())
    }

    async fn revoke_user_sessions(&self, user_id: UserId) -> Result<(), DomainError> {
        if let Some(log) = &self.call_log {
            log.push("revoke_user_sessions");
        }
        self.revoked_users.lock().unwrap().push(user_id);
        self.user_revoked_before
            .lock()
            .unwrap()
            .insert(user_id, Timestamp::now().as_millisecond());
        let fams: Vec<String> = self
            .families
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, (_, uid, _))| *uid == user_id)
            .map(|(fid, _)| fid.clone())
            .collect();
        for fid in fams {
            self.revoke_family_sync(user_id, &fid);
        }
        Ok(())
    }

    async fn store_authorization_code(
        &self,
        code_hash: &str,
        record: &AuthorizationCodeRecord,
        ttl_secs: u64,
    ) -> Result<(), DomainError> {
        self.auth_codes.lock().unwrap().insert(
            code_hash.to_owned(),
            StoredAuthCode::Pending {
                record: record.clone(),
                ttl_secs,
            },
        );
        Ok(())
    }

    async fn consume_authorization_code(
        &self,
        code_hash: &str,
        family_id: &str,
    ) -> Result<AuthCodeConsumeOutcome, DomainError> {
        let mut codes = self.auth_codes.lock().unwrap();
        let Some(entry) = codes.get(code_hash).cloned() else {
            return Ok(AuthCodeConsumeOutcome::NotFound);
        };
        match entry {
            StoredAuthCode::Pending { record: rec, .. } => {
                if let Some(&cutoff) = self.user_revoked_before.lock().unwrap().get(&rec.user_id)
                    && rec.issued_at_ms <= cutoff
                {
                    codes.remove(code_hash);
                    return Ok(AuthCodeConsumeOutcome::NotFound);
                }
                codes.insert(
                    code_hash.to_owned(),
                    StoredAuthCode::Consumed {
                        user_id: rec.user_id,
                        family_id: family_id.to_owned(),
                    },
                );
                Ok(AuthCodeConsumeOutcome::Consumed(rec))
            }
            StoredAuthCode::Consumed { user_id, family_id } => {
                Ok(AuthCodeConsumeOutcome::Replayed { user_id, family_id })
            }
        }
    }

    async fn store_webauthn_challenge(
        &self,
        session_id: Uuid,
        challenge: &WebAuthnChallenge,
        _ttl_secs: u64,
    ) -> Result<(), DomainError> {
        self.webauthn_challenges
            .lock()
            .unwrap()
            .insert(session_id, challenge.clone());
        Ok(())
    }

    async fn consume_webauthn_challenge(
        &self,
        session_id: Uuid,
    ) -> Result<Option<WebAuthnChallenge>, DomainError> {
        Ok(self.webauthn_challenges.lock().unwrap().remove(&session_id))
    }
}
