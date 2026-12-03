//! Service-layer tests for OAuth client management, per-app access gating
//! (`open` vs `restricted`), Admin API key authentication, startup seeding, and
//! global user disable/enable/session revocation.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use crate::{
    UserId,
    admin_crypto::{hash_api_key, verify_client_secret},
    claims::RefreshTokenClaims,
    commands::{
        AddCredentialCommand, CreateOAuthClientCommand, FinishAddCredentialCommand, FinishCommand,
        ManageRecoveryCodesCommand, RemoveCredentialCommand, SeedOAuthClientCommand,
        UpdateOAuthClientCommand,
    },
    error::DomainError,
    model::{
        AccessMode, AdminApiKey, ClientType, Credential, NewOAuthClient, OAuthClient,
        OAuthClientPatch, RegistrationOutcome, SigningAlg, User, WebAuthnSession, admin_scopes,
    },
    recovery::{RecoveryCodeRecord, RecoveryLockout, RecoveryState},
    security_audit::ClientContext,
    service::AuthService,
    traits::{AuthRepository, JwtService, TokenPair},
};

fn test_webauthn() -> webauthn_rs::Webauthn {
    let origin = webauthn_rs::prelude::Url::parse("https://auth.example.com").unwrap();
    webauthn_rs::WebauthnBuilder::new("auth.example.com", &origin)
        .unwrap()
        .rp_name("rs-server tests")
        .build()
        .unwrap()
}

fn active_user(id: UserId) -> User {
    let now = Utc::now();
    User {
        id,
        username: "alice".into(),
        status: "active".into(),
        created_at: now,
        updated_at: now,
        is_active: true,
    }
}

#[derive(Default)]
struct FakeRepo {
    clients: Mutex<HashMap<String, OAuthClient>>,
    app_access: Mutex<HashSet<(UserId, String)>>,
    users: Mutex<HashMap<UserId, User>>,
    admin_keys: Mutex<HashMap<Vec<u8>, AdminApiKey>>,
}

impl FakeRepo {
    fn insert_user(&self, user: User) {
        self.users.lock().unwrap().insert(user.id, user);
    }

    fn insert_admin_key(
        &self,
        raw_key: &str,
        scopes: &[&str],
        revoked_at: Option<DateTime<Utc>>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let hash = hash_api_key(raw_key);
        let key = AdminApiKey {
            id,
            name: "test-key".into(),
            key_hash: hash.clone(),
            scopes: scopes.iter().map(|s| (*s).into()).collect(),
            revoked_at,
            created_at: Utc::now(),
        };
        self.admin_keys.lock().unwrap().insert(hash, key);
        id
    }
}

impl AuthRepository for FakeRepo {
    async fn create_user(&self, _username: &str) -> Result<RegistrationOutcome, DomainError> {
        unimplemented!()
    }
    async fn get_user_and_session(
        &self,
        session_id: Uuid,
        username: &str,
        purpose: &str,
    ) -> Result<(User, WebAuthnSession), DomainError> {
        let user = self
            .users
            .lock()
            .unwrap()
            .values()
            .find(|u| &*u.username == username)
            .cloned()
            .ok_or(DomainError::NotFound("User not found"))?;
        let now = Utc::now();
        Ok((
            user.clone(),
            WebAuthnSession {
                id: session_id,
                user_id: user.id,
                data: serde_json::json!({}),
                purpose: purpose.into(),
                created_at: now,
                expires_at: now + chrono::Duration::minutes(5),
            },
        ))
    }
    async fn get_user_and_session_by_id(
        &self,
        session_id: Uuid,
        user_id: UserId,
        purpose: &str,
    ) -> Result<(User, WebAuthnSession), DomainError> {
        let user = self
            .users
            .lock()
            .unwrap()
            .get(&user_id)
            .cloned()
            .ok_or(DomainError::NotFound("User not found"))?;
        let now = Utc::now();
        Ok((
            user,
            WebAuthnSession {
                id: session_id,
                user_id,
                data: serde_json::json!({}),
                purpose: purpose.into(),
                created_at: now,
                expires_at: now + chrono::Duration::minutes(5),
            },
        ))
    }
    async fn get_active_user_with_credential(
        &self,
        _username: &str,
    ) -> Result<(User, Vec<Passkey>), DomainError> {
        unimplemented!()
    }
    async fn get_active_user_by_username(
        &self,
        _username: &str,
    ) -> Result<Option<User>, DomainError> {
        unimplemented!()
    }
    async fn list_credentials(&self, _user_id: UserId) -> Result<Vec<Credential>, DomainError> {
        unimplemented!()
    }
    async fn store_credential(
        &self,
        _user_id: UserId,
        _passkey: &Passkey,
        _name: Option<&str>,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn remove_credential(
        &self,
        _user_id: UserId,
        _cred_id: &[u8],
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn create_webauthn_session(
        &self,
        _user_id: UserId,
        _data: serde_json::Value,
        _purpose: &str,
    ) -> Result<Uuid, DomainError> {
        unimplemented!()
    }
    async fn delete_webauthn_session(&self, _id: Uuid) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn update_credential(
        &self,
        _cred_id: &[u8],
        _new_counter: u32,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn complete_registration(
        &self,
        _user_id: UserId,
        _username: &str,
        _passkey: &Passkey,
        _name: Option<&str>,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn replace_recovery_batch(
        &self,
        _user_id: UserId,
        _codes: &[RecoveryCodeRecord],
        _last_rotated_at: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn get_recovery_state(
        &self,
        _user_id: UserId,
    ) -> Result<Option<RecoveryState>, DomainError> {
        unimplemented!()
    }
    async fn complete_recovery(
        &self,
        _user_id: UserId,
        _username: &str,
        _passkey: &Passkey,
        _name: Option<&str>,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn set_recovery_lockout(
        &self,
        _user_id: UserId,
        _lockout: &RecoveryLockout,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }

    async fn create_oauth_client(
        &self,
        new_client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        let mut guard = self.clients.lock().unwrap();
        if guard.contains_key(new_client.client_id.as_ref()) {
            return Err(DomainError::Conflict("OAuth client already exists"));
        }
        let now = Utc::now();
        let client = OAuthClient {
            client_id: new_client.client_id.clone(),
            name: new_client.name.clone(),
            redirect_uris: new_client.redirect_uris.clone(),
            post_logout_redirect_uris: new_client.post_logout_redirect_uris.clone(),
            access_mode: new_client.access_mode,
            client_type: new_client.client_type,
            signing_alg: new_client.signing_alg,
            client_secret_hash: new_client.client_secret_hash.clone(),
            created_at: now,
            updated_at: now,
        };
        guard.insert(client.client_id.as_ref().to_owned(), client.clone());
        Ok(client)
    }

    async fn upsert_seed_oauth_client(
        &self,
        new_client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        let mut guard = self.clients.lock().unwrap();
        let now = Utc::now();
        let client = OAuthClient {
            client_id: new_client.client_id.clone(),
            name: new_client.name.clone(),
            redirect_uris: new_client.redirect_uris.clone(),
            post_logout_redirect_uris: new_client.post_logout_redirect_uris.clone(),
            access_mode: new_client.access_mode,
            client_type: new_client.client_type,
            signing_alg: new_client.signing_alg,
            client_secret_hash: new_client.client_secret_hash.clone(),
            created_at: now,
            updated_at: now,
        };
        guard.insert(client.client_id.as_ref().to_owned(), client.clone());
        Ok(client)
    }

    async fn get_oauth_client(&self, client_id: &str) -> Result<Option<OAuthClient>, DomainError> {
        Ok(self.clients.lock().unwrap().get(client_id).cloned())
    }

    async fn list_oauth_clients(&self) -> Result<Vec<OAuthClient>, DomainError> {
        Ok(self.clients.lock().unwrap().values().cloned().collect())
    }

    async fn update_oauth_client(
        &self,
        client_id: &str,
        patch: &OAuthClientPatch,
    ) -> Result<Option<OAuthClient>, DomainError> {
        let mut guard = self.clients.lock().unwrap();
        let Some(entry) = guard.get_mut(client_id) else {
            return Ok(None);
        };
        if let Some(name) = &patch.name {
            entry.name = name.clone();
        }
        if let Some(uris) = &patch.redirect_uris {
            entry.redirect_uris = uris.clone();
        }
        if let Some(uris) = &patch.post_logout_redirect_uris {
            entry.post_logout_redirect_uris = uris.clone();
        }
        if let Some(mode) = patch.access_mode {
            entry.access_mode = mode;
        }
        if let Some(alg) = patch.signing_alg {
            entry.signing_alg = alg;
        }
        entry.updated_at = Utc::now();
        Ok(Some(entry.clone()))
    }

    async fn delete_oauth_client(&self, client_id: &str) -> Result<bool, DomainError> {
        Ok(self.clients.lock().unwrap().remove(client_id).is_some())
    }

    async fn grant_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> Result<(), DomainError> {
        self.app_access
            .lock()
            .unwrap()
            .insert((user_id, client_id.to_owned()));
        Ok(())
    }

    async fn revoke_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> Result<(), DomainError> {
        self.app_access
            .lock()
            .unwrap()
            .remove(&(user_id, client_id.to_owned()));
        Ok(())
    }

    async fn has_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> Result<bool, DomainError> {
        Ok(self
            .app_access
            .lock()
            .unwrap()
            .contains(&(user_id, client_id.to_owned())))
    }

    async fn get_user_by_id(&self, user_id: UserId) -> Result<Option<User>, DomainError> {
        Ok(self.users.lock().unwrap().get(&user_id).cloned())
    }

    async fn set_user_active(
        &self,
        user_id: UserId,
        is_active: bool,
    ) -> Result<Option<User>, DomainError> {
        let mut guard = self.users.lock().unwrap();
        let Some(user) = guard.get_mut(&user_id) else {
            return Ok(None);
        };
        user.is_active = is_active;
        user.updated_at = Utc::now();
        Ok(Some(user.clone()))
    }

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
        scopes: &[Box<str>],
    ) -> Result<AdminApiKey, DomainError> {
        let mut guard = self.admin_keys.lock().unwrap();
        if let Some(existing) = guard.get_mut(key_hash) {
            existing.name = name.into();
            existing.scopes = scopes.to_vec();
            return Ok(existing.clone());
        }
        let key = AdminApiKey {
            id: Uuid::new_v4(),
            name: name.into(),
            key_hash: key_hash.to_vec(),
            scopes: scopes.to_vec(),
            revoked_at: None,
            created_at: Utc::now(),
        };
        guard.insert(key_hash.to_vec(), key.clone());
        Ok(key)
    }
}

#[derive(Default)]
struct FakeJwt {
    revoked_users: Mutex<Vec<UserId>>,
    revoked_families: Mutex<Vec<(UserId, String)>>,
    refresh_claims: Mutex<Option<RefreshTokenClaims>>,
}

impl JwtService for FakeJwt {
    fn generate_token_pair(&self, _user_id: UserId, _username: &str) -> TokenPair {
        unimplemented!()
    }
    fn generate_token_pair_with_family(
        &self,
        _user_id: UserId,
        _username: &str,
        _family_id: &str,
    ) -> TokenPair {
        unimplemented!()
    }
    fn generate_oauth_tokens(
        &self,
        _params: &crate::traits::OAuthTokenParams<'_>,
    ) -> Result<crate::traits::OAuthTokenSet, DomainError> {
        unimplemented!()
    }
    async fn validate_refresh(
        &self,
        _token: &str,
        _client: &ClientContext,
    ) -> Result<crate::claims::RefreshTokenClaims, DomainError> {
        self.refresh_claims
            .lock()
            .unwrap()
            .clone()
            .ok_or(DomainError::Unauthorized("Invalid token"))
    }
    async fn validate_oauth_refresh(
        &self,
        _token: &str,
        _client_id: &str,
        _client: &ClientContext,
    ) -> Result<crate::claims::RefreshTokenClaims, DomainError> {
        unimplemented!()
    }
    fn decode_refresh_for_revocation(
        &self,
        _token: &str,
    ) -> Result<crate::claims::RefreshTokenClaims, DomainError> {
        unimplemented!()
    }
    fn decode_id_token_hint(
        &self,
        _token: &str,
    ) -> Result<crate::claims::IdTokenClaims, DomainError> {
        unimplemented!()
    }
    async fn validate_access(
        &self,
        _token: &str,
    ) -> Result<crate::claims::AccessTokenClaims, DomainError> {
        unimplemented!()
    }
    async fn store_session(
        &self,
        _user_id: UserId,
        _jti: &str,
        _family_id: &str,
        _audience: crate::model::SessionAudience<'_>,
        _exp: i64,
    ) -> Result<(), DomainError> {
        Ok(())
    }
    async fn rotate_session(
        &self,
        _params: &crate::traits::RotateSessionParams<'_>,
        _client: &ClientContext,
    ) -> Result<(), DomainError> {
        Ok(())
    }
    async fn validate_session(&self, _jti: &str) -> Result<(), DomainError> {
        Ok(())
    }
    async fn revoke_session(
        &self,
        _user_id: UserId,
        _jti: &str,
        _family_id: &str,
    ) -> Result<(), DomainError> {
        Ok(())
    }
    async fn revoke_family(&self, user_id: UserId, family_id: &str) -> Result<(), DomainError> {
        self.revoked_families
            .lock()
            .unwrap()
            .push((user_id, family_id.to_owned()));
        Ok(())
    }
    async fn revoke_oauth_family(
        &self,
        user_id: UserId,
        family_id: &str,
        _client_id: &str,
    ) -> Result<(), DomainError> {
        self.revoked_families
            .lock()
            .unwrap()
            .push((user_id, family_id.to_owned()));
        Ok(())
    }
    async fn revoke_user_sessions(&self, user_id: UserId) -> Result<(), DomainError> {
        self.revoked_users.lock().unwrap().push(user_id);
        Ok(())
    }
    async fn store_authorization_code(
        &self,
        _code_hash: &str,
        _record: &crate::model::AuthorizationCodeRecord,
        _ttl_secs: u64,
    ) -> Result<(), DomainError> {
        unimplemented!()
    }
    async fn consume_authorization_code(
        &self,
        _code_hash: &str,
        _family_id: &str,
    ) -> Result<crate::model::AuthCodeConsumeOutcome, DomainError> {
        unimplemented!()
    }
    fn sso_audience(&self) -> &str {
        "https://api.example.com"
    }
    fn public_jwks(&self) -> &[crate::model::PublicJwk] {
        &[]
    }
    fn supported_signing_algs(&self) -> &[SigningAlg] {
        &[]
    }
}

fn setup() -> (Arc<FakeRepo>, Arc<FakeJwt>, AuthService<FakeRepo, FakeJwt>) {
    let repo = Arc::new(FakeRepo::default());
    let jwt = Arc::new(FakeJwt::default());
    let svc = AuthService::new(test_webauthn(), Arc::clone(&repo), Arc::clone(&jwt));
    (repo, jwt, svc)
}

#[tokio::test]
async fn admin_key_auth_accepts_active_scoped_key_and_rejects_unknown_revoked_and_unscoped() {
    let (repo, _jwt, svc) = setup();
    let valid_raw = "valid-admin-key-with-at-least-32-bytes-entropy";
    let revoked_raw = "revoked-admin-key-with-at-least-32-bytes-entropy";
    let read_only_raw = "readonly-admin-key-with-at-least-32-bytes-entropy";

    let valid_id = repo.insert_admin_key(valid_raw, &[admin_scopes::ALL], None);
    repo.insert_admin_key(revoked_raw, &[admin_scopes::ALL], Some(Utc::now()));
    repo.insert_admin_key(read_only_raw, &[admin_scopes::CLIENTS_READ], None);

    let ctx = ClientContext::default();
    let key = svc
        .authenticate_admin_key(valid_raw, admin_scopes::CLIENTS_WRITE, &ctx)
        .await
        .expect("wildcard active key authenticates");
    assert_eq!(key.id, valid_id);

    let unknown_err = svc
        .authenticate_admin_key(
            "unknown-key-123456789012345678901234",
            admin_scopes::CLIENTS_READ,
            &ctx,
        )
        .await
        .unwrap_err();
    let revoked_err = svc
        .authenticate_admin_key(revoked_raw, admin_scopes::CLIENTS_READ, &ctx)
        .await
        .unwrap_err();
    assert!(matches!(
        unknown_err,
        DomainError::Unauthorized("Unauthorized")
    ));
    assert!(matches!(
        revoked_err,
        DomainError::Unauthorized("Unauthorized")
    ));

    let scope_err = svc
        .authenticate_admin_key(read_only_raw, admin_scopes::CLIENTS_WRITE, &ctx)
        .await
        .unwrap_err();
    assert!(matches!(scope_err, DomainError::Forbidden(_)));
}

#[tokio::test]
async fn oauth_client_crud_persists_fields_and_generates_confidential_secret_once() {
    let (_repo, _jwt, svc) = setup();
    let admin_id = Uuid::new_v4();

    // Public client with secret is rejected.
    let bad_pub = svc
        .create_oauth_client(
            admin_id,
            CreateOAuthClientCommand {
                client_id: "bad-pub".into(),
                name: "Bad Public".into(),
                redirect_uris: vec!["https://app.example.com/cb".into()],
                post_logout_redirect_uris: vec![],
                access_mode: AccessMode::Open,
                client_type: ClientType::Public,
                signing_alg: SigningAlg::EdDsa,
                client_secret: Some("0123456789abcdef0123456789abcdef".into()),
                client: ClientContext::default(),
            },
        )
        .await;
    assert!(matches!(bad_pub, Err(DomainError::BadRequest(_))));

    // Confidential client without supplied secret auto-generates a verifiable secret.
    let created = svc
        .create_oauth_client(
            admin_id,
            CreateOAuthClientCommand {
                client_id: "backend-api".into(),
                name: "Backend API".into(),
                redirect_uris: vec!["https://api.example.com/callback".into()],
                post_logout_redirect_uris: vec!["https://api.example.com/logged-out".into()],
                access_mode: AccessMode::Restricted,
                client_type: ClientType::Confidential,
                signing_alg: SigningAlg::default(),
                client_secret: None,
                client: ClientContext::default(),
            },
        )
        .await
        .unwrap();

    let plaintext_secret = created
        .client_secret
        .as_deref()
        .expect("confidential client receives one-time generated secret");
    let stored_hash = created
        .client
        .client_secret_hash
        .as_deref()
        .expect("salted secret hash stored");
    assert!(verify_client_secret(plaintext_secret, stored_hash));
    assert!(!verify_client_secret("wrong-secret", stored_hash));
    assert_eq!(created.client.signing_alg, SigningAlg::EdDsa);
    assert_eq!(created.client.access_mode, AccessMode::Restricted);

    // Patch updates persisted fields.
    let updated = svc
        .update_oauth_client(
            admin_id,
            UpdateOAuthClientCommand {
                client_id: "backend-api".into(),
                name: Some("Backend API v2".into()),
                redirect_uris: None,
                post_logout_redirect_uris: None,
                access_mode: Some(AccessMode::Open),
                signing_alg: None,
                client: ClientContext::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(&*updated.name, "Backend API v2");
    assert_eq!(updated.access_mode, AccessMode::Open);

    // Delete removes the client; second delete returns NotFound.
    svc.delete_oauth_client(admin_id, "backend-api", &ClientContext::default())
        .await
        .unwrap();
    let missing = svc
        .delete_oauth_client(admin_id, "backend-api", &ClientContext::default())
        .await;
    assert!(matches!(missing, Err(DomainError::NotFound(_))));
}

#[tokio::test]
async fn open_vs_restricted_app_access_and_user_disable_enforcement() {
    let (repo, jwt, svc) = setup();
    let admin_id = Uuid::new_v4();
    let user_id = UserId::new(Uuid::new_v4());
    repo.insert_user(active_user(user_id));

    svc.create_oauth_client(
        admin_id,
        CreateOAuthClientCommand {
            client_id: "public-app".into(),
            name: "Public App".into(),
            redirect_uris: vec!["https://pub.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            access_mode: AccessMode::Open,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
            client: ClientContext::default(),
        },
    )
    .await
    .unwrap();

    svc.create_oauth_client(
        admin_id,
        CreateOAuthClientCommand {
            client_id: "internal-app".into(),
            name: "Internal App".into(),
            redirect_uris: vec!["https://internal.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            access_mode: AccessMode::Restricted,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
            client: ClientContext::default(),
        },
    )
    .await
    .unwrap();

    // Open client allows active user without explicit grant.
    assert!(
        svc.check_user_app_access(user_id, "public-app")
            .await
            .is_ok()
    );

    // Restricted client rejects unlisted user with Forbidden.
    let denied = svc.check_user_app_access(user_id, "internal-app").await;
    assert!(matches!(denied, Err(DomainError::Forbidden(_))));

    // Granting allows access; revoking denies it again.
    svc.grant_user_app_access(admin_id, "internal-app", user_id, &ClientContext::default())
        .await
        .unwrap();
    assert!(
        svc.check_user_app_access(user_id, "internal-app")
            .await
            .is_ok()
    );

    svc.revoke_user_app_access(admin_id, "internal-app", user_id, &ClientContext::default())
        .await
        .unwrap();
    assert!(matches!(
        svc.check_user_app_access(user_id, "internal-app").await,
        Err(DomainError::Forbidden(_))
    ));

    // Disabling user sets is_active=false, revokes all sessions, and blocks even open apps.
    svc.disable_user(admin_id, user_id, &ClientContext::default())
        .await
        .unwrap();
    assert_eq!(jwt.revoked_users.lock().unwrap().as_slice(), &[user_id]);
    assert!(
        !repo
            .get_user_by_id(user_id)
            .await
            .unwrap()
            .unwrap()
            .is_active
    );
    assert!(matches!(
        svc.check_user_app_access(user_id, "public-app").await,
        Err(DomainError::Forbidden(_))
    ));

    // Re-enabling restores open-app access without re-revoking sessions.
    svc.enable_user(admin_id, user_id, &ClientContext::default())
        .await
        .unwrap();
    assert!(
        svc.check_user_app_access(user_id, "public-app")
            .await
            .is_ok()
    );

    // Standalone revoke_user_sessions revokes sessions without disabling the user.
    svc.revoke_user_sessions(admin_id, user_id, &ClientContext::default())
        .await
        .unwrap();
    assert_eq!(jwt.revoked_users.lock().unwrap().len(), 2);
    assert!(
        repo.get_user_by_id(user_id)
            .await
            .unwrap()
            .unwrap()
            .is_active
    );
}

#[tokio::test]
async fn startup_seeding_validates_key_and_client_secret_invariants() {
    let (_repo, _jwt, svc) = setup();

    // Short or whitespace-polluted bootstrap key rejected.
    assert!(matches!(
        svc.seed_bootstrap_admin_key("too-short").await,
        Err(DomainError::BadRequest(_))
    ));
    assert!(matches!(
        svc.seed_bootstrap_admin_key("bootstrap-key-with-trailing-newline-0123456789\n")
            .await,
        Err(DomainError::BadRequest(_))
    ));

    // Strong bootstrap key is hashed and immediately authenticates.
    let strong_key = "bootstrap-super-secret-key-with-plenty-of-entropy-1234";
    svc.seed_bootstrap_admin_key(strong_key).await.unwrap();
    let authed = svc
        .authenticate_admin_key(
            strong_key,
            admin_scopes::USERS_WRITE,
            &ClientContext::default(),
        )
        .await
        .unwrap();
    assert_eq!(&*authed.name, "bootstrap");

    // Confidential seed without secret is rejected.
    let missing_secret = svc
        .seed_oauth_client(SeedOAuthClientCommand {
            client_id: "conf-seed".into(),
            name: "Confidential Seed".into(),
            redirect_uris: vec!["https://conf.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            access_mode: AccessMode::Open,
            client_type: ClientType::Confidential,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
        })
        .await;
    assert!(matches!(missing_secret, Err(DomainError::BadRequest(_))));

    // Public seed client succeeds idempotently across repeated upserts.
    let seeded = svc
        .seed_oauth_client(SeedOAuthClientCommand {
            client_id: "web-seed".into(),
            name: "Web Seed".into(),
            redirect_uris: vec!["https://web.example.com/cb".into()],
            post_logout_redirect_uris: vec!["https://web.example.com/".into()],
            access_mode: AccessMode::Open,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
        })
        .await
        .unwrap();
    assert_eq!(&*seeded.client_id, "web-seed");

    let reseeded = svc
        .seed_oauth_client(SeedOAuthClientCommand {
            client_id: "web-seed".into(),
            name: "Web Seed Updated".into(),
            redirect_uris: vec!["https://web.example.com/cb-v2".into()],
            post_logout_redirect_uris: vec!["https://web.example.com/".into()],
            access_mode: AccessMode::Restricted,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
        })
        .await
        .unwrap();
    assert_eq!(&*reseeded.name, "Web Seed Updated");
    assert_eq!(reseeded.access_mode, AccessMode::Restricted);
    assert_eq!(svc.list_oauth_clients().await.unwrap().len(), 1);
}

#[tokio::test]
async fn disabled_user_cannot_refresh_or_mutate_credentials_or_recovery_codes() {
    let (repo, jwt, svc) = setup();
    let user_id = UserId::new(Uuid::new_v4());
    let mut disabled = active_user(user_id);
    disabled.is_active = false;
    repo.insert_user(disabled);

    // Even if a pre-existing Redis refresh session survives disable_user, refresh
    // must reject the disabled account and revoke its family.
    *jwt.refresh_claims.lock().unwrap() = Some(RefreshTokenClaims::new(
        user_id,
        "alice".into(),
        Some("fam-surviving".into()),
        "https://auth.example.com",
        "https://auth.example.com",
        std::time::Duration::from_secs(86_400),
    ));
    let refresh_err = svc
        .refresh("dummy-refresh-token", &ClientContext::default())
        .await
        .unwrap_err();
    assert!(matches!(refresh_err, DomainError::Unauthorized(_)));
    assert_eq!(
        jwt.revoked_families.lock().unwrap().as_slice(),
        &[(user_id, "fam-surviving".to_string())]
    );

    // Disabled user holding a short-lived access token cannot begin/finish
    // credential management or generate/rotate recovery codes.
    assert!(matches!(
        svc.begin_add_credential(AddCredentialCommand {
            user_id,
            username: "alice".into(),
        })
        .await,
        Err(DomainError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.finish_add_credential(FinishAddCredentialCommand {
            user_id,
            session_id: Uuid::new_v4().to_string().into_boxed_str(),
            credentials: serde_json::json!({}),
            name: None,
            client: ClientContext::default(),
        })
        .await,
        Err(DomainError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.list_credentials(user_id).await,
        Err(DomainError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.remove_credential(RemoveCredentialCommand {
            user_id,
            cred_id: vec![1, 2, 3],
            client: ClientContext::default(),
        })
        .await,
        Err(DomainError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.generate_recovery_codes(ManageRecoveryCodesCommand {
            user_id,
            client: ClientContext::default(),
        })
        .await,
        Err(DomainError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.rotate_recovery_codes(ManageRecoveryCodesCommand {
            user_id,
            client: ClientContext::default(),
        })
        .await,
        Err(DomainError::Unauthorized(_))
    ));

    // In-flight login and recovery finishes also reject disabled accounts.
    let session_id = Uuid::new_v4().to_string().into_boxed_str();
    assert!(matches!(
        svc.finish_login(FinishCommand {
            username: "alice".into(),
            session_id: session_id.clone(),
            credentials: serde_json::json!({}),
            name: None,
            client: ClientContext::default(),
        })
        .await,
        Err(DomainError::Unauthorized(_))
    ));
    assert!(matches!(
        svc.finish_recovery(FinishCommand {
            username: "alice".into(),
            session_id,
            credentials: serde_json::json!({}),
            name: None,
            client: ClientContext::default(),
        })
        .await,
        Err(DomainError::Unauthorized(_))
    ));
}
