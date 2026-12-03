//! Unit tests for `domain-auth` OAuth 2.1 Authorization Code + PKCE (S256),
//! client-bound refresh sessions, per-app-access gating, revocation, and
//! OIDC RP-Initiated Logout.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use domain_shared::UserId;
use uuid::Uuid;
use webauthn_rs::{Webauthn, WebauthnBuilder, prelude::Passkey};

use crate::{
    AuthRepository, AuthService, JwtService,
    admin_crypto::hash_client_secret,
    claims::{AccessTokenClaims, IdTokenClaims, RefreshTokenClaims},
    commands::{
        CreateOAuthClientCommand, ExchangeAuthorizationCodeCommand, OAuthAuthorizeCommand,
        OAuthLogoutCommand, RefreshOAuthTokenCommand, RevokeOAuthTokenCommand,
        SeedOAuthClientCommand,
    },
    error::DomainError,
    model::{
        AccessMode, AdminApiKey, AuthCodeConsumeOutcome, AuthorizationCodeRecord, ClientType,
        Credential, NewOAuthClient, OAuthClient, OAuthClientPatch, PublicJwk, RegistrationOutcome,
        SessionAudience, SigningAlg, User, WebAuthnSession,
    },
    oauth::{
        AUTH_CODE_TTL_SECS, ERR_INVALID_CLIENT, ERR_INVALID_GRANT, hash_authorization_code,
        validate_code_challenge_s256, validate_code_verifier, verify_pkce_s256,
    },
    recovery::{RecoveryCodeRecord, RecoveryLockout, RecoveryState},
    security_audit::ClientContext,
    traits::{OAuthTokenParams, OAuthTokenSet, RotateSessionParams, TokenPair},
};

/// RFC 7636 Appendix B independent known-answer PKCE S256 vector.
const RFC7636_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RFC7636_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLIENT_SECRET: &str = "confidential-client-secret-32-bytes-minimum!";

fn test_webauthn() -> Webauthn {
    let origin = webauthn_rs::prelude::Url::parse("https://auth.example.com").unwrap();
    WebauthnBuilder::new("auth.example.com", &origin)
        .unwrap()
        .build()
        .unwrap()
}

#[derive(Default)]
struct InMemoryRepo {
    users: Mutex<HashMap<UserId, User>>,
    clients: Mutex<HashMap<String, OAuthClient>>,
    app_access: Mutex<HashSet<(UserId, String)>>,
}

impl InMemoryRepo {
    fn seed_user(&self, username: &str, is_active: bool) -> User {
        let now = Utc::now();
        let user = User {
            id: UserId::new(Uuid::new_v4()),
            username: username.into(),
            status: "active".into(),
            created_at: now,
            updated_at: now,
            is_active,
        };
        self.users.lock().unwrap().insert(user.id, user.clone());
        user
    }

    fn seed_client(
        &self,
        client_id: &str,
        redirect_uri: &str,
        post_logout_uri: Option<&str>,
        access_mode: AccessMode,
        client_type: ClientType,
        secret: Option<&str>,
    ) -> OAuthClient {
        let now = Utc::now();
        let client = OAuthClient {
            client_id: client_id.into(),
            name: format!("Client {client_id}").into(),
            redirect_uris: vec![redirect_uri.into()],
            post_logout_redirect_uris: post_logout_uri.into_iter().map(Into::into).collect(),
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

impl AuthRepository for InMemoryRepo {
    async fn create_user(&self, _username: &str) -> Result<RegistrationOutcome, DomainError> {
        unimplemented!()
    }
    async fn get_user_and_session(
        &self,
        _session_id: Uuid,
        _username: &str,
        _purpose: &str,
    ) -> Result<(User, WebAuthnSession), DomainError> {
        unimplemented!()
    }
    async fn get_user_and_session_by_id(
        &self,
        _session_id: Uuid,
        _user_id: UserId,
        _purpose: &str,
    ) -> Result<(User, WebAuthnSession), DomainError> {
        unimplemented!()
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
        _client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        unimplemented!()
    }
    async fn upsert_seed_oauth_client(
        &self,
        _client: &NewOAuthClient,
    ) -> Result<OAuthClient, DomainError> {
        unimplemented!()
    }
    async fn get_oauth_client(&self, client_id: &str) -> Result<Option<OAuthClient>, DomainError> {
        Ok(self.clients.lock().unwrap().get(client_id).cloned())
    }
    async fn list_oauth_clients(&self) -> Result<Vec<OAuthClient>, DomainError> {
        Ok(self.clients.lock().unwrap().values().cloned().collect())
    }
    async fn update_oauth_client(
        &self,
        _client_id: &str,
        _patch: &OAuthClientPatch,
    ) -> Result<Option<OAuthClient>, DomainError> {
        unimplemented!()
    }
    async fn delete_oauth_client(&self, _client_id: &str) -> Result<bool, DomainError> {
        unimplemented!()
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
        let Some(u) = guard.get_mut(&user_id) else {
            return Ok(None);
        };
        u.is_active = is_active;
        Ok(Some(u.clone()))
    }
    async fn get_admin_api_key_by_hash(
        &self,
        _key_hash: &[u8],
    ) -> Result<Option<AdminApiKey>, DomainError> {
        unimplemented!()
    }
    async fn upsert_bootstrap_admin_key(
        &self,
        _name: &str,
        _key_hash: &[u8],
        _scopes: &[Box<str>],
    ) -> Result<AdminApiKey, DomainError> {
        unimplemented!()
    }
}

#[derive(Clone)]
enum StoredCode {
    Pending {
        record: AuthorizationCodeRecord,
        ttl_secs: u64,
    },
    Consumed {
        user_id: UserId,
        family_id: Box<str>,
    },
}

#[derive(Clone)]
struct StoredSession {
    user_id: UserId,
    scope_binding: String,
    family_id: String,
}

#[derive(Default)]
struct InMemoryJwt {
    codes: Mutex<HashMap<String, StoredCode>>,
    refresh_tokens: Mutex<HashMap<String, RefreshTokenClaims>>,
    id_tokens: Mutex<HashMap<String, IdTokenClaims>>,
    sessions: Mutex<HashMap<String, StoredSession>>,
    families: Mutex<HashMap<String, (String, UserId, String)>>,
    revoked_families: Mutex<Vec<(UserId, String)>>,
}

impl InMemoryJwt {
    fn issue_sso_cookie(&self, user: &User) -> String {
        let claims = RefreshTokenClaims::new(
            user.id,
            user.username.to_string(),
            None,
            "https://auth.example.com",
            "https://auth.example.com",
            Duration::from_secs(3600),
        );
        let token = format!("sso-rt:{}", claims.jti);
        self.sessions.lock().unwrap().insert(
            claims.jti.to_string(),
            StoredSession {
                user_id: user.id,
                scope_binding: "sso".to_owned(),
                family_id: claims.family_id.to_string(),
            },
        );
        self.families.lock().unwrap().insert(
            claims.family_id.to_string(),
            (claims.jti.to_string(), user.id, "sso".to_owned()),
        );
        self.refresh_tokens
            .lock()
            .unwrap()
            .insert(token.clone(), claims);
        token
    }

    fn binding_str(audience: SessionAudience<'_>) -> String {
        match audience {
            SessionAudience::CentralSso => "sso".to_owned(),
            SessionAudience::OAuthClient(cid) => format!("client:{cid}"),
        }
    }

    fn validate_for(
        &self,
        token: &str,
        audience: SessionAudience<'_>,
    ) -> Result<RefreshTokenClaims, DomainError> {
        let claims = self
            .refresh_tokens
            .lock()
            .unwrap()
            .get(token)
            .cloned()
            .ok_or(DomainError::Unauthorized("Invalid token"))?;

        let expected_binding = Self::binding_str(audience);
        let expected_aud = match audience {
            SessionAudience::CentralSso => "https://auth.example.com",
            SessionAudience::OAuthClient(cid) => cid,
        };

        let valid = claims.aud.as_ref() == expected_aud
            && self
                .sessions
                .lock()
                .unwrap()
                .get(claims.jti())
                .is_some_and(|s| {
                    s.user_id == *claims.sub()
                        && s.scope_binding == expected_binding
                        && s.family_id == claims.family_id()
                });

        if valid {
            Ok(claims)
        } else {
            self.revoke_family_sync(*claims.sub(), claims.family_id());
            Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ))
        }
    }

    fn revoke_family_sync(&self, user_id: UserId, family_id: &str) {
        if let Some((jti, _, _)) = self.families.lock().unwrap().remove(family_id) {
            self.sessions.lock().unwrap().remove(&jti);
        }
        self.revoked_families
            .lock()
            .unwrap()
            .push((user_id, family_id.to_owned()));
    }
}

impl JwtService for InMemoryJwt {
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
        params: &OAuthTokenParams<'_>,
    ) -> Result<OAuthTokenSet, DomainError> {
        let id_claims = IdTokenClaims::new(
            params.user_id,
            params.username.to_owned(),
            "https://auth.example.com",
            params.client_id,
            Duration::from_secs(300),
            params.nonce.map(str::to_owned),
        );
        let refresh_claims = RefreshTokenClaims::new(
            params.user_id,
            params.username.to_owned(),
            Some(params.family_id.to_owned()),
            "https://auth.example.com",
            params.client_id,
            Duration::from_secs(86400),
        );

        let access_token = format!(
            "at:{}:{}:{}",
            params.client_id,
            params.signing_alg,
            Uuid::new_v4()
        );
        let id_token = format!("idt:{}:{}", params.client_id, Uuid::new_v4());
        let refresh_token = format!("rt:{}:{}", params.client_id, refresh_claims.jti);

        self.id_tokens
            .lock()
            .unwrap()
            .insert(id_token.clone(), id_claims);
        self.refresh_tokens
            .lock()
            .unwrap()
            .insert(refresh_token.clone(), refresh_claims.clone());

        Ok(OAuthTokenSet {
            access_token: access_token.into_boxed_str(),
            id_token: id_token.into_boxed_str(),
            refresh_token: refresh_token.into_boxed_str(),
            expires_in: 300,
            refresh_jti: refresh_claims.jti,
            refresh_family_id: refresh_claims.family_id,
            refresh_exp: refresh_claims.exp,
        })
    }

    async fn validate_refresh(
        &self,
        token: &str,
        _client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        self.validate_for(token, SessionAudience::CentralSso)
    }

    async fn validate_oauth_refresh(
        &self,
        token: &str,
        client_id: &str,
        _client: &ClientContext,
    ) -> Result<RefreshTokenClaims, DomainError> {
        self.validate_for(token, SessionAudience::OAuthClient(client_id))
    }

    fn decode_refresh_for_revocation(
        &self,
        token: &str,
    ) -> Result<RefreshTokenClaims, DomainError> {
        self.refresh_tokens
            .lock()
            .unwrap()
            .get(token)
            .cloned()
            .ok_or(DomainError::Unauthorized("Invalid token"))
    }

    fn decode_id_token_hint(&self, token: &str) -> Result<IdTokenClaims, DomainError> {
        self.id_tokens
            .lock()
            .unwrap()
            .get(token)
            .cloned()
            .ok_or(DomainError::Unauthorized("Invalid token"))
    }

    async fn validate_access(&self, _token: &str) -> Result<AccessTokenClaims, DomainError> {
        unimplemented!()
    }

    async fn store_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
        audience: SessionAudience<'_>,
        _exp: i64,
    ) -> Result<(), DomainError> {
        let binding = Self::binding_str(audience);
        self.sessions.lock().unwrap().insert(
            jti.to_owned(),
            StoredSession {
                user_id,
                scope_binding: binding.clone(),
                family_id: family_id.to_owned(),
            },
        );
        self.families
            .lock()
            .unwrap()
            .insert(family_id.to_owned(), (jti.to_owned(), user_id, binding));
        Ok(())
    }

    async fn rotate_session(
        &self,
        params: &RotateSessionParams<'_>,
        _client: &ClientContext,
    ) -> Result<(), DomainError> {
        let binding = Self::binding_str(params.audience);
        let head_ok = self
            .families
            .lock()
            .unwrap()
            .get(params.family_id)
            .is_some_and(|(jti, uid, bind)| {
                jti == params.old_jti && *uid == params.user_id && bind == &binding
            });
        if !head_ok {
            self.revoke_family_sync(params.user_id, params.family_id);
            return Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ));
        }
        self.sessions.lock().unwrap().remove(params.old_jti);
        self.sessions.lock().unwrap().insert(
            params.new_jti.to_owned(),
            StoredSession {
                user_id: params.user_id,
                scope_binding: binding.clone(),
                family_id: params.family_id.to_owned(),
            },
        );
        self.families.lock().unwrap().insert(
            params.family_id.to_owned(),
            (params.new_jti.to_owned(), params.user_id, binding),
        );
        Ok(())
    }

    async fn validate_session(&self, jti: &str) -> Result<(), DomainError> {
        if self.sessions.lock().unwrap().contains_key(jti) {
            Ok(())
        } else {
            Err(DomainError::Unauthorized("Session not found"))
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
        let expected = format!("client:{client_id}");
        let matches = self
            .families
            .lock()
            .unwrap()
            .get(family_id)
            .is_some_and(|(_, uid, bind)| *uid == user_id && bind == &expected);
        if matches {
            self.revoke_family_sync(user_id, family_id);
        }
        Ok(())
    }

    async fn revoke_user_sessions(&self, _user_id: UserId) -> Result<(), DomainError> {
        Ok(())
    }

    async fn store_authorization_code(
        &self,
        code_hash: &str,
        record: &AuthorizationCodeRecord,
        ttl_secs: u64,
    ) -> Result<(), DomainError> {
        self.codes.lock().unwrap().insert(
            code_hash.to_owned(),
            StoredCode::Pending {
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
        let mut guard = self.codes.lock().unwrap();
        match guard.get(code_hash).cloned() {
            None => Ok(AuthCodeConsumeOutcome::NotFound),
            Some(StoredCode::Pending { record, .. }) => {
                guard.insert(
                    code_hash.to_owned(),
                    StoredCode::Consumed {
                        user_id: record.user_id,
                        family_id: family_id.into(),
                    },
                );
                Ok(AuthCodeConsumeOutcome::Consumed(record))
            }
            Some(StoredCode::Consumed { user_id, family_id }) => {
                Ok(AuthCodeConsumeOutcome::Replayed { user_id, family_id })
            }
        }
    }

    fn sso_audience(&self) -> &str {
        "https://auth.example.com"
    }

    fn public_jwks(&self) -> &[PublicJwk] {
        &[]
    }

    fn supported_signing_algs(&self) -> &[SigningAlg] {
        &[]
    }
}

fn setup() -> (
    Arc<InMemoryRepo>,
    Arc<InMemoryJwt>,
    AuthService<InMemoryRepo, InMemoryJwt>,
) {
    let repo = Arc::new(InMemoryRepo::default());
    let jwt = Arc::new(InMemoryJwt::default());
    let svc = AuthService::new(test_webauthn(), Arc::clone(&repo), Arc::clone(&jwt));
    (repo, jwt, svc)
}

#[test]
fn pkce_s256_matches_rfc7636_appendix_b_vector_and_rejects_invalid_inputs() {
    assert!(verify_pkce_s256(RFC7636_VERIFIER, RFC7636_CHALLENGE));
    assert!(!verify_pkce_s256(
        "wrong-verifier-with-sufficient-length-43-chars!",
        RFC7636_CHALLENGE
    ));
    // RFC 7636 bounds: 43..=128 unreserved chars.
    assert!(!validate_code_verifier(&"a".repeat(42)));
    assert!(validate_code_verifier(&"a".repeat(43)));
    assert!(validate_code_verifier(&"a".repeat(128)));
    assert!(!validate_code_verifier(&"a".repeat(129)));
    assert!(!validate_code_verifier(&format!("{}=", "a".repeat(42))));
    // S256 challenge is always 43 unpadded base64url chars.
    assert!(validate_code_challenge_s256(RFC7636_CHALLENGE));
    assert!(!validate_code_challenge_s256("too-short"));
    assert!(!validate_code_challenge_s256(&format!(
        "{}=",
        &RFC7636_CHALLENGE[..42]
    )));
}

#[tokio::test]
async fn authorize_enforces_exact_redirect_uri_s256_pkce_and_restricted_access_before_minting() {
    let (repo, jwt, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = jwt.issue_sso_cookie(&user);
    repo.seed_client(
        "private-app",
        "https://priv.example.com/callback",
        Some("https://priv.example.com/goodbye"),
        AccessMode::Restricted,
        ClientType::Public,
        None,
    );

    let base = |redirect_uri: &str, method: &str, challenge: &str| OAuthAuthorizeCommand {
        response_type: "code".into(),
        client_id: "private-app".into(),
        redirect_uri: redirect_uri.into(),
        code_challenge: challenge.into(),
        code_challenge_method: method.into(),
        state: "csrf-state-123".into(),
        scope: Some("openid".into()),
        nonce: Some("nonce-456".into()),
        sso_refresh_token: Some(sso_cookie.clone().into()),
        client: ClientContext::default(),
    };

    // Unregistered redirect_uri (even suffix/prefix match) is rejected before minting.
    let err = svc
        .authorize_oauth(base(
            "https://priv.example.com/callback?extra=1",
            "S256",
            RFC7636_CHALLENGE,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::BadRequest(_)));
    assert!(jwt.codes.lock().unwrap().is_empty());

    // `plain` PKCE is rejected.
    let err = svc
        .authorize_oauth(base(
            "https://priv.example.com/callback",
            "plain",
            RFC7636_VERIFIER,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::BadRequest(_)));
    assert!(jwt.codes.lock().unwrap().is_empty());

    // Unlisted user on `restricted` client returns Forbidden BEFORE minting any code.
    let err = svc
        .authorize_oauth(base(
            "https://priv.example.com/callback",
            "S256",
            RFC7636_CHALLENGE,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Forbidden(_)));
    assert!(
        jwt.codes.lock().unwrap().is_empty(),
        "no authorization code may be stored when restricted access is denied"
    );

    // Grant access -> authorize succeeds and stores a 60s single-use hashed code.
    repo.grant_user_app_access(user.id, "private-app")
        .await
        .unwrap();
    let res = svc
        .authorize_oauth(base(
            "https://priv.example.com/callback",
            "S256",
            RFC7636_CHALLENGE,
        ))
        .await
        .unwrap();
    assert_eq!(res.state.as_ref(), "csrf-state-123");
    let code_hash = hash_authorization_code(&res.code);
    let stored = jwt.codes.lock().unwrap().get(&code_hash).cloned().unwrap();
    match stored {
        StoredCode::Pending { record, ttl_secs } => {
            assert_eq!(ttl_secs, AUTH_CODE_TTL_SECS);
            assert_eq!(record.user_id, user.id);
            assert_eq!(record.client_id.as_ref(), "private-app");
        }
        StoredCode::Consumed { .. } => panic!("expected pending code"),
    }
}

#[tokio::test]
async fn auth_code_replay_revokes_minted_family_and_confidential_secret_is_enforced() {
    let (repo, jwt, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = jwt.issue_sso_cookie(&user);
    repo.seed_client(
        "conf-app",
        "https://conf.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Confidential,
        Some(CLIENT_SECRET),
    );

    let auth = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-1".into(),
            scope: None,
            nonce: Some("nonce-1".into()),
            sso_refresh_token: Some(sso_cookie.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();

    // Missing or wrong confidential secret fails with invalid_client before consuming code.
    let err = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code.clone(),
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: Some("wrong-secret".into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Unauthorized("invalid_client")));

    // First valid exchange succeeds and binds session to (user_id, "client:conf-app").
    let tokens = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code.clone(),
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let minted_family = jwt
        .decode_refresh_for_revocation(&tokens.refresh_token)
        .unwrap()
        .family_id;

    // Replaying the consumed authorization code fails AND revokes the minted Family.
    let replay_err = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code,
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        replay_err,
        DomainError::Unauthorized("invalid_grant")
    ));
    assert!(
        jwt.revoked_families
            .lock()
            .unwrap()
            .contains(&(user.id, minted_family.to_string())),
        "replaying a consumed code must revoke the minted Family"
    );

    // Refreshing with the previously minted refresh token now fails.
    let refresh_err = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: tokens.refresh_token,
            client_id: "conf-app".into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(refresh_err, DomainError::Unauthorized(_)));
}

#[tokio::test]
async fn cross_client_refresh_and_restricted_revocation_and_revoke_and_logout() {
    let (repo, jwt, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = jwt.issue_sso_cookie(&user);
    repo.seed_client(
        "app-a",
        "https://a.example.com/cb",
        Some("https://a.example.com/after-logout"),
        AccessMode::Restricted,
        ClientType::Public,
        None,
    );
    repo.seed_client(
        "app-b",
        "https://b.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Public,
        None,
    );
    repo.grant_user_app_access(user.id, "app-a").await.unwrap();

    let auth = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-a".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie.clone().into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let t1 = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code,
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap();

    // Valid refresh rotates within app-a.
    let t2 = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: t1.refresh_token.clone(),
            client_id: "app-a".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap();

    // Cross-client refresh (presenting app-a's active refresh token to app-b) fails AND revokes family.
    let fam = jwt
        .decode_refresh_for_revocation(&t2.refresh_token)
        .unwrap()
        .family_id;
    let err = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: t2.refresh_token.clone(),
            client_id: "app-b".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Unauthorized(_)));
    assert!(
        jwt.revoked_families
            .lock()
            .unwrap()
            .contains(&(user.id, fam.to_string()))
    );

    // Mint a second session for app-a, then revoke user_app_access -> refresh returns Forbidden.
    let auth2 = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-a2".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie.clone().into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let t3 = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth2.code,
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    repo.revoke_user_app_access(user.id, "app-a").await.unwrap();
    let forbidden = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: t3.refresh_token.clone(),
            client_id: "app-a".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(forbidden, DomainError::Forbidden(_)));

    // Revoke endpoint revokes an active public client family.
    let auth3 = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "app-b".into(),
            redirect_uri: "https://b.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-b".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie.clone().into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let tb = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth3.code,
            client_id: "app-b".into(),
            redirect_uri: "https://b.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    svc.revoke_oauth_token(RevokeOAuthTokenCommand {
        token: tb.refresh_token.clone(),
        client_id: Some("app-b".into()),
        client_secret: None,
        client: ClientContext::default(),
    })
    .await
    .unwrap();
    assert!(
        svc.refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: tb.refresh_token,
            client_id: "app-b".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .is_err()
    );

    // Logout rejects unregistered post_logout_redirect_uri without revoking SSO session.
    let bad_logout = svc
        .oauth_logout(OAuthLogoutCommand {
            post_logout_redirect_uri: Some("https://evil.example.com/phish".into()),
            client_id: Some("app-a".into()),
            id_token_hint: None,
            state: None,
            sso_refresh_token: Some(sso_cookie.clone().into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(bad_logout, DomainError::BadRequest(_)));
    // Prove SSO session survived the rejected logout.
    svc.authorize_oauth(OAuthAuthorizeCommand {
        response_type: "code".into(),
        client_id: "app-b".into(),
        redirect_uri: "https://b.example.com/cb".into(),
        code_challenge: RFC7636_CHALLENGE.into(),
        code_challenge_method: "S256".into(),
        state: "still-logged-in".into(),
        scope: None,
        nonce: None,
        sso_refresh_token: Some(sso_cookie.clone().into()),
        client: ClientContext::default(),
    })
    .await
    .expect("rejected logout must preserve SSO session");

    // Logout with another user's id_token_hint fails without revoking Alice's SSO session.
    let bob = repo.seed_user("bob", true);
    let bob_idt = jwt
        .generate_oauth_tokens(&OAuthTokenParams {
            user_id: bob.id,
            username: "bob",
            client_id: "app-a",
            signing_alg: SigningAlg::EdDsa,
            family_id: "bob-fam",
            nonce: None,
        })
        .unwrap()
        .id_token;
    let sub_mismatch = svc
        .oauth_logout(OAuthLogoutCommand {
            post_logout_redirect_uri: Some("https://a.example.com/after-logout".into()),
            client_id: None,
            id_token_hint: Some(bob_idt),
            state: None,
            sso_refresh_token: Some(sso_cookie.clone().into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(sub_mismatch, DomainError::BadRequest(_)));

    // Logout with registered post_logout_redirect_uri resolved via Alice's id_token_hint succeeds and revokes SSO family.
    let sso_family = jwt
        .decode_refresh_for_revocation(&sso_cookie)
        .unwrap()
        .family_id;
    let ok_logout = svc
        .oauth_logout(OAuthLogoutCommand {
            post_logout_redirect_uri: Some("https://a.example.com/after-logout".into()),
            client_id: None,
            id_token_hint: Some(t1.id_token),
            state: Some("bye-1".into()),
            sso_refresh_token: Some(sso_cookie.clone().into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    assert_eq!(
        ok_logout.redirect_uri.as_deref(),
        Some("https://a.example.com/after-logout")
    );
    assert_eq!(ok_logout.state.as_deref(), Some("bye-1"));
    assert!(
        jwt.revoked_families
            .lock()
            .unwrap()
            .contains(&(user.id, sso_family.to_string())),
        "valid logout must revoke the central SSO family"
    );
    let post_logout_auth = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "app-b".into(),
            redirect_uri: "https://b.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "after-logout".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(post_logout_auth, DomainError::Unauthorized(_)));
}

#[tokio::test]
async fn exchange_rejects_wrong_pkce_verifier_redirect_uri_and_client_id_and_burns_code() {
    let (repo, jwt, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = jwt.issue_sso_cookie(&user);
    repo.seed_client(
        "app-a",
        "https://a.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Public,
        None,
    );
    repo.seed_client(
        "app-b",
        "https://b.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Public,
        None,
    );

    async fn mint(
        svc: &AuthService<InMemoryRepo, InMemoryJwt>,
        sso: &str,
        state: &str,
    ) -> Box<str> {
        svc.authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: state.into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap()
        .code
    }

    // 1. Wrong PKCE code_verifier fails with invalid_grant and burns the code.
    let c1 = mint(&svc, &sso_cookie, "s1").await;
    let err = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c1.clone(),
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: "wrong-verifier-with-sufficient-length-43-chars-000".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Unauthorized(ERR_INVALID_GRANT)));
    // Retrying burned code with the valid verifier must also fail.
    let retry = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c1,
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        retry,
        DomainError::Unauthorized(ERR_INVALID_GRANT)
    ));

    // 2. Mismatched redirect_uri fails with invalid_grant and burns the code.
    let c2 = mint(&svc, &sso_cookie, "s2").await;
    let err = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c2.clone(),
            client_id: "app-a".into(),
            redirect_uri: "https://evil.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Unauthorized(ERR_INVALID_GRANT)));
    assert!(
        svc.exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c2,
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .is_err()
    );

    // 3. Mismatched client_id fails with invalid_grant and burns the code.
    let c3 = mint(&svc, &sso_cookie, "s3").await;
    let err = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c3.clone(),
            client_id: "app-b".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Unauthorized(ERR_INVALID_GRANT)));
    assert!(
        svc.exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c3,
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn reserved_sso_audience_rejected_for_client_creation_and_unauth_confidential_revoke_is_non_oracle()
 {
    let (repo, jwt, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = jwt.issue_sso_cookie(&user);
    repo.seed_client(
        "conf-app",
        "https://conf.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Confidential,
        Some(CLIENT_SECRET),
    );

    // Registering or seeding a client whose client_id == sso_audience() is rejected.
    let create_err = svc
        .create_oauth_client(
            Uuid::new_v4(),
            CreateOAuthClientCommand {
                client_id: jwt.sso_audience().into(),
                name: "Collide".into(),
                redirect_uris: vec!["https://x.example.com/cb".into()],
                post_logout_redirect_uris: vec![],
                access_mode: AccessMode::Open,
                client_type: ClientType::Public,
                signing_alg: SigningAlg::EdDsa,
                client_secret: None,
                client: ClientContext::default(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(create_err, DomainError::BadRequest(_)));

    let seed_err = svc
        .seed_oauth_client(SeedOAuthClientCommand {
            client_id: jwt.sso_audience().into(),
            name: "Collide".into(),
            redirect_uris: vec!["https://x.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            access_mode: AccessMode::Open,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(seed_err, DomainError::BadRequest(_)));

    // Unauthenticated revoke of a confidential client's token returns Ok(()) (non-oracle)
    // WITHOUT revoking the family.
    let auth = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-c".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let tok = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code,
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();

    svc.revoke_oauth_token(RevokeOAuthTokenCommand {
        token: tok.refresh_token.clone(),
        client_id: None,
        client_secret: None,
        client: ClientContext::default(),
    })
    .await
    .expect(
        "unauthenticated revoke must return Ok(()) without leaking confidential token validity",
    );

    // Token must still refresh when properly authenticated!
    let refreshed = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: tok.refresh_token,
            client_id: "conf-app".into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .expect("unauthenticated revoke must not revoke confidential client family");

    // Public client supplying empty Basic secret (`Some("")`) is rejected as invalid_client.
    repo.seed_client(
        "pub-app",
        "https://pub.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Public,
        None,
    );
    let pub_err = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: refreshed.refresh_token,
            client_id: "pub-app".into(),
            client_secret: Some("".into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        pub_err,
        DomainError::Unauthorized(ERR_INVALID_CLIENT)
    ));
}
