//! HTTP integration and OWASP security tests for the OAuth 2.1 / OIDC
//! protocol routes (`/oauth/authorize`, `/oauth/token`, `/oauth/revoke`,
//! `/oauth/logout`) exercised end-to-end through Axum's `create_router`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{DateTime, Utc};
use domain_auth::{
    AccessMode, AccessTokenClaims, AdminApiKey, AuthCodeConsumeOutcome, AuthRepository,
    AuthService, AuthorizationCodeRecord, ClientContext, ClientType, Credential, DomainError,
    IdTokenClaims, JwtService, NewOAuthClient, OAuthClient, OAuthClientPatch, OAuthTokenParams,
    OAuthTokenSet, PublicJwk, RecoveryCodeRecord, RecoveryLockout, RecoveryState,
    RefreshTokenClaims, RegistrationOutcome, RotateSessionParams, SessionAudience, SigningAlg,
    TokenPair, User, UserId, WebAuthnSession, admin_crypto::hash_client_secret,
};
use tower::Service;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use crate::{AppState, AuthHostConfig, CookieService, UiBrandingConfig, create_router};

/// RFC 7636 Appendix B independent PKCE S256 test vector.
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CONF_SECRET: &str = "confidential-http-client-secret-32-bytes-ok!";

#[derive(Default)]
struct OAuthTestRepo {
    users: Mutex<HashMap<UserId, User>>,
    clients: Mutex<HashMap<String, OAuthClient>>,
    app_access: Mutex<HashSet<(UserId, String)>>,
}

impl OAuthTestRepo {
    fn seed_user(&self, username: &str) -> User {
        let now = Utc::now();
        let user = User {
            id: UserId::new(Uuid::new_v4()),
            username: username.into(),
            status: "active".into(),
            created_at: now,
            updated_at: now,
            is_active: true,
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
    ) {
        let now = Utc::now();
        self.clients.lock().unwrap().insert(
            client_id.to_owned(),
            OAuthClient {
                client_id: client_id.into(),
                name: client_id.into(),
                redirect_uris: vec![redirect_uri.into()],
                post_logout_redirect_uris: post_logout_uri.into_iter().map(Into::into).collect(),
                access_mode,
                client_type,
                signing_alg: SigningAlg::EdDsa,
                client_secret_hash: secret.map(hash_client_secret),
                created_at: now,
                updated_at: now,
            },
        );
    }
}

impl AuthRepository for OAuthTestRepo {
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
        _user_id: UserId,
        _is_active: bool,
    ) -> Result<Option<User>, DomainError> {
        unimplemented!()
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
        _scopes: &[String],
    ) -> Result<AdminApiKey, DomainError> {
        unimplemented!()
    }
}

#[derive(Clone)]
enum CodeSlot {
    Pending(AuthorizationCodeRecord),
    Consumed { user_id: UserId, family_id: String },
}

#[derive(Default)]
struct OAuthTestJwt {
    codes: Mutex<HashMap<String, CodeSlot>>,
    refresh_tokens: Mutex<HashMap<String, RefreshTokenClaims>>,
    id_tokens: Mutex<HashMap<String, IdTokenClaims>>,
    sessions: Mutex<HashMap<String, (UserId, String, String)>>,
    families: Mutex<HashMap<String, (String, UserId, String)>>,
}

impl OAuthTestJwt {
    fn issue_sso_cookie(&self, user: &User) -> String {
        let claims = RefreshTokenClaims::new(
            user.id,
            user.username.to_string(),
            None,
            "https://auth.example.com",
            "https://auth.example.com",
            Duration::from_secs(86400),
        );
        let token = format!("sso-cookie-{}", claims.jti);
        self.sessions.lock().unwrap().insert(
            claims.jti.to_string(),
            (user.id, "sso".to_owned(), claims.family_id.to_string()),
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

    fn scope_binding(aud: SessionAudience<'_>) -> String {
        match aud {
            SessionAudience::CentralSso => "sso".to_owned(),
            SessionAudience::OAuthClient(cid) => format!("client:{cid}"),
        }
    }

    fn revoke_family_sync(&self, family_id: &str) {
        if let Some((jti, _, _)) = self.families.lock().unwrap().remove(family_id) {
            self.sessions.lock().unwrap().remove(&jti);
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

        let expected_aud = match audience {
            SessionAudience::CentralSso => "https://auth.example.com",
            SessionAudience::OAuthClient(cid) => cid,
        };
        let expected_binding = Self::scope_binding(audience);

        let valid = claims.aud == expected_aud
            && self
                .sessions
                .lock()
                .unwrap()
                .get(claims.jti())
                .is_some_and(|(uid, bind, fid)| {
                    *uid == *claims.sub() && bind == &expected_binding && fid == claims.family_id()
                });

        if valid {
            Ok(claims)
        } else {
            self.revoke_family_sync(claims.family_id());
            Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ))
        }
    }
}

impl JwtService for OAuthTestJwt {
    fn generate_token_pair(&self, user_id: UserId, username: &str) -> TokenPair {
        let refresh = RefreshTokenClaims::new(
            user_id,
            username.to_owned(),
            None,
            "https://auth.example.com",
            "https://auth.example.com",
            Duration::from_secs(86400),
        );
        let rt = format!("sso-rt-{}", refresh.jti);
        self.refresh_tokens
            .lock()
            .unwrap()
            .insert(rt.clone(), refresh.clone());
        TokenPair {
            access_token: format!("sso-at-{}", Uuid::new_v4()),
            refresh_token: rt,
            refresh_jti: refresh.jti,
            refresh_family_id: refresh.family_id,
            refresh_exp: refresh.exp,
        }
    }

    fn generate_token_pair_with_family(
        &self,
        user_id: UserId,
        username: &str,
        family_id: &str,
    ) -> TokenPair {
        let refresh = RefreshTokenClaims::new(
            user_id,
            username.to_owned(),
            Some(family_id.to_owned()),
            "https://auth.example.com",
            "https://auth.example.com",
            Duration::from_secs(86400),
        );
        let rt = format!("sso-rt-{}", refresh.jti);
        self.refresh_tokens
            .lock()
            .unwrap()
            .insert(rt.clone(), refresh.clone());
        TokenPair {
            access_token: format!("sso-at-{}", Uuid::new_v4()),
            refresh_token: rt,
            refresh_jti: refresh.jti,
            refresh_family_id: refresh.family_id,
            refresh_exp: refresh.exp,
        }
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
        let refresh = RefreshTokenClaims::new(
            params.user_id,
            params.username.to_owned(),
            Some(params.family_id.to_owned()),
            "https://auth.example.com",
            params.client_id,
            Duration::from_secs(86400),
        );
        let at = format!(
            "oauth-at:{}:{}:{}",
            params.client_id,
            params.signing_alg,
            Uuid::new_v4()
        );
        let idt = format!("oauth-idt:{}:{}", params.client_id, Uuid::new_v4());
        let rt = format!("oauth-rt:{}:{}", params.client_id, refresh.jti);

        self.id_tokens
            .lock()
            .unwrap()
            .insert(idt.clone(), id_claims);
        self.refresh_tokens
            .lock()
            .unwrap()
            .insert(rt.clone(), refresh.clone());

        Ok(OAuthTokenSet {
            access_token: at,
            id_token: idt,
            refresh_token: rt,
            expires_in: 300,
            refresh_jti: refresh.jti,
            refresh_family_id: refresh.family_id,
            refresh_exp: refresh.exp,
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
        Err(DomainError::Unauthorized("Invalid token"))
    }

    async fn store_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
        audience: SessionAudience<'_>,
        _exp: i64,
    ) -> Result<(), DomainError> {
        let binding = Self::scope_binding(audience);
        self.sessions.lock().unwrap().insert(
            jti.to_owned(),
            (user_id, binding.clone(), family_id.to_owned()),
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
        let binding = Self::scope_binding(params.audience);
        let head_ok = self
            .families
            .lock()
            .unwrap()
            .get(params.family_id)
            .is_some_and(|(jti, uid, bind)| {
                jti == params.old_jti && *uid == params.user_id && bind == &binding
            });
        if !head_ok {
            self.revoke_family_sync(params.family_id);
            return Err(DomainError::Unauthorized(
                "Session not found or token reused",
            ));
        }
        self.sessions.lock().unwrap().remove(params.old_jti);
        self.sessions.lock().unwrap().insert(
            params.new_jti.to_owned(),
            (params.user_id, binding.clone(), params.family_id.to_owned()),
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

    async fn revoke_family(&self, _user_id: UserId, family_id: &str) -> Result<(), DomainError> {
        self.revoke_family_sync(family_id);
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
            self.revoke_family_sync(family_id);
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
        _ttl_secs: u64,
    ) -> Result<(), DomainError> {
        self.codes
            .lock()
            .unwrap()
            .insert(code_hash.to_owned(), CodeSlot::Pending(record.clone()));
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
            Some(CodeSlot::Pending(record)) => {
                guard.insert(
                    code_hash.to_owned(),
                    CodeSlot::Consumed {
                        user_id: record.user_id,
                        family_id: family_id.into(),
                    },
                );
                Ok(AuthCodeConsumeOutcome::Consumed(record))
            }
            Some(CodeSlot::Consumed { user_id, family_id }) => {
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

fn build_app() -> (
    axum::Router,
    Arc<OAuthTestRepo>,
    Arc<OAuthTestJwt>,
    User,
    String,
) {
    let auth_host =
        Arc::new(AuthHostConfig::new("https://auth.example.com", "auth.example.com").unwrap());
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-server")
        .build()
        .unwrap();
    let repo = Arc::new(OAuthTestRepo::default());
    let jwt = Arc::new(OAuthTestJwt::default());
    let user = repo.seed_user("alice");
    let sso_cookie = jwt.issue_sso_cookie(&user);

    repo.seed_client(
        "public-web",
        "https://web.example.com/callback",
        Some("https://web.example.com/goodbye"),
        AccessMode::Open,
        ClientType::Public,
        None,
    );
    repo.seed_client(
        "private-cli",
        "http://127.0.0.1:8080/callback",
        None,
        AccessMode::Restricted,
        ClientType::Public,
        None,
    );
    repo.seed_client(
        "backend-conf",
        "https://backend.example.com/cb",
        Some("https://backend.example.com/logged-out"),
        AccessMode::Open,
        ClientType::Confidential,
        Some(CONF_SECRET),
    );

    let auth_service = Arc::new(AuthService::new(
        webauthn,
        Arc::clone(&repo),
        Arc::clone(&jwt),
    ));
    let cookie_service = Arc::new(CookieService::new(&auth_host));

    let router = create_router(AppState {
        auth_service,
        jwt_service: Arc::clone(&jwt),
        cookie_service,
        auth_host,
        ui_branding: Arc::new(UiBrandingConfig::default()),
        health_indicators: Vec::new(),
    });
    (router, repo, jwt, user, sso_cookie)
}

async fn send(router: &mut axum::Router, req: Request<Body>) -> axum::response::Response {
    std::future::poll_fn(|cx| <axum::Router as Service<Request<Body>>>::poll_ready(router, cx))
        .await
        .expect("router ready");
    router.call(req).await.expect("infallible router response")
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn authorize_uri(
    client_id: &str,
    redirect_uri: &str,
    method: &str,
    challenge: &str,
    state: &str,
) -> String {
    let mut u = Url::parse("https://auth.example.com/oauth/authorize").unwrap();
    u.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", method)
        .append_pair("state", state);
    format!("{}?{}", u.path(), u.query().unwrap())
}

fn extract_code_and_state(location: &str) -> (String, String) {
    let parsed = Url::parse(location).expect("valid Location URL");
    let params: HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    (
        params.get("code").cloned().expect("code query param"),
        params.get("state").cloned().expect("state query param"),
    )
}

fn form_post(uri: &str, pairs: &[(&str, &str)], auth_header: Option<&str>) -> Request<Body> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish();
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(auth) = auth_header {
        b = b.header(header::AUTHORIZATION, auth);
    }
    b.body(Body::from(body)).unwrap()
}

#[tokio::test]
async fn full_oauth_pkce_flow_refresh_rotation_and_reuse_detection() {
    let (mut router, _repo, _jwt, _user, sso_cookie) = build_app();

    // 1. GET /oauth/authorize with valid central SSO cookie redirects with code + state.
    let auth_req = Request::builder()
        .method(Method::GET)
        .uri(authorize_uri(
            "public-web",
            "https://web.example.com/callback",
            "S256",
            PKCE_CHALLENGE,
            "csrf-xyz",
        ))
        .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
        .body(Body::empty())
        .unwrap();
    let auth_resp = send(&mut router, auth_req).await;
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    assert_eq!(
        auth_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let location = auth_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let (code, state) = extract_code_and_state(location);
    assert_eq!(state, "csrf-xyz");
    assert!(location.starts_with("https://web.example.com/callback?"));

    // 2. POST /oauth/token (authorization_code) returns JSON access_token, id_token, refresh_token.
    let token_resp = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", "public-web"),
                ("redirect_uri", "https://web.example.com/callback"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(token_resp.status(), StatusCode::OK);
    assert_eq!(
        token_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let t1 = body_json(token_resp).await;
    assert_eq!(t1["token_type"], "Bearer");
    assert_eq!(t1["expires_in"], 300);
    let rt1 = t1["refresh_token"].as_str().unwrap().to_owned();
    assert!(t1["access_token"].as_str().unwrap().contains("public-web"));
    assert!(t1["id_token"].as_str().unwrap().contains("public-web"));

    // 3. POST /oauth/token (refresh_token) rotates the Session and returns fresh JSON tokens.
    let rot_resp = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rt1),
                ("client_id", "public-web"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let t2 = body_json(rot_resp).await;
    let rt2 = t2["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(rt1, rt2);

    // 4. OWASP reuse detection: replaying already-rotated rt1 fails AND revokes the whole Family (killing rt2).
    let reuse_resp = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rt1),
                ("client_id", "public-web"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(reuse_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(reuse_resp).await["error"], "invalid_grant");

    let killed_resp = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rt2),
                ("client_id", "public-web"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(killed_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(killed_resp).await["error"], "invalid_grant");
}

#[tokio::test]
async fn owasp_rejects_unregistered_redirect_plain_missing_pkce_and_unauthenticated_authorize() {
    let (mut router, _repo, _jwt, _user, sso_cookie) = build_app();

    // Unregistered redirect_uri -> 400 (never 302).
    let bad_uri_resp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "public-web",
                "https://evil.example.com/callback",
                "S256",
                PKCE_CHALLENGE,
                "st-1",
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(bad_uri_resp.status(), StatusCode::BAD_REQUEST);
    assert!(bad_uri_resp.headers().get(header::LOCATION).is_none());

    // `plain` PKCE -> 400.
    let plain_resp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "public-web",
                "https://web.example.com/callback",
                "plain",
                PKCE_VERIFIER,
                "st-2",
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(plain_resp.status(), StatusCode::BAD_REQUEST);

    // Missing PKCE parameters -> 400.
    let missing_pkce = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri("/oauth/authorize?response_type=code&client_id=public-web&redirect_uri=https%3A%2F%2Fweb.example.com%2Fcallback&state=st-3")
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(missing_pkce.status(), StatusCode::BAD_REQUEST);

    // Missing SSO cookie: browser request redirects to /login with preserved authorize params (never mints a code).
    let unauth_browser = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "public-web",
                "https://web.example.com/callback",
                "S256",
                PKCE_CHALLENGE,
                "st-4",
            ))
            .header(header::ACCEPT, "text/html,application/xhtml+xml")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(unauth_browser.status(), StatusCode::FOUND);
    let login_loc = unauth_browser
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        login_loc.starts_with("/login?return_to="),
        "location={login_loc}"
    );
    assert_eq!(
        unauth_browser
            .headers()
            .get(header::REFERRER_POLICY)
            .unwrap(),
        "no-referrer"
    );

    // Missing SSO cookie with explicit JSON Accept header -> 401.
    let unauth_json = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "public-web",
                "https://web.example.com/callback",
                "S256",
                PKCE_CHALLENGE,
                "st-4",
            ))
            .header(header::ACCEPT, "application/json")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(unauth_json.status(), StatusCode::UNAUTHORIZED);

    // Invalid redirect_uri without SSO cookie still returns 400 (never redirects to /login).
    let unauth_bad_uri = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "public-web",
                "https://evil.example.com/callback",
                "S256",
                PKCE_CHALLENGE,
                "st-5",
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(unauth_bad_uri.status(), StatusCode::BAD_REQUEST);
    assert!(unauth_bad_uri.headers().get(header::LOCATION).is_none());
}

#[tokio::test]
async fn owasp_auth_code_replay_and_cross_client_refresh_revoke_families() {
    let (mut router, repo, _jwt, user, sso_cookie) = build_app();
    repo.grant_user_app_access(user.id, "private-cli")
        .await
        .unwrap();

    // Mint auth code for public-web.
    let auth_resp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "public-web",
                "https://web.example.com/callback",
                "S256",
                PKCE_CHALLENGE,
                "st-replay",
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let (code, _) = extract_code_and_state(
        auth_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    );

    // First exchange succeeds.
    let first = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", "public-web"),
                ("redirect_uri", "https://web.example.com/callback"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(first.status(), StatusCode::OK);
    let rt = body_json(first).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Replay same authorization code -> 400 invalid_grant AND revokes the minted Family.
    let replay = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("client_id", "public-web"),
                ("redirect_uri", "https://web.example.com/callback"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(replay).await["error"], "invalid_grant");

    // Refresh token minted on first exchange is now dead.
    let dead = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rt),
                ("client_id", "public-web"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(dead.status(), StatusCode::BAD_REQUEST);

    // Cross-client refresh attack: mint for public-web, present to private-cli -> fails AND kills public-web family.
    let auth2 = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "public-web",
                "https://web.example.com/callback",
                "S256",
                PKCE_CHALLENGE,
                "st-cross",
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let (code2, _) = extract_code_and_state(
        auth2
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let ex2 = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code2),
                ("client_id", "public-web"),
                ("redirect_uri", "https://web.example.com/callback"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            None,
        ),
    )
    .await;
    let web_rt = body_json(ex2).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let cross = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &web_rt),
                ("client_id", "private-cli"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(cross.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(cross).await["error"], "invalid_grant");

    // Original client's refresh token was revoked by Reuse detection.
    let after_cross = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &web_rt),
                ("client_id", "public-web"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(after_cross.status(), StatusCode::BAD_REQUEST);

    // Presenting an OAuth client's refresh token as the central SSO cookie on /v1/auth/refresh fails with 401.
    let sso_abuse = send(
        &mut router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/refresh")
            .header(header::COOKIE, format!("refresh_token={web_rt}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(sso_abuse.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn restricted_client_gating_confidential_basic_auth_revoke_and_logout() {
    let (mut router, repo, jwt, user, sso_cookie) = build_app();

    // 1. Unlisted user on restricted client -> 403 Forbidden before minting any code.
    let denied = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "private-cli",
                "http://127.0.0.1:8080/callback",
                "S256",
                PKCE_CHALLENGE,
                "st-priv",
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(jwt.codes.lock().unwrap().is_empty());

    // 2. Grant access -> authorize + token succeeds; revoke access -> refresh fails with 403 access_denied.
    repo.grant_user_app_access(user.id, "private-cli")
        .await
        .unwrap();
    let granted = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "private-cli",
                "http://127.0.0.1:8080/callback",
                "S256",
                PKCE_CHALLENGE,
                "st-priv-2",
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(granted.status(), StatusCode::FOUND);
    let (priv_code, _) = extract_code_and_state(
        granted
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let priv_tok = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &priv_code),
                ("client_id", "private-cli"),
                ("redirect_uri", "http://127.0.0.1:8080/callback"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(priv_tok.status(), StatusCode::OK);
    let priv_rt = body_json(priv_tok).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    repo.revoke_user_app_access(user.id, "private-cli")
        .await
        .unwrap();
    let revoked_refresh = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &priv_rt),
                ("client_id", "private-cli"),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(revoked_refresh.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(revoked_refresh).await["error"], "access_denied");

    // 3. Confidential client via HTTP Basic auth + duplicate auth rejection + POST /oauth/revoke.
    let conf_auth = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "backend-conf",
                "https://backend.example.com/cb",
                "S256",
                PKCE_CHALLENGE,
                "st-conf",
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let (conf_code, _) = extract_code_and_state(
        conf_auth
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let basic_header = format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("backend-conf:{CONF_SECRET}"))
    );

    // Dual auth (Basic + body client_secret) rejected per RFC 6749 §2.3.1.
    let dual = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &conf_code),
                ("redirect_uri", "https://backend.example.com/cb"),
                ("code_verifier", PKCE_VERIFIER),
                ("client_secret", CONF_SECRET),
            ],
            Some(&basic_header),
        ),
    )
    .await;
    assert_eq!(dual.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(dual).await["error"], "invalid_request");

    // Wrong Basic secret rejected with 401 invalid_client + WWW-Authenticate.
    let bad_basic = format!(
        "Basic {}",
        BASE64_STANDARD.encode("backend-conf:wrong-secret")
    );
    let unauth_client = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &conf_code),
                ("redirect_uri", "https://backend.example.com/cb"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            Some(&bad_basic),
        ),
    )
    .await;
    assert_eq!(unauth_client.status(), StatusCode::UNAUTHORIZED);
    assert!(
        unauth_client
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .is_some()
    );
    assert_eq!(body_json(unauth_client).await["error"], "invalid_client");

    // Valid Basic auth succeeds.
    let conf_tok = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &conf_code),
                ("redirect_uri", "https://backend.example.com/cb"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            Some(&basic_header),
        ),
    )
    .await;
    assert_eq!(conf_tok.status(), StatusCode::OK);
    let conf_json = body_json(conf_tok).await;
    let conf_rt = conf_json["refresh_token"].as_str().unwrap().to_owned();
    let conf_id_token = conf_json["id_token"].as_str().unwrap().to_owned();

    // POST /oauth/revoke invalidates the refresh family.
    let revoke_resp = send(
        &mut router,
        form_post("/oauth/revoke", &[("token", &conf_rt)], Some(&basic_header)),
    )
    .await;
    assert_eq!(revoke_resp.status(), StatusCode::OK);
    let post_revoke = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[("grant_type", "refresh_token"), ("refresh_token", &conf_rt)],
            Some(&basic_header),
        ),
    )
    .await;
    assert_eq!(post_revoke.status(), StatusCode::BAD_REQUEST);

    // 4. GET /oauth/logout rejects unregistered post_logout_redirect_uri with 400 (no redirect)
    //    AND preserves the SSO session.
    let bad_logout = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri("/oauth/logout?client_id=backend-conf&post_logout_redirect_uri=https%3A%2F%2Fevil.example.com%2Fout")
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(bad_logout.status(), StatusCode::BAD_REQUEST);
    assert!(bad_logout.headers().get(header::LOCATION).is_none());

    let still_active = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "public-web",
                "https://web.example.com/callback",
                "S256",
                PKCE_CHALLENGE,
                "still-ok",
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        still_active.status(),
        StatusCode::FOUND,
        "rejected logout must not clear or revoke the SSO session"
    );

    // 5. GET /oauth/logout with registered post_logout_redirect_uri + id_token_hint clears cookie,
    //    revokes the SSO family, and redirects.
    let mut logout_url = Url::parse("https://auth.example.com/oauth/logout").unwrap();
    logout_url
        .query_pairs_mut()
        .append_pair(
            "post_logout_redirect_uri",
            "https://backend.example.com/logged-out",
        )
        .append_pair("id_token_hint", &conf_id_token)
        .append_pair("state", "logout-ok");
    let ok_logout = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(format!(
                "{}?{}",
                logout_url.path(),
                logout_url.query().unwrap()
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ok_logout.status(), StatusCode::FOUND);
    assert_eq!(
        ok_logout.headers().get(header::LOCATION).unwrap(),
        "https://backend.example.com/logged-out?state=logout-ok"
    );
    let set_cookie = ok_logout
        .headers()
        .get(header::SET_COOKIE)
        .expect("logout clears SSO cookie")
        .to_str()
        .unwrap();
    assert!(
        set_cookie.starts_with("refresh_token=;"),
        "cookie={set_cookie}"
    );
    assert!(set_cookie.contains("Max-Age=-1"), "cookie={set_cookie}");
    assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
    assert!(set_cookie.contains("Secure"), "cookie={set_cookie}");
    assert!(set_cookie.contains("SameSite=Lax"), "cookie={set_cookie}");
    assert!(!set_cookie.contains("Domain="), "cookie={set_cookie}");

    // Follow-up GET /oauth/authorize with the logged-out SSO cookie must redirect to /login and clear the stale cookie (never minting a code).
    let post_logout = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "public-web",
                "https://web.example.com/callback",
                "S256",
                PKCE_CHALLENGE,
                "after-logout",
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        post_logout.status(),
        StatusCode::FOUND,
        "SSO session family must be revoked after valid logout"
    );
    let post_logout_loc = post_logout
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        post_logout_loc.starts_with("/login?return_to="),
        "must redirect to /login, not callback: {post_logout_loc}"
    );
    let cleared_stale = post_logout
        .headers()
        .get(header::SET_COOKIE)
        .expect("stale SSO cookie is cleared on redirect")
        .to_str()
        .unwrap();
    assert!(
        cleared_stale.starts_with("refresh_token=;") && cleared_stale.contains("Max-Age=-1"),
        "cookie={cleared_stale}"
    );
}

#[tokio::test]
async fn owasp_token_exchange_negative_controls_and_basic_auth_special_chars_and_revoke_non_oracle()
{
    let (mut router, repo, _jwt, _user, sso_cookie) = build_app();

    // Seed a confidential client whose secret contains literal `&` and space (testing `+` / `%26` / `%2B`).
    let special_secret = "secret&with+plus and=chars-32-bytes-minimum!!";
    repo.seed_client(
        "special-conf",
        "https://special.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Confidential,
        Some(special_secret),
    );

    async fn mint_web_code(router: &mut axum::Router, cookie: &str) -> String {
        let resp = send(
            router,
            Request::builder()
                .method(Method::GET)
                .uri(authorize_uri(
                    "public-web",
                    "https://web.example.com/callback",
                    "S256",
                    PKCE_CHALLENGE,
                    "st-neg",
                ))
                .header(header::COOKIE, format!("refresh_token={cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FOUND);
        extract_code_and_state(
            resp.headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .0
    }

    // 1. Wrong PKCE code_verifier -> 400 invalid_grant, and single-use code is burned.
    let c1 = mint_web_code(&mut router, &sso_cookie).await;
    let bad_pkce = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &c1),
                ("client_id", "public-web"),
                ("redirect_uri", "https://web.example.com/callback"),
                (
                    "code_verifier",
                    "wrong-verifier-at-least-43-characters-long-12345",
                ),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(bad_pkce.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(bad_pkce).await["error"], "invalid_grant");
    let retry_c1 = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &c1),
                ("client_id", "public-web"),
                ("redirect_uri", "https://web.example.com/callback"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(retry_c1.status(), StatusCode::BAD_REQUEST);

    // 2. Mismatched redirect_uri at /oauth/token -> 400 invalid_grant.
    let c2 = mint_web_code(&mut router, &sso_cookie).await;
    let bad_uri = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &c2),
                ("client_id", "public-web"),
                ("redirect_uri", "https://web.example.com/other"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(bad_uri.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(bad_uri).await["error"], "invalid_grant");

    // 3. Mismatched client_id at /oauth/token -> 400 invalid_grant.
    let c3 = mint_web_code(&mut router, &sso_cookie).await;
    let bad_cid = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &c3),
                ("client_id", "private-cli"),
                ("redirect_uri", "https://web.example.com/callback"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            None,
        ),
    )
    .await;
    assert_eq!(bad_cid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(bad_cid).await["error"], "invalid_grant");

    // 4. HTTP Basic auth edge cases:
    //    - Forged `&garbage` suffix on valid confidential secret MUST be rejected (no `&` truncation!).
    let forged_basic = format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("backend-conf:{CONF_SECRET}&forged=1"))
    );
    let forged_resp = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", "any"),
                ("redirect_uri", "https://backend.example.com/cb"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            Some(&forged_basic),
        ),
    )
    .await;
    assert_eq!(forged_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(forged_resp).await["error"], "invalid_client");

    //    - Malformed percent-encoding `%ZZ` rejected with 401.
    let bad_pct = format!("Basic {}", BASE64_STANDARD.encode("backend-conf:bad%ZZ"));
    let bad_pct_resp = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", "any"),
                ("redirect_uri", "https://backend.example.com/cb"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            Some(&bad_pct),
        ),
    )
    .await;
    assert_eq!(bad_pct_resp.status(), StatusCode::UNAUTHORIZED);

    //    - Public client sending `Basic base64("public-web:")` rejected with 401 invalid_client.
    let pub_basic = format!("Basic {}", BASE64_STANDARD.encode("public-web:"));
    let pub_basic_resp = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", "any"),
                ("redirect_uri", "https://web.example.com/callback"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            Some(&pub_basic),
        ),
    )
    .await;
    assert_eq!(pub_basic_resp.status(), StatusCode::UNAUTHORIZED);

    //    - Case-insensitive `basic ` scheme + RFC 6749 percent-encoded `%26`/`%2B`/`+` succeeds!
    let auth_sp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri(authorize_uri(
                "special-conf",
                "https://special.example.com/cb",
                "S256",
                PKCE_CHALLENGE,
                "st-sp",
            ))
            .header(header::COOKIE, format!("refresh_token={sso_cookie}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let (sp_code, _) = extract_code_and_state(
        auth_sp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let encoded_secret = "secret%26with%2Bplus+and%3Dchars-32-bytes-minimum!!";
    let lower_basic = format!(
        "basic {}",
        BASE64_STANDARD.encode(format!("special-conf:{encoded_secret}"))
    );
    let sp_tok = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &sp_code),
                ("redirect_uri", "https://special.example.com/cb"),
                ("code_verifier", PKCE_VERIFIER),
            ],
            Some(&lower_basic),
        ),
    )
    .await;
    assert_eq!(sp_tok.status(), StatusCode::OK);
    let sp_rt = body_json(sp_tok).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 5. Unauthenticated POST /oauth/revoke for a confidential client's token returns 200 OK
    //    (non-oracle per RFC 7009 §2.2) WITHOUT revoking the family.
    let unauth_revoke = send(
        &mut router,
        form_post("/oauth/revoke", &[("token", &sp_rt)], None),
    )
    .await;
    assert_eq!(unauth_revoke.status(), StatusCode::OK);
    let still_refreshable = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[("grant_type", "refresh_token"), ("refresh_token", &sp_rt)],
            Some(&lower_basic),
        ),
    )
    .await;
    assert_eq!(
        still_refreshable.status(),
        StatusCode::OK,
        "unauthenticated revoke must not revoke a confidential client's family"
    );
}
