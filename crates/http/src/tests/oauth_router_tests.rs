//! HTTP integration and OWASP security tests for the OAuth 2.1 / OIDC
//! protocol routes (`/oauth/authorize`, `/oauth/token`, `/oauth/revoke`,
//! `/oauth/logout`) exercised end-to-end through Axum's `create_router`.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use domain_auth::{
    AccessMode, AuthService, ClientType, OAuthClientStore, User,
    test_support::{FakeErasureLedger, FakeTokenSigner, InMemoryRepo, InMemorySessionStore},
};
use tower::Service;
use url::Url;

use crate::{AppState, AuthHostConfig, CookieService, UiBrandingConfig, create_router};

/// RFC 7636 Appendix B independent PKCE S256 test vector.
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CONF_SECRET: &str = "confidential-http-client-secret-32-bytes-ok!";

fn build_app() -> (
    axum::Router,
    Arc<InMemoryRepo>,
    Arc<InMemorySessionStore>,
    User,
    String,
) {
    let auth_host =
        Arc::new(AuthHostConfig::new("https://auth.example.com", "auth.example.com").unwrap());
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-auth")
        .build()
        .unwrap();
    let repo = Arc::new(InMemoryRepo::default());
    let signer = Arc::new(FakeTokenSigner::default());
    let sessions = Arc::new(InMemorySessionStore::default());
    let user = repo.seed_user("alice", true);
    let sso_cookie = sessions.issue_sso_cookie(signer.as_ref(), &user);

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

    let ledger = Arc::new(FakeErasureLedger::default());
    let auth_service = Arc::new(AuthService::new(
        webauthn,
        Arc::clone(&repo),
        Arc::clone(&signer),
        Arc::clone(&sessions),
        ledger,
    ));
    let cookie_service = Arc::new(CookieService::new(&auth_host));

    let router = create_router(AppState::new(
        auth_service,
        signer,
        cookie_service,
        auth_host,
        Arc::new(UiBrandingConfig::default()),
        Vec::new(),
    ));
    (router, repo, sessions, user, sso_cookie)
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
    assert_eq!(
        auth_resp.status(),
        StatusCode::FOUND,
        "valid central SSO cookie must redirect with code + state"
    );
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
    assert_eq!(
        token_resp.status(),
        StatusCode::OK,
        "authorization_code exchange must return JSON access_token, id_token, refresh_token"
    );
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
    assert_eq!(
        rot_resp.status(),
        StatusCode::OK,
        "refresh_token grant must rotate the Session and return fresh JSON tokens"
    );
    let t2 = body_json(rot_resp).await;
    assert!(
        t2.get("id_token").is_none(),
        "refresh_token response must omit id_token per OIDC Core §12.2"
    );
    let rt2 = t2["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(rt1, rt2);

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
    assert_eq!(
        reuse_resp.status(),
        StatusCode::BAD_REQUEST,
        "OWASP reuse detection: replaying already-rotated rt1 must fail"
    );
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
    assert_eq!(
        killed_resp.status(),
        StatusCode::BAD_REQUEST,
        "reuse of rt1 must revoke the whole Family, killing rt2"
    );
    assert_eq!(body_json(killed_resp).await["error"], "invalid_grant");
}

#[tokio::test]
async fn owasp_rejects_unregistered_redirect_plain_missing_pkce_and_unauthenticated_authorize() {
    let (mut router, _repo, _jwt, _user, sso_cookie) = build_app();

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
    assert_eq!(
        bad_uri_resp.status(),
        StatusCode::BAD_REQUEST,
        "unregistered redirect_uri must be rejected"
    );
    assert!(
        bad_uri_resp.headers().get(header::LOCATION).is_none(),
        "unregistered redirect_uri must never redirect"
    );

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
    assert_eq!(
        plain_resp.status(),
        StatusCode::BAD_REQUEST,
        "`plain` PKCE method must be rejected"
    );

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
    assert_eq!(
        missing_pkce.status(),
        StatusCode::BAD_REQUEST,
        "missing PKCE parameters must be rejected"
    );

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
    assert_eq!(
        unauth_browser.status(),
        StatusCode::FOUND,
        "missing SSO cookie must redirect the browser to /login with preserved authorize params, never minting a code"
    );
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
    assert_eq!(
        unauth_json.status(),
        StatusCode::UNAUTHORIZED,
        "missing SSO cookie with explicit JSON Accept header must return 401"
    );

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
    assert_eq!(
        unauth_bad_uri.status(),
        StatusCode::BAD_REQUEST,
        "invalid redirect_uri without SSO cookie must still return 400"
    );
    assert!(
        unauth_bad_uri.headers().get(header::LOCATION).is_none(),
        "invalid redirect_uri must never redirect to /login"
    );
}

#[tokio::test]
async fn owasp_auth_code_replay_and_cross_client_refresh_revoke_families() {
    let (mut router, repo, _jwt, user, sso_cookie) = build_app();
    repo.grant_user_app_access(user.id, "private-cli")
        .await
        .unwrap();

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
    assert_eq!(
        first.status(),
        StatusCode::OK,
        "first authorization code exchange must succeed"
    );
    let rt = body_json(first).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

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
    assert_eq!(
        replay.status(),
        StatusCode::BAD_REQUEST,
        "replayed authorization code must be rejected and revoke the minted Family"
    );
    assert_eq!(body_json(replay).await["error"], "invalid_grant");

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
    assert_eq!(
        dead.status(),
        StatusCode::BAD_REQUEST,
        "refresh token minted on first exchange must be dead after code replay"
    );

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
    assert_eq!(
        cross.status(),
        StatusCode::BAD_REQUEST,
        "cross-client refresh (minted for public-web, presented to private-cli) must fail"
    );
    assert_eq!(body_json(cross).await["error"], "invalid_grant");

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
    assert_eq!(
        after_cross.status(),
        StatusCode::BAD_REQUEST,
        "original client's refresh token must be revoked by Reuse detection"
    );

    let sso_abuse = send(
        &mut router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/refresh")
            .header(header::ORIGIN, "https://auth.example.com")
            .header(header::COOKIE, format!("refresh_token={web_rt}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        sso_abuse.status(),
        StatusCode::UNAUTHORIZED,
        "an OAuth client's refresh token presented as the central SSO cookie on /v1/auth/refresh must fail"
    );
}

#[tokio::test]
async fn restricted_client_gating_confidential_basic_auth_revoke_and_logout() {
    let (mut router, repo, jwt, user, sso_cookie) = build_app();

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
    assert_eq!(
        denied.status(),
        StatusCode::FORBIDDEN,
        "unlisted user on restricted client must be forbidden"
    );
    assert!(
        !jwt.has_any_auth_codes(),
        "no code may be minted for an unlisted user"
    );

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
    assert_eq!(
        granted.status(),
        StatusCode::FOUND,
        "granted user must be able to authorize on restricted client"
    );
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
    assert_eq!(
        priv_tok.status(),
        StatusCode::OK,
        "granted user must be able to exchange the code on restricted client"
    );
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
    assert_eq!(
        revoked_refresh.status(),
        StatusCode::FORBIDDEN,
        "refresh after revoking app access must fail with 403 access_denied"
    );
    assert_eq!(body_json(revoked_refresh).await["error"], "access_denied");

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
    assert_eq!(
        dual.status(),
        StatusCode::BAD_REQUEST,
        "dual auth (Basic + body client_secret) must be rejected per RFC 6749 §2.3.1"
    );
    assert_eq!(body_json(dual).await["error"], "invalid_request");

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
    assert_eq!(
        unauth_client.status(),
        StatusCode::UNAUTHORIZED,
        "wrong Basic secret must be rejected with 401 invalid_client"
    );
    assert!(
        unauth_client
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .is_some(),
        "wrong Basic secret must carry WWW-Authenticate"
    );
    assert_eq!(body_json(unauth_client).await["error"], "invalid_client");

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
    assert_eq!(
        conf_tok.status(),
        StatusCode::OK,
        "valid Basic auth must succeed"
    );
    let conf_json = body_json(conf_tok).await;
    let conf_rt = conf_json["refresh_token"].as_str().unwrap().to_owned();
    let conf_id_token = conf_json["id_token"].as_str().unwrap().to_owned();

    let revoke_resp = send(
        &mut router,
        form_post("/oauth/revoke", &[("token", &conf_rt)], Some(&basic_header)),
    )
    .await;
    assert_eq!(
        revoke_resp.status(),
        StatusCode::OK,
        "POST /oauth/revoke must succeed for the authenticated client"
    );
    let post_revoke = send(
        &mut router,
        form_post(
            "/oauth/token",
            &[("grant_type", "refresh_token"), ("refresh_token", &conf_rt)],
            Some(&basic_header),
        ),
    )
    .await;
    assert_eq!(
        post_revoke.status(),
        StatusCode::BAD_REQUEST,
        "POST /oauth/revoke must invalidate the refresh family"
    );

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
    assert_eq!(
        bad_logout.status(),
        StatusCode::BAD_REQUEST,
        "unregistered post_logout_redirect_uri must be rejected"
    );
    assert!(
        bad_logout.headers().get(header::LOCATION).is_none(),
        "unregistered post_logout_redirect_uri must not redirect"
    );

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
    assert_eq!(
        ok_logout.status(),
        StatusCode::FOUND,
        "logout with registered post_logout_redirect_uri + id_token_hint must redirect"
    );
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
        "logout must clear the SSO cookie, cookie={set_cookie}"
    );
    assert!(set_cookie.contains("Max-Age=-1"), "cookie={set_cookie}");
    assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
    assert!(set_cookie.contains("Secure"), "cookie={set_cookie}");
    assert!(set_cookie.contains("SameSite=Lax"), "cookie={set_cookie}");
    assert!(!set_cookie.contains("Domain="), "cookie={set_cookie}");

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
        "follow-up authorize with the logged-out SSO cookie must clear the stale cookie, cookie={cleared_stale}"
    );
}

#[tokio::test]
async fn owasp_token_exchange_negative_controls_and_basic_auth_special_chars_and_revoke_non_oracle()
{
    let (mut router, repo, _jwt, _user, sso_cookie) = build_app();

    let secret_with_reserved_characters = "secret&with+plus and=chars-32-bytes-minimum!!";
    repo.seed_client(
        "special-conf",
        "https://special.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Confidential,
        Some(secret_with_reserved_characters),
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
    assert_eq!(
        bad_pkce.status(),
        StatusCode::BAD_REQUEST,
        "wrong PKCE code_verifier must be rejected"
    );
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
    assert_eq!(
        retry_c1.status(),
        StatusCode::BAD_REQUEST,
        "single-use code must be burned by the failed PKCE attempt"
    );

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
    assert_eq!(
        bad_uri.status(),
        StatusCode::BAD_REQUEST,
        "mismatched redirect_uri at /oauth/token must be rejected"
    );
    assert_eq!(body_json(bad_uri).await["error"], "invalid_grant");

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
    assert_eq!(
        bad_cid.status(),
        StatusCode::BAD_REQUEST,
        "mismatched client_id at /oauth/token must be rejected"
    );
    assert_eq!(body_json(bad_cid).await["error"], "invalid_grant");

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
    assert_eq!(
        forged_resp.status(),
        StatusCode::UNAUTHORIZED,
        "forged `&garbage` suffix on a valid confidential secret must be rejected (no `&` truncation)"
    );
    assert_eq!(body_json(forged_resp).await["error"], "invalid_client");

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
    assert_eq!(
        bad_pct_resp.status(),
        StatusCode::UNAUTHORIZED,
        "malformed percent-encoding `%ZZ` must be rejected"
    );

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
    assert_eq!(
        pub_basic_resp.status(),
        StatusCode::UNAUTHORIZED,
        "public client sending `Basic base64(\"public-web:\")` must be rejected with invalid_client"
    );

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
    assert_eq!(
        sp_tok.status(),
        StatusCode::OK,
        "case-insensitive `basic ` scheme + RFC 6749 percent-encoded `%26`/`%2B`/`+` must succeed"
    );
    let sp_rt = body_json(sp_tok).await["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let unauth_revoke = send(
        &mut router,
        form_post("/oauth/revoke", &[("token", &sp_rt)], None),
    )
    .await;
    assert_eq!(
        unauth_revoke.status(),
        StatusCode::OK,
        "unauthenticated revoke must return 200 OK (non-oracle per RFC 7009 §2.2)"
    );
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
