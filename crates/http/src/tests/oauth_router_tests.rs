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
    test_support::{FakeTokenSigner, InMemoryRepo, InMemorySessionStore},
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
        .rp_name("rs-server")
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

    let auth_service = Arc::new(AuthService::new(
        webauthn,
        Arc::clone(&repo),
        Arc::clone(&signer),
        Arc::clone(&sessions),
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
    assert!(
        t2.get("id_token").is_none(),
        "refresh_token response must omit id_token per OIDC Core §12.2"
    );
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
            .header(header::ORIGIN, "https://auth.example.com")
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
    assert!(!jwt.has_any_auth_codes());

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
