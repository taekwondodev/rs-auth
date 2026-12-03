//! End-to-end HTTP integration tests at the composition root (`rs-server`)
//! verifying that real access tokens minted by `infra-jwt`'s key ring validate
//! cleanly against public keys fetched from `GET /.well-known/jwks.json` and
//! metadata served by `GET /.well-known/openid-configuration`.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use domain_auth::test_support::{InMemoryRepo, InMemorySessionStore};
use domain_auth::{
    AccessMode, AccessTokenClaims, AuthService, ClientType, IdTokenClaims, OAuthClient,
    OAuthTokenParams, SessionAudience, SigningAlg, TokenSigner, User, UserId,
};
use http::{AppState, AuthHostConfig, CookieService, UiBrandingConfig, create_router};
use infra_jwt::{JwtConfig, JwtCrypto};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use tower::Service;
use uuid::Uuid;

const ACTIVE_SECRET: &str = "active-integration-secret-at-least-32-bytes!";
const PREVIOUS_SECRET: &str = "previous-integration-secret-at-least-32-bytes";
const PUBLIC_URL: &str = "https://auth.example.com";
const RP_ID: &str = "auth.example.com";
const AUDIENCE: &str = "https://api.example.com";

fn build_app_with_repo(
    active: &str,
    previous: &[&str],
) -> (
    axum::Router,
    Arc<InMemoryRepo>,
    Arc<JwtCrypto>,
    Arc<InMemorySessionStore>,
) {
    let auth_host = Arc::new(AuthHostConfig::new(PUBLIC_URL, RP_ID).unwrap());
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-server")
        .build()
        .unwrap();
    let repo = Arc::new(InMemoryRepo::default());
    let cfg = JwtConfig::new(
        active,
        previous.iter().map(|&s| s.into()).collect(),
        auth_host.issuer(),
        AUDIENCE,
    )
    .expect("valid JwtConfig");
    let signer = Arc::new(JwtCrypto::from_config(&cfg).expect("valid JwtCrypto"));
    let sessions = Arc::new(InMemorySessionStore::default());
    let auth_service = Arc::new(AuthService::new(
        webauthn,
        Arc::clone(&repo),
        Arc::clone(&signer),
        Arc::clone(&sessions),
    ));
    let cookie_service = Arc::new(CookieService::new(&auth_host));

    let router = create_router(AppState::new(
        auth_service,
        Arc::clone(&signer),
        cookie_service,
        auth_host,
        Arc::new(UiBrandingConfig::default()),
        Vec::new(),
    ));
    (router, repo, signer, sessions)
}

fn build_app(active: &str, previous: &[&str]) -> (axum::Router, Arc<JwtCrypto>) {
    let (router, _, signer, _) = build_app_with_repo(active, previous);
    (router, signer)
}

async fn get_json(router: &mut axum::Router, uri: &str) -> serde_json::Value {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    std::future::poll_fn(|cx| <axum::Router as Service<Request<Body>>>::poll_ready(router, cx))
        .await
        .expect("router ready");
    let resp = router.call(req).await.expect("infallible router response");
    assert_eq!(resp.status(), StatusCode::OK, "GET {uri}");
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn verify_token_against_jwks(token: &str, jwks: &JwkSet, issuer: &str) -> AccessTokenClaims {
    let header = decode_header(token).expect("valid JWT header");
    assert_eq!(header.alg, Algorithm::EdDSA);
    let kid = header.kid.as_deref().expect("token header must carry kid");

    let jwk = jwks
        .find(kid)
        .unwrap_or_else(|| panic!("kid '{kid}' missing from JWKS"));
    let decoding_key = DecodingKey::from_jwk(jwk).expect("valid OKP Ed25519 JWK");

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[AUDIENCE]);

    decode::<AccessTokenClaims>(token, &decoding_key, &validation)
        .expect("access token must verify against public JWK")
        .claims
}

#[tokio::test]
async fn minted_access_token_verifies_against_jwks_and_openid_configuration() {
    let (mut router, jwt) = build_app(ACTIVE_SECRET, &[]);
    let user_id = UserId::from(Uuid::new_v4());

    // 1. Discover issuer and jwks_uri from /.well-known/openid-configuration.
    let discovery = get_json(&mut router, "/.well-known/openid-configuration").await;
    let issuer = discovery["issuer"].as_str().expect("issuer string");
    assert_eq!(issuer, PUBLIC_URL);
    assert_eq!(
        discovery["jwks_uri"],
        format!("{PUBLIC_URL}/.well-known/jwks.json")
    );
    assert_eq!(
        discovery["id_token_signing_alg_values_supported"],
        serde_json::json!(["EdDSA", "ML-DSA-44", "ML-DSA-65"])
    );

    // 2. Fetch public keys from /.well-known/jwks.json (1 OKP + 2 AKP for active generation).
    let jwks_json = get_json(&mut router, "/.well-known/jwks.json").await;
    let raw_keys = jwks_json["keys"].as_array().expect("keys array");
    assert_eq!(raw_keys.len(), 3);
    assert_eq!(raw_keys[0]["kty"], "OKP");
    assert_eq!(raw_keys[1]["kty"], "AKP");
    assert_eq!(raw_keys[1]["alg"], "ML-DSA-44");
    assert_eq!(raw_keys[2]["kty"], "AKP");
    assert_eq!(raw_keys[2]["alg"], "ML-DSA-65");

    let jwks: JwkSet = serde_json::from_value(jwks_json).expect("valid RFC 7517 JwkSet");
    assert_eq!(jwks.keys.len(), 3);

    // 3. Mint an access token and verify it statelessly using the published JWK.
    let pair = jwt.mint_sso_pair(user_id, "alice", None);
    let claims = verify_token_against_jwks(&pair.access_token, &jwks, issuer);
    assert_eq!(claims.sub, user_id);
    assert_eq!(claims.username, "alice");
    assert_eq!(claims.iss, issuer);
    assert_eq!(claims.aud, AUDIENCE);
}

#[tokio::test]
async fn rotated_key_ring_publishes_previous_jwk_and_removes_it_after_retirement() {
    let user_id = UserId::from(Uuid::new_v4());

    // Mint a token before rotation with PREVIOUS_SECRET.
    let (_, pre_rotation_jwt) = build_app(PREVIOUS_SECRET, &[]);
    let old_token = pre_rotation_jwt
        .mint_sso_pair(user_id, "alice", None)
        .access_token;
    let old_kid = decode_header(&*old_token).unwrap().kid.unwrap();

    // During rotation: both active and previous keys are published in JWKS (3 algs x 2 generations).
    let (mut rotated_router, rotated_jwt) = build_app(ACTIVE_SECRET, &[PREVIOUS_SECRET]);
    let rotated_jwks: JwkSet =
        serde_json::from_value(get_json(&mut rotated_router, "/.well-known/jwks.json").await)
            .unwrap();
    assert_eq!(rotated_jwks.keys.len(), 6);

    let new_token = rotated_jwt
        .mint_sso_pair(user_id, "alice", None)
        .access_token;
    verify_token_against_jwks(&old_token, &rotated_jwks, PUBLIC_URL);
    verify_token_against_jwks(&new_token, &rotated_jwks, PUBLIC_URL);

    // After retirement: old kid disappears from JWKS and fails server verification.
    let (mut retired_router, retired_jwt) = build_app(ACTIVE_SECRET, &[]);
    let retired_jwks: JwkSet =
        serde_json::from_value(get_json(&mut retired_router, "/.well-known/jwks.json").await)
            .unwrap();
    assert_eq!(retired_jwks.keys.len(), 3);
    assert!(retired_jwks.find(&old_kid).is_none());
    assert!(retired_jwt.verify_access(&old_token).is_err());
    verify_token_against_jwks(&new_token, &retired_jwks, PUBLIC_URL);
}

#[tokio::test]
async fn client_bound_oauth_access_and_id_tokens_verify_against_jwks() {
    let (mut router, repo, signer, sessions) = build_app_with_repo(ACTIVE_SECRET, &[]);
    let user_id = UserId::from(Uuid::new_v4());
    let now = Utc::now();

    repo.users.lock().unwrap().insert(
        user_id,
        User {
            id: user_id,
            username: "alice".into(),
            status: "active".into(),
            created_at: now,
            updated_at: now,
            is_active: true,
        },
    );
    repo.clients.lock().unwrap().insert(
        "mobile-app".to_owned(),
        OAuthClient {
            client_id: "mobile-app".into(),
            name: "Mobile App".into(),
            redirect_uris: vec!["com.example.mobile://callback".into()],
            post_logout_redirect_uris: vec![],
            access_mode: AccessMode::Open,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret_hash: None,
            created_at: now,
            updated_at: now,
        },
    );

    // 1. Mint a real central SSO refresh cookie and obtain an auth code via GET /oauth/authorize.
    let sso_pair = signer.mint_sso_pair(user_id, "alice", None);
    sessions.store_session_sync(
        user_id,
        &sso_pair.refresh_jti,
        &sso_pair.refresh_family_id,
        SessionAudience::CentralSso,
    );
    let pkce_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let pkce_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let auth_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/oauth/authorize?response_type=code&client_id=mobile-app&redirect_uri=com.example.mobile%3A%2F%2Fcallback&code_challenge={pkce_challenge}&code_challenge_method=S256&state=st-e2e&nonce=nonce-xyz"
        ))
        .header(
            header::COOKIE,
            format!("refresh_token={}", sso_pair.refresh_token),
        )
        .body(Body::empty())
        .unwrap();
    std::future::poll_fn(|cx| {
        <axum::Router as Service<Request<Body>>>::poll_ready(&mut router, cx)
    })
    .await
    .unwrap();
    let auth_resp = router.call(auth_req).await.unwrap();
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let loc = auth_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_owned();

    // 2. Exchange authorization code via POST /oauth/token through the real Axum router.
    let token_req = Request::builder()
        .method(Method::POST)
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=authorization_code&code={code}&client_id=mobile-app&redirect_uri=com.example.mobile%3A%2F%2Fcallback&code_verifier={pkce_verifier}"
        )))
        .unwrap();
    std::future::poll_fn(|cx| {
        <axum::Router as Service<Request<Body>>>::poll_ready(&mut router, cx)
    })
    .await
    .unwrap();
    let token_resp = router.call(token_req).await.unwrap();
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_bytes = axum::body::to_bytes(token_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let token_json: serde_json::Value = serde_json::from_slice(&token_bytes).unwrap();
    let access_token = token_json["access_token"].as_str().unwrap();
    let id_token = token_json["id_token"].as_str().unwrap();

    // 3. Verify both minted tokens statelessly against GET /.well-known/jwks.json.
    let jwks: JwkSet =
        serde_json::from_value(get_json(&mut router, "/.well-known/jwks.json").await).unwrap();

    let access_header = decode_header(access_token).unwrap();
    assert_eq!(access_header.typ.as_deref(), Some("at+jwt"));
    let jwk = jwks.find(access_header.kid.as_deref().unwrap()).unwrap();
    let key = DecodingKey::from_jwk(jwk).unwrap();

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[PUBLIC_URL]);
    validation.set_audience(&["mobile-app"]);

    let access_claims = decode::<AccessTokenClaims>(access_token, &key, &validation)
        .unwrap()
        .claims;
    assert_eq!(access_claims.sub, user_id);
    assert_eq!(access_claims.aud, "mobile-app");
    assert_eq!(access_claims.username, "alice");

    let id_claims = decode::<IdTokenClaims>(id_token, &key, &validation)
        .unwrap()
        .claims;
    assert_eq!(id_claims.sub, user_id);
    assert_eq!(id_claims.aud, "mobile-app");
    assert_eq!(id_claims.preferred_username, "alice");
    assert_eq!(id_claims.nonce.as_deref(), Some("nonce-xyz"));

    // 4. OAuth access token (`at+jwt`) must NEVER validate as a central SSO access token.
    assert!(signer.verify_access(access_token).is_err());

    // 5. Verify the real rs-server-minted OAuth access token through the standalone
    //    `rs-auth-verifier` crate against the live `/.well-known/jwks.json` payload.
    struct RouterJwksFetcher(serde_json::Value);
    impl rs_auth_verifier::JwksFetcher for RouterJwksFetcher {
        async fn fetch_jwks(
            &self,
        ) -> Result<rs_auth_verifier::Jwks, rs_auth_verifier::VerifierError> {
            let bytes = serde_json::to_vec(&self.0).unwrap();
            rs_auth_verifier::Jwks::from_json_slice(&bytes)
        }
    }

    let jwks_raw = get_json(&mut router, "/.well-known/jwks.json").await;
    let verifier = rs_auth_verifier::JwksVerifier::with_fetcher(
        rs_auth_verifier::VerifierConfig::new(PUBLIC_URL, "mobile-app").unwrap(),
        RouterJwksFetcher(jwks_raw),
    );
    let verified = verifier
        .verify(access_token)
        .await
        .expect("rs-auth-verifier must validate rs-server OAuth EdDSA access tokens");
    assert_eq!(verified.sub.into_inner(), user_id.into_inner());
    assert_eq!(verified.username(), "alice");
    assert_eq!(verified.audience(), "mobile-app");
    assert_eq!(verified.issuer(), PUBLIC_URL);

    // ID token (typ: "JWT") must be rejected by default by rs-auth-verifier.
    assert!(matches!(
        verifier.verify(id_token).await,
        Err(rs_auth_verifier::VerifierError::InvalidTokenType)
    ));
}

#[tokio::test]
async fn ml_dsa_oauth_clients_mint_and_verify_via_jwks_and_rs_auth_verifier() {
    struct RouterJwksFetcher(serde_json::Value);
    impl rs_auth_verifier::JwksFetcher for RouterJwksFetcher {
        async fn fetch_jwks(
            &self,
        ) -> Result<rs_auth_verifier::Jwks, rs_auth_verifier::VerifierError> {
            let bytes = serde_json::to_vec(&self.0).unwrap();
            rs_auth_verifier::Jwks::from_json_slice(&bytes)
        }
    }

    let (mut router, repo, signer, sessions) =
        build_app_with_repo(ACTIVE_SECRET, &[PREVIOUS_SECRET]);
    let user_id = UserId::from(Uuid::new_v4());
    let now = Utc::now();

    repo.users.lock().unwrap().insert(
        user_id,
        User {
            id: user_id,
            username: "alice".into(),
            status: "active".into(),
            created_at: now,
            updated_at: now,
            is_active: true,
        },
    );

    let jwks_raw = get_json(&mut router, "/.well-known/jwks.json").await;
    let pkce_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let pkce_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    for (client_id, alg) in [
        ("pq-client-44", SigningAlg::MlDsa44),
        ("pq-client-65", SigningAlg::MlDsa65),
    ] {
        repo.clients.lock().unwrap().insert(
            client_id.to_owned(),
            OAuthClient {
                client_id: client_id.into(),
                name: format!("PQ Client ({alg})"),
                redirect_uris: vec!["https://pq.example.com/callback".into()],
                post_logout_redirect_uris: vec![],
                access_mode: AccessMode::Open,
                client_type: ClientType::Public,
                signing_alg: alg,
                client_secret_hash: None,
                created_at: now,
                updated_at: now,
            },
        );

        let sso_pair = signer.mint_sso_pair(user_id, "alice", None);
        sessions.store_session_sync(
            user_id,
            &sso_pair.refresh_jti,
            &sso_pair.refresh_family_id,
            SessionAudience::CentralSso,
        );
        let auth_req = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fpq.example.com%2Fcallback&code_challenge={pkce_challenge}&code_challenge_method=S256&state=st-pq&nonce=nonce-pq"
            ))
            .header(
                header::COOKIE,
                format!("refresh_token={}", sso_pair.refresh_token),
            )
            .body(Body::empty())
            .unwrap();
        std::future::poll_fn(|cx| {
            <axum::Router as Service<Request<Body>>>::poll_ready(&mut router, cx)
        })
        .await
        .unwrap();
        let auth_resp = router.call(auth_req).await.unwrap();
        assert_eq!(auth_resp.status(), StatusCode::FOUND);
        let loc = auth_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let code = loc
            .split("code=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap()
            .to_owned();

        let token_req = Request::builder()
            .method(Method::POST)
            .uri("/oauth/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={code}&client_id={client_id}&redirect_uri=https%3A%2F%2Fpq.example.com%2Fcallback&code_verifier={pkce_verifier}"
            )))
            .unwrap();
        std::future::poll_fn(|cx| {
            <axum::Router as Service<Request<Body>>>::poll_ready(&mut router, cx)
        })
        .await
        .unwrap();
        let token_resp = router.call(token_req).await.unwrap();
        assert_eq!(token_resp.status(), StatusCode::OK);
        let token_bytes = axum::body::to_bytes(token_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let token_json: serde_json::Value = serde_json::from_slice(&token_bytes).unwrap();
        let access_token = token_json["access_token"].as_str().unwrap();
        let id_token = token_json["id_token"].as_str().unwrap();

        let decode_raw_header = |jwt_str: &str| -> serde_json::Value {
            let hdr_b64 = jwt_str.split('.').next().expect("JWS header segment");
            let hdr_bytes = URL_SAFE_NO_PAD
                .decode(hdr_b64)
                .expect("valid base64url JWS header");
            serde_json::from_slice(&hdr_bytes).expect("valid JSON JWS header")
        };

        // Locate active and previous `kty: "AKP"` kids for `alg` in the live JWKS.
        let akp_kids: Vec<&str> = jwks_raw["keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|k| k["kty"] == "AKP" && k["alg"] == alg.as_str())
            .map(|k| k["kid"].as_str().unwrap())
            .collect();
        assert_eq!(
            akp_kids.len(),
            2,
            "expected active + previous AKP JWKs for {alg}"
        );
        let active_akp_kid = akp_kids[0];
        let previous_akp_kid = akp_kids[1];

        // Assert minted tokens actually use the client's configured ML-DSA algorithm,
        // expected typ, and active AKP kid.
        let access_hdr = decode_raw_header(access_token);
        assert_eq!(access_hdr["alg"], alg.as_str());
        assert_eq!(access_hdr["typ"], "at+jwt");
        assert_eq!(access_hdr["kid"], active_akp_kid);

        let id_hdr = decode_raw_header(id_token);
        assert_eq!(id_hdr["alg"], alg.as_str());
        assert_eq!(id_hdr["typ"], "JWT");
        assert_eq!(id_hdr["kid"], active_akp_kid);

        // Access token verifies statelessly through rs-auth-verifier against live AKP JWKS.
        let verifier = rs_auth_verifier::JwksVerifier::with_fetcher(
            rs_auth_verifier::VerifierConfig::new(PUBLIC_URL, client_id).unwrap(),
            RouterJwksFetcher(jwks_raw.clone()),
        );
        let verified = verifier
            .verify(access_token)
            .await
            .unwrap_or_else(|e| panic!("rs-auth-verifier failed for {alg}: {e}"));
        assert_eq!(verified.sub.into_inner(), user_id.into_inner());
        assert_eq!(verified.username(), "alice");
        assert_eq!(verified.audience(), client_id);
        assert_eq!(verified.issuer(), PUBLIC_URL);

        // ID token verifies via decode_id_token_hint and is rejected by rs-auth-verifier (wrong typ).
        let id_claims = signer
            .decode_id_token_hint(id_token)
            .unwrap_or_else(|e| panic!("decode_id_token_hint failed for {alg}: {e}"));
        assert_eq!(id_claims.sub, user_id);
        assert_eq!(id_claims.aud, client_id);
        assert_eq!(id_claims.nonce.as_deref(), Some("nonce-pq"));
        assert!(matches!(
            verifier.verify(id_token).await,
            Err(rs_auth_verifier::VerifierError::InvalidTokenType)
        ));

        // OAuth at+jwt token must never be accepted as a central SSO access token.
        assert!(signer.verify_access(access_token).is_err());

        // Previous-generation ML-DSA token verifies against the rotated JWKS and fails once retired.
        let (_, pre_rotation_signer) = build_app(PREVIOUS_SECRET, &[]);
        let old_tokens = pre_rotation_signer
            .mint_oauth_tokens(&OAuthTokenParams {
                user_id,
                username: "alice",
                client_id,
                signing_alg: alg,
                family_id: "fam-old",
                nonce: None,
                include_id_token: false,
            })
            .unwrap();
        let old_hdr = decode_raw_header(&old_tokens.access_token);
        assert_eq!(old_hdr["alg"], alg.as_str());
        assert_eq!(old_hdr["typ"], "at+jwt");
        assert_eq!(old_hdr["kid"], previous_akp_kid);
        verifier
            .verify(&old_tokens.access_token)
            .await
            .expect("previous-generation ML-DSA access token verifies during rotation");

        let (mut retired_router, _) = build_app(ACTIVE_SECRET, &[]);
        let retired_jwks_raw = get_json(&mut retired_router, "/.well-known/jwks.json").await;
        let retired_verifier = rs_auth_verifier::JwksVerifier::with_fetcher(
            rs_auth_verifier::VerifierConfig::new(PUBLIC_URL, client_id).unwrap(),
            RouterJwksFetcher(retired_jwks_raw),
        );
        assert!(matches!(
            retired_verifier.verify(&old_tokens.access_token).await,
            Err(rs_auth_verifier::VerifierError::UnknownKeyId)
        ));
    }
}
