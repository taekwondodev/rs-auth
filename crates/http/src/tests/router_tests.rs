use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use domain_auth::{
    AuthService, PublicJwk, SigningAlg, TokenSigner,
    test_support::{FakeErasureLedger, FakeTokenSigner, InMemoryRepo, InMemorySessionStore},
};
use tower::Service;

use crate::{AppState, AuthHostConfig, CookieService, UiBrandingConfig, create_router};

fn test_router() -> axum::Router {
    let auth_host =
        Arc::new(AuthHostConfig::new("https://auth.example.com", "auth.example.com").unwrap());
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-auth")
        .build()
        .unwrap();
    let repo = Arc::new(InMemoryRepo::default());
    let signer = Arc::new(FakeTokenSigner {
        jwks: vec![
            PublicJwk::Okp {
                kid: "active-kid".into(),
                alg: SigningAlg::EdDsa,
                crv: "Ed25519",
                x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into(),
            },
            PublicJwk::Okp {
                kid: "previous-kid".into(),
                alg: SigningAlg::EdDsa,
                crv: "Ed25519",
                x: "22qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into(),
            },
            PublicJwk::Akp {
                kid: "ml-dsa-44-kid".into(),
                alg: SigningAlg::MlDsa44,
                pub_key: "AQIDBAUGBwgJCgsMDQ4PEA".into(),
            },
            PublicJwk::Akp {
                kid: "ml-dsa-65-kid".into(),
                alg: SigningAlg::MlDsa65,
                pub_key: "EBESExQVFhcYGRobHB0eHw".into(),
            },
        ],
        algs: vec![SigningAlg::EdDsa, SigningAlg::MlDsa44, SigningAlg::MlDsa65],
        ..FakeTokenSigner::default()
    });
    let sessions = Arc::new(InMemorySessionStore::default());
    let ledger = Arc::new(FakeErasureLedger::default());
    let auth_service = Arc::new(AuthService::new(
        webauthn,
        repo,
        Arc::clone(&signer),
        sessions,
        ledger,
    ));
    let cookie_service = Arc::new(CookieService::new(&auth_host));

    create_router(AppState::new(
        auth_service,
        signer,
        cookie_service,
        auth_host,
        Arc::new(UiBrandingConfig::default()),
        Vec::new(),
    ))
}

async fn send(router: &mut axum::Router, req: Request<Body>) -> axum::response::Response {
    std::future::poll_fn(|cx| <axum::Router as Service<Request<Body>>>::poll_ready(router, cx))
        .await
        .expect("router ready");
    router.call(req).await.expect("infallible router response")
}

#[tokio::test]
async fn v1_auth_register_begin_succeeds_and_legacy_auth_path_is_404() {
    let mut router = test_router();

    let v1_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/register/begin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"username":"alice"}"#))
        .unwrap();
    let v1_resp = send(&mut router, v1_req).await;
    assert_eq!(v1_resp.status(), StatusCode::OK);

    let legacy_req = Request::builder()
        .method(Method::POST)
        .uri("/auth/register/begin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"username":"alice"}"#))
        .unwrap();
    let legacy_resp = send(&mut router, legacy_req).await;
    assert_eq!(legacy_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn v1_auth_register_begin_rejects_role_field() {
    let mut router = test_router();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/register/begin")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"username":"alice","role":"admin"}"#))
        .unwrap();
    let resp = send(&mut router, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn v1_auth_logout_sets_host_only_secure_httponly_lax_clear_cookie() {
    let mut router = test_router();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/logout")
        .header(header::ORIGIN, "https://auth.example.com")
        .header("sec-fetch-site", "same-origin")
        .body(Body::empty())
        .unwrap();
    let resp = send(&mut router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("logout sets clear cookie")
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
    assert!(set_cookie.contains("Secure"), "cookie={set_cookie}");
    assert!(set_cookie.contains("SameSite=Lax"), "cookie={set_cookie}");
    assert!(
        set_cookie.split(';').any(|part| part.trim() == "Path=/"),
        "cookie={set_cookie}"
    );
    assert!(!set_cookie.contains("Domain="), "cookie={set_cookie}");
}

#[tokio::test]
async fn cookie_post_endpoints_enforce_same_origin_and_sec_fetch_site() {
    let mut router = test_router();

    for path in ["/v1/auth/refresh", "/v1/auth/logout"] {
        let missing = send(
            &mut router,
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            missing.status(),
            StatusCode::FORBIDDEN,
            "missing Origin and Sec-Fetch-Site must fail closed, path={path}"
        );

        let sibling = send(
            &mut router,
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("sec-fetch-site", "same-site")
                .header(header::ORIGIN, "https://app.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            sibling.status(),
            StatusCode::FORBIDDEN,
            "sibling-subdomain same-site POST (the exact SameSite=Lax CSRF vector) must be forbidden, path={path}"
        );

        for bad_site in ["same-site", "cross-site", "none"] {
            let resp = send(
                &mut router,
                Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header("sec-fetch-site", bad_site)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "Sec-Fetch-Site other than same-origin must be forbidden, path={path}, site={bad_site}"
            );
        }

        for bad_origin in [
            "null",
            "https://evil.example.com",
            "http://auth.example.com",
            "https://auth.example.com:8443",
        ] {
            let resp = send(
                &mut router,
                Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header("sec-fetch-site", "same-origin")
                    .header(header::ORIGIN, bad_origin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "null or mismatched Origin must be forbidden even with Sec-Fetch-Site: same-origin, path={path}, origin={bad_origin}"
            );
        }

        let dup_origin = send(
            &mut router,
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::ORIGIN, "https://auth.example.com")
                .header(header::ORIGIN, "https://evil.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            dup_origin.status(),
            StatusCode::FORBIDDEN,
            "duplicate Origin headers must be forbidden (anti-smuggling), path={path}"
        );

        let dup_site = send(
            &mut router,
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("sec-fetch-site", "same-origin")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            dup_site.status(),
            StatusCode::FORBIDDEN,
            "duplicate Sec-Fetch-Site headers must be forbidden (anti-smuggling), path={path}"
        );

        let expected_non_403 = if path == "/v1/auth/logout" {
            StatusCode::OK
        } else {
            StatusCode::UNAUTHORIZED
        };

        let origin_only = send(
            &mut router,
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::ORIGIN, "https://auth.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            origin_only.status(),
            expected_non_403,
            "valid Origin alone must pass the guard, path={path}"
        );

        let site_only = send(
            &mut router,
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            site_only.status(),
            expected_non_403,
            "Sec-Fetch-Site: same-origin alone must pass the guard, path={path}"
        );

        let both_valid = send(
            &mut router,
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("sec-fetch-site", "same-origin")
                .header(header::ORIGIN, "https://auth.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            both_valid.status(),
            expected_non_403,
            "valid Origin and Sec-Fetch-Site together must pass the guard, path={path}"
        );
    }
}

#[tokio::test]
async fn jwks_endpoint_returns_active_and_previous_okp_keys_with_cache_headers() {
    let mut router = test_router();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jwks.json")
        .body(Body::empty())
        .unwrap();
    let resp = send(&mut router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .expect("jwks sets Content-Type"),
        "application/json"
    );

    let cache_control = resp
        .headers()
        .get(header::CACHE_CONTROL)
        .expect("jwks sets Cache-Control")
        .to_str()
        .unwrap();
    assert_eq!(
        cache_control,
        "public, max-age=300, stale-while-revalidate=60"
    );

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let keys = body["keys"].as_array().expect("keys array");
    assert_eq!(keys.len(), 4);

    assert_eq!(keys[0]["kty"], "OKP");
    assert_eq!(keys[0]["crv"], "Ed25519");
    assert_eq!(keys[0]["use"], "sig");
    assert_eq!(keys[0]["alg"], "EdDSA");
    assert_eq!(keys[0]["kid"], "active-kid");
    assert_eq!(keys[0]["x"], "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");

    assert_eq!(keys[1]["kty"], "OKP");
    assert_eq!(keys[1]["kid"], "previous-kid");
    assert_eq!(keys[1]["alg"], "EdDSA");

    assert_eq!(keys[2]["kty"], "AKP");
    assert_eq!(keys[2]["use"], "sig");
    assert_eq!(keys[2]["alg"], "ML-DSA-44");
    assert_eq!(keys[2]["kid"], "ml-dsa-44-kid");
    assert_eq!(keys[2]["pub"], "AQIDBAUGBwgJCgsMDQ4PEA");
    assert!(keys[2].get("crv").is_none());
    assert!(keys[2].get("x").is_none());

    assert_eq!(keys[3]["kty"], "AKP");
    assert_eq!(keys[3]["use"], "sig");
    assert_eq!(keys[3]["alg"], "ML-DSA-65");
    assert_eq!(keys[3]["kid"], "ml-dsa-65-kid");
    assert_eq!(keys[3]["pub"], "EBESExQVFhcYGRobHB0eHw");
}

#[tokio::test]
async fn openid_configuration_derives_metadata_from_auth_public_url() {
    let mut router = test_router();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-configuration")
        .body(Body::empty())
        .unwrap();
    let resp = send(&mut router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .expect("openid-configuration sets Content-Type"),
        "application/json"
    );

    let cache_control = resp
        .headers()
        .get(header::CACHE_CONTROL)
        .expect("openid-configuration sets Cache-Control")
        .to_str()
        .unwrap();
    assert_eq!(cache_control, "public, max-age=3600");

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(doc["issuer"], "https://auth.example.com");
    assert_eq!(
        doc["jwks_uri"],
        "https://auth.example.com/.well-known/jwks.json"
    );
    assert_eq!(
        doc["authorization_endpoint"],
        "https://auth.example.com/oauth/authorize"
    );
    assert_eq!(
        doc["token_endpoint"],
        "https://auth.example.com/oauth/token"
    );
    assert_eq!(
        doc["revocation_endpoint"],
        "https://auth.example.com/oauth/revoke"
    );
    assert_eq!(
        doc["end_session_endpoint"],
        "https://auth.example.com/oauth/logout"
    );
    assert_eq!(doc["response_types_supported"], serde_json::json!(["code"]));
    assert_eq!(
        doc["grant_types_supported"],
        serde_json::json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        doc["subject_types_supported"],
        serde_json::json!(["public"])
    );
    assert_eq!(
        doc["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );
    assert_eq!(
        doc["id_token_signing_alg_values_supported"],
        serde_json::json!(["EdDSA", "ML-DSA-44", "ML-DSA-65"])
    );
}

#[cfg(feature = "openapi")]
#[tokio::test]
async fn openapi_documents_v1_auth_paths_only() {
    let mut router = test_router();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api-docs/openapi.json")
        .body(Body::empty())
        .unwrap();
    let resp = send(&mut router, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let paths = doc["paths"].as_object().expect("openapi paths object");

    let expected_paths = [
        "/v1/auth/register/begin",
        "/v1/auth/register/finish",
        "/v1/auth/login/begin",
        "/v1/auth/login/finish",
        "/v1/auth/credentials/begin",
        "/v1/auth/credentials/finish",
        "/v1/auth/credentials",
        "/v1/auth/credentials/{cred_id}",
        "/v1/auth/recovery/generate",
        "/v1/auth/recovery/rotate",
        "/v1/auth/recovery/begin",
        "/v1/auth/recovery/finish",
        "/v1/auth/refresh",
        "/v1/auth/logout",
        "/v1/auth/account/export",
        "/v1/auth/account/delete/begin",
        "/v1/auth/account/delete/finish",
        "/.well-known/jwks.json",
        "/.well-known/openid-configuration",
        "/oauth/authorize",
        "/oauth/token",
        "/oauth/revoke",
        "/oauth/logout",
    ];
    for path in expected_paths {
        assert!(paths.contains_key(path), "missing OpenAPI path {path}");
    }
    for key in paths.keys() {
        assert!(
            !key.starts_with("/auth/"),
            "legacy unversioned path leaked into OpenAPI: {key}"
        );
    }
}

#[tokio::test]
async fn account_export_and_delete_endpoints_require_auth_and_export_sets_no_store_headers() {
    let auth_host =
        Arc::new(AuthHostConfig::new("https://auth.example.com", "auth.example.com").unwrap());
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-auth")
        .build()
        .unwrap();
    let repo = Arc::new(InMemoryRepo::default());
    let user = repo.seed_user("alice", true);
    let signer = Arc::new(FakeTokenSigner::default());
    let pair = signer.mint_sso_pair(user.id, &user.username, None);
    let sessions = Arc::new(InMemorySessionStore::default());
    let ledger = Arc::new(FakeErasureLedger::default());
    let auth_service = Arc::new(AuthService::new(
        webauthn,
        Arc::clone(&repo),
        Arc::clone(&signer),
        sessions,
        ledger,
    ));
    let cookie_service = Arc::new(CookieService::new(&auth_host));
    let mut router = create_router(AppState::new(
        auth_service,
        signer,
        cookie_service,
        auth_host,
        Arc::new(UiBrandingConfig::default()),
        Vec::new(),
    ));

    let unauth_export = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri("/v1/auth/account/export")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(unauth_export.status(), StatusCode::UNAUTHORIZED);

    let export_resp = send(
        &mut router,
        Request::builder()
            .method(Method::GET)
            .uri("/v1/auth/account/export")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", pair.access_token),
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(export_resp.status(), StatusCode::OK);
    assert_eq!(
        export_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert!(
        export_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("rs-auth-account-export.json")
    );
    let bytes = axum::body::to_bytes(export_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(doc["user"]["username"], "alice");
    assert_eq!(doc["recovery_codes"]["configured"], false);
    assert!(doc["exported_at"].is_string());

    let bad_delete_finish = send(
        &mut router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/account/delete/finish")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", pair.access_token),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"session_id":"abc","credentials":{},"extra":1}"#,
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(
        bad_delete_finish.status(),
        StatusCode::BAD_REQUEST,
        "unknown fields on finish_delete_account must be rejected"
    );
}
