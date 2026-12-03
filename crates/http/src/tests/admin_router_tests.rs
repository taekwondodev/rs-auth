//! HTTP integration and OWASP security tests for the private `/v1/admin/*` API
//! mounted exclusively on `create_internal_router` (`INTERNAL_PORT`).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use domain_auth::{
    AuthService, OAuthClientStore, User, UserId, UserStore, admin_scopes,
    test_support::{FakeTokenSigner, InMemoryRepo, InMemorySessionStore},
};
use tower::Service;
use uuid::Uuid;

use crate::{
    AppState, AuthHostConfig, CookieService, UiBrandingConfig, create_internal_router,
    create_router,
};

const VALID_ADMIN_KEY: &str = "admin-test-key-with-at-least-32-bytes-of-entropy-01";
const REVOKED_ADMIN_KEY: &str = "revoked-admin-test-key-with-at-least-32-bytes-02";
const READ_ONLY_ADMIN_KEY: &str = "readonly-admin-test-key-with-at-least-32-bytes-03";

fn build_routers(
    user_id: UserId,
) -> (
    axum::Router,
    axum::Router,
    Arc<InMemoryRepo>,
    Arc<InMemorySessionStore>,
) {
    let auth_host =
        Arc::new(AuthHostConfig::new("https://auth.example.com", "auth.example.com").unwrap());
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-server")
        .build()
        .unwrap();
    let repo = Arc::new(InMemoryRepo::default());
    let now = Utc::now();
    repo.insert_user(User {
        id: user_id,
        username: "alice".into(),
        status: "active".into(),
        created_at: now,
        updated_at: now,
        is_active: true,
    });
    repo.insert_admin_key(VALID_ADMIN_KEY, &[admin_scopes::ALL], false);
    repo.insert_admin_key(REVOKED_ADMIN_KEY, &[admin_scopes::ALL], true);
    repo.insert_admin_key(READ_ONLY_ADMIN_KEY, &[admin_scopes::CLIENTS_READ], false);

    let signer = Arc::new(FakeTokenSigner::default());
    let sessions = Arc::new(InMemorySessionStore::default());
    let auth_service = Arc::new(AuthService::new(
        webauthn,
        Arc::clone(&repo),
        Arc::clone(&signer),
        Arc::clone(&sessions),
    ));
    let cookie_service = Arc::new(CookieService::new(&auth_host));

    let state = AppState::new(
        auth_service,
        signer,
        cookie_service,
        auth_host,
        Arc::new(UiBrandingConfig::default()),
        Vec::new(),
    );

    let public_router = create_router(state.clone());
    let internal_router = create_internal_router(state);
    (public_router, internal_router, repo, sessions)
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

#[tokio::test]
async fn admin_routes_are_never_reachable_on_public_router() {
    let user_id = UserId::new(Uuid::new_v4());
    let (mut public_router, mut internal_router, _, _) = build_routers(user_id);

    let public_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/clients")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    let public_resp = send(&mut public_router, public_req).await;
    assert_eq!(public_resp.status(), StatusCode::NOT_FOUND);

    let internal_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/clients")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    let internal_resp = send(&mut internal_router, internal_req).await;
    assert_eq!(internal_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn owasp_admin_auth_rejects_missing_malformed_unknown_and_revoked_keys_uniformly() {
    let user_id = UserId::new(Uuid::new_v4());
    let (_public, mut internal, _, _) = build_routers(user_id);

    let cases: Vec<Option<String>> = vec![
        None,
        Some("Basic dXNlcjpwYXNz".to_string()),
        Some("Bearer ".to_string()),
        Some("Bearer has whitespace".to_string()),
        Some("Bearer unknown-key-000000000000000000000000000000".to_string()),
        Some(format!("Bearer {REVOKED_ADMIN_KEY}")),
    ];

    for auth_header in cases {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri("/v1/admin/clients");
        if let Some(val) = auth_header {
            builder = builder.header(header::AUTHORIZATION, val);
        }
        let resp = send(&mut internal, builder.body(Body::empty()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let json = body_json(resp).await;
        assert_eq!(
            json,
            serde_json::json!({ "message": "Unauthorized" }),
            "401 responses must not leak key existence or revocation state"
        );
    }

    // Valid active key lacking write scope gets 403 Forbidden.
    let scope_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/clients")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {READ_ONLY_ADMIN_KEY}"),
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"client_id":"app-1","name":"App 1","redirect_uris":["https://app.example.com/cb"]}"#,
        ))
        .unwrap();
    let scope_resp = send(&mut internal, scope_req).await;
    assert_eq!(scope_resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_client_crud_and_redirect_uri_validation() {
    let user_id = UserId::new(Uuid::new_v4());
    let (_public, mut internal, _, _) = build_routers(user_id);

    // Create confidential client — signing_alg defaults to EdDSA and secret is returned once.
    let create_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/clients")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{
                "client_id": "web-app",
                "name": "Web App",
                "redirect_uris": ["https://web.example.com/callback"],
                "post_logout_redirect_uris": ["https://web.example.com/goodbye"],
                "access_mode": "restricted",
                "client_type": "confidential"
            }"#,
        ))
        .unwrap();
    let create_resp = send(&mut internal, create_req).await;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created = body_json(create_resp).await;
    assert_eq!(created["client_id"], "web-app");
    assert_eq!(created["access_mode"], "restricted");
    assert_eq!(created["client_type"], "confidential");
    assert_eq!(created["signing_alg"], "EdDSA");
    assert_eq!(created["has_client_secret"], true);
    assert!(
        created["client_secret"]
            .as_str()
            .is_some_and(|s| s.len() >= 32)
    );

    // Subsequent GET returns persisted fields and NEVER returns client_secret or hash.
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/clients/web-app")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    let get_resp = send(&mut internal, get_req).await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let fetched = body_json(get_resp).await;
    assert_eq!(
        fetched["redirect_uris"],
        serde_json::json!(["https://web.example.com/callback"])
    );
    assert_eq!(
        fetched["post_logout_redirect_uris"],
        serde_json::json!(["https://web.example.com/goodbye"])
    );
    assert!(fetched.get("client_secret").is_none());
    assert!(fetched.get("client_secret_hash").is_none());

    // PATCH updates access_mode, name, and signing_alg (including ML-DSA-65).
    let patch_req = Request::builder()
        .method(Method::PATCH)
        .uri("/v1/admin/clients/web-app")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"name":"Web App Updated","access_mode":"open","signing_alg":"ML-DSA-65"}"#,
        ))
        .unwrap();
    let patch_resp = send(&mut internal, patch_req).await;
    assert_eq!(patch_resp.status(), StatusCode::OK);
    let patched = body_json(patch_resp).await;
    assert_eq!(patched["name"], "Web App Updated");
    assert_eq!(patched["access_mode"], "open");
    assert_eq!(patched["signing_alg"], "ML-DSA-65");

    // Creating a client with ML-DSA-44 succeeds and persists signing_alg.
    let create_pq_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/clients")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{
                "client_id": "pq-app",
                "name": "PQ App",
                "redirect_uris": ["https://pq.example.com/callback"],
                "signing_alg": "ML-DSA-44"
            }"#,
        ))
        .unwrap();
    let create_pq_resp = send(&mut internal, create_pq_req).await;
    assert_eq!(create_pq_resp.status(), StatusCode::CREATED);
    let created_pq = body_json(create_pq_resp).await;
    assert_eq!(created_pq["signing_alg"], "ML-DSA-44");

    // Empty PATCH is rejected with 400.
    let empty_patch_req = Request::builder()
        .method(Method::PATCH)
        .uri("/v1/admin/clients/web-app")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(
        send(&mut internal, empty_patch_req).await.status(),
        StatusCode::BAD_REQUEST
    );

    // Valid native RFC 8252 reverse-DNS custom scheme and loopback HTTP are accepted.
    let native_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/clients")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"client_id":"mobile-app","name":"Mobile","redirect_uris":["com.example.app://callback","http://127.0.0.1:8080/cb"]}"#,
        ))
        .unwrap();
    assert_eq!(
        send(&mut internal, native_req).await.status(),
        StatusCode::CREATED
    );

    // Dangerous, non-allowlisted, userinfo, and control/CRLF-smuggled URIs are rejected with 400.
    for bad_uri in [
        "javascript:alert(1)",
        "blob:https://app.example.com/x",
        "about:blank",
        "ws://evil.example.com/cb",
        "ftp://evil.example.com/cb",
        "http://evil.example.com/cb",
        "https://app.example.com/cb#frag",
        "https://user:pass@app.example.com/cb",
        "https://app.example.com/cb\\r\\nX-Test: 1",
        " https://app.example.com/cb ",
        "\\u0000https://app.example.com/cb",
    ] {
        let bad_req = Request::builder()
            .method(Method::POST)
            .uri("/v1/admin/clients")
            .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(format!(
                r#"{{"client_id":"bad-uri","name":"Bad","redirect_uris":["{bad_uri}"]}}"#
            )))
            .unwrap();
        let bad_resp = send(&mut internal, bad_req).await;
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST, "uri={bad_uri}");
    }

    // DELETE removes the client; subsequent GET returns 404.
    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri("/v1/admin/clients/web-app")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    let del_resp = send(&mut internal, del_req).await;
    assert_eq!(del_resp.status(), StatusCode::OK);

    let after_del_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/admin/clients/web-app")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&mut internal, after_del_req).await.status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn admin_per_app_access_and_user_disable_enable_and_revoke_sessions() {
    let user_id = UserId::new(Uuid::new_v4());
    let (_public, mut internal, repo, jwt) = build_routers(user_id);

    // Seed a restricted client via POST.
    let create_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/clients")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"client_id":"private-app","name":"Private","redirect_uris":["https://priv.example.com/cb"],"access_mode":"restricted"}"#,
        ))
        .unwrap();
    assert_eq!(
        send(&mut internal, create_req).await.status(),
        StatusCode::CREATED
    );

    // Grant access.
    let grant_req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/admin/clients/private-app/users/{user_id}"))
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&mut internal, grant_req).await.status(),
        StatusCode::OK
    );
    assert!(
        repo.has_user_app_access(user_id, "private-app")
            .await
            .unwrap()
    );

    // Revoke access.
    let revoke_access_req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/v1/admin/clients/private-app/users/{user_id}"))
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&mut internal, revoke_access_req).await.status(),
        StatusCode::OK
    );
    assert!(
        !repo
            .has_user_app_access(user_id, "private-app")
            .await
            .unwrap()
    );

    // Disable user revokes all sessions and flips is_active.
    let disable_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/admin/users/{user_id}/disable"))
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&mut internal, disable_req).await.status(),
        StatusCode::OK
    );
    assert!(
        !repo
            .get_user_by_id(user_id)
            .await
            .unwrap()
            .unwrap()
            .is_active
    );
    assert_eq!(jwt.revoked_users.lock().unwrap().as_slice(), &[user_id]);

    // Enable user restores active state.
    let enable_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/admin/users/{user_id}/enable"))
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&mut internal, enable_req).await.status(),
        StatusCode::OK
    );
    assert!(
        repo.get_user_by_id(user_id)
            .await
            .unwrap()
            .unwrap()
            .is_active
    );

    // Force global session revocation.
    let revoke_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/admin/users/{user_id}/revoke-sessions"))
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&mut internal, revoke_req).await.status(),
        StatusCode::OK
    );
    assert_eq!(jwt.revoked_users.lock().unwrap().len(), 2);

    // Invalid user UUID returns 400 JSON error.
    let bad_uuid_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/users/not-a-uuid/revoke-sessions")
        .header(header::AUTHORIZATION, format!("Bearer {VALID_ADMIN_KEY}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&mut internal, bad_uuid_req).await.status(),
        StatusCode::BAD_REQUEST
    );
}
