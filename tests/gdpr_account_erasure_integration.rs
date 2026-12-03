//! End-to-end composition-root integration tests for GDPR Art. 15/20 data
//! export, Art. 17 passkey-confirmed account deletion (with a real cryptographic
//! ES256 WebAuthn assertion), durable `FileErasureLedger` persistence, and
//! `/healthz` reporting of the erasure ledger indicator.

use std::fs;
use std::sync::Arc;

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use domain_auth::test_support::{InMemoryRepo, InMemorySessionStore};
use domain_auth::{AuthService, SessionAudience, TokenSigner, UserStore};
use http::{
    AppState, AuthHostConfig, CookieService, UiBrandingConfig, create_internal_router,
    create_router,
};
use infra_backup::FileErasureLedger;
use infra_jwt::{JwtConfig, JwtCrypto};
use rs_repository_utils::HealthIndicator;
use sha2::{Digest, Sha256};
use tower::Service;
use uuid::Uuid;

const SECRET: &str = "gdpr-integration-secret-at-least-32-bytes!!";
const PUBLIC_URL: &str = "https://auth.example.com";
const RP_ID: &str = "auth.example.com";
const AUDIENCE: &str = "https://api.example.com";
const UP_UV_AT_FLAGS: u8 = 0x45;
const UP_UV_FLAGS: u8 = 0x05;
const ZERO_AAGUID: [u8; 16] = [0; 16];

fn build_es256_registration(
    key_pair: &EcdsaKeyPair,
    cred_id: &[u8],
    challenge_b64: &str,
) -> serde_json::Value {
    let pub_bytes = key_pair.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    let gx = &pub_bytes[1..33];
    let gy = &pub_bytes[33..65];

    let mut cose_key = Vec::with_capacity(77);
    cose_key.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    cose_key.extend_from_slice(gx);
    cose_key.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose_key.extend_from_slice(gy);

    let rp_id_hash = Sha256::digest(RP_ID.as_bytes());
    let mut auth_data = Vec::with_capacity(32 + 1 + 4 + 16 + 2 + cred_id.len() + cose_key.len());
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(UP_UV_AT_FLAGS);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&ZERO_AAGUID);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&cose_key);

    let mut att_obj = Vec::with_capacity(32 + auth_data.len());
    att_obj.push(0xa3);
    att_obj.extend_from_slice(&[0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e']);
    att_obj.extend_from_slice(&[0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0]);
    att_obj.extend_from_slice(&[0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
    att_obj.push(0x58);
    att_obj.push(u8::try_from(auth_data.len()).unwrap());
    att_obj.extend_from_slice(&auth_data);

    let client_data = serde_json::json!({
        "type": "webauthn.create",
        "challenge": challenge_b64,
        "origin": PUBLIC_URL,
        "crossOrigin": false,
    });
    let client_data_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&client_data).unwrap());
    let att_obj_b64 = URL_SAFE_NO_PAD.encode(&att_obj);
    let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id);

    serde_json::json!({
        "id": cred_id_b64,
        "rawId": cred_id_b64,
        "type": "public-key",
        "response": {
            "attestationObject": att_obj_b64,
            "clientDataJSON": client_data_b64,
        }
    })
}

fn build_es256_assertion(
    key_pair: &EcdsaKeyPair,
    cred_id: &[u8],
    challenge_b64: &str,
) -> serde_json::Value {
    let client_data = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge_b64,
        "origin": PUBLIC_URL,
        "crossOrigin": false,
    });
    let client_data_bytes = serde_json::to_vec(&client_data).unwrap();
    let client_data_hash = Sha256::digest(&client_data_bytes);

    let rp_id_hash = Sha256::digest(RP_ID.as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(UP_UV_FLAGS);
    auth_data.extend_from_slice(&1u32.to_be_bytes());

    let mut signed_payload = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);

    let rng = SystemRandom::new();
    let signature = key_pair.sign(&rng, &signed_payload).unwrap();
    let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id);

    serde_json::json!({
        "id": cred_id_b64,
        "rawId": cred_id_b64,
        "type": "public-key",
        "response": {
            "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data_bytes),
            "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
        }
    })
}

async fn send(router: &mut axum::Router, req: Request<Body>) -> axum::response::Response {
    std::future::poll_fn(|cx| <axum::Router as Service<Request<Body>>>::poll_ready(router, cx))
        .await
        .expect("router ready");
    router.call(req).await.expect("infallible router response")
}

#[tokio::test]
async fn passkey_step_up_account_deletion_writes_file_ledger_clears_cookie_and_healthz_reports_ledger()
 {
    let temp_dir = std::env::temp_dir().join(format!("rs-auth-gdpr-e2e-{}", Uuid::new_v4()));
    let ledger_path = temp_dir.join("erasure-ledger.ndjson");

    let auth_host = Arc::new(AuthHostConfig::new(PUBLIC_URL, RP_ID).unwrap());
    let webauthn = webauthn_rs::WebauthnBuilder::new(auth_host.rp_id(), auth_host.rp_origin())
        .unwrap()
        .rp_name("rs-auth")
        .build()
        .unwrap();
    let repo = Arc::new(InMemoryRepo::default());
    let cfg = JwtConfig::new(SECRET, Vec::new(), auth_host.issuer(), AUDIENCE).unwrap();
    let signer = Arc::new(JwtCrypto::from_config(&cfg).unwrap());
    let sessions = Arc::new(InMemorySessionStore::default());
    let ledger = Arc::new(FileErasureLedger::new(&ledger_path));
    let auth_service = Arc::new(AuthService::new(
        webauthn,
        Arc::clone(&repo),
        Arc::clone(&signer),
        Arc::clone(&sessions),
        Arc::clone(&ledger),
    ));
    let cookie_service = Arc::new(CookieService::new(&auth_host));
    let health_indicators: Vec<Arc<dyn HealthIndicator>> =
        vec![Arc::<FileErasureLedger>::clone(&ledger)];

    let state = AppState::new(
        auth_service,
        Arc::clone(&signer),
        cookie_service,
        auth_host,
        Arc::new(UiBrandingConfig::default()),
        health_indicators,
    );
    let mut public_router = create_router(state.clone());
    let mut internal_router = create_internal_router(state);

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key_pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    let cred_id = [0x99u8; 16];

    let reg_begin = send(
        &mut public_router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/register/begin")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"username":"alice"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(reg_begin.status(), StatusCode::OK);
    let reg_begin_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(reg_begin.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let reg_challenge = reg_begin_json["options"]["publicKey"]["challenge"]
        .as_str()
        .unwrap();
    let reg_creds = build_es256_registration(&key_pair, &cred_id, reg_challenge);

    let reg_finish_body = serde_json::json!({
        "username": "alice",
        "session_id": reg_begin_json["session_id"].as_str().unwrap(),
        "credentials": reg_creds,
        "name": "YubiKey 5",
    });
    let reg_finish = send(
        &mut public_router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/register/finish")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(reg_finish_body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(reg_finish.status(), StatusCode::OK);

    let user = repo
        .get_active_user_by_username("alice")
        .await
        .unwrap()
        .expect("registered user exists");
    let token_pair = signer.mint_sso_pair(user.id, &user.username, None);
    sessions.store_session_sync(
        user.id,
        &token_pair.refresh_jti,
        &token_pair.refresh_family_id,
        SessionAudience::CentralSso,
    );

    let del_begin = send(
        &mut public_router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/account/delete/begin")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", token_pair.access_token),
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(del_begin.status(), StatusCode::OK);
    let del_begin_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(del_begin.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let del_session_id = del_begin_json["session_id"].as_str().unwrap();
    let del_challenge = del_begin_json["options"]["publicKey"]["challenge"]
        .as_str()
        .unwrap();
    let assertion = build_es256_assertion(&key_pair, &cred_id, del_challenge);

    let del_finish_body = serde_json::json!({
        "session_id": del_session_id,
        "credentials": assertion,
    });
    let del_finish = send(
        &mut public_router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/account/delete/finish")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", token_pair.access_token),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(del_finish_body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(del_finish.status(), StatusCode::OK);
    let set_cookie = del_finish
        .headers()
        .get(header::SET_COOKIE)
        .expect("delete finish clears SSO refresh cookie")
        .to_str()
        .unwrap();
    assert!(
        set_cookie.starts_with("refresh_token=;") && set_cookie.contains("Max-Age=-1"),
        "cookie={set_cookie}"
    );

    assert!(repo.get_user_by_id(user.id).await.unwrap().is_none());
    assert_eq!(sessions.sso_session_count(), 0);

    let persisted = ledger.read_records().await.unwrap();
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].user_id, user.id);

    let replay = send(
        &mut public_router,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/account/delete/finish")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", token_pair.access_token),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(del_finish_body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::NOT_FOUND);

    let health_resp = send(
        &mut internal_router,
        Request::builder()
            .method(Method::GET)
            .uri("/healthz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let health_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(health_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(health_json["checks"]["erasure_ledger"]["status"], "healthy");

    let _ = fs::remove_dir_all(&temp_dir);
}
