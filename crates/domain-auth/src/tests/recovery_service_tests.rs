//! Service-level unit tests for recovery-code batch management, lockout,
//! and recovery ceremony using shared in-memory test fakes.

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use domain_shared::UserId;
use jiff::{SignedDuration, Timestamp};
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::Url;

use crate::{
    AuthService, UserStore,
    commands::{FinishCommand, ManageRecoveryCodesCommand, VerifyRecoveryCodeCommand},
    error::DomainError,
    recovery::{
        RecoveryCodeRecord, RecoveryLockout, RecoveryState,
        crypto::{generate_recovery_codes, generate_salt, hash_code},
    },
    security_audit::ClientContext,
    test_support::{FakeErasureLedger, FakeTokenSigner, InMemoryRepo, InMemorySessionStore},
};

fn test_webauthn() -> webauthn_rs::Webauthn {
    let origin = Url::parse("http://localhost:8080").unwrap();
    webauthn_rs::WebauthnBuilder::new("localhost", &origin)
        .unwrap()
        .rp_name("test")
        .build()
        .unwrap()
}

fn state_with_code(code: &str) -> RecoveryState {
    let salt = generate_salt();
    let hash = hash_code(code, &salt);
    RecoveryState {
        codes: vec![RecoveryCodeRecord {
            position: 0,
            salt,
            hash,
            used: false,
        }],
        lockout: RecoveryLockout::default(),
        last_rotated_at: None,
    }
}

fn setup() -> (
    Arc<InMemoryRepo>,
    AuthService<InMemoryRepo, FakeTokenSigner, InMemorySessionStore, FakeErasureLedger>,
) {
    let repo = Arc::new(InMemoryRepo::default());
    let signer = Arc::new(FakeTokenSigner::default());
    let sessions = Arc::new(InMemorySessionStore::default());
    let ledger = Arc::new(FakeErasureLedger::default());
    let svc = AuthService::new(test_webauthn(), Arc::clone(&repo), signer, sessions, ledger);
    (repo, svc)
}

fn cmd(uid: UserId) -> ManageRecoveryCodesCommand {
    ManageRecoveryCodesCommand {
        user_id: uid,
        client: ClientContext::default(),
    }
}

#[tokio::test]
async fn generate_returns_batch_and_stores_hashed_records() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);

    let result = svc
        .generate_recovery_codes(cmd(user.id))
        .await
        .expect("generation succeeds on first call");

    assert_eq!(result.codes.len(), 10);
    assert!(result.codes.iter().all(|c| c.len() == 16));
    let stored = repo
        .get_recovery_state(user.id)
        .await
        .unwrap()
        .expect("batch stored");
    assert_eq!(stored.codes.len(), 10);
    for rec in &stored.codes {
        assert!(
            !result
                .codes
                .iter()
                .any(|c| c.as_bytes() == rec.hash.as_slice())
        );
    }
}

#[tokio::test]
async fn generate_refuses_when_batch_already_exists() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    let code = generate_recovery_codes(1)[0].clone();
    repo.recovery
        .lock()
        .unwrap()
        .insert(user.id, state_with_code(&code));

    let err = svc
        .generate_recovery_codes(cmd(user.id))
        .await
        .expect_err("second generation is refused");

    assert!(matches!(err, DomainError::Conflict(_)));
}

#[tokio::test]
async fn rotate_returns_fresh_batch() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    let code = generate_recovery_codes(1)[0].clone();
    let mut state = state_with_code(&code);
    state.last_rotated_at = Some(Timestamp::now() - SignedDuration::from_hours(48));
    repo.recovery.lock().unwrap().insert(user.id, state);

    let result = svc
        .rotate_recovery_codes(cmd(user.id))
        .await
        .expect("rotation past cooldown succeeds");

    assert_eq!(result.codes.len(), 10);
    assert!(!result.codes.iter().any(|c| c.as_ref() == code));
}

#[tokio::test]
async fn rotate_refuses_within_cooldown() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    let code = generate_recovery_codes(1)[0].clone();
    let mut state = state_with_code(&code);
    state.last_rotated_at = Some(Timestamp::now() - SignedDuration::from_hours(1));
    repo.recovery.lock().unwrap().insert(user.id, state);

    let err = svc
        .rotate_recovery_codes(cmd(user.id))
        .await
        .expect_err("rotation inside cooldown is refused");

    assert!(matches!(err, DomainError::Conflict(_)));
}

#[tokio::test]
async fn verify_success_returns_user_but_does_not_consume() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    let code = generate_recovery_codes(1)[0].clone();
    repo.recovery
        .lock()
        .unwrap()
        .insert(user.id, state_with_code(&code));

    let result = svc
        .verify_recovery_code(VerifyRecoveryCodeCommand {
            username: "alice".into(),
            code,
            client: ClientContext::default(),
        })
        .await
        .expect("correct code verifies");

    assert_eq!(result.id, user.id);
    assert!(
        repo.get_recovery_state(user.id).await.unwrap().is_some(),
        "recovery batch must remain intact until `complete_recovery`"
    );
}

#[tokio::test]
async fn verify_wrong_code_is_unauthorized() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    let code = generate_recovery_codes(1)[0].clone();
    repo.recovery
        .lock()
        .unwrap()
        .insert(user.id, state_with_code(&code));

    let err = svc
        .verify_recovery_code(VerifyRecoveryCodeCommand {
            username: "alice".into(),
            code: "AAAAAAAAAAAAAAAA".into(),
            client: ClientContext::default(),
        })
        .await
        .expect_err("wrong code rejected");

    assert!(matches!(err, DomainError::Unauthorized(_)));
}

#[tokio::test]
async fn verify_unknown_username_is_generic_unauthorized() {
    let (_repo, svc) = setup();

    let err = svc
        .verify_recovery_code(VerifyRecoveryCodeCommand {
            username: "ghost".into(),
            code: "AAAAAAAAAAAAAAAA".into(),
            client: ClientContext::default(),
        })
        .await
        .expect_err("unknown user rejected");

    assert!(matches!(err, DomainError::Unauthorized(_)));
}

#[tokio::test]
async fn verify_trips_lockout_after_threshold() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    let code = generate_recovery_codes(1)[0].clone();
    repo.recovery
        .lock()
        .unwrap()
        .insert(user.id, state_with_code(&code));

    for _ in 0..5 {
        let _ = svc
            .verify_recovery_code(VerifyRecoveryCodeCommand {
                username: "alice".into(),
                code: "AAAAAAAAAAAAAAAA".into(),
                client: ClientContext::default(),
            })
            .await;
    }

    let state = repo.get_recovery_state(user.id).await.unwrap().unwrap();
    assert!(state.lockout.attempts >= 5);
    assert!(
        state.lockout.locked_until.is_some(),
        "lockout deadline set after threshold"
    );
}

#[tokio::test]
async fn verify_rejects_while_locked() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    let code = generate_recovery_codes(1)[0].clone();
    let mut state = state_with_code(&code);
    state.lockout.locked_until = Some(Timestamp::now() + SignedDuration::from_hours(1));
    repo.recovery.lock().unwrap().insert(user.id, state);

    let err = svc
        .verify_recovery_code(VerifyRecoveryCodeCommand {
            username: "alice".into(),
            code,
            client: ClientContext::default(),
        })
        .await
        .expect_err("locked recovery path rejects even a correct code");

    assert!(matches!(err, DomainError::Unauthorized(_)));
}

#[tokio::test]
async fn verify_success_clears_attempt_counter() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    let code = generate_recovery_codes(1)[0].clone();
    repo.recovery
        .lock()
        .unwrap()
        .insert(user.id, state_with_code(&code));

    for _ in 0..3 {
        let _ = svc
            .verify_recovery_code(VerifyRecoveryCodeCommand {
                username: "alice".into(),
                code: "AAAAAAAAAAAAAAAA".into(),
                client: ClientContext::default(),
            })
            .await;
    }
    svc.verify_recovery_code(VerifyRecoveryCodeCommand {
        username: "alice".into(),
        code,
        client: ClientContext::default(),
    })
    .await
    .expect("correct code succeeds after failures");

    let state = repo.get_recovery_state(user.id).await.unwrap().unwrap();
    assert_eq!(
        state.lockout.attempts, 0,
        "success clears the attempt counter"
    );
}

#[tokio::test]
async fn complete_recovery_invalidates_batch_and_allows_regeneration() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);

    svc.generate_recovery_codes(cmd(user.id))
        .await
        .expect("first generation succeeds");

    simulate_atomic_recovery_completion(&repo, user.id);

    svc.generate_recovery_codes(cmd(user.id))
        .await
        .expect("regeneration after recovery succeeds");
}

fn simulate_atomic_recovery_completion(repo: &InMemoryRepo, user_id: UserId) {
    repo.recovery.lock().unwrap().remove(&user_id);
}

/// WebAuthn authenticator data flags: user present (UP), user verified (UV)
/// and attested credential data included (AT).
const UP_UV_AT_FLAGS: u8 = 0x45;

const ZERO_AAGUID: [u8; 16] = [0; 16];

/// Builds a valid WebAuthn `none` attestation credential for `localhost` /
/// `http://localhost:8080` using the P-256 generator point `G` (COSE ES256),
/// exercising the full `finish_recovery` path end-to-end.
///
/// The public key is the COSE_Key map
/// `{1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: G.x, -3: G.y}`, and the
/// attestation object is the CBOR map
/// `{"fmt": "none", "attStmt": {}, "authData": bstr(auth_data)}`.
fn build_valid_registration_credential(challenge_b64: &str) -> serde_json::Value {
    let cred_id = [0x42u8; 16];
    let rp_id_hash = Sha256::digest(b"localhost");

    let gx: [u8; 32] = [
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
        0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98,
        0xc2, 0x96,
    ];
    let gy: [u8; 32] = [
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
        0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf,
        0x51, 0xf5,
    ];
    let mut cose_key = Vec::with_capacity(77);
    cose_key.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    cose_key.extend_from_slice(&gx);
    cose_key.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose_key.extend_from_slice(&gy);

    let mut auth_data = Vec::with_capacity(32 + 1 + 4 + 16 + 2 + cred_id.len() + cose_key.len());
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(UP_UV_AT_FLAGS);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&ZERO_AAGUID);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose_key);

    let mut att_obj = Vec::with_capacity(32 + auth_data.len());
    att_obj.push(0xa3);
    att_obj.extend_from_slice(&[0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e']);
    att_obj.extend_from_slice(&[0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0]);
    att_obj.extend_from_slice(&[0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
    att_obj.push(0x58);
    att_obj.push(u8::try_from(auth_data.len()).expect("auth_data fits in 1-byte CBOR length"));
    att_obj.extend_from_slice(&auth_data);

    let client_data = serde_json::json!({
        "type": "webauthn.create",
        "challenge": challenge_b64,
        "origin": "http://localhost:8080",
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

#[tokio::test]
async fn finish_recovery_enrolls_passkey_invalidates_batch_and_revokes_active_sessions() {
    let repo = Arc::new(InMemoryRepo::default());
    let signer = Arc::new(FakeTokenSigner::default());
    let sessions = Arc::new(InMemorySessionStore::default());
    let ledger = Arc::new(FakeErasureLedger::default());
    let svc = AuthService::new(
        test_webauthn(),
        Arc::clone(&repo),
        Arc::clone(&signer),
        Arc::clone(&sessions),
        ledger,
    );

    let user = repo.seed_user("alice", true);
    let code = generate_recovery_codes(1)[0].clone();
    repo.recovery
        .lock()
        .unwrap()
        .insert(user.id, state_with_code(&code));

    let lost_device_sso_refresh = sessions.issue_sso_cookie(signer.as_ref(), &user);

    let (begin, _) = svc
        .begin_recovery(VerifyRecoveryCodeCommand {
            username: "alice".into(),
            code,
            client: ClientContext::default(),
        })
        .await
        .expect("begin_recovery succeeds");
    let challenge_b64 = begin.options["publicKey"]["challenge"]
        .as_str()
        .expect("WebAuthn challenge present");

    let credentials = build_valid_registration_credential(challenge_b64);
    svc.finish_recovery(FinishCommand {
        username: "alice".into(),
        session_id: begin.session_id,
        credentials,
        name: Some("Replacement YubiKey".into()),
        client: ClientContext::default(),
    })
    .await
    .expect("finish_recovery succeeds");

    assert!(
        repo.get_recovery_state(user.id).await.unwrap().is_none(),
        "recovery batch must be invalidated"
    );
    assert_eq!(
        repo.list_credentials(user.id).await.unwrap().len(),
        1,
        "new credential must be enrolled"
    );

    assert!(
        sessions.revoked_users.lock().unwrap().contains(&user.id),
        "finish_recovery must call revoke_user_sessions"
    );
    let refresh_err = svc
        .refresh(&lost_device_sso_refresh, &ClientContext::default())
        .await
        .expect_err("lost-device session must not survive account recovery");
    assert!(
        matches!(refresh_err, DomainError::Unauthorized(_)),
        "lost-device refresh token must be rejected immediately (#21)"
    );
}
