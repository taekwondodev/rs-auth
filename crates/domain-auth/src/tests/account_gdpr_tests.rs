//! Service-level unit tests for GDPR Art. 15/20 data export, Art. 17
//! passkey-confirmed self-service erasure, Admin API erasure, fail-closed
//! erasure-ledger ordering, and challenge isolation.

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use domain_shared::UserId;
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, Url};

use crate::{
    AuthService, OAuthClientStore, RegistrationKind, SessionAudience, TokenSigner, UserStore,
    commands::{BeginCommand, FinishCommand, FinishDeleteAccountCommand},
    error::DomainError,
    model::{AccessMode, ClientType, WebAuthnChallenge},
    recovery::{
        RecoveryCodeRecord, RecoveryLockout, RecoveryState,
        crypto::{generate_salt, hash_code},
    },
    security_audit::ClientContext,
    test_support::{
        CallLog, FakeErasureLedger, FakeTokenSigner, InMemoryRepo, InMemorySessionStore,
        TestAuthService,
    },
};

const UP_UV_AT_FLAGS: u8 = 0x45;
const ZERO_AAGUID: [u8; 16] = [0; 16];

fn test_webauthn() -> webauthn_rs::Webauthn {
    let origin = Url::parse("http://localhost:8080").unwrap();
    webauthn_rs::WebauthnBuilder::new("localhost", &origin)
        .unwrap()
        .rp_name("test")
        .build()
        .unwrap()
}

fn build_registration_credential(challenge_b64: &str) -> serde_json::Value {
    let cred_id = [0x55u8; 16];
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
    att_obj.push(u8::try_from(auth_data.len()).unwrap());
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

async fn enroll_registered_user(svc: &TestAuthService, username: &str) -> (UserId, Passkey) {
    let (begin, kind) = svc
        .begin_register(BeginCommand {
            username: username.to_owned(),
        })
        .await
        .unwrap();
    assert_eq!(kind, RegistrationKind::Fresh);
    let challenge = begin.options["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let credentials = build_registration_credential(&challenge);
    let (_msg, _refresh) = svc
        .finish_register(FinishCommand {
            username: username.to_owned(),
            session_id: begin.session_id,
            credentials,
            name: Some("MacBook Pro".into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let user = svc
        .auth_repo
        .get_active_user_by_username(username)
        .await
        .unwrap()
        .unwrap();
    let (_, passkeys) = svc
        .auth_repo
        .get_active_user_with_credential(username)
        .await
        .unwrap();
    (user.id, passkeys.into_iter().next().unwrap())
}

struct GdprFixture {
    log: Arc<CallLog>,
    repo: Arc<InMemoryRepo>,
    signer: Arc<FakeTokenSigner>,
    sessions: Arc<InMemorySessionStore>,
    ledger: Arc<FakeErasureLedger>,
    svc: TestAuthService,
}

fn setup() -> GdprFixture {
    let log = Arc::new(CallLog::default());
    let repo = Arc::new(InMemoryRepo {
        call_log: Some(Arc::clone(&log)),
        ..InMemoryRepo::default()
    });
    let signer = Arc::new(FakeTokenSigner::default());
    let sessions = Arc::new(InMemorySessionStore::with_call_log(Arc::clone(&log)));
    let ledger = Arc::new(FakeErasureLedger::with_call_log(Arc::clone(&log)));
    let svc = AuthService::new(
        test_webauthn(),
        Arc::clone(&repo),
        Arc::clone(&signer),
        Arc::clone(&sessions),
        Arc::clone(&ledger),
    );
    GdprFixture {
        log,
        repo,
        signer,
        sessions,
        ledger,
        svc,
    }
}

#[tokio::test]
async fn export_account_returns_profile_credentials_recovery_summary_and_connected_apps() {
    let GdprFixture { repo, svc, .. } = setup();
    let (user_id, _) = enroll_registered_user(&svc, "alice").await;

    let salt = generate_salt();
    let hash = hash_code("ABCDEFGH12345678", &salt);
    let rotated_at = Timestamp::now();
    repo.recovery.lock().unwrap().insert(
        user_id,
        RecoveryState {
            codes: vec![
                RecoveryCodeRecord {
                    position: 0,
                    salt: salt.clone(),
                    hash: hash.clone(),
                    used: false,
                },
                RecoveryCodeRecord {
                    position: 1,
                    salt,
                    hash,
                    used: true,
                },
            ],
            lockout: RecoveryLockout::default(),
            last_rotated_at: Some(rotated_at),
        },
    );

    repo.seed_client(
        "app-one",
        "https://app-one.example.com/cb",
        None,
        AccessMode::Restricted,
        ClientType::Public,
        None,
    );
    repo.grant_user_app_access(user_id, "app-one")
        .await
        .unwrap();

    let export = svc
        .export_account(user_id, &ClientContext::default())
        .await
        .unwrap();

    assert_eq!(export.user.id, user_id);
    assert_eq!(export.user.username, "alice");
    assert_eq!(export.credentials.len(), 1);
    assert_eq!(export.credentials[0].name.as_deref(), Some("MacBook Pro"));
    assert!(export.recovery_codes.configured);
    assert_eq!(export.recovery_codes.total_count, 2);
    assert_eq!(export.recovery_codes.remaining_count, 1);
    assert_eq!(export.recovery_codes.last_rotated_at, Some(rotated_at));
    assert_eq!(export.connected_apps.len(), 1);
    assert_eq!(export.connected_apps[0].client_id, "app-one");
    assert_eq!(export.connected_apps[0].client_name, "Client app-one");
}

#[tokio::test]
async fn export_account_rejects_disabled_or_missing_user() {
    let GdprFixture { repo, svc, .. } = setup();
    let disabled = repo.seed_user("bob", false);

    let disabled_err = svc
        .export_account(disabled.id, &ClientContext::default())
        .await
        .unwrap_err();
    assert!(matches!(disabled_err, DomainError::Unauthorized(_)));

    let missing_err = svc
        .export_account(UserId::new(Uuid::new_v4()), &ClientContext::default())
        .await
        .unwrap_err();
    assert!(matches!(missing_err, DomainError::Unauthorized(_)));
}

#[tokio::test]
async fn erase_user_data_executes_revoke_then_ledger_then_delete_and_frees_username() {
    let GdprFixture {
        log,
        repo,
        signer,
        sessions,
        ledger,
        svc,
    } = setup();
    let (user_id, _) = enroll_registered_user(&svc, "alice").await;
    let user = repo.get_user_by_id(user_id).await.unwrap().unwrap();

    let _sso_refresh = sessions.issue_sso_cookie(signer.as_ref(), &user);
    let oauth_pair = signer.mint_sso_pair(user.id, &user.username, None);
    sessions.store_session_sync(
        user.id,
        &oauth_pair.refresh_jti,
        &oauth_pair.refresh_family_id,
        SessionAudience::OAuthClient("app-one"),
    );

    svc.erase_user_data(user_id).await.unwrap();

    assert_eq!(
        log.snapshot(),
        vec!["revoke_user_sessions", "record_erasure", "delete_user"],
        "erasure must revoke sessions, then record ledger, then delete user row"
    );
    assert_eq!(ledger.recorded_user_ids(), vec![user_id]);
    assert!(repo.get_user_by_id(user_id).await.unwrap().is_none());
    assert_eq!(repo.total_credentials(), 0);
    assert_eq!(sessions.sso_session_count(), 0);

    let (_begin, kind) = svc
        .begin_register(BeginCommand {
            username: "alice".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        kind,
        RegistrationKind::Fresh,
        "username must be immediately reusable as a fresh registration after erasure"
    );
}

#[tokio::test]
async fn erase_user_data_fails_closed_when_ledger_write_fails_without_deleting_row() {
    let GdprFixture {
        log,
        repo,
        ledger,
        svc,
        ..
    } = setup();
    let (user_id, _) = enroll_registered_user(&svc, "alice").await;
    *ledger.fail_writes.lock().unwrap() = true;

    let err = svc.erase_user_data(user_id).await.unwrap_err();
    assert!(matches!(err, DomainError::Internal(_)));
    assert_eq!(
        log.snapshot(),
        vec!["revoke_user_sessions", "record_erasure"],
        "delete_user must never run when ledger write fails"
    );
    assert!(
        repo.get_user_by_id(user_id).await.unwrap().is_some(),
        "user row must remain intact when erasure ledger fails"
    );
}

#[tokio::test]
async fn admin_delete_user_returns_not_found_without_touching_ledger_or_sessions() {
    let GdprFixture {
        log,
        repo,
        ledger,
        svc,
        ..
    } = setup();
    let admin_key_id = Uuid::new_v4();
    let missing = UserId::new(Uuid::new_v4());

    let err = svc
        .admin_delete_user(admin_key_id, missing, &ClientContext::default())
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::NotFound(_)));
    assert!(log.snapshot().is_empty());
    assert!(ledger.recorded_user_ids().is_empty());

    let (user_id, _) = enroll_registered_user(&svc, "carol").await;
    let res = svc
        .admin_delete_user(admin_key_id, user_id, &ClientContext::default())
        .await
        .unwrap();
    assert_eq!(res.message, "User deleted successfully");
    assert_eq!(
        log.snapshot(),
        vec!["revoke_user_sessions", "record_erasure", "delete_user"]
    );
    assert!(repo.get_user_by_id(user_id).await.unwrap().is_none());

    let second_err = svc
        .admin_delete_user(admin_key_id, user_id, &ClientContext::default())
        .await
        .unwrap_err();
    assert!(matches!(second_err, DomainError::NotFound(_)));
    assert_eq!(
        ledger.recorded_user_ids(),
        vec![user_id],
        "second delete of absent user must not append a duplicate tombstone"
    );
}

#[tokio::test]
async fn begin_and_finish_delete_account_enforce_challenge_purpose_owner_and_single_use() {
    let GdprFixture {
        repo,
        sessions,
        ledger,
        svc,
        ..
    } = setup();
    let (alice_id, _) = enroll_registered_user(&svc, "alice").await;
    let bob = repo.seed_user("bob", true);

    let begin = svc.begin_delete_account(alice_id).await.unwrap();
    let session_uuid = Uuid::parse_str(&begin.session_id).unwrap();
    let stored = sessions
        .webauthn_challenges
        .lock()
        .unwrap()
        .get(&session_uuid)
        .cloned()
        .expect("challenge stored in Redis");
    assert_eq!(stored.purpose, "account_delete");
    assert_eq!(stored.user_id, alice_id);

    let wrong_user_err = svc
        .finish_delete_account(FinishDeleteAccountCommand {
            user_id: bob.id,
            session_id: begin.session_id.clone(),
            credentials: serde_json::json!({"id": "x"}),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(wrong_user_err, DomainError::NotFound(_)),
        "another user must not be able to consume alice's account_delete challenge"
    );

    let replay_err = svc
        .finish_delete_account(FinishDeleteAccountCommand {
            user_id: alice_id,
            session_id: begin.session_id,
            credentials: serde_json::json!({"id": "x"}),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(replay_err, DomainError::NotFound(_)),
        "GETDEL must consume the challenge on first attempt preventing replay"
    );

    let login_session = Uuid::new_v4();
    sessions.webauthn_challenges.lock().unwrap().insert(
        login_session,
        WebAuthnChallenge {
            user_id: alice_id,
            purpose: "login".into(),
            data: serde_json::json!({}),
        },
    );
    let wrong_purpose_err = svc
        .finish_delete_account(FinishDeleteAccountCommand {
            user_id: alice_id,
            session_id: login_session.to_string(),
            credentials: serde_json::json!({"id": "x"}),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(wrong_purpose_err, DomainError::NotFound(_)),
        "login challenge must not be accepted for account_delete"
    );

    assert!(
        ledger.recorded_user_ids().is_empty(),
        "failed step-up attempts must never record an erasure or delete the account"
    );
    assert!(repo.get_user_by_id(alice_id).await.unwrap().is_some());
}
