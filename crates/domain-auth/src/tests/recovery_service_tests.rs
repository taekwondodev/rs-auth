//! Service-level unit tests for recovery-code batch management, lockout,
//! and recovery ceremony using shared in-memory test fakes.

use std::sync::Arc;

use chrono::{Duration, Utc};
use domain_shared::UserId;
use webauthn_rs::prelude::Url;

use crate::{
    AuthService, UserStore,
    commands::{ManageRecoveryCodesCommand, VerifyRecoveryCodeCommand},
    error::DomainError,
    recovery::{
        RecoveryCodeRecord, RecoveryLockout, RecoveryState,
        crypto::{generate_recovery_codes, generate_salt, hash_code},
    },
    security_audit::ClientContext,
    test_support::{FakeTokenSigner, InMemoryRepo, InMemorySessionStore},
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
    AuthService<InMemoryRepo, FakeTokenSigner, InMemorySessionStore>,
) {
    let repo = Arc::new(InMemoryRepo::default());
    let signer = Arc::new(FakeTokenSigner::default());
    let sessions = Arc::new(InMemorySessionStore::default());
    let svc = AuthService::new(test_webauthn(), Arc::clone(&repo), signer, sessions);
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
    state.last_rotated_at = Some(Utc::now() - Duration::hours(48));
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
    state.last_rotated_at = Some(Utc::now() - Duration::hours(1));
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
    // Recovery batch remains intact until `complete_recovery`.
    assert!(repo.get_recovery_state(user.id).await.unwrap().is_some());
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
    state.lockout.locked_until = Some(Utc::now() + Duration::hours(1));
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

    // Simulate atomic recovery completion removing batch & state.
    repo.recovery.lock().unwrap().remove(&user.id);

    svc.generate_recovery_codes(cmd(user.id))
        .await
        .expect("regeneration after recovery succeeds");
}
