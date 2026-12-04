//! Unit tests for multi-passkey credential management (`AuthService` layer)
//! using shared in-memory test fakes.

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use domain_shared::UserId;
use jiff::Timestamp;
use uuid::Uuid;
use webauthn_rs::prelude::Url;

use crate::{
    AuthService,
    commands::{
        AddCredentialCommand, BeginCommand, FinishAddCredentialCommand, RemoveCredentialCommand,
    },
    error::DomainError,
    model::{Credential, User},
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

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn credential(id: Vec<u8>, name: Option<&str>) -> Credential {
    Credential {
        id,
        name: name.map(str::to_owned),
        created_at: Timestamp::now(),
        last_used_at: None,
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

#[tokio::test]
async fn begin_add_credential_excludes_existing_credentials() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    repo.credentials.lock().unwrap().insert(
        user.id,
        vec![
            credential(vec![1, 2, 3], Some("iPhone")),
            credential(vec![4, 5], None),
        ],
    );

    let result = svc
        .begin_add_credential(AddCredentialCommand {
            user_id: user.id,
            username: "alice".into(),
        })
        .await
        .expect("ceremony starts");

    let excludes = result
        .options
        .get("publicKey")
        .and_then(|pk| pk.get("excludeCredentials"))
        .expect("excludeCredentials is present when the user has credentials")
        .as_array()
        .expect("excludeCredentials is an array");

    let ids: Vec<String> = excludes
        .iter()
        .map(|d| d.get("id").unwrap().as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, vec![b64(&[1, 2, 3]), b64(&[4, 5])]);
}

#[tokio::test]
async fn begin_add_credential_without_credentials_has_empty_exclude_list() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);

    let result = svc
        .begin_add_credential(AddCredentialCommand {
            user_id: user.id,
            username: "alice".into(),
        })
        .await
        .expect("ceremony starts");

    let excludes = result
        .options
        .get("publicKey")
        .and_then(|pk| pk.get("excludeCredentials"))
        .expect("excludeCredentials is always present (empty list, not omitted)")
        .as_array()
        .expect("excludeCredentials is an array");
    assert!(excludes.is_empty());
}

#[tokio::test]
async fn begin_register_resumed_excludes_existing_credentials() {
    let (repo, svc) = setup();
    let now = Timestamp::now();
    let pending = User {
        id: UserId::new(Uuid::new_v4()),
        username: "alice".into(),
        status: "pending".into(),
        created_at: now,
        updated_at: now,
        is_active: true,
    };
    repo.insert_user(pending.clone());
    repo.credentials
        .lock()
        .unwrap()
        .insert(pending.id, vec![credential(vec![9, 9, 9], None)]);

    let (result, _kind) = svc
        .begin_register(BeginCommand {
            username: "alice".into(),
        })
        .await
        .expect("ceremony starts");

    let excludes = result
        .options
        .get("publicKey")
        .and_then(|pk| pk.get("excludeCredentials"))
        .expect("excludeCredentials present")
        .as_array()
        .unwrap();
    let ids: Vec<String> = excludes
        .iter()
        .map(|d| d.get("id").unwrap().as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, vec![b64(&[9, 9, 9])]);
}

#[tokio::test]
async fn remove_credential_success() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    repo.credentials.lock().unwrap().insert(
        user.id,
        vec![
            credential(vec![1, 2, 3], Some("Laptop")),
            credential(vec![4, 5, 6], Some("Phone")),
        ],
    );

    let result = svc
        .remove_credential(RemoveCredentialCommand {
            user_id: user.id,
            cred_id: vec![1, 2, 3],
            client: ClientContext::default(),
        })
        .await;

    assert!(matches!(result, Ok(r) if r.message == "Credential removed successfully!"));
}

#[tokio::test]
async fn remove_credential_not_found_maps_to_not_found_error() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);

    let err = svc
        .remove_credential(RemoveCredentialCommand {
            user_id: user.id,
            cred_id: vec![9, 9],
            client: ClientContext::default(),
        })
        .await
        .expect_err("not found propagates");

    assert!(matches!(err, DomainError::NotFound(_)));
}

#[tokio::test]
async fn remove_last_credential_maps_to_conflict() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);
    repo.credentials
        .lock()
        .unwrap()
        .insert(user.id, vec![credential(vec![1], Some("Only"))]);

    let err = svc
        .remove_credential(RemoveCredentialCommand {
            user_id: user.id,
            cred_id: vec![1],
            client: ClientContext::default(),
        })
        .await
        .expect_err("last-credential removal is refused");

    assert!(matches!(err, DomainError::Conflict(_)));
}

#[tokio::test]
async fn finish_add_credential_rejects_session_from_another_user() {
    let (repo, svc) = setup();
    let owner = repo.seed_user("alice", true);
    let attacker = repo.seed_user("mallory", true);

    let begin = svc
        .begin_add_credential(AddCredentialCommand {
            user_id: owner.id,
            username: "alice".into(),
        })
        .await
        .expect("owner starts the ceremony");

    let err = svc
        .finish_add_credential(FinishAddCredentialCommand {
            user_id: attacker.id,
            session_id: begin.session_id,
            credentials: serde_json::json!({}),
            name: None,
            client: ClientContext::default(),
        })
        .await
        .expect_err("another user's session is refused");

    assert!(matches!(err, DomainError::NotFound(_)));
}

#[tokio::test]
async fn finish_add_credential_rejects_invalid_attestation_and_consumes_challenge() {
    let (repo, svc) = setup();
    let user = repo.seed_user("alice", true);

    let begin = svc
        .begin_add_credential(AddCredentialCommand {
            user_id: user.id,
            username: "alice".into(),
        })
        .await
        .expect("ceremony starts");

    let err = svc
        .finish_add_credential(FinishAddCredentialCommand {
            user_id: user.id,
            session_id: begin.session_id.clone(),
            credentials: serde_json::json!({
                "id": "AQID",
                "rawId": "AQID",
                "type": "public-key",
                "response": {
                    "clientDataJSON": "e30=",
                    "attestationObject": "e30="
                }
            }),
            name: Some("Phone".into()),
            client: ClientContext::default(),
        })
        .await
        .expect_err("bogus attestation is refused");

    assert!(matches!(err, DomainError::BadRequest(_)));

    let replay = svc
        .finish_add_credential(FinishAddCredentialCommand {
            user_id: user.id,
            session_id: begin.session_id,
            credentials: serde_json::json!({}),
            name: None,
            client: ClientContext::default(),
        })
        .await
        .expect_err("replayed session must be NotFound");
    assert!(
        matches!(replay, DomainError::NotFound(_)),
        "single-use atomic GETDEL ensures the challenge cannot be replayed"
    );
}
