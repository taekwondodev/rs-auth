//! Unit tests for private Admin API authentication, OAuth client CRUD,
//! per-application access control, startup seeding, and global user disable /
//! session revocation using shared in-memory test fakes.

use std::sync::Arc;

use domain_shared::UserId;
use jiff::Timestamp;
use uuid::Uuid;
use webauthn_rs::prelude::Url;

use crate::{
    AuthService, SessionAudience, SessionStore, TokenSigner, UserStore,
    admin_crypto::verify_client_secret,
    commands::{
        AddCredentialCommand, CreateOAuthClientCommand, FinishAddCredentialCommand, FinishCommand,
        ManageRecoveryCodesCommand, OAuthAuthorizeCommand, RemoveCredentialCommand,
        SeedOAuthClientCommand, UpdateOAuthClientCommand,
    },
    error::DomainError,
    model::{AccessMode, ClientType, SigningAlg, User, WebAuthnChallenge, admin_scopes},
    security_audit::ClientContext,
    test_support::{
        FakeErasureLedger, FakeTokenSigner, InMemoryRepo, InMemorySessionStore, TestAuthService,
    },
};

const RFC7636_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn test_webauthn() -> webauthn_rs::Webauthn {
    let origin = Url::parse("http://localhost:8080").unwrap();
    webauthn_rs::WebauthnBuilder::new("localhost", &origin)
        .unwrap()
        .rp_name("test")
        .build()
        .unwrap()
}

fn active_user(id: UserId) -> User {
    let now = Timestamp::now();
    User {
        id,
        username: "alice".into(),
        status: "active".into(),
        created_at: now,
        updated_at: now,
        is_active: true,
    }
}

fn setup() -> (
    Arc<InMemoryRepo>,
    Arc<FakeTokenSigner>,
    Arc<InMemorySessionStore>,
    TestAuthService,
) {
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
    (repo, signer, sessions, svc)
}

#[tokio::test]
async fn admin_key_auth_accepts_active_scoped_key_and_rejects_unknown_revoked_and_unscoped() {
    let (repo, _signer, _sessions, svc) = setup();
    let valid_raw = "valid-admin-key-with-at-least-32-bytes-entropy";
    let revoked_raw = "revoked-admin-key-with-at-least-32-bytes-entropy";
    let read_only_raw = "readonly-admin-key-with-at-least-32-bytes-entropy";

    let valid_id = repo
        .insert_admin_key(valid_raw, &[admin_scopes::ALL], false)
        .id;
    repo.insert_admin_key(revoked_raw, &[admin_scopes::ALL], true);
    repo.insert_admin_key(read_only_raw, &[admin_scopes::CLIENTS_READ], false);

    let ctx = ClientContext::default();
    let key = svc
        .authenticate_admin_key(valid_raw, admin_scopes::CLIENTS_WRITE, &ctx)
        .await
        .expect("wildcard active key authenticates");
    assert_eq!(key.id, valid_id);

    let unknown_err = svc
        .authenticate_admin_key(
            "unknown-key-123456789012345678901234",
            admin_scopes::CLIENTS_READ,
            &ctx,
        )
        .await
        .unwrap_err();
    let revoked_err = svc
        .authenticate_admin_key(revoked_raw, admin_scopes::CLIENTS_READ, &ctx)
        .await
        .unwrap_err();
    assert!(matches!(
        unknown_err,
        DomainError::Unauthorized("Unauthorized")
    ));
    assert!(matches!(
        revoked_err,
        DomainError::Unauthorized("Unauthorized")
    ));

    let scope_err = svc
        .authenticate_admin_key(read_only_raw, admin_scopes::CLIENTS_WRITE, &ctx)
        .await
        .unwrap_err();
    assert!(matches!(scope_err, DomainError::Forbidden(_)));
}

#[tokio::test]
async fn oauth_client_crud_persists_fields_and_generates_confidential_secret_once() {
    let (_repo, _signer, _sessions, svc) = setup();
    let admin_id = Uuid::new_v4();

    let bad_pub = svc
        .create_oauth_client(
            admin_id,
            CreateOAuthClientCommand {
                client_id: "bad-pub".into(),
                name: "Bad Public".into(),
                redirect_uris: vec!["https://app.example.com/cb".into()],
                post_logout_redirect_uris: vec![],
                access_mode: AccessMode::Open,
                client_type: ClientType::Public,
                signing_alg: SigningAlg::EdDsa,
                client_secret: Some("0123456789abcdef0123456789abcdef".into()),
                client: ClientContext::default(),
            },
        )
        .await;
    assert!(matches!(bad_pub, Err(DomainError::BadRequest(_))));

    let created = svc
        .create_oauth_client(
            admin_id,
            CreateOAuthClientCommand {
                client_id: "backend-api".into(),
                name: "Backend API".into(),
                redirect_uris: vec!["https://api.example.com/callback".into()],
                post_logout_redirect_uris: vec!["https://api.example.com/logged-out".into()],
                access_mode: AccessMode::Restricted,
                client_type: ClientType::Confidential,
                signing_alg: SigningAlg::default(),
                client_secret: None,
                client: ClientContext::default(),
            },
        )
        .await
        .unwrap();

    let plaintext_secret = created
        .client_secret
        .as_deref()
        .expect("confidential client receives one-time generated secret");
    let stored_hash = created
        .client
        .client_secret_hash
        .as_deref()
        .expect("salted secret hash stored");
    assert!(verify_client_secret(plaintext_secret, stored_hash));
    assert!(!verify_client_secret("wrong-secret", stored_hash));
    assert_eq!(created.client.signing_alg, SigningAlg::EdDsa);
    assert_eq!(created.client.access_mode, AccessMode::Restricted);

    let updated = svc
        .update_oauth_client(
            admin_id,
            UpdateOAuthClientCommand {
                client_id: "backend-api".into(),
                name: Some("Backend API v2".into()),
                redirect_uris: None,
                post_logout_redirect_uris: None,
                access_mode: Some(AccessMode::Open),
                signing_alg: None,
                client: ClientContext::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(&*updated.name, "Backend API v2");
    assert_eq!(updated.access_mode, AccessMode::Open);

    svc.delete_oauth_client(admin_id, "backend-api", &ClientContext::default())
        .await
        .unwrap();
    let missing = svc
        .delete_oauth_client(admin_id, "backend-api", &ClientContext::default())
        .await;
    assert!(matches!(missing, Err(DomainError::NotFound(_))));
}

#[tokio::test]
async fn open_vs_restricted_app_access_and_user_disable_enforcement() {
    let (repo, signer, sessions, svc) = setup();
    let admin_id = Uuid::new_v4();
    let user_id = UserId::new(Uuid::new_v4());
    let user = active_user(user_id);
    repo.insert_user(user.clone());
    let sso_cookie = sessions.issue_sso_cookie(signer.as_ref(), &user);

    svc.create_oauth_client(
        admin_id,
        CreateOAuthClientCommand {
            client_id: "public-app".into(),
            name: "Public App".into(),
            redirect_uris: vec!["https://pub.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            access_mode: AccessMode::Open,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
            client: ClientContext::default(),
        },
    )
    .await
    .unwrap();

    svc.create_oauth_client(
        admin_id,
        CreateOAuthClientCommand {
            client_id: "internal-app".into(),
            name: "Internal App".into(),
            redirect_uris: vec!["https://internal.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            access_mode: AccessMode::Restricted,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
            client: ClientContext::default(),
        },
    )
    .await
    .unwrap();

    let authorize = |client_id: &str, redirect_uri: &str, cookie: &str| OAuthAuthorizeCommand {
        response_type: "code".into(),
        client_id: client_id.into(),
        redirect_uri: redirect_uri.into(),
        code_challenge: RFC7636_CHALLENGE.into(),
        code_challenge_method: "S256".into(),
        state: "st-1".into(),
        scope: None,
        nonce: None,
        sso_refresh_token: Some(cookie.into()),
        client: ClientContext::default(),
    };

    assert!(
        svc.authorize_oauth(authorize(
            "public-app",
            "https://pub.example.com/cb",
            &sso_cookie
        ))
        .await
        .is_ok(),
        "open client must allow an active user without an explicit grant"
    );

    let denied = svc
        .authorize_oauth(authorize(
            "internal-app",
            "https://internal.example.com/cb",
            &sso_cookie,
        ))
        .await;
    assert!(
        matches!(denied, Err(DomainError::Forbidden(_))),
        "restricted client must reject an unlisted user with Forbidden"
    );

    svc.grant_user_app_access(admin_id, "internal-app", user_id, &ClientContext::default())
        .await
        .unwrap();
    assert!(
        svc.authorize_oauth(authorize(
            "internal-app",
            "https://internal.example.com/cb",
            &sso_cookie
        ))
        .await
        .is_ok(),
        "granting access must allow the user into the restricted client"
    );

    svc.revoke_user_app_access(admin_id, "internal-app", user_id, &ClientContext::default())
        .await
        .unwrap();
    assert!(
        matches!(
            svc.authorize_oauth(authorize(
                "internal-app",
                "https://internal.example.com/cb",
                &sso_cookie
            ))
            .await,
            Err(DomainError::Forbidden(_))
        ),
        "revoking access must deny the user again"
    );

    svc.disable_user(admin_id, user_id, &ClientContext::default())
        .await
        .unwrap();
    assert_eq!(
        sessions.revoked_users.lock().unwrap().as_slice(),
        &[user_id],
        "disabling a user must revoke all of their sessions"
    );
    assert!(
        !repo
            .get_user_by_id(user_id)
            .await
            .unwrap()
            .unwrap()
            .is_active,
        "disabling a user must set is_active=false"
    );
    assert!(
        matches!(
            svc.authorize_oauth(authorize(
                "public-app",
                "https://pub.example.com/cb",
                &sso_cookie
            ))
            .await,
            Err(DomainError::Unauthorized(_))
        ),
        "a disabled user must be blocked even from open apps"
    );

    svc.enable_user(admin_id, user_id, &ClientContext::default())
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let fresh_cookie = sessions.issue_sso_cookie(signer.as_ref(), &user);
    assert!(
        svc.authorize_oauth(authorize(
            "public-app",
            "https://pub.example.com/cb",
            &fresh_cookie
        ))
        .await
        .is_ok(),
        "re-enabling must restore open-app access with a fresh SSO session"
    );

    svc.revoke_user_sessions(admin_id, user_id, &ClientContext::default())
        .await
        .unwrap();
    assert_eq!(
        sessions.revoked_users.lock().unwrap().len(),
        2,
        "re-enabling must not revoke again; only the standalone revoke adds an entry"
    );
    assert!(
        repo.get_user_by_id(user_id)
            .await
            .unwrap()
            .unwrap()
            .is_active,
        "revoke_user_sessions must not disable the user"
    );
}

#[tokio::test]
async fn startup_seeding_validates_key_and_client_secret_invariants() {
    let (_repo, _signer, _sessions, svc) = setup();

    assert!(matches!(
        svc.seed_bootstrap_admin_key("too-short").await,
        Err(DomainError::BadRequest(_))
    ));
    assert!(matches!(
        svc.seed_bootstrap_admin_key("bootstrap-key-with-trailing-newline-0123456789\n")
            .await,
        Err(DomainError::BadRequest(_))
    ));

    let strong_key = "bootstrap-super-secret-key-with-plenty-of-entropy-1234";
    svc.seed_bootstrap_admin_key(strong_key).await.unwrap();
    let authed = svc
        .authenticate_admin_key(
            strong_key,
            admin_scopes::USERS_WRITE,
            &ClientContext::default(),
        )
        .await
        .unwrap();
    assert_eq!(&*authed.name, "bootstrap");

    let missing_secret = svc
        .seed_oauth_client(SeedOAuthClientCommand {
            client_id: "conf-seed".into(),
            name: "Confidential Seed".into(),
            redirect_uris: vec!["https://conf.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            access_mode: AccessMode::Open,
            client_type: ClientType::Confidential,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
        })
        .await;
    assert!(matches!(missing_secret, Err(DomainError::BadRequest(_))));

    let seeded = svc
        .seed_oauth_client(SeedOAuthClientCommand {
            client_id: "web-seed".into(),
            name: "Web Seed".into(),
            redirect_uris: vec!["https://web.example.com/cb".into()],
            post_logout_redirect_uris: vec!["https://web.example.com/".into()],
            access_mode: AccessMode::Open,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
        })
        .await
        .unwrap();
    assert_eq!(&*seeded.client_id, "web-seed");

    let reseeded = svc
        .seed_oauth_client(SeedOAuthClientCommand {
            client_id: "web-seed".into(),
            name: "Web Seed Updated".into(),
            redirect_uris: vec!["https://web.example.com/cb-v2".into()],
            post_logout_redirect_uris: vec!["https://web.example.com/".into()],
            access_mode: AccessMode::Restricted,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
        })
        .await
        .unwrap();
    assert_eq!(&*reseeded.name, "Web Seed Updated");
    assert_eq!(reseeded.access_mode, AccessMode::Restricted);
    assert_eq!(svc.list_oauth_clients().await.unwrap().len(), 1);
}

#[tokio::test]
async fn disabled_user_cannot_refresh_or_mutate_credentials_or_recovery_codes() {
    let (repo, signer, sessions, svc) = setup();
    let user_id = UserId::new(Uuid::new_v4());
    let mut disabled = active_user(user_id);
    disabled.is_active = false;
    repo.insert_user(disabled);

    let pair = signer.mint_sso_pair(user_id, "alice", Some("fam-surviving"));
    sessions.store_session_sync(
        user_id,
        &pair.refresh_jti,
        "fam-surviving",
        SessionAudience::CentralSso,
    );
    let refresh_err = svc
        .refresh(&pair.refresh_token, &ClientContext::default())
        .await
        .unwrap_err();
    assert!(
        matches!(refresh_err, DomainError::Unauthorized(_)),
        "refresh must reject a disabled account even if its Redis session survived disable_user"
    );
    assert_eq!(
        sessions.revoked_families.lock().unwrap().as_slice(),
        &[(user_id, "fam-surviving".to_string())],
        "refresh by a disabled account must revoke its family"
    );

    assert!(
        matches!(
            svc.begin_add_credential(AddCredentialCommand {
                user_id,
                username: "alice".into(),
            })
            .await,
            Err(DomainError::Unauthorized(_))
        ),
        "begin_add_credential must reject a disabled user"
    );

    let add_sid = Uuid::new_v4();
    sessions
        .store_webauthn_challenge(
            add_sid,
            &WebAuthnChallenge {
                user_id,
                purpose: "credential_add".into(),
                data: serde_json::json!({}),
            },
            60,
        )
        .await
        .unwrap();
    assert!(
        matches!(
            svc.finish_add_credential(FinishAddCredentialCommand {
                user_id,
                session_id: add_sid.to_string(),
                credentials: serde_json::json!({}),
                name: None,
                client: ClientContext::default(),
            })
            .await,
            Err(DomainError::Unauthorized(_))
        ),
        "finish_add_credential must reject a disabled user"
    );
    assert!(
        matches!(
            svc.list_credentials(user_id).await,
            Err(DomainError::Unauthorized(_))
        ),
        "list_credentials must reject a disabled user"
    );
    assert!(
        matches!(
            svc.remove_credential(RemoveCredentialCommand {
                user_id,
                cred_id: vec![1, 2, 3],
                client: ClientContext::default(),
            })
            .await,
            Err(DomainError::Unauthorized(_))
        ),
        "remove_credential must reject a disabled user"
    );
    assert!(
        matches!(
            svc.generate_recovery_codes(ManageRecoveryCodesCommand {
                user_id,
                client: ClientContext::default(),
            })
            .await,
            Err(DomainError::Unauthorized(_))
        ),
        "generate_recovery_codes must reject a disabled user"
    );
    assert!(
        matches!(
            svc.rotate_recovery_codes(ManageRecoveryCodesCommand {
                user_id,
                client: ClientContext::default(),
            })
            .await,
            Err(DomainError::Unauthorized(_))
        ),
        "rotate_recovery_codes must reject a disabled user"
    );

    let login_sid = Uuid::new_v4();
    sessions
        .store_webauthn_challenge(
            login_sid,
            &WebAuthnChallenge {
                user_id,
                purpose: "login".into(),
                data: serde_json::json!({}),
            },
            60,
        )
        .await
        .unwrap();
    assert!(
        matches!(
            svc.finish_login(FinishCommand {
                username: "alice".into(),
                session_id: login_sid.to_string(),
                credentials: serde_json::json!({}),
                name: None,
                client: ClientContext::default(),
            })
            .await,
            Err(DomainError::Unauthorized(_))
        ),
        "finish_login must reject a disabled user"
    );

    let rec_sid = Uuid::new_v4();
    sessions
        .store_webauthn_challenge(
            rec_sid,
            &WebAuthnChallenge {
                user_id,
                purpose: "recovery".into(),
                data: serde_json::json!({}),
            },
            60,
        )
        .await
        .unwrap();
    assert!(
        matches!(
            svc.finish_recovery(FinishCommand {
                username: "alice".into(),
                session_id: rec_sid.to_string(),
                credentials: serde_json::json!({}),
                name: None,
                client: ClientContext::default(),
            })
            .await,
            Err(DomainError::Unauthorized(_))
        ),
        "finish_recovery must reject a disabled user"
    );
}
