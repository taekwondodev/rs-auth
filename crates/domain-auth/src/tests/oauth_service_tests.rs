//! Unit tests for `domain-auth` OAuth 2.1 Authorization Code + PKCE (S256),
//! client-bound refresh sessions, per-app-access gating, revocation, and
//! OIDC RP-Initiated Logout.

use std::sync::Arc;

use uuid::Uuid;
use webauthn_rs::{Webauthn, WebauthnBuilder};

use crate::{
    AuthService, OAuthClientStore, TokenSigner,
    commands::{
        CreateOAuthClientCommand, ExchangeAuthorizationCodeCommand, OAuthAuthorizeCommand,
        OAuthLogoutCommand, RefreshOAuthTokenCommand, RevokeOAuthTokenCommand,
        SeedOAuthClientCommand,
    },
    error::DomainError,
    model::{AccessMode, ClientType, SigningAlg},
    oauth::{
        AUTH_CODE_TTL_SECS, ERR_INVALID_CLIENT, ERR_INVALID_GRANT, hash_authorization_code,
        validate_code_challenge_s256, validate_code_verifier, verify_pkce_s256,
    },
    security_audit::ClientContext,
    test_support::{FakeTokenSigner, InMemoryRepo, InMemorySessionStore, TestAuthService},
    traits::OAuthTokenParams,
};

/// RFC 7636 Appendix B independent known-answer PKCE S256 vector.
const RFC7636_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RFC7636_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLIENT_SECRET: &str = "confidential-client-secret-32-bytes-minimum!";

fn test_webauthn() -> Webauthn {
    let origin = webauthn_rs::prelude::Url::parse("https://auth.example.com").unwrap();
    WebauthnBuilder::new("auth.example.com", &origin)
        .unwrap()
        .build()
        .unwrap()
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
    let svc = AuthService::new(
        test_webauthn(),
        Arc::clone(&repo),
        Arc::clone(&signer),
        Arc::clone(&sessions),
    );
    (repo, signer, sessions, svc)
}

#[test]
fn pkce_s256_matches_rfc7636_appendix_b_vector_and_rejects_invalid_inputs() {
    assert!(verify_pkce_s256(RFC7636_VERIFIER, RFC7636_CHALLENGE));
    assert!(!verify_pkce_s256(
        "wrong-verifier-with-sufficient-length-43-chars!",
        RFC7636_CHALLENGE
    ));
    // RFC 7636 bounds: 43..=128 unreserved chars.
    assert!(!validate_code_verifier(&"a".repeat(42)));
    assert!(validate_code_verifier(&"a".repeat(43)));
    assert!(validate_code_verifier(&"a".repeat(128)));
    assert!(!validate_code_verifier(&"a".repeat(129)));
    assert!(!validate_code_verifier(&format!("{}=", "a".repeat(42))));
    // S256 challenge is always 43 unpadded base64url chars.
    assert!(validate_code_challenge_s256(RFC7636_CHALLENGE));
    assert!(!validate_code_challenge_s256("too-short"));
    assert!(!validate_code_challenge_s256(&format!(
        "{}=",
        &RFC7636_CHALLENGE[..42]
    )));
}

#[tokio::test]
async fn authorize_enforces_exact_redirect_uri_s256_pkce_and_restricted_access_before_minting() {
    let (repo, signer, sessions, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = sessions.issue_sso_cookie(signer.as_ref(), &user);
    repo.seed_client(
        "private-app",
        "https://priv.example.com/callback",
        Some("https://priv.example.com/goodbye"),
        AccessMode::Restricted,
        ClientType::Public,
        None,
    );

    let base = |redirect_uri: &str, method: &str, challenge: &str| OAuthAuthorizeCommand {
        response_type: "code".into(),
        client_id: "private-app".into(),
        redirect_uri: redirect_uri.into(),
        code_challenge: challenge.into(),
        code_challenge_method: method.into(),
        state: "csrf-state-123".into(),
        scope: Some("openid".into()),
        nonce: Some("nonce-456".into()),
        sso_refresh_token: Some(sso_cookie.clone()),
        client: ClientContext::default(),
    };

    // Unregistered redirect_uri (even suffix/prefix match) is rejected before minting.
    let err = svc
        .authorize_oauth(base(
            "https://priv.example.com/callback?extra=1",
            "S256",
            RFC7636_CHALLENGE,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::BadRequest(_)));
    assert!(!sessions.has_any_auth_codes());

    // `plain` PKCE is rejected.
    let err = svc
        .authorize_oauth(base(
            "https://priv.example.com/callback",
            "plain",
            RFC7636_VERIFIER,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::BadRequest(_)));
    assert!(!sessions.has_any_auth_codes());

    // Unlisted user on `restricted` client returns Forbidden BEFORE minting any code.
    let err = svc
        .authorize_oauth(base(
            "https://priv.example.com/callback",
            "S256",
            RFC7636_CHALLENGE,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Forbidden(_)));
    assert!(
        !sessions.has_any_auth_codes(),
        "no authorization code may be stored when restricted access is denied"
    );

    // Grant access -> authorize succeeds and stores a 60s single-use hashed code.
    repo.grant_user_app_access(user.id, "private-app")
        .await
        .unwrap();
    let res = svc
        .authorize_oauth(base(
            "https://priv.example.com/callback",
            "S256",
            RFC7636_CHALLENGE,
        ))
        .await
        .unwrap();
    assert_eq!(res.state, "csrf-state-123");
    let code_hash = hash_authorization_code(&res.code);
    let (record, ttl_secs) = sessions
        .pending_auth_code(&code_hash)
        .expect("expected pending code");
    assert_eq!(ttl_secs, AUTH_CODE_TTL_SECS);
    assert_eq!(record.user_id, user.id);
    assert_eq!(record.client_id, "private-app");
}

#[tokio::test]
async fn auth_code_replay_revokes_minted_family_and_confidential_secret_is_enforced() {
    let (repo, signer, sessions, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = sessions.issue_sso_cookie(signer.as_ref(), &user);
    repo.seed_client(
        "conf-app",
        "https://conf.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Confidential,
        Some(CLIENT_SECRET),
    );

    let auth = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-1".into(),
            scope: None,
            nonce: Some("nonce-1".into()),
            sso_refresh_token: Some(sso_cookie),
            client: ClientContext::default(),
        })
        .await
        .unwrap();

    // Missing or wrong confidential secret fails with invalid_client before consuming code.
    let err = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code.clone(),
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: Some("wrong-secret".into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Unauthorized("invalid_client")));

    // First valid exchange succeeds and binds session to (user_id, "client:conf-app").
    let tokens = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code.clone(),
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let minted_family = signer
        .decode_refresh(&tokens.refresh_token, false)
        .unwrap()
        .family_id;

    // Replaying the consumed authorization code fails AND revokes the minted Family.
    let replay_err = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code,
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        replay_err,
        DomainError::Unauthorized("invalid_grant")
    ));
    assert!(
        sessions
            .revoked_families
            .lock()
            .unwrap()
            .contains(&(user.id, minted_family.clone())),
        "replaying a consumed code must revoke the minted Family"
    );

    // Refreshing with the previously minted refresh token now fails.
    let refresh_err = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: tokens.refresh_token,
            client_id: "conf-app".into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(refresh_err, DomainError::Unauthorized(_)));
}

#[tokio::test]
async fn cross_client_refresh_and_restricted_revocation_and_revoke_and_logout() {
    let (repo, signer, sessions, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = sessions.issue_sso_cookie(signer.as_ref(), &user);
    repo.seed_client(
        "app-a",
        "https://a.example.com/cb",
        Some("https://a.example.com/after-logout"),
        AccessMode::Restricted,
        ClientType::Public,
        None,
    );
    repo.seed_client(
        "app-b",
        "https://b.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Public,
        None,
    );
    repo.grant_user_app_access(user.id, "app-a").await.unwrap();

    let auth = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-a".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie.clone()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let t1 = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code,
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap();

    // Valid refresh rotates within app-a.
    let t2 = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: t1.refresh_token.clone(),
            client_id: "app-a".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap();

    // Cross-client refresh (presenting app-a's active refresh token to app-b) fails AND revokes family.
    let fam = signer
        .decode_refresh(&t2.refresh_token, false)
        .unwrap()
        .family_id;
    let err = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: t2.refresh_token.clone(),
            client_id: "app-b".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Unauthorized(_)));
    assert!(
        sessions
            .revoked_families
            .lock()
            .unwrap()
            .contains(&(user.id, fam.clone()))
    );

    // Mint a second session for app-a, then revoke user_app_access -> refresh returns Forbidden.
    let auth2 = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-a2".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie.clone()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let t3 = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth2.code,
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    repo.revoke_user_app_access(user.id, "app-a").await.unwrap();
    let forbidden = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: t3.refresh_token.clone(),
            client_id: "app-a".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(forbidden, DomainError::Forbidden(_)));

    // Revoke endpoint revokes an active public client family.
    let auth3 = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "app-b".into(),
            redirect_uri: "https://b.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-b".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie.clone()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let tb = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth3.code,
            client_id: "app-b".into(),
            redirect_uri: "https://b.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    svc.revoke_oauth_token(RevokeOAuthTokenCommand {
        token: tb.refresh_token.clone(),
        client_id: Some("app-b".into()),
        client_secret: None,
        client: ClientContext::default(),
    })
    .await
    .unwrap();
    assert!(
        svc.refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: tb.refresh_token,
            client_id: "app-b".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .is_err()
    );

    // Logout rejects unregistered post_logout_redirect_uri without revoking SSO session.
    let bad_logout = svc
        .oauth_logout(OAuthLogoutCommand {
            post_logout_redirect_uri: Some("https://evil.example.com/phish".into()),
            client_id: Some("app-a".into()),
            id_token_hint: None,
            state: None,
            sso_refresh_token: Some(sso_cookie.clone()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(bad_logout, DomainError::BadRequest(_)));
    // Prove SSO session survived the rejected logout.
    svc.authorize_oauth(OAuthAuthorizeCommand {
        response_type: "code".into(),
        client_id: "app-b".into(),
        redirect_uri: "https://b.example.com/cb".into(),
        code_challenge: RFC7636_CHALLENGE.into(),
        code_challenge_method: "S256".into(),
        state: "still-logged-in".into(),
        scope: None,
        nonce: None,
        sso_refresh_token: Some(sso_cookie.clone()),
        client: ClientContext::default(),
    })
    .await
    .expect("rejected logout must preserve SSO session");

    // Logout with another user's id_token_hint fails without revoking Alice's SSO session.
    let bob = repo.seed_user("bob", true);
    let bob_idt = signer
        .mint_oauth_tokens(&OAuthTokenParams {
            user_id: bob.id,
            username: "bob",
            client_id: "app-a",
            signing_alg: SigningAlg::EdDsa,
            family_id: "bob-fam",
            nonce: None,
            include_id_token: true,
        })
        .unwrap()
        .id_token
        .expect("authorization-code mint produces id_token");
    let sub_mismatch = svc
        .oauth_logout(OAuthLogoutCommand {
            post_logout_redirect_uri: Some("https://a.example.com/after-logout".into()),
            client_id: None,
            id_token_hint: Some(bob_idt),
            state: None,
            sso_refresh_token: Some(sso_cookie.clone()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(sub_mismatch, DomainError::BadRequest(_)));

    // Logout with registered post_logout_redirect_uri resolved via Alice's id_token_hint succeeds and revokes SSO family.
    let sso_family = signer.decode_refresh(&sso_cookie, false).unwrap().family_id;
    let ok_logout = svc
        .oauth_logout(OAuthLogoutCommand {
            post_logout_redirect_uri: Some("https://a.example.com/after-logout".into()),
            client_id: None,
            id_token_hint: t1.id_token,
            state: Some("bye-1".into()),
            sso_refresh_token: Some(sso_cookie.clone()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    assert_eq!(
        ok_logout.redirect_uri.as_deref(),
        Some("https://a.example.com/after-logout")
    );
    assert_eq!(ok_logout.state.as_deref(), Some("bye-1"));
    assert!(
        sessions
            .revoked_families
            .lock()
            .unwrap()
            .contains(&(user.id, sso_family.clone())),
        "valid logout must revoke the central SSO family"
    );
    let post_logout_auth = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "app-b".into(),
            redirect_uri: "https://b.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "after-logout".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(post_logout_auth, DomainError::Unauthorized(_)));
}

#[tokio::test]
async fn exchange_rejects_wrong_pkce_verifier_redirect_uri_and_client_id_and_burns_code() {
    let (repo, signer, sessions, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = sessions.issue_sso_cookie(signer.as_ref(), &user);
    repo.seed_client(
        "app-a",
        "https://a.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Public,
        None,
    );
    repo.seed_client(
        "app-b",
        "https://b.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Public,
        None,
    );

    async fn mint(
        svc: &AuthService<InMemoryRepo, FakeTokenSigner, InMemorySessionStore>,
        sso: &str,
        state: &str,
    ) -> String {
        svc.authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: state.into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap()
        .code
    }

    // 1. Wrong PKCE code_verifier fails with invalid_grant and burns the code.
    let c1 = mint(&svc, &sso_cookie, "s1").await;
    let err = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c1.clone(),
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: "wrong-verifier-with-sufficient-length-43-chars-000".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Unauthorized(ERR_INVALID_GRANT)));
    // Retrying burned code with the valid verifier must also fail.
    let retry = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c1,
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        retry,
        DomainError::Unauthorized(ERR_INVALID_GRANT)
    ));

    // 2. Mismatched redirect_uri fails with invalid_grant and burns the code.
    let c2 = mint(&svc, &sso_cookie, "s2").await;
    let err = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c2.clone(),
            client_id: "app-a".into(),
            redirect_uri: "https://evil.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Unauthorized(ERR_INVALID_GRANT)));
    assert!(
        svc.exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c2,
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .is_err()
    );

    // 3. Mismatched client_id fails with invalid_grant and burns the code.
    let c3 = mint(&svc, &sso_cookie, "s3").await;
    let err = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c3.clone(),
            client_id: "app-b".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Unauthorized(ERR_INVALID_GRANT)));
    assert!(
        svc.exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: c3,
            client_id: "app-a".into(),
            redirect_uri: "https://a.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .is_err()
    );
}

#[tokio::test]
async fn reserved_sso_audience_rejected_for_client_creation_and_unauth_confidential_revoke_is_non_oracle()
 {
    let (repo, signer, sessions, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = sessions.issue_sso_cookie(signer.as_ref(), &user);
    repo.seed_client(
        "conf-app",
        "https://conf.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Confidential,
        Some(CLIENT_SECRET),
    );

    // Registering or seeding a client whose client_id == sso_audience() is rejected.
    let create_err = svc
        .create_oauth_client(
            Uuid::new_v4(),
            CreateOAuthClientCommand {
                client_id: signer.sso_audience().into(),
                name: "Collide".into(),
                redirect_uris: vec!["https://x.example.com/cb".into()],
                post_logout_redirect_uris: vec![],
                access_mode: AccessMode::Open,
                client_type: ClientType::Public,
                signing_alg: SigningAlg::EdDsa,
                client_secret: None,
                client: ClientContext::default(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(create_err, DomainError::BadRequest(_)));

    let seed_err = svc
        .seed_oauth_client(SeedOAuthClientCommand {
            client_id: signer.sso_audience().into(),
            name: "Collide".into(),
            redirect_uris: vec!["https://x.example.com/cb".into()],
            post_logout_redirect_uris: vec![],
            access_mode: AccessMode::Open,
            client_type: ClientType::Public,
            signing_alg: SigningAlg::EdDsa,
            client_secret: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(seed_err, DomainError::BadRequest(_)));

    // Unauthenticated revoke of a confidential client's token returns Ok(()) (non-oracle)
    // WITHOUT revoking the family.
    let auth = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-c".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let tok = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code,
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();

    svc.revoke_oauth_token(RevokeOAuthTokenCommand {
        token: tok.refresh_token.clone(),
        client_id: None,
        client_secret: None,
        client: ClientContext::default(),
    })
    .await
    .expect(
        "unauthenticated revoke must return Ok(()) without leaking confidential token validity",
    );

    // Token must still refresh when properly authenticated!
    let refreshed = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: tok.refresh_token,
            client_id: "conf-app".into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .expect("unauthenticated revoke must not revoke confidential client family");

    // Public client supplying empty Basic secret (`Some("")`) is rejected as invalid_client.
    repo.seed_client(
        "pub-app",
        "https://pub.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Public,
        None,
    );
    let pub_err = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: refreshed.refresh_token,
            client_id: "pub-app".into(),
            client_secret: Some("".into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        pub_err,
        DomainError::Unauthorized(ERR_INVALID_CLIENT)
    ));
}

#[tokio::test]
async fn refresh_hot_paths_execute_in_two_network_round_trips() {
    use std::sync::atomic::Ordering;

    let (repo, signer, sessions, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = sessions.issue_sso_cookie(signer.as_ref(), &user);
    repo.seed_client(
        "restricted-app",
        "https://app.example.com/cb",
        None,
        AccessMode::Restricted,
        ClientType::Public,
        None,
    );
    repo.grant_user_app_access(user.id, "restricted-app")
        .await
        .unwrap();

    let auth = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "restricted-app".into(),
            redirect_uri: "https://app.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-hot".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie.clone()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let tok = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code,
            client_id: "restricted-app".into(),
            redirect_uri: "https://app.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap();

    // Reset call counters right before measuring the OAuth refresh hot path.
    repo.get_oauth_client_calls.store(0, Ordering::Relaxed);
    repo.get_user_by_id_calls.store(0, Ordering::Relaxed);
    repo.has_user_app_access_calls.store(0, Ordering::Relaxed);
    repo.get_oauth_refresh_context_calls
        .store(0, Ordering::Relaxed);
    sessions
        .verify_session_binding_calls
        .store(0, Ordering::Relaxed);
    sessions.rotate_session_calls.store(0, Ordering::Relaxed);

    assert!(
        tok.id_token.is_some(),
        "authorization_code exchange must include id_token"
    );

    let refreshed = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: tok.refresh_token,
            client_id: "restricted-app".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .expect("restricted OAuth refresh succeeds");
    assert!(
        refreshed.id_token.is_none(),
        "refresh_token grant must omit id_token per OIDC Core §12.2"
    );

    // Exactly 1 combined Postgres query + 1 atomic Redis rotate_session (0 redundant checks).
    assert_eq!(
        repo.get_oauth_refresh_context_calls.load(Ordering::Relaxed),
        1
    );
    assert_eq!(repo.get_oauth_client_calls.load(Ordering::Relaxed), 0);
    assert_eq!(repo.get_user_by_id_calls.load(Ordering::Relaxed), 0);
    assert_eq!(repo.has_user_app_access_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        sessions
            .verify_session_binding_calls
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(sessions.rotate_session_calls.load(Ordering::Relaxed), 1);

    // Measure central SSO refresh hot path: 1 Postgres user check + 1 Redis rotate_session.
    repo.get_user_by_id_calls.store(0, Ordering::Relaxed);
    sessions
        .verify_session_binding_calls
        .store(0, Ordering::Relaxed);
    sessions.rotate_session_calls.store(0, Ordering::Relaxed);

    svc.refresh(&sso_cookie, &ClientContext::default())
        .await
        .expect("central SSO refresh succeeds");

    assert_eq!(repo.get_user_by_id_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        sessions
            .verify_session_binding_calls
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(sessions.rotate_session_calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn refresh_oauth_token_preserves_client_auth_precedence_on_cold_error_path() {
    let (repo, signer, sessions, svc) = setup();
    let user = repo.seed_user("alice", true);
    let sso_cookie = sessions.issue_sso_cookie(signer.as_ref(), &user);
    repo.seed_client(
        "conf-app",
        "https://conf.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Confidential,
        Some(CLIENT_SECRET),
    );
    repo.seed_client(
        "other-conf",
        "https://other.example.com/cb",
        None,
        AccessMode::Open,
        ClientType::Confidential,
        Some(CLIENT_SECRET),
    );

    // 1. Malformed refresh token with unknown client or wrong secret -> 401 invalid_client.
    let unknown_err = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: "not-a-valid-token".into(),
            client_id: "missing-client".into(),
            client_secret: None,
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        unknown_err,
        DomainError::Unauthorized(ERR_INVALID_CLIENT)
    ));

    let bad_secret_err = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: "not-a-valid-token".into(),
            client_id: "conf-app".into(),
            client_secret: Some("wrong-secret".into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        bad_secret_err,
        DomainError::Unauthorized(ERR_INVALID_CLIENT)
    ));

    // 2. Malformed refresh token with valid confidential client -> Unauthorized("Invalid token").
    let malformed_err = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: "not-a-valid-token".into(),
            client_id: "conf-app".into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        malformed_err,
        DomainError::Unauthorized("Invalid token")
    ));

    // 3. Valid cross-client refresh token with wrong client secret fails client auth
    //    WITHOUT revoking the victim client's session family.
    let auth = svc
        .authorize_oauth(OAuthAuthorizeCommand {
            response_type: "code".into(),
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_challenge: RFC7636_CHALLENGE.into(),
            code_challenge_method: "S256".into(),
            state: "st-prec".into(),
            scope: None,
            nonce: None,
            sso_refresh_token: Some(sso_cookie),
            client: ClientContext::default(),
        })
        .await
        .unwrap();
    let tok = svc
        .exchange_authorization_code(ExchangeAuthorizationCodeCommand {
            code: auth.code,
            client_id: "conf-app".into(),
            redirect_uri: "https://conf.example.com/cb".into(),
            code_verifier: RFC7636_VERIFIER.into(),
            client_secret: Some(CLIENT_SECRET.into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap();

    let unauth_cross = svc
        .refresh_oauth_token(RefreshOAuthTokenCommand {
            refresh_token: tok.refresh_token.clone(),
            client_id: "other-conf".into(),
            client_secret: Some("wrong-secret".into()),
            client: ClientContext::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        unauth_cross,
        DomainError::Unauthorized(ERR_INVALID_CLIENT)
    ));
    assert!(
        sessions.revoked_families.lock().unwrap().is_empty(),
        "failed client authentication must not revoke the presented token's family"
    );
}
