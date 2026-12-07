//! Live Redis integration tests exercising `infra_jwt::RedisSessionStore` +
//! `infra_jwt::JwtCrypto` and Redis Lua scripts against a real Redis server
//! (`LIVE_REDIS_URL`, e.g. `redis://:probe_pass@127.0.0.1:16379`).
//!
//! Run with:
//! `LIVE_REDIS_URL=redis://:pass@127.0.0.1:16379 cargo test -p infra-jwt --test redis_oauth_integration -- --ignored`

use std::sync::Arc;
use std::time::Duration;

use domain_auth::{
    AuthCodeConsumeOutcome, AuthorizationCodeRecord, ClientContext, OAuthTokenParams,
    RotateSessionParams, SessionAudience, SessionStore, SigningAlg, TokenSigner, UserId,
    VerifySessionParams, WebAuthnChallenge,
};
use infra_jwt::{JwtConfig, JwtCrypto, RedisSessionStore};
use jiff::Timestamp;
use redis::{AsyncCommands, Client, aio::ConnectionManager};
use resilience::{CircuitBreaker, CircuitBreakerConfig};
use uuid::Uuid;

const ACTIVE_SECRET: &str = "live-redis-integration-secret-at-least-32-bytes!";
const ISSUER: &str = "https://auth.example.com";
const SSO_AUDIENCE: &str = "https://sso.example.com";

async fn live_store() -> (JwtCrypto, RedisSessionStore, ConnectionManager) {
    let url = std::env::var("LIVE_REDIS_URL")
        .expect("LIVE_REDIS_URL must be set to run live Redis integration tests");
    let client = Client::open(url).expect("valid Redis URL");
    let conn = ConnectionManager::new(client)
        .await
        .expect("connect to live Redis");
    let cfg = JwtConfig::new(ACTIVE_SECRET, vec![], ISSUER, SSO_AUDIENCE).unwrap();
    let crypto = JwtCrypto::from_config(&cfg).unwrap();
    let cb = Arc::new(CircuitBreaker::new(
        "redis",
        CircuitBreakerConfig::default(),
    ));
    let store = RedisSessionStore::new(conn.clone(), crypto.refresh_token_duration(), cb, None);
    (crypto, store, conn)
}

#[tokio::test]
#[ignore = "requires live Redis via LIVE_REDIS_URL"]
async fn auth_code_single_use_replay_and_pre_revocation_rejection() {
    let (_crypto, store, mut conn) = live_store().await;
    let user_id = UserId::new(Uuid::new_v4());
    let code_hash = format!("hash-{}", Uuid::new_v4());
    let record = AuthorizationCodeRecord {
        user_id,
        username: "alice".into(),
        client_id: "app-a".into(),
        redirect_uri: "https://a.example.com/cb".into(),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
        scope: Some("openid".into()),
        nonce: Some("nonce-1".into()),
        issued_at_ms: Timestamp::now().as_millisecond(),
    };

    store
        .store_authorization_code(&code_hash, &record, 60)
        .await
        .unwrap();

    let ttl: i64 = conn.ttl(format!("auth_code:{code_hash}")).await.unwrap();
    assert!((1..=60).contains(&ttl), "ttl={ttl}");

    let fam_id = Uuid::new_v4().to_string();
    let first = store
        .consume_authorization_code(&code_hash, &fam_id)
        .await
        .unwrap();
    assert_eq!(
        first,
        AuthCodeConsumeOutcome::Consumed(record),
        "first atomic consumption must return the stored record"
    );

    let second = store
        .consume_authorization_code(&code_hash, "unused-fam")
        .await
        .unwrap();
    assert_eq!(
        second,
        AuthCodeConsumeOutcome::Replayed {
            user_id,
            family_id: fam_id,
        },
        "second consumption must report a replay with the exact minted family_id"
    );

    let pre_code = format!("pre-{}", Uuid::new_v4());
    let pre_record = AuthorizationCodeRecord {
        user_id,
        username: "alice".into(),
        client_id: "app-a".into(),
        redirect_uri: "https://a.example.com/cb".into(),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
        scope: None,
        nonce: None,
        issued_at_ms: Timestamp::now().as_millisecond() - 50,
    };
    store
        .store_authorization_code(&pre_code, &pre_record, 60)
        .await
        .unwrap();
    store.revoke_user_sessions(user_id).await.unwrap();

    let after_revoke = store
        .consume_authorization_code(&pre_code, "fam-after")
        .await
        .unwrap();
    assert_eq!(
        after_revoke,
        AuthCodeConsumeOutcome::NotFound,
        "auth code issued before revoke_user_sessions must be rejected"
    );
}

#[tokio::test]
#[ignore = "requires live Redis via LIVE_REDIS_URL"]
async fn client_bound_sessions_cross_client_reuse_and_concurrent_rotation_never_forks() {
    let (crypto, store, _conn) = live_store().await;
    let user_id = UserId::new(Uuid::new_v4());
    let ctx = ClientContext::default();

    let fam1 = Uuid::new_v4().to_string();
    let t1 = crypto
        .mint_oauth_tokens(&OAuthTokenParams {
            user_id,
            username: "alice",
            client_id: "app-a",
            signing_alg: SigningAlg::EdDsa,
            family_id: &fam1,
            nonce: None,
            include_id_token: true,
        })
        .await
        .unwrap();
    store
        .store_session(
            user_id,
            &t1.refresh_jti,
            &fam1,
            SessionAudience::OAuthClient("app-a"),
            t1.refresh_exp,
        )
        .await
        .unwrap();

    assert!(
        store
            .verify_session_binding(
                &VerifySessionParams {
                    user_id,
                    jti: &t1.refresh_jti,
                    family_id: &fam1,
                    audience: SessionAudience::OAuthClient("app-b"),
                },
                &ctx
            )
            .await
            .is_err(),
        "cross-client validation (app-b) must fail"
    );
    assert!(
        store
            .verify_session_binding(
                &VerifySessionParams {
                    user_id,
                    jti: &t1.refresh_jti,
                    family_id: &fam1,
                    audience: SessionAudience::OAuthClient("app-a"),
                },
                &ctx
            )
            .await
            .is_err(),
        "cross-client presentation must trigger Reuse detection (revoke_family) and revoke app-a's family"
    );

    let fam2 = Uuid::new_v4().to_string();
    let initial = crypto
        .mint_oauth_tokens(&OAuthTokenParams {
            user_id,
            username: "alice",
            client_id: "app-a",
            signing_alg: SigningAlg::EdDsa,
            family_id: &fam2,
            nonce: None,
            include_id_token: true,
        })
        .await
        .unwrap();
    store
        .store_session(
            user_id,
            &initial.refresh_jti,
            &fam2,
            SessionAudience::OAuthClient("app-a"),
            initial.refresh_exp,
        )
        .await
        .unwrap();

    let next_a = crypto
        .mint_oauth_tokens(&OAuthTokenParams {
            user_id,
            username: "alice",
            client_id: "app-a",
            signing_alg: SigningAlg::EdDsa,
            family_id: &fam2,
            nonce: None,
            include_id_token: false,
        })
        .await
        .unwrap();
    let next_b = crypto
        .mint_oauth_tokens(&OAuthTokenParams {
            user_id,
            username: "alice",
            client_id: "app-a",
            signing_alg: SigningAlg::EdDsa,
            family_id: &fam2,
            nonce: None,
            include_id_token: false,
        })
        .await
        .unwrap();

    let params_a = RotateSessionParams {
        user_id,
        old_jti: &initial.refresh_jti,
        new_jti: &next_a.refresh_jti,
        family_id: &fam2,
        audience: SessionAudience::OAuthClient("app-a"),
        new_exp: next_a.refresh_exp,
    };
    let params_b = RotateSessionParams {
        user_id,
        old_jti: &initial.refresh_jti,
        new_jti: &next_b.refresh_jti,
        family_id: &fam2,
        audience: SessionAudience::OAuthClient("app-a"),
        new_exp: next_b.refresh_exp,
    };
    let (res_a, res_b) = tokio::join!(
        store.rotate_session(&params_a, &ctx),
        store.rotate_session(&params_b, &ctx),
    );
    assert_ne!(
        res_a.is_ok(),
        res_b.is_ok(),
        "exactly one concurrent rotation wins before the contender revokes the family"
    );
    assert!(
        store
            .verify_session_binding(
                &VerifySessionParams {
                    user_id,
                    jti: &next_a.refresh_jti,
                    family_id: &fam2,
                    audience: SessionAudience::OAuthClient("app-a"),
                },
                &ctx
            )
            .await
            .is_err(),
        "losing contender revokes the entire family so neither minted token survives"
    );
    assert!(
        store
            .verify_session_binding(
                &VerifySessionParams {
                    user_id,
                    jti: &next_b.refresh_jti,
                    family_id: &fam2,
                    audience: SessionAudience::OAuthClient("app-a"),
                },
                &ctx
            )
            .await
            .is_err(),
        "losing contender revokes the entire family so neither minted token survives"
    );
}

#[tokio::test]
#[ignore = "requires live Redis via LIVE_REDIS_URL"]
async fn rolling_upgrade_legacy_string_keys_scoped_revoke_and_same_second_relogin() {
    let (crypto, store, mut conn) = live_store().await;
    let user_id = UserId::new(Uuid::new_v4());
    let ctx = ClientContext::default();

    let legacy_pair = crypto.mint_sso_pair(user_id, "alice", None);
    let _: () = conn
        .set_ex(format!("session:{}", legacy_pair.refresh_jti), "1", 300)
        .await
        .unwrap();
    let _: () = conn
        .set_ex(
            format!("family:{}", legacy_pair.refresh_family_id),
            legacy_pair.refresh_jti.as_str(),
            300,
        )
        .await
        .unwrap();
    let _: () = conn
        .sadd(
            format!("user_families:{user_id}"),
            legacy_pair.refresh_family_id.as_str(),
        )
        .await
        .unwrap();

    let legacy_err = store
        .verify_session_binding(
            &VerifySessionParams {
                user_id,
                jti: &legacy_pair.refresh_jti,
                family_id: &legacy_pair.refresh_family_id,
                audience: SessionAudience::CentralSso,
            },
            &ctx,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(legacy_err, domain_auth::DomainError::Unauthorized(_)),
        "legacy String session must return Unauthorized, never WRONGTYPE 500"
    );
    let legacy_exists: bool = conn
        .exists(format!("session:{}", legacy_pair.refresh_jti))
        .await
        .unwrap();
    assert!(
        !legacy_exists,
        "validating a legacy String session must clean up the legacy keys"
    );

    let legacy_pair2 = crypto.mint_sso_pair(user_id, "alice", None);
    let _: () = conn
        .set_ex(format!("session:{}", legacy_pair2.refresh_jti), "1", 300)
        .await
        .unwrap();
    let _: () = conn
        .set_ex(
            format!("family:{}", legacy_pair2.refresh_family_id),
            legacy_pair2.refresh_jti.as_str(),
            300,
        )
        .await
        .unwrap();
    let _: () = conn
        .sadd(
            format!("user_families:{user_id}"),
            legacy_pair2.refresh_family_id.as_str(),
        )
        .await
        .unwrap();

    store.revoke_user_sessions(user_id).await.unwrap();
    let legacy2_exists: bool = conn
        .exists(format!("session:{}", legacy_pair2.refresh_jti))
        .await
        .unwrap();
    assert!(
        !legacy2_exists,
        "revoke_user_sessions must handle legacy String families without WRONGTYPE"
    );

    tokio::time::sleep(Duration::from_millis(5)).await;
    let sso_pair = crypto.mint_sso_pair(user_id, "alice", None);
    store
        .store_session(
            user_id,
            &sso_pair.refresh_jti,
            &sso_pair.refresh_family_id,
            SessionAudience::CentralSso,
            sso_pair.refresh_exp,
        )
        .await
        .unwrap();
    store
        .verify_session_binding(
            &VerifySessionParams {
                user_id,
                jti: &sso_pair.refresh_jti,
                family_id: &sso_pair.refresh_family_id,
                audience: SessionAudience::CentralSso,
            },
            &ctx,
        )
        .await
        .expect("re-login a few ms after revoke_user_sessions must survive within the same second because `user_revoked_before` uses millisecond precision");

    store
        .revoke_oauth_family(user_id, &sso_pair.refresh_family_id, SSO_AUDIENCE)
        .await
        .unwrap();
    store
        .verify_session_binding(
            &VerifySessionParams {
                user_id,
                jti: &sso_pair.refresh_jti,
                family_id: &sso_pair.refresh_family_id,
                audience: SessionAudience::CentralSso,
            },
            &ctx,
        )
        .await
        .expect("scoped revoke_oauth_family must never revoke a central SSO family even if client_id matches SSO_AUDIENCE");

    let challenge_id = Uuid::new_v4();
    let challenge = WebAuthnChallenge {
        user_id,
        purpose: "login".into(),
        data: serde_json::json!({ "challenge": "abc" }),
    };
    store
        .store_webauthn_challenge(challenge_id, &challenge, 60)
        .await
        .unwrap();
    let consumed = store
        .consume_webauthn_challenge(challenge_id)
        .await
        .unwrap()
        .expect("first consume must return stored challenge");
    assert_eq!(consumed.user_id, user_id);
    assert_eq!(consumed.purpose, "login");
    assert!(
        store
            .consume_webauthn_challenge(challenge_id)
            .await
            .unwrap()
            .is_none(),
        "second consume must return None (atomic single-use GETDEL)"
    );
}
