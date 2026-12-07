//! Live PostgreSQL 18 integration test exercising the embedded schema
//! (`V1__Initial_Schema.sql`) and `Repository::get_oauth_refresh_context`
//! against a real PostgreSQL instance (`LIVE_DATABASE_URL`).
//!
//! Run with:
//! `LIVE_DATABASE_URL=postgres://postgres:probe_pass@127.0.0.1:15432/probe_db cargo test -p infra-postgres --test postgres_refresh_context_integration -- --ignored`

use std::sync::Arc;

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use domain_auth::{
    AccessMode, ClientType, NewOAuthClient, OAuthClientStore, RegistrationOutcome, SigningAlg,
    UserId, UserStore,
};
use infra_postgres::{Repository, migrate::run_migrations};
use resilience::{CircuitBreaker, CircuitBreakerConfig};
use tokio_postgres::NoTls;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires live Postgres via LIVE_DATABASE_URL"]
async fn initial_schema_and_oauth_refresh_context_query_work_end_to_end() {
    let url = std::env::var("LIVE_DATABASE_URL")
        .expect("LIVE_DATABASE_URL must be set to run live Postgres integration tests");
    let pg_cfg: tokio_postgres::Config = url.parse().expect("valid LIVE_DATABASE_URL");

    let (mut mig_client, mig_conn) = pg_cfg
        .connect(NoTls)
        .await
        .expect("connect to Postgres for migrations");
    let mig_task = tokio::spawn(async move {
        let _ = mig_conn.await;
    });
    let report = run_migrations(&mut mig_client, None)
        .await
        .expect("V1 initial schema migration must succeed");
    drop(mig_client);
    let _ = mig_task.await;
    assert_eq!(
        report.applied.len() + report.skipped.len(),
        1,
        "V1__Initial_Schema.sql must be accounted for"
    );

    let mgr = Manager::from_config(
        pg_cfg,
        NoTls,
        ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        },
    );
    let pool = Pool::builder(mgr).max_size(4).build().expect("pg pool");
    let client = pool.get().await.expect("pg conn");
    let table_exists: Option<String> = client
        .query_one("SELECT to_regclass('public.webauthn_sessions')::text", &[])
        .await
        .unwrap()
        .get(0);
    assert!(
        table_exists.is_none(),
        "ephemeral webauthn_sessions table must not exist in Postgres, found {table_exists:?}"
    );
    drop(client);

    let cb = Arc::new(CircuitBreaker::new(
        "database",
        CircuitBreakerConfig::default(),
    ));
    let repo = Repository::new(pool, cb, None);

    let unknown_user = UserId::new(Uuid::new_v4());
    assert!(
        repo.get_oauth_refresh_context("no-such-client", unknown_user)
            .await
            .unwrap()
            .is_none(),
        "unknown client must yield no refresh context"
    );

    let client_id = format!("pq-refresh-{}", Uuid::new_v4().simple());
    repo.create_oauth_client(&NewOAuthClient {
        client_id: client_id.clone(),
        name: "PQ Refresh Test".into(),
        redirect_uris: vec!["https://app.example.com/cb".into()],
        post_logout_redirect_uris: vec![],
        access_mode: AccessMode::Restricted,
        client_type: ClientType::Public,
        signing_alg: SigningAlg::MlDsa65,
        client_secret_hash: None,
    })
    .await
    .expect("create restricted ML-DSA-65 client");

    let missing_user_ctx = repo
        .get_oauth_refresh_context(&client_id, unknown_user)
        .await
        .unwrap()
        .expect("existing client returns Some");
    assert_eq!(missing_user_ctx.client.signing_alg, SigningAlg::MlDsa65);
    assert!(
        missing_user_ctx.user.is_none(),
        "existing client with a missing user must yield user = None"
    );
    assert!(
        !missing_user_ctx.has_app_access,
        "existing client with a missing user must have no app access"
    );

    let username = format!("alice_{}", Uuid::new_v4().simple());
    let user = match repo.create_user(&username).await.unwrap() {
        RegistrationOutcome::Created(u) | RegistrationOutcome::Resumed(u) => u,
    };
    assert_eq!(
        user.id.into_inner().get_version_num(),
        7,
        "PostgreSQL 18 users.id default must emit UUIDv7"
    );

    let before_grant = repo
        .get_oauth_refresh_context(&client_id, user.id)
        .await
        .unwrap()
        .expect("context returned");
    assert_eq!(before_grant.user.as_ref().unwrap().id, user.id);
    assert!(
        !before_grant.has_app_access,
        "restricted client must deny access before a grant"
    );

    repo.grant_user_app_access(user.id, &client_id)
        .await
        .unwrap();
    let after_grant = repo
        .get_oauth_refresh_context(&client_id, user.id)
        .await
        .unwrap()
        .expect("context returned");
    assert!(
        after_grant.has_app_access,
        "granted user must have app access"
    );
    assert!(after_grant.user.as_ref().unwrap().is_active);

    repo.revoke_user_app_access(user.id, &client_id)
        .await
        .unwrap();
    let after_revoke = repo
        .get_oauth_refresh_context(&client_id, user.id)
        .await
        .unwrap()
        .expect("context returned");
    assert!(
        !after_revoke.has_app_access,
        "revoked user must lose app access"
    );

    repo.set_user_active(user.id, false).await.unwrap();
    let after_disable = repo
        .get_oauth_refresh_context(&client_id, user.id)
        .await
        .unwrap()
        .expect("context returned");
    assert!(
        !after_disable.user.as_ref().unwrap().is_active,
        "disabled user must be reported inactive"
    );

    let pending_name = format!("pending_{}", Uuid::new_v4().simple());
    let pending_user = match repo.create_user(&pending_name).await.unwrap() {
        RegistrationOutcome::Created(u) => u,
        RegistrationOutcome::Resumed(_) => panic!("expected Created, got Resumed"),
    };
    let resumed_user = match repo.create_user(&pending_name).await.unwrap() {
        RegistrationOutcome::Resumed(u) => u,
        RegistrationOutcome::Created(_) => panic!("expected Resumed, got Created"),
    };
    assert_eq!(
        pending_user.updated_at, resumed_user.updated_at,
        "duplicate begin_register must not fire trigger_user_updated_at"
    );

    let mut handles = Vec::new();
    let repo_arc = Arc::new(repo);
    for _ in 0..5 {
        let r = Arc::clone(&repo_arc);
        let uid = user.id;
        handles.push(tokio::spawn(async move {
            r.record_failed_recovery_attempt(uid).await.unwrap()
        }));
    }
    let mut max_attempts = 0u32;
    let mut saw_lockout = false;
    for handle in handles {
        let state = handle.await.unwrap();
        max_attempts = max_attempts.max(state.attempts);
        if state.locked_until.is_some() {
            saw_lockout = true;
        }
    }
    assert_eq!(
        max_attempts, 5,
        "atomic SQL increment must not lose updates"
    );
    assert!(saw_lockout, "5th failed attempt must set locked_until");

    let export = repo_arc
        .get_user_export(user.id)
        .await
        .unwrap()
        .expect("export present under REPEATABLE READ");
    assert_eq!(export.user.id, user.id);

    let pruned = repo_arc.prune_expired_pending_users(0).await.unwrap();
    assert!(pruned >= 1, "expired pending user must be pruned");
}
