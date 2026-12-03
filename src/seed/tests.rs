use std::collections::HashMap;

use domain_auth::{AccessMode, ClientType, SigningAlg};

use super::StartupSeedConfig;

#[test]
fn empty_env_produces_empty_seed_config() {
    let vars: HashMap<&str, &str> = HashMap::new();
    let cfg = StartupSeedConfig::from_lookup(
        |k| vars.get(k).map(|v| (*v).to_string()),
        |_| unreachable!("file should not be read"),
    )
    .unwrap();
    assert!(cfg.is_empty());
}

#[test]
fn parses_inline_clients_and_bootstrap_key_with_defaults() {
    let vars = HashMap::from([
        (
            "ADMIN_BOOTSTRAP_API_KEY",
            "0123456789abcdef0123456789abcdef",
        ),
        (
            "OAUTH_SEED_CLIENTS",
            r#"[{"client_id":"cli-app","name":"CLI App","redirect_uris":["http://127.0.0.1:8080/cb"]}]"#,
        ),
    ]);
    let cfg = StartupSeedConfig::from_lookup(
        |k| vars.get(k).map(|v| (*v).to_string()),
        |_| unreachable!(),
    )
    .unwrap();

    assert_eq!(
        cfg.bootstrap_admin_api_key.as_deref(),
        Some("0123456789abcdef0123456789abcdef")
    );
    assert_eq!(cfg.oauth_clients.len(), 1);
    let c = &cfg.oauth_clients[0];
    assert_eq!(&*c.client_id, "cli-app");
    assert_eq!(c.access_mode, AccessMode::Open);
    assert_eq!(c.client_type, ClientType::Public);
    assert_eq!(c.signing_alg, SigningAlg::EdDsa);
}

#[test]
fn parses_ml_dsa_signing_alg_in_seed_clients() {
    let vars = HashMap::from([(
        "OAUTH_SEED_CLIENTS",
        r#"[
            {"client_id":"pq44","name":"PQ 44","redirect_uris":["https://a.example.com/cb"],"signing_alg":"ML-DSA-44"},
            {"client_id":"pq65","name":"PQ 65","redirect_uris":["https://b.example.com/cb"],"signing_alg":"ML-DSA-65"}
        ]"#,
    )]);
    let cfg = StartupSeedConfig::from_lookup(
        |k| vars.get(k).map(|v| (*v).to_string()),
        |_| unreachable!(),
    )
    .unwrap();

    assert_eq!(cfg.oauth_clients.len(), 2);
    assert_eq!(cfg.oauth_clients[0].signing_alg, SigningAlg::MlDsa44);
    assert_eq!(cfg.oauth_clients[1].signing_alg, SigningAlg::MlDsa65);
}

#[test]
fn rejects_both_inline_and_file_seed_sources() {
    let vars = HashMap::from([
        ("OAUTH_SEED_CLIENTS", "[]"),
        ("OAUTH_SEED_CLIENTS_FILE", "/tmp/clients.json"),
    ]);
    let err = StartupSeedConfig::from_lookup(
        |k| vars.get(k).map(|v| (*v).to_string()),
        |_| Ok("[]".to_string()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("not both"));
}

#[test]
fn rejects_invalid_redirect_uri_in_seed_file() {
    let vars = HashMap::from([("OAUTH_SEED_CLIENTS_FILE", "/etc/seed.json")]);
    let err = StartupSeedConfig::from_lookup(
        |k| vars.get(k).map(|v| (*v).to_string()),
        |_| {
            Ok(
                r#"[{"client_id":"bad","name":"Bad","redirect_uris":["javascript:alert(1)"]}]"#
                    .to_string(),
            )
        },
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("redirect_uris"), "msg={msg}");
    assert!(msg.contains("disallowed scheme"), "msg={msg}");
}
