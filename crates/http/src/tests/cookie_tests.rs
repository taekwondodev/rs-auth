use axum_extra::extract::cookie::SameSite;

use crate::config::AuthHostConfig;
use crate::cookie::*;

fn auth_host(public_url: &str, rp_id: &str) -> AuthHostConfig {
    AuthHostConfig::new(public_url, rp_id).expect("valid auth host config")
}

#[test]
fn auth_host_config_accepts_exact_and_parent_domain_rp_id() {
    let exact = auth_host("https://auth.example.com", "auth.example.com");
    assert_eq!(exact.rp_id(), "auth.example.com");
    assert_eq!(exact.rp_origin().as_str(), "https://auth.example.com/");
    assert_eq!(exact.public_url().as_str(), "https://auth.example.com/");
    assert!(exact.is_https());

    let parent = auth_host("https://auth.example.com", "example.com");
    assert_eq!(parent.rp_id(), "example.com");
    assert!(parent.is_https());

    let local = auth_host("http://localhost:8080", "localhost");
    assert_eq!(local.rp_id(), "localhost");
    assert!(!local.is_https());
}

#[test]
fn auth_host_config_rejects_invalid_insecure_ip_or_mismatched_rp_id() {
    assert!(AuthHostConfig::new("not-a-url", "example.com").is_err());
    assert!(AuthHostConfig::new("ftp://auth.example.com", "auth.example.com").is_err());
    assert!(AuthHostConfig::new("https://auth.example.com", "").is_err());
    assert!(AuthHostConfig::new("https://auth.example.com", "evil.com").is_err());
    assert!(
        AuthHostConfig::new("https://notexample.com", "example.com").is_err(),
        "partial label suffix must not pass as a domain suffix"
    );
    assert!(
        AuthHostConfig::new("http://auth.example.com", "auth.example.com").is_err(),
        "plain HTTP on non-localhost would silently strip Secure from SSO cookies"
    );
    assert!(
        AuthHostConfig::new("http://127.0.0.1:8080", "127.0.0.1").is_err(),
        "IP literals are rejected by WebAuthn (WebauthnBuilder::new requires a domain)"
    );
    assert!(
        AuthHostConfig::new("http://[::1]:8080", "::1").is_err(),
        "IPv6 literals are rejected by WebAuthn (WebauthnBuilder::new requires a domain)"
    );
    assert!(
        AuthHostConfig::new("https://auth.example.com/sub", "auth.example.com").is_err(),
        "path component makes the URL a non-origin"
    );
    assert!(
        AuthHostConfig::new("https://auth.example.com?x=1", "auth.example.com").is_err(),
        "query component makes the URL a non-origin"
    );
    assert!(
        AuthHostConfig::new("https://user@auth.example.com", "auth.example.com").is_err(),
        "userinfo component makes the URL a non-origin"
    );
}

#[test]
fn cookie_service_https_uses_host_only_secure_httponly_lax_defaults() {
    let config = auth_host("https://auth.example.com", "example.com");
    let cookie_service = CookieService::new(&config);

    assert!(cookie_service.secure);
    assert_eq!(cookie_service.same_site, SameSite::Lax);
    assert_eq!(cookie_service.path, "/");
    assert!(cookie_service.http_only);

    let cookie = cookie_service.create_refresh_token_cookie("test_token_value");
    assert_eq!(cookie.name(), "refresh_token");
    assert_eq!(cookie.value(), "test_token_value");
    assert_eq!(cookie.path(), Some("/"));
    assert_eq!(cookie.domain(), None);
    assert_eq!(cookie.http_only(), Some(true));
    assert_eq!(cookie.secure(), Some(true));
    assert_eq!(cookie.same_site(), Some(SameSite::Lax));
}

#[test]
fn cookie_service_http_localhost_is_host_only_lax_non_secure() {
    let config = auth_host("http://localhost:8080", "localhost");
    let cookie_service = CookieService::new(&config);

    assert!(!cookie_service.secure);
    assert_eq!(cookie_service.same_site, SameSite::Lax);
    assert_eq!(cookie_service.path, "/");
    assert!(cookie_service.http_only);

    let cookie = cookie_service.create_refresh_token_cookie("local_token");
    assert_eq!(cookie.domain(), None);
    assert_eq!(cookie.secure(), Some(false));
    assert_eq!(cookie.same_site(), Some(SameSite::Lax));
}

#[test]
fn cookie_service_http_subdomain_localhost_is_host_only_non_secure() {
    let config = auth_host("http://auth.localhost:8080", "localhost");
    let cookie_service = CookieService::new(&config);

    assert!(!cookie_service.secure);
    assert_eq!(cookie_service.same_site, SameSite::Lax);
    assert_eq!(
        cookie_service.create_refresh_token_cookie("tok").domain(),
        None
    );
}

#[test]
fn clear_refresh_token_cookie_expires_host_only_cookie() {
    let config = auth_host("https://auth.example.com", "auth.example.com");
    let cookie_service = CookieService::new(&config);

    let cookie = cookie_service.clear_refresh_token_cookie();
    assert_eq!(cookie.name(), "refresh_token");
    assert_eq!(cookie.value(), "");
    assert_eq!(cookie.path(), Some("/"));
    assert_eq!(cookie.domain(), None);
    assert_eq!(cookie.http_only(), Some(true));
    assert_eq!(cookie.secure(), Some(true));
    assert_eq!(cookie.same_site(), Some(SameSite::Lax));
    assert!(cookie.max_age().is_some());
}
