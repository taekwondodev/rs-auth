use axum_extra::extract::cookie::{Cookie, SameSite};
use time::Duration;

use crate::{config::AuthHostConfig, error::HttpError};

/// Root path so the host-only central SSO cookie covers both `/v1/auth/*`
/// ceremonies and OAuth 2.1 browser endpoints (`/oauth/authorize`, `/oauth/logout`).
const PATH: &str = "/";
const HTTP_ONLY: bool = true;
const SAME_SITE: SameSite = SameSite::Lax;
const MAX_AGE: Duration = Duration::days(1);
pub const REFRESH_TOKEN_COOKIE_NAME: &str = "refresh_token";

/// Central SSO browser cookie builder.
///
/// Cookies are strictly host-only (no `Domain` attribute is ever set, avoiding
/// wildcard subdomain exposure) with `HttpOnly`, `SameSite=Lax`, and `Secure`
/// whenever `AUTH_PUBLIC_URL` uses HTTPS.
#[derive(Debug, Clone)]
pub struct CookieService {
    pub secure: bool,
    pub same_site: SameSite,
    pub path: &'static str,
    pub http_only: bool,
    pub max_age: Duration,
}

impl CookieService {
    pub fn new(auth_host: &AuthHostConfig) -> Self {
        Self {
            secure: auth_host.is_https(),
            same_site: SAME_SITE,
            path: PATH,
            http_only: HTTP_ONLY,
            max_age: MAX_AGE,
        }
    }

    pub fn create_refresh_token_cookie(&self, token: &str) -> Cookie<'static> {
        self.build_cookie(REFRESH_TOKEN_COOKIE_NAME, token, Some(self.max_age))
    }

    pub fn get_refresh_token_from_jar(
        &self,
        jar: &axum_extra::extract::CookieJar,
    ) -> Result<String, HttpError> {
        jar.get(REFRESH_TOKEN_COOKIE_NAME)
            .map(|cookie| cookie.value().to_owned())
            .ok_or_else(|| HttpError::unauthorized("Refresh token not found in cookies"))
    }

    pub fn clear_refresh_token_cookie(&self) -> Cookie<'static> {
        self.build_cookie(REFRESH_TOKEN_COOKIE_NAME, "", Some(Duration::seconds(-1)))
    }

    fn build_cookie<N, V>(&self, name: N, value: V, max_age: Option<Duration>) -> Cookie<'static>
    where
        N: Into<String>,
        V: Into<String>,
    {
        let mut cookie_builder = Cookie::build((name.into(), value.into()))
            .path(self.path)
            .http_only(self.http_only)
            .secure(self.secure)
            .same_site(self.same_site);

        if let Some(age) = max_age {
            cookie_builder = cookie_builder.max_age(age);
        }

        cookie_builder.build()
    }
}
