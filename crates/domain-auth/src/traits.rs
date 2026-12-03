use chrono::{DateTime, Utc};
use domain_shared::UserId;
use std::future::Future;
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use crate::{
    claims::{AccessTokenClaims, IdTokenClaims, RefreshTokenClaims},
    error::DomainError,
    model::{
        AdminApiKey, AuthCodeConsumeOutcome, AuthorizationCodeRecord, Credential, NewOAuthClient,
        OAuthClient, OAuthClientPatch, PublicJwk, RegistrationOutcome, SessionAudience, SigningAlg,
        User, WebAuthnSession,
    },
    recovery::{RecoveryCodeRecord, RecoveryLockout, RecoveryState},
    security_audit::ClientContext,
};

pub trait AuthRepository: Send + Sync {
    fn create_user(
        &self,
        username: &str,
    ) -> impl Future<Output = Result<RegistrationOutcome, DomainError>> + Send;
    fn get_user_and_session(
        &self,
        session_id: Uuid,
        username: &str,
        purpose: &str,
    ) -> impl Future<Output = Result<(User, WebAuthnSession), DomainError>> + Send;
    fn get_user_and_session_by_id(
        &self,
        session_id: Uuid,
        user_id: UserId,
        purpose: &str,
    ) -> impl Future<Output = Result<(User, WebAuthnSession), DomainError>> + Send;
    fn get_active_user_with_credential(
        &self,
        username: &str,
    ) -> impl Future<Output = Result<(User, Vec<Passkey>), DomainError>> + Send;

    /// Resolves an active user by username alone — no credentials required.
    /// Used by the recovery flow, the one path where the user presents no
    /// passkey and no token. Returns `None` if the user does not exist or is
    /// not active (the service maps that to a generic `Unauthorized`).
    fn get_active_user_by_username(
        &self,
        username: &str,
    ) -> impl Future<Output = Result<Option<User>, DomainError>> + Send;
    fn list_credentials(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<Vec<Credential>, DomainError>> + Send;
    fn store_credential(
        &self,
        user_id: UserId,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
    fn remove_credential(
        &self,
        user_id: UserId,
        cred_id: &[u8],
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
    fn create_webauthn_session(
        &self,
        user_id: UserId,
        data: serde_json::Value,
        purpose: &str,
    ) -> impl Future<Output = Result<Uuid, DomainError>> + Send;
    fn delete_webauthn_session(
        &self,
        id: Uuid,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
    fn update_credential(
        &self,
        cred_id: &[u8],
        new_counter: u32,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
    fn complete_registration(
        &self,
        user_id: UserId,
        username: &str,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    // ---------------------------------------------------------------------
    // Recovery codes (ADR: account recovery via recovery codes)
    // ---------------------------------------------------------------------

    /// Replaces the user's recovery-code batch: deletes any existing batch and
    /// inserts `codes` as the new one. Used by both first generation and
    /// rotation — rotation in the service layer first checks the cooldown, so
    /// calling this unconditionally here is safe (the old batch is dropped).
    fn replace_recovery_batch(
        &self,
        user_id: UserId,
        codes: &[RecoveryCodeRecord],
        last_rotated_at: DateTime<Utc>,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Fetches the user's recovery-code records and lockout state together.
    /// Returns `None` if the user has no batch stored (or the user does not
    /// exist) — the service maps that to `NotFound`/`Unauthorized` as context
    /// requires.
    fn get_recovery_state(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<Option<RecoveryState>, DomainError>> + Send;

    /// Completes a recovery atomically: enrolls the fresh passkey, invalidates
    /// the user's entire recovery-code batch (every remaining code is consumed),
    /// and resets the recovery state to a clean slate (no lockout, no rotation
    /// cooldown). All in one transaction so a code can never be "half used".
    fn complete_recovery(
        &self,
        user_id: UserId,
        username: &str,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Persists the user's recovery lockout state (attempt counter + cooldown
    /// deadline). Lives in Postgres so a server restart cannot silently reset
    /// the anti-brute-force protection.
    fn set_recovery_lockout(
        &self,
        user_id: UserId,
        lockout: &RecoveryLockout,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    // ---------------------------------------------------------------------
    // OAuth client registry, per-app access, user status, and Admin API keys
    // ---------------------------------------------------------------------

    fn create_oauth_client(
        &self,
        client: &NewOAuthClient,
    ) -> impl Future<Output = Result<OAuthClient, DomainError>> + Send;

    fn upsert_seed_oauth_client(
        &self,
        client: &NewOAuthClient,
    ) -> impl Future<Output = Result<OAuthClient, DomainError>> + Send;

    fn get_oauth_client(
        &self,
        client_id: &str,
    ) -> impl Future<Output = Result<Option<OAuthClient>, DomainError>> + Send;

    fn list_oauth_clients(
        &self,
    ) -> impl Future<Output = Result<Vec<OAuthClient>, DomainError>> + Send;

    fn update_oauth_client(
        &self,
        client_id: &str,
        patch: &OAuthClientPatch,
    ) -> impl Future<Output = Result<Option<OAuthClient>, DomainError>> + Send;

    fn delete_oauth_client(
        &self,
        client_id: &str,
    ) -> impl Future<Output = Result<bool, DomainError>> + Send;

    fn grant_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    fn revoke_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    fn has_user_app_access(
        &self,
        user_id: UserId,
        client_id: &str,
    ) -> impl Future<Output = Result<bool, DomainError>> + Send;

    fn get_user_by_id(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<Option<User>, DomainError>> + Send;

    fn set_user_active(
        &self,
        user_id: UserId,
        is_active: bool,
    ) -> impl Future<Output = Result<Option<User>, DomainError>> + Send;

    fn get_admin_api_key_by_hash(
        &self,
        key_hash: &[u8],
    ) -> impl Future<Output = Result<Option<AdminApiKey>, DomainError>> + Send;

    fn upsert_bootstrap_admin_key(
        &self,
        name: &str,
        key_hash: &[u8],
        scopes: &[Box<str>],
    ) -> impl Future<Output = Result<AdminApiKey, DomainError>> + Send;
}

pub trait JwtService: Send + Sync {
    fn generate_token_pair(&self, user_id: UserId, username: &str) -> TokenPair;

    fn generate_token_pair_with_family(
        &self,
        user_id: UserId,
        username: &str,
        family_id: &str,
    ) -> TokenPair;

    /// Mints client-bound OAuth 2.1 / OIDC `access_token` (`aud = client_id`,
    /// signed per `params.signing_alg`), OIDC `id_token`, and client-bound
    /// `refresh_token` belonging to `params.family_id`.
    fn generate_oauth_tokens(
        &self,
        params: &OAuthTokenParams<'_>,
    ) -> Result<OAuthTokenSet, DomainError>;

    fn validate_refresh(
        &self,
        token: &str,
        client: &ClientContext,
    ) -> impl Future<Output = Result<RefreshTokenClaims, DomainError>> + Send;

    /// Validates an OAuth client's refresh token, enforcing `(UserId, client_id)`
    /// binding and `Reuse detection` (`revoke_family` on missing session or
    /// mismatched `client_id`/`UserId`).
    fn validate_oauth_refresh(
        &self,
        token: &str,
        client_id: &str,
        client: &ClientContext,
    ) -> impl Future<Output = Result<RefreshTokenClaims, DomainError>> + Send;

    /// Decodes a refresh token verifying signature and issuer (ignoring expiry
    /// and Redis session state) so `POST /oauth/revoke` can inspect `aud` and
    /// `family_id` without triggering reuse detection.
    fn decode_refresh_for_revocation(&self, token: &str)
    -> Result<RefreshTokenClaims, DomainError>;

    /// Decodes an OIDC `id_token_hint` verifying signature and issuer (ignoring
    /// expiry per OIDC RP-Initiated Logout 1.0) so `GET /oauth/logout` can
    /// resolve the client when `client_id` is omitted.
    fn decode_id_token_hint(&self, token: &str) -> Result<IdTokenClaims, DomainError>;

    fn validate_access(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<AccessTokenClaims, DomainError>> + Send;

    fn store_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
        audience: SessionAudience<'_>,
        exp: i64,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Atomically verifies that `params.old_jti` is the current head of
    /// `params.family_id` bound to `(params.user_id, params.audience)` (and not
    /// superseded by `user_revoked_before` or `family_revoked`) and rotates it
    /// to `params.new_jti` without removing `family_id` from
    /// `user_families:{user_id}`. On any mismatch or concurrent replay,
    /// atomically revokes the entire `Family` and returns `Unauthorized`.
    fn rotate_session(
        &self,
        params: &RotateSessionParams<'_>,
        client: &ClientContext,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    fn validate_session(&self, jti: &str) -> impl Future<Output = Result<(), DomainError>> + Send;

    fn revoke_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    fn revoke_family(
        &self,
        user_id: UserId,
        family_id: &str,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Revokes `family_id` only if its Redis binding matches
    /// `SessionAudience::OAuthClient(client_id)`, guaranteeing OAuth revocation
    /// can never touch a central SSO `Family`.
    fn revoke_oauth_family(
        &self,
        user_id: UserId,
        family_id: &str,
        client_id: &str,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Invalidates every active Redis `Session` and `Family` belonging to
    /// `user_id` across all devices and OAuth clients.
    fn revoke_user_sessions(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Persists a hashed single-use OAuth 2.1 authorization code in Redis with
    /// `ttl_secs` expiration (60s).
    fn store_authorization_code(
        &self,
        code_hash: &str,
        record: &AuthorizationCodeRecord,
        ttl_secs: u64,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Atomically consumes a pending authorization code, recording `family_id`
    /// on its replay tombstone so any subsequent presentation returns
    /// `AuthCodeConsumeOutcome::Replayed`. Rejects codes issued at or before
    /// `user_revoked_before:{user_id}`.
    fn consume_authorization_code(
        &self,
        code_hash: &str,
        family_id: &str,
    ) -> impl Future<Output = Result<AuthCodeConsumeOutcome, DomainError>> + Send;

    /// Reserved central SSO audience (`JWT_AUDIENCE`). Registered OAuth
    /// `client_id` values must not collide with this value.
    fn sso_audience(&self) -> &str;

    /// Public verification keys (active signing keys plus any retained previous
    /// keys) published at `GET /.well-known/jwks.json`.
    fn public_jwks(&self) -> &[PublicJwk];

    /// Asymmetric signing algorithms currently active for minting new tokens,
    /// advertised in `GET /.well-known/openid-configuration`.
    fn supported_signing_algs(&self) -> &[SigningAlg];
}

/// Pure data — the pair of tokens produced by a login/refresh. Owned by
/// `domain` because `AuthService` constructs `TokenResult` directly from it;
/// the actual JWT encoding happens inside `infra_jwt::Jwt::generate_token_pair*`.
#[derive(Debug)]
pub struct TokenPair {
    pub access_token: Box<str>,
    pub refresh_token: Box<str>,
    pub refresh_jti: Box<str>,
    pub refresh_family_id: Box<str>,
    pub refresh_exp: i64,
}

/// Parameters for atomic compare-and-rotate session rotation in Redis.
#[derive(Debug, Clone, Copy)]
pub struct RotateSessionParams<'a> {
    pub user_id: UserId,
    pub old_jti: &'a str,
    pub new_jti: &'a str,
    pub family_id: &'a str,
    pub audience: SessionAudience<'a>,
    pub new_exp: i64,
}

/// Parameters for minting a client-bound OAuth 2.1 / OIDC token set.
#[derive(Debug, Clone, Copy)]
pub struct OAuthTokenParams<'a> {
    pub user_id: UserId,
    pub username: &'a str,
    pub client_id: &'a str,
    pub signing_alg: SigningAlg,
    pub family_id: &'a str,
    pub nonce: Option<&'a str>,
}

/// Pure data — access token, OIDC ID token, and client-bound refresh token
/// minted by `JwtService::generate_oauth_tokens`.
#[derive(Debug)]
pub struct OAuthTokenSet {
    pub access_token: Box<str>,
    pub id_token: Box<str>,
    pub refresh_token: Box<str>,
    pub expires_in: u64,
    pub refresh_jti: Box<str>,
    pub refresh_family_id: Box<str>,
    pub refresh_exp: i64,
}
