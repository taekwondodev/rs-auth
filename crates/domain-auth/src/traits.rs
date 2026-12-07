use std::future::Future;

use domain_shared::UserId;
use jiff::Timestamp;
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use crate::{
    claims::{AccessTokenClaims, IdTokenClaims, RefreshTokenClaims},
    error::DomainError,
    model::{
        AccountExport, AdminApiKey, AuthCodeConsumeOutcome, AuthorizationCodeRecord, Credential,
        NewOAuthClient, OAuthClient, OAuthClientPatch, OAuthRefreshContext, PublicJwk,
        RegistrationOutcome, SessionAudience, SigningAlg, User, WebAuthnChallenge,
    },
    recovery::{RecoveryCodeRecord, RecoveryLockout, RecoveryState},
    security_audit::ClientContext,
};

/// Durable user, passkey credential, and recovery-code persistence (PostgreSQL).
pub trait UserStore: Send + Sync {
    fn create_user(
        &self,
        username: &str,
    ) -> impl Future<Output = Result<RegistrationOutcome, DomainError>> + Send;

    fn get_user_by_id(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<Option<User>, DomainError>> + Send;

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

    fn set_user_active(
        &self,
        user_id: UserId,
        is_active: bool,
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

    /// Replaces the user's recovery-code batch: deletes any existing batch and
    /// inserts `codes` as the new one.
    fn replace_recovery_batch(
        &self,
        user_id: UserId,
        codes: &[RecoveryCodeRecord],
        last_rotated_at: Timestamp,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Fetches the user's recovery-code records and lockout state together.
    fn get_recovery_state(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<Option<RecoveryState>, DomainError>> + Send;

    /// Completes a recovery atomically: enrolls the fresh passkey, invalidates
    /// the user's entire recovery-code batch, and resets the recovery state.
    fn complete_recovery(
        &self,
        user_id: UserId,
        username: &str,
        passkey: &Passkey,
        name: Option<&str>,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Persists the user's recovery lockout state (attempt counter + cooldown deadline).
    fn set_recovery_lockout(
        &self,
        user_id: UserId,
        lockout: &RecoveryLockout,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Atomically increments the user's failed recovery attempt counter and
    /// applies exponential backoff once `LOCKOUT_THRESHOLD` is reached.
    fn record_failed_recovery_attempt(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<RecoveryLockout, DomainError>> + Send;

    /// Loads the complete personal-data export for `user_id` (user profile,
    /// passkey metadata, recovery summary, and connected OAuth apps).
    fn get_user_export(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<Option<AccountExport>, DomainError>> + Send;

    /// Atomically hard-deletes the `users` row (cascading `credentials`,
    /// `recovery_codes`, `recovery_state`, and `user_app_access`). Returns
    /// `true` if a row was deleted, or `false` if the user did not exist.
    fn delete_user(
        &self,
        user_id: UserId,
    ) -> impl Future<Output = Result<bool, DomainError>> + Send;

    /// Deletes abandoned `status = 'pending'` registration rows older than
    /// `max_age_secs`, returning the number of removed rows.
    fn prune_expired_pending_users(
        &self,
        max_age_secs: i64,
    ) -> impl Future<Output = Result<u64, DomainError>> + Send;
}

/// Durable zero-PII erasure ledger stored outside PostgreSQL so restoring an
/// older backup replays GDPR Art. 17 deletions without per-user DEKs.
pub trait ErasureLedger: Send + Sync {
    fn record_erasure(
        &self,
        user_id: UserId,
        deleted_at: Timestamp,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;
}

/// Registered OAuth 2.1 clients and per-application user access grants (PostgreSQL).
pub trait OAuthClientStore: Send + Sync {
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

    /// Single-query hot-path snapshot loading `oauth_clients`, `users`, and
    /// `user_app_access` in one indexed PostgreSQL round-trip for OAuth refresh.
    fn get_oauth_refresh_context(
        &self,
        client_id: &str,
        user_id: UserId,
    ) -> impl Future<Output = Result<Option<OAuthRefreshContext>, DomainError>> + Send;
}

/// Private Admin API key persistence (PostgreSQL).
pub trait AdminKeyStore: Send + Sync {
    fn get_admin_api_key_by_hash(
        &self,
        key_hash: &[u8],
    ) -> impl Future<Output = Result<Option<AdminApiKey>, DomainError>> + Send;

    fn upsert_bootstrap_admin_key(
        &self,
        name: &str,
        key_hash: &[u8],
        scopes: &[String],
    ) -> impl Future<Output = Result<AdminApiKey, DomainError>> + Send;
}

/// Composite supertrait for the durable auth repository (`UserStore` +
/// `OAuthClientStore` + `AdminKeyStore`).
pub trait AuthRepository: UserStore + OAuthClientStore + AdminKeyStore {}

impl<T> AuthRepository for T where T: UserStore + OAuthClientStore + AdminKeyStore {}

/// Pure, synchronous, stateless JWT signing and verification key ring.
/// Zero I/O — implemented directly by `infra_jwt::JwtCrypto`.
pub trait TokenSigner: Send + Sync {
    /// Mints a central SSO access + refresh token pair. When `family_id` is
    /// `None`, a new session family is generated.
    fn mint_sso_pair(&self, user_id: UserId, username: &str, family_id: Option<&str>) -> TokenPair;

    /// Mints client-bound OAuth 2.1 / OIDC `access_token` (`aud = client_id`,
    /// `typ: "at+jwt"`), optional OIDC `id_token` (present on authorization-code
    /// exchange, omitted on refresh per OIDC Core §12.2), and client-bound
    /// `refresh_token`. Post-quantum `ML-DSA` signing is offloaded to a blocking
    /// pool by `JwtCrypto` so async I/O workers are not starved.
    fn mint_oauth_tokens(
        &self,
        params: &OAuthTokenParams<'_>,
    ) -> impl Future<Output = Result<OAuthTokenSet, DomainError>> + Send;

    /// Verifies a central SSO access token (`EdDSA`, `typ: "JWT"`, `iss`,
    /// `aud`, `exp`). Post-quantum `ML-DSA` verification is offloaded to a
    /// blocking pool by `JwtCrypto`.
    fn verify_access(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<AccessTokenClaims, DomainError>> + Send;

    /// Decodes a refresh token verifying `(kid, HS256)` signature, `iss`, and
    /// optionally `exp` without pinning `aud`, so callers enforce audience
    /// binding and trigger family reuse detection on cross-audience misuse.
    fn decode_refresh(
        &self,
        token: &str,
        validate_exp: bool,
    ) -> Result<RefreshTokenClaims, DomainError>;

    /// Decodes an OIDC `id_token_hint` verifying `(kid, alg)` signature and
    /// `iss` (ignoring expiry per OIDC RP-Initiated Logout 1.0 §2). Post-quantum
    /// `ML-DSA` verification is offloaded to a blocking pool by `JwtCrypto`.
    fn decode_id_token_hint(
        &self,
        token: &str,
    ) -> impl Future<Output = Result<IdTokenClaims, DomainError>> + Send;

    /// Reserved central SSO audience (`JWT_AUDIENCE`). Registered OAuth
    /// `client_id` values must not collide with this value.
    fn sso_audience(&self) -> &str;

    /// Public verification keys (active signing keys plus retained previous
    /// keys) published at `GET /.well-known/jwks.json`.
    fn public_jwks(&self) -> &[PublicJwk];

    /// Asymmetric signing algorithms currently active for minting new tokens,
    /// advertised in `GET /.well-known/openid-configuration`.
    fn supported_signing_algs(&self) -> &[SigningAlg];
}

/// Async ephemeral TTL state store (Redis). Single owner of all short-lived
/// state: refresh sessions/families, OAuth authorization codes, and WebAuthn
/// ceremony challenges.
pub trait SessionStore: Send + Sync {
    fn store_session(
        &self,
        user_id: UserId,
        jti: &str,
        family_id: &str,
        audience: SessionAudience<'_>,
        exp: i64,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Verifies that `params.jti` is the active head of `params.family_id`
    /// bound to `(params.user_id, params.audience)` and not superseded by
    /// `user_revoked_before`, without rotating it (used by `GET /oauth/authorize`,
    /// `POST /v1/auth/logout`, and `GET /oauth/logout`). On mismatch or missing
    /// session, triggers `Reuse detection` (`revoke_family`) and returns
    /// `Unauthorized`.
    fn verify_session_binding(
        &self,
        params: &VerifySessionParams<'_>,
        client: &ClientContext,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Atomically verifies that `params.old_jti` is the current head of
    /// `params.family_id` bound to `(params.user_id, params.audience)` (and not
    /// superseded by `user_revoked_before` or `family_revoked`) and rotates it
    /// to `params.new_jti`. On any mismatch or concurrent replay, atomically
    /// revokes the entire `Family` and returns `Unauthorized`.
    fn rotate_session(
        &self,
        params: &RotateSessionParams<'_>,
        client: &ClientContext,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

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
    /// `AuthCodeConsumeOutcome::Replayed`.
    fn consume_authorization_code(
        &self,
        code_hash: &str,
        family_id: &str,
    ) -> impl Future<Output = Result<AuthCodeConsumeOutcome, DomainError>> + Send;

    /// Persists an ephemeral single-use WebAuthn ceremony challenge with
    /// `ttl_secs` expiration (60s).
    fn store_webauthn_challenge(
        &self,
        session_id: Uuid,
        challenge: &WebAuthnChallenge,
        ttl_secs: u64,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Atomically retrieves and removes a single-use WebAuthn ceremony
    /// challenge (`GETDEL`), returning `None` if missing or expired.
    fn consume_webauthn_challenge(
        &self,
        session_id: Uuid,
    ) -> impl Future<Output = Result<Option<WebAuthnChallenge>, DomainError>> + Send;
}

/// Pure data — the pair of tokens produced by a login/refresh.
#[derive(Debug)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub refresh_jti: String,
    pub refresh_family_id: String,
    pub refresh_exp: i64,
}

/// Parameters for non-rotating refresh session binding verification in Redis.
#[derive(Debug, Clone, Copy)]
pub struct VerifySessionParams<'a> {
    pub user_id: UserId,
    pub jti: &'a str,
    pub family_id: &'a str,
    pub audience: SessionAudience<'a>,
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
    /// Whether to sign and include an OIDC `id_token`. Set `true` for
    /// `grant_type=authorization_code` and `false` for `grant_type=refresh_token`
    /// (OIDC Core 1.0 §12.2) so refreshes avoid redundant PQ/EdDSA signing.
    pub include_id_token: bool,
}

/// Pure data — access token, optional OIDC ID token, and client-bound refresh
/// token minted by `TokenSigner::mint_oauth_tokens`.
#[derive(Debug)]
pub struct OAuthTokenSet {
    pub access_token: String,
    pub id_token: Option<String>,
    pub refresh_token: String,
    pub expires_in: u64,
    pub refresh_jti: String,
    pub refresh_family_id: String,
    pub refresh_exp: i64,
}
