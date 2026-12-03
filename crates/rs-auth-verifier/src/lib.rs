//! Stateless `EdDSA` and `ML-DSA` (`ML-DSA-44` / `ML-DSA-65`, FIPS 204 / RFC 9964)
//! JWT and JWKS verifier for downstream Rust backends authenticating against
//! `rs-server`.
//!
//! This crate has zero dependencies on `rs-server` internal crates. It fetches
//! and caches public keys (`OKP` / `Ed25519` and RFC 9964 `AKP` / `ML-DSA`)
//! from `/.well-known/jwks.json`, verifies access tokens by strictly matching
//! header `(kid, alg)` and `typ`, validates `iss`, `aud`, and `exp` using an
//! injectable [`Clock`], and triggers a rate-limited singleflight JWKS refresh
//! when an unknown `(kid, alg)` appears during zero-downtime key rotation.
//!
//! Enable the `axum` feature for [`axum_support::VerifierState`], the
//! [`VerifiedClaims`] Axum extractor, and [`axum_support::require_auth`]
//! middleware.

mod claims;
mod error;
mod jwks;
mod verifier;

#[cfg(feature = "axum")]
pub mod axum_support;
#[cfg(feature = "reqwest")]
mod reqwest_fetcher;

pub use claims::{UserId, VerifiedClaims};
pub use error::VerifierError;
pub use jwks::{Jwk, Jwks, JwksFetcher};
#[cfg(feature = "reqwest")]
pub use reqwest_fetcher::ReqwestJwksFetcher;
pub use verifier::{Clock, JwksVerifier, SystemClock, VerifierConfig};
