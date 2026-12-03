use thiserror::Error;

/// Errors returned while configuring a verifier, fetching JWKS, or validating
/// an access token.
#[derive(Debug, Error)]
pub enum VerifierError {
    #[error("invalid verifier configuration: {0}")]
    InvalidConfig(&'static str),

    #[error("malformed JWT")]
    MalformedToken,

    #[error("unsupported JWT algorithm")]
    UnsupportedAlgorithm,

    #[error("invalid JWT typ header")]
    InvalidTokenType,

    #[error("JWT header missing kid")]
    MissingKeyId,

    #[error("unknown signing key id")]
    UnknownKeyId,

    #[error("invalid token signature")]
    InvalidSignature,

    #[error("invalid token issuer")]
    InvalidIssuer,

    #[error("invalid token audience")]
    InvalidAudience,

    #[error("token has expired")]
    TokenExpired,

    #[error("invalid token claims")]
    InvalidClaims,

    #[error("failed to fetch JWKS: {0}")]
    JwksFetch(String),

    #[error("invalid JWKS payload: {0}")]
    InvalidJwks(String),
}
