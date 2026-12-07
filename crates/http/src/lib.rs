pub mod admin_handler;
pub mod client_context;
pub mod config;
pub mod cookie;
pub mod dto;
pub mod error;
pub mod handler;
pub mod middleware;
pub mod oauth_handler;
pub mod router;
pub mod state;
pub mod ui_handler;
pub mod validation;

pub use config::{AuthHostConfig, UiBrandingConfig};
pub use cookie::CookieService;
pub use error::{ErrorResponse, HttpError};
pub use middleware::rate_limit::HttpLimitsConfig;
pub use router::{
    create_internal_router, create_internal_router_with_limits, create_router,
    create_router_with_limits,
};
pub use state::AppState;

#[cfg(test)]
mod tests;
