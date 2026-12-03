use crate::{
    dto::{MessageResult, TokenResult},
    error::DomainError,
    model::SessionAudience,
    security_audit::{ClientContext, SecurityEvent},
    traits::{AuthRepository, ErasureLedger, RotateSessionParams, SessionStore, TokenSigner},
};

use super::AuthService;

impl<R, T, S, E> AuthService<R, T, S, E>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    /// Rotates a central SSO refresh token in 2 network round-trips (1 Postgres
    /// active-user check + 1 atomic Redis `rotate_session` Lua call).
    pub async fn refresh(
        &self,
        refresh_token: &str,
        client: &ClientContext,
    ) -> Result<(TokenResult, String), DomainError> {
        let claims = self.decode_sso_refresh(refresh_token, client).await?;

        let user_id = *claims.sub();
        let active_user = self.auth_repo.get_user_by_id(user_id).await?;
        if !active_user
            .as_ref()
            .is_some_and(|u| u.is_active && &*u.status == "active")
        {
            let _ = self
                .session_store
                .revoke_family(user_id, claims.family_id())
                .await;
            SecurityEvent::AuthFailure {
                user_id,
                event: "refresh",
                reason: "account disabled",
                client,
            }
            .emit();
            return Err(DomainError::Unauthorized("Account disabled"));
        }

        let token_pair =
            self.token_signer
                .mint_sso_pair(user_id, claims.username(), Some(claims.family_id()));

        self.session_store
            .rotate_session(
                &RotateSessionParams {
                    user_id,
                    old_jti: claims.jti(),
                    new_jti: &token_pair.refresh_jti,
                    family_id: claims.family_id(),
                    audience: SessionAudience::CentralSso,
                    new_exp: token_pair.refresh_exp,
                },
                client,
            )
            .await?;

        Ok((
            TokenResult {
                message: "Refresh completed successfully!",
                access_token: token_pair.access_token,
            },
            token_pair.refresh_token,
        ))
    }

    pub async fn logout(
        &self,
        refresh_token: &str,
        client: &ClientContext,
    ) -> Result<MessageResult, DomainError> {
        if refresh_token.is_empty() {
            return Ok(MessageResult {
                message: "Logout completed successfully!",
            });
        }

        match self
            .validate_sso_refresh_session(refresh_token, client)
            .await
        {
            Ok(claims) => {
                self.session_store
                    .revoke_session(*claims.sub(), claims.jti(), claims.family_id())
                    .await?;
            }
            Err(DomainError::Unauthorized(_)) => {}
            Err(e) => return Err(e),
        }

        Ok(MessageResult {
            message: "Logout completed successfully!",
        })
    }
}
