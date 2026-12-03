pub mod session {
    use domain_auth::UserId;

    pub fn key(jti: &str) -> String {
        format!("session:{jti}")
    }

    pub fn family_key(family_id: &str) -> String {
        format!("family:{family_id}")
    }

    pub fn user_families_key(user_id: UserId) -> String {
        format!("user_families:{user_id}")
    }

    pub fn user_revoked_before_key(user_id: UserId) -> String {
        format!("user_revoked_before:{user_id}")
    }
}
