pub mod session {
    use domain_auth::UserId;

    pub fn key(jti: &str) -> String {
        format!("session:{jti}")
    }

    pub fn family_key(family_id: &str) -> String {
        format!("family:{family_id}")
    }

    pub fn family_revoked_key(family_id: &str) -> String {
        format!("family_revoked:{family_id}")
    }

    pub fn user_families_key(user_id: UserId) -> String {
        format!("user_families:{user_id}")
    }

    pub fn user_revoked_before_key(user_id: UserId) -> String {
        format!("user_revoked_before:{user_id}")
    }
}

pub mod auth_code {
    pub fn key(code_hash: &str) -> String {
        format!("auth_code:{code_hash}")
    }
}

pub mod webauthn_challenge {
    use uuid::Uuid;

    pub fn key(session_id: Uuid) -> String {
        format!("webauthn:{session_id}")
    }
}
