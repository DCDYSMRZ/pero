use super::{OAuth2ErrorCode, TokenEndpointError};
use crate::db::entity::{oauth_clients as oc, refresh_tokens, sso_sessions};
use crate::service::tenant_context::TenantContext;
use crate::state::app::AppState;
use sea_orm::{ConnectionTrait, EntityTrait, Set};
use time::OffsetDateTime;

pub(super) struct TokenIssuer<'a> {
    state: &'a AppState,
    client: &'a oc::Model,
    signing: &'a crate::db::helper::signing_key::SigningKeyMaterial,
    issued: OffsetDateTime,
    tenant: Option<&'a TenantContext>,
}

pub(super) struct AuthorizationCodeClaims<'a> {
    pub nonce: Option<&'a str>,
    pub access_token: &'a str,
    pub authorization_code: Option<&'a str>,
}

impl<'a> TokenIssuer<'a> {
    pub(super) fn new(
        state: &'a AppState,
        client: &'a oc::Model,
        signing: &'a crate::db::helper::signing_key::SigningKeyMaterial,
        tenant: Option<&'a TenantContext>,
    ) -> Result<Self, TokenEndpointError> {
        let now = OffsetDateTime::now_utc();
        let end = tenant.and_then(|t| t.access_until);
        if end.is_some_and(|end| (end - now).whole_seconds() < 1) {
            return Err(TokenEndpointError::error(OAuth2ErrorCode::InvalidGrant));
        }
        Ok(Self {
            issued: now,
            tenant,
            state,
            client,
            signing,
        })
    }

    fn expires_at(&self, configured: i32) -> OffsetDateTime {
        let expiry = self.issued + time::Duration::seconds(i64::from(configured));
        self.tenant
            .and_then(|t| t.access_until)
            .map_or(expiry, |end| end.min(expiry))
    }

    /// Persist the original grant, even when the new access token is downscoped.
    pub(super) async fn issue_refresh_token(
        &self,
        db: &impl ConnectionTrait,
        session: &sso_sessions::Model,
        client_session_id: uuid::Uuid,
        granted_scopes: &[String],
        now: OffsetDateTime,
    ) -> Result<String, TokenEndpointError> {
        let raw = pero_utils::crypto::generate_token();
        let record = refresh_tokens::ActiveModel {
            id: Set(uuid::Uuid::now_v7()),
            token_hash: Set(pero_utils::crypto::sha256_hex(&raw)),
            user_id: Set(session.user_id),
            app_id: Set(self.client.app_id),
            tenant_id: Set(self.tenant.map(|c| c.tenant_id)),
            tenant_version: Set(self.tenant.map(|c| c.tenant_version)),
            tenant_member_version: Set(self.tenant.map(|c| c.tenant_member_version)),
            client_id: Set(self.client.id),
            session_id: Set(session.id),
            client_session_id: Set(Some(client_session_id)),
            scopes: Set(granted_scopes.to_vec()),
            created_at: Set(now),
            expires_at: Set(self.expires_at(self.client.refresh_token_ttl_seconds)),
            revoked_at: Set(None),
            revoke_reason: Set(None),
        };
        match refresh_tokens::Entity::insert(record)
            .exec_without_returning(db)
            .await
        {
            Ok(1) => Ok(raw),
            _ => {
                tracing::error!("Refresh token insert failed");
                Err(TokenEndpointError::error(OAuth2ErrorCode::ServerError))
            }
        }
    }

    pub(super) fn ttl(&self, configured: i32) -> i64 {
        self.expires_at(configured).unix_timestamp() - self.issued.unix_timestamp()
    }

    pub(super) fn issue_access_token(
        &self,
        user_id: uuid::Uuid,
        scopes: &str,
        session_id: Option<uuid::Uuid>,
        access_version: i64,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let tenant = self.tenant;
        let sid = session_id.map(|id| id.to_string());
        let tenant_id = tenant.map(|c| c.tenant_id.to_string());
        pero_utils::oauth::jwt::sign_access_token_with_key(
            &pero_utils::oauth::jwt::AccessTokenParams {
                issuer: &self.state.config.oidc.issuer,
                user_id: &user_id.to_string(),
                client_identifier: &self.client.identifier,
                scopes,
                client_version: self.client.token_version,
                access_version,
                tenant_id: tenant_id.as_deref(),
                tenant_kind: tenant.map(|c| c.tenant_kind.clone()),
                tenant_version: tenant.map(|c| c.tenant_version),
                tenant_member_version: tenant.map(|c| c.tenant_member_version),
                issued_at: self.issued.unix_timestamp(),
                ttl_seconds: self.ttl(self.client.access_token_ttl_seconds),
                session_id: sid.as_deref(),
                kid: Some(&self.signing.kid),
            },
            self.state
                .signing_keys
                .get(&self.signing.private_key)?
                .as_ref(),
        )
    }

    pub(super) fn issue_id_token(
        &self,
        user: &crate::db::entity::users::Model,
        scopes: &[String],
        session: &sso_sessions::Model,
        client_session_id: uuid::Uuid,
        claims: AuthorizationCodeClaims<'_>,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let sid = client_session_id.to_string();
        let tenant_id = self.tenant.map(|c| c.tenant_id.to_string());
        let id_user = crate::service::scope::user_claims(user, scopes);
        let access_hash = pero_utils::oauth::jwt::oidc_hash(claims.access_token);
        let code_hash = claims
            .authorization_code
            .map(pero_utils::oauth::jwt::oidc_hash);
        pero_utils::oauth::jwt::sign_id_token_with_key(
            &pero_utils::oauth::jwt::IdTokenParams {
                issuer: &self.state.config.oidc.issuer,
                user_id: &user.id.to_string(),
                client_identifier: &self.client.identifier,
                nonce: claims.nonce,
                tenant_id: tenant_id.as_deref(),
                auth_time: session
                    .reauthenticated_at
                    .map(time::OffsetDateTime::unix_timestamp),
                at_hash: Some(&access_hash),
                c_hash: code_hash.as_deref(),
                user: &id_user,
                issued_at: self.issued.unix_timestamp(),
                ttl_seconds: self.ttl(self.client.id_token_ttl_seconds),
                session_id: Some(&sid),
                kid: Some(&self.signing.kid),
            },
            self.state
                .signing_keys
                .get(&self.signing.private_key)?
                .as_ref(),
        )
    }
}
