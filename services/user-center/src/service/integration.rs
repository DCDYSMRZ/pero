//! Diagnostic state and token verification. HTTP handlers own authentication and rendering.
use super::tenant_context::{self, TenantContext};
use crate::{
    cache::key::{DiagnosticBinding, DiagnosticWorkspace, IntegrationTestValue as TestFlow},
    db::{
        entity::{authorization_requests, oauth_clients},
        enums::{CommonStatus, OauthClientType},
    },
    service::{
        ManagementError,
        token::{TokenEndpointError, TokenRequest, TokenService},
    },
    state::{app::AppState, session::SsoSession},
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use uuid::Uuid;
pub fn callback_uri(state: &AppState) -> String {
    pero_utils::oauth::url::issuer_endpoint(&state.config.oidc.issuer, "oauth2/diagnostic/callback")
}
async fn client(
    state: &AppState,
    app_id: Uuid,
    id: Uuid,
) -> Result<oauth_clients::Model, ManagementError> {
    oauth_clients::Entity::find_by_id(id)
        .filter(oauth_clients::Column::AppId.eq(app_id))
        .one(&state.db)
        .await?
        .ok_or(ManagementError::Invalid("not_found"))
}
const EXPIRED: ManagementError = ManagementError::Invalid("integration_test_expired");
const RESELECT: ManagementError = ManagementError::Invalid("integration_tenant_selection_required");

impl DiagnosticWorkspace {
    pub(crate) fn from_context(context: Option<&TenantContext>) -> Self {
        match context {
            None => Self::System,
            Some(t) => Self::Tenant {
                id: t.tenant_id,
                version: t.tenant_version,
                member_version: t.tenant_member_version,
            },
        }
    }

    pub(crate) fn id(self) -> Option<Uuid> {
        match self {
            Self::System => None,
            Self::Tenant { id, .. } => Some(id),
        }
    }
}

impl TestFlow {
    fn current(&self, session: &SsoSession) -> bool {
        self.session_id == session.id
            && self.user_id == session.user_id
            && self.binding.as_ref().is_some_and(|binding| {
                binding.expires_at > time::OffsetDateTime::now_utc().unix_timestamp()
            })
    }
}

pub(crate) async fn request_binding(
    cache: &pero_cache_redis::RedisCacheStore,
    session: &SsoSession,
    request: &authorization_requests::Model,
) -> Result<Option<DiagnosticBinding>, pero_error::AppError> {
    let Some(ticket) = &request.client_state else {
        return Ok(None);
    };
    let key = crate::cache::key::integration_test.key(&pero_utils::crypto::sha256_hex(ticket))?;
    Ok(cache
        .get(key)
        .await?
        .filter(|v| {
            v.current(session)
                && v.app_id == request.app_id
                && v.client_id == request.client_id
                && v.code.is_none()
                && Some(&v.nonce) == request.nonce.as_ref()
        })
        .and_then(|v| v.binding)
        .filter(|b| b.request_id == request.id && b.workspace.id() == request.tenant_id))
}

pub async fn flow(
    state: &AppState,
    ticket: &str,
    session: &crate::state::session::SsoSession,
    app: Uuid,
) -> Result<TestFlow, ManagementError> {
    let key = crate::cache::key::integration_test.key(&pero_utils::crypto::sha256_hex(ticket))?;
    state
        .cache
        .get(key)
        .await?
        .filter(|v| v.current(session) && v.app_id == app)
        .ok_or(ManagementError::Invalid("integration_test_expired"))
}

pub async fn start(
    state: &AppState,
    session: &SsoSession,
    app_id: Uuid,
    client_id: Uuid,
    requested: Option<Uuid>,
) -> Result<String, ManagementError> {
    let c = client(state, app_id, client_id).await?;

    if c.status != CommonStatus::Active
        || c.purpose != "user"
        || !c.redirect_uris.contains(&callback_uri(state))
        || !c.scopes.iter().any(|s| s == "openid")
        || !c.grant_types.iter().any(|s| s == "authorization_code")
    {
        return Err(ManagementError::Invalid(
            "integration_configuration_required",
        ));
    }
    let pair = pero_utils::oauth::pkce::PkcePair::generate();
    let ticket = pero_utils::crypto::generate_nonce();
    let nonce = pero_utils::crypto::generate_nonce();
    // Validate app policy and create the internal request directly; the public
    // authorize endpoint always creates ordinary requests regardless of state.
    let app = state
        .oauth_service()
        .validate_app(&c)
        .await
        .map_err(|error| match error {
            super::oauth::OAuthError::Internal(error) => ManagementError::Credential(error),
            _ => ManagementError::Invalid("integration_configuration_required"),
        })?;
    let access = super::access::active_app_access(&state.db, session.user_id, app_id)
        .await?
        .ok_or(RESELECT)?;
    let workspace = if app.system {
        if requested.is_some() {
            return Err(RESELECT);
        }
        DiagnosticWorkspace::System
    } else {
        let id = match requested {
            Some(id) => id,
            None => {
                let choices = tenant_context::choices(&state.db, session.user_id, app_id).await?;
                match choices.as_slice() {
                    [only] => only.id,
                    _ => {
                        choices
                            .iter()
                            .find(|t| t.kind == "personal")
                            .ok_or(RESELECT)?
                            .id
                    }
                }
            }
        };
        let tenant = tenant_context::active(&state.db, session.user_id, app_id, id)
            .await?
            .ok_or(RESELECT)?;
        DiagnosticWorkspace::from_context(Some(&tenant))
    };
    let request = crate::db::helper::auth_request::create(
        &state.db,
        crate::db::helper::auth_request::CreateParams {
            diagnostic_session_id: Some(session.id),
            client_id: c.id,
            app_id,
            tenant_id: workspace.id(),
            redirect_uri: callback_uri(state),
            scopes: vec!["openid".into()],
            client_state: Some(ticket.clone()),
            nonce: Some(nonce.clone()),
            code_challenge: Some(pair.code_challenge),
            prompt: Some("consent".into()),
            max_age: None,
            login_hint: None,
            expires_at: time::OffsetDateTime::now_utc()
                + time::Duration::seconds(
                    state.config.oauth2.authorization_request_ttl_seconds as i64,
                ),
        },
    )
    .await?;
    let value = TestFlow {
        binding: Some(DiagnosticBinding {
            request_id: request.id,
            expires_at: time::OffsetDateTime::now_utc().unix_timestamp() + 600,
            client_version: c.token_version,
            access_version: access.token_version,
            workspace,
        }),
        user_id: session.user_id,
        session_id: session.id,
        app_id,
        client_id: c.id,
        verifier: pair.code_verifier,
        nonce,
        code: None,
    };
    state
        .cache
        .set(
            crate::cache::key::integration_test.key(&pero_utils::crypto::sha256_hex(&ticket))?,
            &value,
        )
        .await?;
    let mut url = pero_utils::oauth::url::issuer_endpoint(
        &state.config.oidc.issuer,
        "oauth2/diagnostic/authorize",
    );
    pero_utils::encode::append_query_param(&mut url, "request", &request.id.to_string());
    Ok(url)
}
pub async fn finish(
    state: &AppState,
    session: &SsoSession,
    app_id: Uuid,
    client_id: Uuid,
    ticket: &str,
    secret: Option<String>,
    source: &str,
) -> Result<DiagnosticWorkspace, ManagementError> {
    let c = client(state, app_id, client_id).await?;
    let value = flow(state, ticket, session, app_id).await?;
    if value.client_id != c.id {
        return Err(ManagementError::Invalid("invalid_request"));
    }
    let ticket_key =
        crate::cache::key::integration_test.key(&pero_utils::crypto::sha256_hex(ticket))?;
    // A successful exchange consumes the authorization code even if later checks fail.
    // Consume the diagnostic state before exchanging, preventing accidental code replay.
    if value.code.is_none() {
        return Err(EXPIRED);
    }
    let value = state
        .cache
        .take(ticket_key.clone())
        .await?
        .filter(|v| v.current(session) && v.client_id == c.id && v.app_id == app_id)
        .ok_or(EXPIRED)?;
    let workspace = value.binding.as_ref().ok_or(EXPIRED)?.workspace;
    let request = TokenRequest {
        device_code: None,
        grant_type: "authorization_code".into(),
        code: value.code.clone(),
        redirect_uri: Some(callback_uri(state)),
        code_verifier: Some(value.verifier.clone()),
        refresh_token: None,
        scope: None,
        client_id: c.identifier.clone(),
        client_secret: if c.r#type == OauthClientType::Public {
            None
        } else {
            secret
        },
    };
    match TokenService::new(state)
        .diagnose(&request, source, &value)
        .await
    {
        Ok(true) => Ok(workspace),
        Ok(false) => Err(ManagementError::Invalid("integration_token_invalid")),
        Err(TokenEndpointError::Unauthorized) => {
            // Client authentication failed before any authorization code was used.
            state.cache.set(ticket_key, &value).await?;
            Err(ManagementError::Invalid("integration_invalid_secret"))
        }
        Err(TokenEndpointError::OAuth { code, .. }) => {
            if matches!(
                code,
                pero_error::protocol::oauth::OAuth2ErrorCode::TemporarilyUnavailable
                    | pero_error::protocol::oauth::OAuth2ErrorCode::ServerError
            ) {
                return Err(ManagementError::Dependency(sea_orm::DbErr::Custom(
                    "Diagnostic token exchange unavailable; start a new test".into(),
                )));
            }
            if matches!(
                code,
                pero_error::protocol::oauth::OAuth2ErrorCode::InvalidGrant
            ) {
                Err(EXPIRED)
            } else {
                Err(ManagementError::Validation(code.as_str().into()))
            }
        }
    }
}

pub(crate) async fn verify(
    db: &sea_orm::DatabaseTransaction,
    state: &AppState,
    client: &oauth_clients::Model,
    value: &TestFlow,
    token: &pero_api_axum::oauth::TokenSuccessBody,
    code: &str,
) -> Result<bool, sea_orm::DbErr> {
    let (Some(binding), Some(id_token)) = (&value.binding, token.id_token.as_deref()) else {
        return Ok(false);
    };
    let Ok(kid) = pero_utils::oauth::jwt::decode_jwt_kid(id_token) else {
        return Ok(false);
    };
    let Some(key) = crate::db::helper::signing_key::verification_public_key(db, &kid).await? else {
        return Ok(false);
    };
    let Ok(claims) = pero_utils::oauth::jwt::verify_id_token(
        id_token,
        &state.config.oidc.issuer,
        &client.identifier,
        &key,
    ) else {
        return Ok(false);
    };
    let Some(access) =
        super::token_status::active_access_in(db, &state.config, &token.access_token).await?
    else {
        return Ok(false);
    };
    let expected = binding.workspace.id().map(|id| id.to_string());
    Ok(claims.tenant_id == expected
        && access.claims.tenant_id == expected
        && binding.workspace == DiagnosticWorkspace::from_context(access.tenant.as_ref())
        && binding.client_version == access.claims.client_version
        && binding.access_version == access.claims.access_version
        && claims.nonce.as_deref() == Some(value.nonce.as_str())
        && claims.sub == value.user_id.to_string()
        && claims.sid == access.claims.sid
        && access.client.id == value.client_id
        && access.client.app_id == value.app_id
        && access.user.id == value.user_id
        && access.sso_session_id == value.session_id
        && claims.at_hash.as_deref()
            == Some(pero_utils::oauth::jwt::oidc_hash(&token.access_token).as_str())
        && claims.c_hash.as_deref() == Some(pero_utils::oauth::jwt::oidc_hash(code).as_str()))
}
pub async fn complete_callback(
    state: &AppState,
    session: &SsoSession,
    ticket: &str,
    code: Option<String>,
    error: Option<String>,
) -> Result<String, ManagementError> {
    let key = crate::cache::key::integration_test.key(&pero_utils::crypto::sha256_hex(ticket))?;
    state
        .cache
        .get(key.clone())
        .await?
        .filter(|v| v.current(session) && v.code.is_none())
        .ok_or(ManagementError::Invalid("integration_test_expired"))?;
    let mut value = state
        .cache
        .take(key)
        .await?
        .ok_or(ManagementError::Invalid("integration_test_expired"))?;
    // The preceding ownership check must also hold for the value actually consumed.
    if !value.current(session) || value.code.is_some() {
        return Err(EXPIRED);
    }
    let mut url = format!(
        "/dashboard/apps/{}/integration?client={}",
        value.app_id, value.client_id
    );
    if let Some(error) = error {
        pero_utils::encode::append_query_param(
            &mut url,
            "test_error",
            if error == "access_denied" {
                "access_denied"
            } else {
                "failed"
            },
        );
    } else {
        value.code = Some(
            code.filter(|c| !c.is_empty())
                .ok_or(ManagementError::Invalid("integration_authorization_failed"))?,
        );
        let ticket = pero_utils::crypto::generate_nonce();
        state
            .cache
            .set(
                crate::cache::key::integration_test
                    .key(&pero_utils::crypto::sha256_hex(&ticket))?,
                &value,
            )
            .await?;
        pero_utils::encode::append_query_param(&mut url, "test", &ticket);
    }

    Ok(url)
}
/// Read only the initiating session's pending internal request.
pub async fn authorization_request(
    state: &AppState,
    session: &SsoSession,
    id: Uuid,
) -> Result<authorization_requests::Model, ManagementError> {
    let request = authorization_requests::Entity::find_by_id(id)
        .filter(authorization_requests::Column::DiagnosticSessionId.eq(session.id))
        .filter(authorization_requests::Column::CompletedAt.is_null())
        .filter(authorization_requests::Column::ExpiresAt.gt(time::OffsetDateTime::now_utc()))
        .one(&state.db)
        .await?
        .ok_or(EXPIRED)?;
    request_binding(&state.cache, session, &request)
        .await?
        .ok_or(EXPIRED)?;
    Ok(request)
}
