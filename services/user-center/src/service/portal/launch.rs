use super::Error;
use crate::{
    service::{access, account_security, admin, client, security::execute, tenant_context},
    state::{app::AppState, session::SsoSession},
};
use sea_orm::{DatabaseTransaction, DbBackend, FromQueryResult, Statement, TransactionTrait};
use uuid::Uuid;

pub(super) const CLIENT_SQL: &str =
    "cl.status='active' AND cl.purpose='user' AND 'authorization_code'=ANY(cl.grant_types)";
const CHANGED: Error = Error::Invalid("portal_space_changed");
const UNAVAILABLE: Error = Error::Invalid("portal_entry_unavailable");

pub(super) fn homepage(value: &str) -> bool {
    if pero_utils::redirect::validate_public_http_url(value).is_err() {
        return false;
    }
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    let sensitive = |key: &str| {
        matches!(
            key.to_ascii_lowercase().as_str(),
            "code"
                | "access_token"
                | "id_token"
                | "refresh_token"
                | "token"
                | "client_secret"
                | "authorization_code"
        )
    };
    !url.query_pairs().any(|(key, _)| sensitive(&key))
        && !url.fragment().is_some_and(|fragment| {
            fragment.split('?').any(|part| {
                url::form_urlencoded::parse(part.as_bytes()).any(|(key, _)| sensitive(&key))
            })
        })
}

async fn lock(
    state: &AppState,
    session: &SsoSession,
    id: Uuid,
) -> Result<(DatabaseTransaction, Option<String>), Error> {
    let txn = state.db.begin().await?;
    admin::read_lock_policy(&txn).await?;
    let app = access::ordinary_app(&txn, id).await.map_err(|e| match e {
        Error::Invalid("enrollment_unavailable") => Error::Invalid("not_found"),
        other => other,
    })?;
    // Keep app → grant → account lock order. The effective view uses statement_timestamp(),
    // so only decide eligibility after waiting for the grant and account locks.
    access::lock_user_app_access(&txn, session.user_id, id)
        .await?
        .ok_or(Error::Invalid("not_found"))?;
    account_security::lock_account_session(&txn, session, &state.config.sso).await?;
    access::active_app_access(&txn, session.user_id, id)
        .await?
        .ok_or(Error::Invalid("not_found"))?;
    Ok((txn, app.homepage_url))
}

#[derive(FromQueryResult)]
struct Entry {
    bound: bool,
    login_uri: Option<String>,
    remembered: bool,
    tenant_id: Option<Uuid>,
}
async fn entry(txn: &DatabaseTransaction, user: Uuid, id: Uuid) -> Result<Entry, Error> {
    Entry::find_by_statement(Statement::from_sql_and_values(
        DbBackend::Postgres,
        format!(
            "SELECT s.launch_client_id IS NOT NULL AS bound,cl.login_uri,
                    p.app_id IS NOT NULL AS remembered,p.tenant_id
             FROM apps a LEFT JOIN app_portal_settings s ON s.app_id=a.id
             LEFT JOIN oauth_clients cl ON cl.app_id=a.id AND cl.id=s.launch_client_id AND {CLIENT_SQL}
             LEFT JOIN user_portal_spaces p ON p.app_id=a.id AND p.user_id=$1 WHERE a.id=$2"
        ),
        [user.into(), id.into()],
    ))
    .one(txn)
    .await?
    .ok_or(Error::Invalid("not_found"))
}

async fn validate_space(
    txn: &DatabaseTransaction,
    user: Uuid,
    id: Uuid,
    tenant: Uuid,
) -> Result<(), Error> {
    if !tenant_context::lock_context(txn, user, Some(tenant)).await?
        || tenant_context::active(txn, user, id, tenant)
            .await?
            .is_none()
    {
        return Err(CHANGED);
    }
    Ok(())
}
async fn remember_space(
    txn: &DatabaseTransaction,
    user: Uuid,
    id: Uuid,
    tenant: Uuid,
) -> Result<(), Error> {
    execute(
        txn,
        "INSERT INTO user_portal_spaces(user_id,app_id,tenant_id) VALUES($1,$2,$3)
         ON CONFLICT(user_id,app_id) DO UPDATE SET tenant_id=excluded.tenant_id
         WHERE user_portal_spaces.tenant_id IS DISTINCT FROM excluded.tenant_id",
        vec![user.into(), id.into(), tenant.into()],
    )
    .await?;
    Ok(())
}

pub(crate) async fn preference(
    state: &AppState,
    session: &SsoSession,
    id: Uuid,
    action: &str,
    tenant: Option<Uuid>,
) -> Result<(), Error> {
    let user = session.user_id;
    let (txn, home) = lock(state, session, id).await?;
    match (action, tenant) {
        ("favorite", None) => {
            execute(
                &txn,
                "INSERT INTO user_portal_apps(user_id,app_id,favorited_at) VALUES($1,$2,statement_timestamp())
                 ON CONFLICT(user_id,app_id) DO UPDATE SET favorited_at=excluded.favorited_at
                 WHERE user_portal_apps.favorited_at IS NULL",
                vec![user.into(), id.into()],
            )
            .await?
        }
        ("unfavorite", None) => {
            execute(
                &txn,
                "MERGE INTO user_portal_apps p USING (VALUES($1::uuid,$2::uuid)) e(uid,aid)
             ON p.user_id=e.uid AND p.app_id=e.aid
             WHEN MATCHED AND p.last_opened_at IS NULL THEN DELETE
             WHEN MATCHED AND p.favorited_at IS NOT NULL THEN UPDATE SET favorited_at=NULL",
                vec![user.into(), id.into()],
            )
            .await?
        }
        ("open", None) => {
            if home.is_none() {
                return Err(Error::Invalid("not_found"));
            }
            history(&txn, user, id).await?;
        }
        ("clear_space", None) => {
            execute(
                &txn,
                "DELETE FROM user_portal_spaces WHERE user_id=$1 AND app_id=$2",
                vec![user.into(), id.into()],
            )
            .await?
        }
        ("save_space", Some(space)) => {
            if !entry(&txn, user, id)
                .await?
                .login_uri
                .as_deref()
                .is_some_and(client::valid_login_uri)
            {
                return Err(UNAVAILABLE);
            }
            validate_space(&txn, user, id, space).await?;
            remember_space(&txn, user, id, space).await?;
        }
        _ => return Err(Error::Invalid("invalid_request")),
    }
    txn.commit().await?;
    Ok(())
}
async fn history(txn: &DatabaseTransaction, user: Uuid, id: Uuid) -> Result<(), sea_orm::DbErr> {
    execute(
        txn,
        "INSERT INTO user_portal_apps(user_id,app_id,last_opened_at) VALUES($1,$2,statement_timestamp())
         ON CONFLICT(user_id,app_id) DO UPDATE SET last_opened_at=excluded.last_opened_at",
        vec![user.into(), id.into()],
    )
    .await
}

pub(crate) async fn open(
    state: &AppState,
    session: &SsoSession,
    id: Uuid,
    tenant: Option<Uuid>,
    remember: bool,
) -> Result<String, Error> {
    let user = session.user_id;
    let (txn, home) = lock(state, session, id).await?;
    let entry = entry(&txn, user, id).await?;
    let target = if entry.bound {
        let uri = entry
            .login_uri
            .filter(|v| client::valid_login_uri(v))
            .ok_or(UNAVAILABLE)?;
        let space = if let Some(space) = tenant {
            space
        } else if remember {
            return Err(Error::Invalid("invalid_request"));
        } else if entry.remembered {
            entry.tenant_id.ok_or(CHANGED)?
        } else {
            let choices = tenant_context::launch_choices(&txn, user, id).await?;
            let [choice] = choices.as_slice() else {
                return Err(CHANGED);
            };
            *choice
        };
        validate_space(&txn, user, id, space).await?;
        if remember {
            remember_space(&txn, user, id, space).await?;
        } else if tenant.is_some() && entry.remembered && entry.tenant_id != tenant {
            // A one-time choice keeps a still valid default, but releases an invalid one.
            let valid = if let Some(saved) = entry.tenant_id {
                tenant_context::active(&txn, user, id, saved)
                    .await?
                    .is_some()
            } else {
                false
            };
            if !valid {
                execute(
                    &txn,
                    "DELETE FROM user_portal_spaces WHERE user_id=$1 AND app_id=$2",
                    vec![user.into(), id.into()],
                )
                .await?;
            }
        }
        crate::web::login_flow::login_target(uri, Some(space), None)
    } else {
        if tenant.is_some() || remember {
            return Err(Error::Invalid("invalid_request"));
        }
        let uri = home.filter(|v| homepage(v)).ok_or(UNAVAILABLE)?;
        if tenant_context::launch_choices(&txn, user, id)
            .await?
            .is_empty()
        {
            return Err(CHANGED);
        }
        uri
    };
    txn.commit().await?;
    // An independent short write cannot roll back an explicitly saved space.
    if !matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(300),
            preference_history(state, session, id)
        )
        .await,
        Ok(Ok(()))
    ) {
        tracing::warn!("Portal history unavailable");
    }
    Ok(target)
}
async fn preference_history(state: &AppState, session: &SsoSession, id: Uuid) -> Result<(), Error> {
    let (txn, _) = lock(state, session, id).await?;
    history(&txn, session.user_id, id).await?;
    txn.commit().await?;
    Ok(())
}
