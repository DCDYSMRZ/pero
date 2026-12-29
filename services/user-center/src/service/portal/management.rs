use super::{Error, launch::CLIENT_SQL};
use crate::service::{
    client,
    permissions::{self, Actor, Permission},
    security::execute,
};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, FromQueryResult,
    Statement, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;
const CONFLICT: Error = Error::Invalid("portal_revision_conflict");
const INVALID: Error = Error::Invalid("invalid_request");
#[derive(Deserialize, Serialize, FromQueryResult)]
pub(crate) struct Category {
    id: Uuid,
    name: String,
    enabled: bool,
    revision: i64,
}
pub(crate) async fn categories<C: ConnectionTrait>(
    db: &C,
    all: bool,
) -> Result<Vec<Category>, Error> {
    Ok(Category::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,"SELECT id,name::text AS name,enabled,revision FROM portal_categories WHERE $1 OR enabled ORDER BY name,id",[all.into()])).all(db).await?)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CategoryInput {
    pub csrf_token: String,
    action: String,
    id: Option<Uuid>,
    revision: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    enabled: bool,
}

async fn audit(
    txn: &DatabaseTransaction,
    id: Uuid,
    actor: &Actor,
    details: serde_json::Value,
) -> Result<(), Error> {
    let updated = txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE audit_events SET details=$1,outcome='success',http_status=200 WHERE id=$2 AND actor_id=$3",
        [details.into(),id.into(),actor.session.user_id.into()],
    )).await?;
    if updated.rows_affected() != 1 {
        return Err(Error::Dependency(sea_orm::DbErr::Custom(
            "Portal audit missing".into(),
        )));
    }
    Ok(())
}
pub(crate) async fn category(
    db: &DatabaseConnection,
    actor: &Actor,
    input: CategoryInput,
    audit_id: Uuid,
) -> Result<(), Error> {
    let txn = db.begin().await?;
    permissions::require_super(&txn, actor).await?;
    let name = input.name.trim();
    let id = input.id.unwrap_or_else(Uuid::now_v7);
    let affected = match input.action.as_str() {
        "save"
            if (1..=40).contains(&name.chars().count()) && !name.chars().any(char::is_control) =>
        {
            if input.id.is_none() && input.revision == 0 {
                let full = txn
                    .query_one_raw(Statement::from_string(
                        DbBackend::Postgres,
                        "SELECT 1 FROM portal_categories OFFSET 199 LIMIT 1",
                    ))
                    .await?
                    .is_some();
                if full {
                    return Err(Error::Invalid("portal_category_limit"));
                }
                txn.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
                    "INSERT INTO portal_categories(id,name,enabled) VALUES($1,$2,$3) ON CONFLICT(name) DO NOTHING",
                    [id.into(),name.into(),input.enabled.into()])).await?
            } else {
                // The unique index is authoritative for citext equality, including case-only edits.
                txn.execute_raw(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "UPDATE portal_categories SET name=$2, enabled=$3, revision=revision+1
                     WHERE id=$1 AND revision=$4",
                    [
                        id.into(),
                        name.into(),
                        input.enabled.into(),
                        input.revision.into(),
                    ],
                ))
                .await
                .map_err(|error| {
                    if crate::db::error::is_unique_violation(&error) {
                        CONFLICT
                    } else {
                        Error::from(error)
                    }
                })?
            }
        }
        "delete" if input.id.is_some() => {
            execute(&txn,"UPDATE app_portal_settings SET category_id=NULL,revision=revision+1 WHERE category_id=$1",vec![id.into()]).await?;
            txn.execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "DELETE FROM portal_categories WHERE id=$1 AND revision=$2",
                [id.into(), input.revision.into()],
            ))
            .await?
        }
        _ => return Err(INVALID),
    };
    if affected.rows_affected() != 1 {
        return Err(CONFLICT);
    }
    audit(&txn,audit_id,actor,serde_json::json!({"category_id":id,"action":input.action,"enabled":input.enabled,"revision":input.revision})).await?;
    txn.commit().await?;
    Ok(())
}
#[derive(Serialize, FromQueryResult)]
struct LoginClient {
    id: Uuid,
    identifier: String,
    login_uri: String,
}
async fn clients<C: ConnectionTrait>(
    db: &C,
    app: Uuid,
    id: Option<Uuid>,
) -> Result<Vec<LoginClient>, Error> {
    let mut rows=LoginClient::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,format!("SELECT cl.id,cl.identifier,cl.login_uri FROM oauth_clients cl WHERE cl.app_id=$1 AND ($2::uuid IS NULL OR cl.id=$2) AND cl.login_uri IS NOT NULL AND {CLIENT_SQL} ORDER BY cl.identifier"),[app.into(),id.into()])).all(db).await?;
    rows.retain(|c| client::valid_login_uri(&c.login_uri));
    Ok(rows)
}
#[derive(Serialize, FromQueryResult)]
pub(crate) struct Settings {
    id: Uuid,
    name: String,
    revision: i64,
    category_id: Option<Uuid>,
    notice: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    notice_from: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    notice_until: Option<OffsetDateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    launch_client_id: Option<Uuid>,
    #[sea_orm(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    clients: Option<Vec<LoginClient>>,
    #[sea_orm(skip)]
    categories: Vec<Category>,
}
async fn read<C: ConnectionTrait>(db: &C, id: Uuid) -> Result<Settings, Error> {
    Settings::find_by_statement(Statement::from_sql_and_values(DbBackend::Postgres,"SELECT a.id,a.name,COALESCE(s.revision,0) AS revision,s.category_id,s.notice,s.notice_from,s.notice_until,s.launch_client_id FROM apps a LEFT JOIN app_portal_settings s ON s.app_id=a.id WHERE a.id=$1 AND NOT a.system",[id.into()])).one(db).await?.ok_or(Error::Invalid("not_found"))
}
pub(crate) async fn settings(
    db: &DatabaseConnection,
    id: Uuid,
    super_admin: bool,
) -> Result<Settings, Error> {
    let mut s = read(db, id).await?;
    s.categories = categories(db, false).await?;
    if super_admin {
        s.clients = Some(clients(db, id, None).await?);
    } else {
        s.launch_client_id = None;
    }
    Ok(s)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Input {
    pub csrf_token: String,
    revision: i64,
    category_id: Option<String>,
    launch_client_id: Option<String>,
    #[serde(default)]
    notice: String,
    #[serde(default)]
    notice_from: String,
    #[serde(default)]
    notice_until: String,
}
fn optional_id(raw: &str) -> Result<Option<Uuid>, Error> {
    if raw.is_empty() {
        Ok(None)
    } else {
        Uuid::parse_str(raw).map(Some).map_err(|_| INVALID)
    }
}
fn instant(raw: &str) -> Result<OffsetDateTime, Error> {
    OffsetDateTime::parse(raw, &Rfc3339).map_err(|_| Error::Invalid("portal_notice_invalid"))
}
pub(crate) async fn save(
    db: &DatabaseConnection,
    actor: &Actor,
    id: Uuid,
    input: Input,
    audit_id: Uuid,
) -> Result<(), Error> {
    let txn = db.begin().await?;
    let access = permissions::authorize(&txn, actor).await?;
    access.require_app(id, Permission::AppsManage)?;
    let current = read(&txn, id).await?;
    if !access.super_admin && input.launch_client_id.is_some() {
        return Err(Error::Invalid("forbidden"));
    }
    if current.revision != input.revision {
        return Err(CONFLICT);
    }
    let binding = if let Some(value) = input.launch_client_id {
        let binding = optional_id(&value)?;
        if binding.is_some() && clients(&txn, id, binding).await?.is_empty() {
            return Err(Error::Invalid("portal_client_invalid"));
        }
        binding
    } else {
        current.launch_client_id
    };
    // Disabled categories remain assigned until explicitly cleared or replaced.
    let category = match input.category_id {
        Some(value) => optional_id(&value)?,
        None => current.category_id,
    };
    if let Some(cid) = category
        && category != current.category_id
        && txn
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT id FROM portal_categories WHERE id=$1 AND enabled",
                [cid.into()],
            ))
            .await?
            .is_none()
    {
        return Err(CONFLICT);
    }
    let notice = input.notice.trim();
    let (from, until) =
        if notice.is_empty() && input.notice_from.is_empty() && input.notice_until.is_empty() {
            (None, None)
        } else {
            let start = instant(&input.notice_from)?;
            let end = instant(&input.notice_until)?;
            if start >= end || !(1..=300).contains(&notice.chars().count()) {
                return Err(Error::Invalid("portal_notice_invalid"));
            }
            (Some(start), Some(end))
        };
    // authorize holds the exclusive policy lock through commit. Also require an
    // exact revision in SQL: two initial editors must never overwrite one another.
    let mut values: Vec<sea_orm::Value> = vec![
        id.into(),
        category.into(),
        binding.into(),
        notice.into(),
        from.into(),
        until.into(),
    ];
    let sql = if input.revision == 0 {
        "INSERT INTO app_portal_settings(app_id,category_id,launch_client_id,notice,notice_from,notice_until)
      VALUES($1,$2,$3,NULLIF($4,''),$5,$6) ON CONFLICT(app_id) DO NOTHING"
    } else {
        values.push(input.revision.into());
        "UPDATE app_portal_settings SET category_id=$2,launch_client_id=$3,notice=NULLIF($4,''),
      notice_from=$5,notice_until=$6,revision=revision+1 WHERE app_id=$1 AND revision=$7"
    };
    if txn
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            values,
        ))
        .await?
        .rows_affected()
        != 1
    {
        return Err(CONFLICT);
    }
    audit(&txn,audit_id,actor,serde_json::json!({"app_id":id,"category_id":category,"client_login":binding.is_some(),"notice_from":from.map(|t|t.unix_timestamp()),"notice_until":until.map(|t|t.unix_timestamp()),"revision":input.revision+1})).await?;
    txn.commit().await?;
    Ok(())
}
