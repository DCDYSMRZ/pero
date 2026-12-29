use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbBackend, DbErr, EntityTrait, ExprTrait,
    FromQueryResult, JoinType, QueryFilter, QuerySelect, RelationTrait, Statement, sea_query::Expr,
};

use super::identity_provider::find_local_provider;
use crate::db::crypto_expr::pgp_decrypt_expr;
use crate::db::entity::{identity_provider_keys as ipk, identity_providers as providers};
use crate::db::enums::{IdentityProviderKind, KeyAlgorithm, KeyUse};

#[derive(Clone, FromQueryResult)]
pub struct SigningKeyRow {
    #[sea_orm(nested)]
    pub key: ipk::Model,

    #[sea_orm(from_alias = "private_key_pem")]
    pub private_key_pem: Option<String>,
}

#[derive(Clone)]
pub struct SigningKeyMaterial {
    id: uuid::Uuid,
    pub kid: String,
    pub private_key: String,
}

fn unrevoked() -> Condition {
    let now = time::OffsetDateTime::now_utc();
    Condition::all()
        .add(ipk::Column::Use.eq(KeyUse::Sig))
        .add(ipk::Column::Algorithm.eq(KeyAlgorithm::Rs256))
        .add(ipk::Column::RevokedAt.is_null())
        .add(
            ipk::Column::NotBefore
                .is_null()
                .or(ipk::Column::NotBefore.lte(now)),
        )
}

/// JWKS publication and online token verification share the same expiry window.
fn verifiable() -> Condition {
    let now = time::OffsetDateTime::now_utc();
    unrevoked().add(
        ipk::Column::ExpiresAt
            .is_null()
            .or(ipk::Column::ExpiresAt.gt(now))
            .or(ipk::Column::LastIssuedUntil.gt(now)),
    )
}

pub(crate) fn verification_keys(provider: uuid::Uuid) -> sea_orm::Select<ipk::Entity> {
    ipk::Entity::find()
        .filter(ipk::Column::ProviderId.eq(provider))
        .filter(verifiable())
}

/// A missing local provider is a service error. A missing key is an invalid token.
/// Read only the PEM needed for verification, without loading encrypted private keys.
async fn public_key<C: ConnectionTrait>(
    db: &C,
    kid: &str,
    usage: Condition,
) -> Result<Option<String>, DbErr> {
    let condition = usage.add(ipk::Column::Kid.eq(kid));
    providers::Entity::find()
        .filter(providers::Column::Kind.eq(IdentityProviderKind::Local))
        .join(
            JoinType::LeftJoin,
            providers::Relation::IdentityProviderKeys
                .def()
                .on_condition(move |_, _| condition.clone()),
        )
        .select_only()
        .column(ipk::Column::PublicKeyPem)
        .into_tuple::<Option<String>>()
        .one(db)
        .await?
        .ok_or_else(|| DbErr::Custom("local provider not found".into()))
}

pub async fn find_active_signing_key<C>(db: &C) -> Result<Option<SigningKeyRow>, DbErr>
where
    C: ConnectionTrait,
{
    let provider = find_local_provider(db).await?;

    ipk::Entity::find()
        .filter(ipk::Column::ProviderId.eq(provider.id))
        .filter(unrevoked())
        .filter(ipk::Column::Active.eq(true))
        .filter(
            ipk::Column::ExpiresAt
                .is_null()
                .or(ipk::Column::ExpiresAt.gt(time::OffsetDateTime::now_utc())),
        )
        .expr_as(
            pgp_decrypt_expr(Expr::col(ipk::Column::PrivateKeyPemEnc)),
            "private_key_pem",
        )
        .into_model::<SigningKeyRow>()
        .one(db)
        .await
}

pub async fn require_active_signing_key<C>(db: &C) -> Result<SigningKeyMaterial, DbErr>
where
    C: ConnectionTrait,
{
    let row = find_active_signing_key(db)
        .await?
        .ok_or_else(|| DbErr::Custom("no active signing key".into()))?;
    let private_key = row
        .private_key_pem
        .ok_or_else(|| DbErr::Custom("private key decrypt returned null".into()))?;
    Ok(SigningKeyMaterial {
        id: row.key.id,
        kid: row.key.kid,
        private_key,
    })
}

impl SigningKeyMaterial {
    /// Finalize issuance just before commit, after signing and other grant writes.
    /// A reserved verification window lets concurrent issuers share the key lock.
    /// Rotation or revocation still needs an exclusive lock on the same row.
    pub async fn record_issuance<C>(&self, db: &C, ttl_seconds: i64) -> Result<(), DbErr>
    where
        C: ConnectionTrait,
    {
        // Only lock rows that already cover this token; never upgrade a shared lock.
        let statement = Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT 1 FROM identity_provider_keys
             WHERE id=$1 AND active AND revoked_at IS NULL
               AND (not_before IS NULL OR not_before<=clock_timestamp())
               AND (expires_at IS NULL OR expires_at>clock_timestamp())
               AND last_issued_until>=statement_timestamp()+make_interval(secs=>$2::bigint+300)
             FOR SHARE",
            [self.id.into(), ttl_seconds.into()],
        );
        if db.query_one_raw(statement).await?.is_some() {
            return Ok(());
        }

        // Reserve one additional minute to amortize writes without shortening retention.
        let result = db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "UPDATE identity_provider_keys SET last_issued_until=GREATEST(last_issued_until,clock_timestamp()+make_interval(secs=>$2::bigint+360))
             WHERE id=$1 AND active AND revoked_at IS NULL
               AND (not_before IS NULL OR not_before<=clock_timestamp())
               AND (expires_at IS NULL OR expires_at>clock_timestamp())",
            [self.id.into(), ttl_seconds.into()])).await?;
        if result.rows_affected() != 1 {
            return Err(DbErr::Custom("signing key changed during issuance".into()));
        }
        Ok(())
    }
}

pub async fn find_verification_key_by_kid<C>(db: &C, kid: &str) -> Result<Option<ipk::Model>, DbErr>
where
    C: ConnectionTrait,
{
    let provider = find_local_provider(db).await?;

    verification_keys(provider.id)
        .filter(ipk::Column::Kid.eq(kid))
        .one(db)
        .await
}

pub(crate) async fn verification_public_key<C: ConnectionTrait>(
    db: &C,
    kid: &str,
) -> Result<Option<String>, DbErr> {
    public_key(db, kid, verifiable()).await
}

/// Historical keys can still identify an expired logout hint until explicitly revoked.
pub(crate) async fn logout_hint_public_key<C: ConnectionTrait>(
    db: &C,
    kid: &str,
) -> Result<Option<String>, DbErr> {
    public_key(db, kid, unrevoked()).await
}
