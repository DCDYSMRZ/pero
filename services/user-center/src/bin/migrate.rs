//! Explicit migration entry point for CI and operators. Service startup uses the same runner.
use sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend, Statement, TransactionTrait};

async fn active_kid(
    db: &sea_orm::DatabaseConnection,
    config: &user_center::config::AppConfig,
) -> Result<String, Box<dyn std::error::Error>> {
    let txn = db.begin().await?;
    txn.execute_unprepared("SET TRANSACTION READ ONLY; SET LOCAL statement_timeout='5s'")
        .await?;
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT set_config($1, $2, true)",
        [
            user_center::config::ENCRYPT_KEY_CONFIG_KEY.into(),
            config.database.extras.encrypt_key.expose_secret().into(),
        ],
    ))
    .await?;
    let row = user_center::db::helper::signing_key::find_active_signing_key(&txn)
        .await?
        .ok_or("No active signing key")?;
    txn.rollback().await?;
    let private = row.private_key_pem.ok_or("Missing signing material")?;
    pero_utils::oauth::jwk::validate_signing_key(&row.key.public_key_pem, Some(&private))?;
    Ok(row.key.kid)
}

async fn release_check() -> Result<(), Box<dyn std::error::Error>> {
    let config = pero_config::ConfigLoader::new()
        .config_dir("config")
        .load::<user_center::config::AppConfig>()?;
    if !config.frontend.static_dir.join("index.html").is_file() || config.server.port != 8080 {
        return Err("Compose requires the UI artifact and port 8080".into());
    }
    let (db, guard) = config
        .database
        .connect(|options, _| {
            options
                .min_connections(0)
                .max_connections(1)
                .sqlx_logging(false);
        })
        .await?;
    let evidence = async {
        let history = user_center::db::migrate::release_history(&db).await?;
        let kid = active_kid(&db, &config).await?;
        Ok::<_, Box<dyn std::error::Error>>((history, kid))
    }
    .await;
    guard.shutdown().await;
    let (history, kid) = evidence?;
    println!(
        "{}",
        serde_json::json!({
            "issuer": config.oidc.issuer,
            "kid": kid,
            "compiled": history.compiled,
            "applied": history.applied,
        })
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(arg) = std::env::args_os().nth(1) {
        if arg != "--release-check" || std::env::args_os().len() != 2 {
            return Err("usage: migrate [--release-check]".into());
        }
        return release_check()
            .await
            .map_err(|_| "Configuration or migration history check failed".into());
    }
    let url =
        std::env::var("DATABASE_URL").map_err(|_| "Set DATABASE_URL to the database to migrate")?;
    let mut options = ConnectOptions::new(url);
    options.max_connections(1).sqlx_logging(false);
    let db = Database::connect(options).await?;
    let result = user_center::db::migrate::migrate(&db).await;
    db.close().await?;
    result?;
    println!("Database migration and verification passed");
    Ok(())
}
