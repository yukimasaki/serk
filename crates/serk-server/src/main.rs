//! `serk-server` の起動。

use anyhow::Context as _;
use serk_server::{AppState, config::Config, db, router};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config = Config::from_env()?;
    let pool = db::connect(&config.database_url)
        .await
        .context("データベースに接続できません")?;

    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .with_context(|| format!("{} で待ち受けできません", config.bind))?;
    tracing::info!(addr = %config.bind, "serk-server を起動しました");

    let state = AppState::new(pool, config.settings)
        .await
        .context("サーバの初期化に失敗しました")?;
    let maintenance = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(maintenance.settings.maintenance_interval);
        loop {
            ticker.tick().await;
            if let Err(err) = serk_server::run_maintenance(&maintenance).await {
                tracing::warn!(error = %err, "定期処理に失敗しました");
            }
        }
    });
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("サーバが異常終了しました")
}

async fn shutdown_signal() {
    if tokio::signal::ctrl_c().await.is_err() {
        tracing::warn!("Ctrl+C の待ち受けに失敗しました");
        std::future::pending::<()>().await;
    }
}
