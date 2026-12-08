//! serk の HTTP API サーバ。
//!
//! ゼロ知識の境界（ADR 0003）を守るため、このクレートは暗号文と同期メタデータだけを扱う。
//! 平文や復号鍵を受け取る API・ログ・キャッシュを作らない。

pub mod api;
pub mod config;
pub mod db;
pub mod error;
pub mod web;

use std::sync::Arc;

use axum::Router;
use sqlx::SqlitePool;
use zeroize::Zeroizing;

use crate::api::auth::LoginLimiter;
use crate::config::Settings;

/// ハンドラから参照する共有状態。
#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub settings: Arc<Settings>,
    /// 存在しないアカウント向けのダミー値を作るための、サーバ固有の秘密。
    pub server_secret: Arc<Zeroizing<[u8; 32]>>,
    pub login_limiter: Arc<LoginLimiter>,
    /// 登録・ログインの Argon2id を同時に計算できる数。
    pub kdf_slots: Arc<tokio::sync::Semaphore>,
}

impl AppState {
    /// DB からサーバ固有の秘密を読み（無ければ作り）、状態を組み立てる。
    pub async fn new(pool: SqlitePool, settings: Settings) -> anyhow::Result<Self> {
        let secret = db::server_secret(&pool).await?;
        Ok(Self {
            pool,
            kdf_slots: Arc::new(tokio::sync::Semaphore::new(settings.max_concurrent_kdf)),
            settings: Arc::new(settings),
            server_secret: Arc::new(Zeroizing::new(secret)),
            login_limiter: Arc::new(LoginLimiter::default()),
        })
    }
}

/// 定期処理を 1 回流す：保持期限を過ぎたゴミ箱のアイテムの完全削除と、期限切れの
/// セッション・使用済みリフレッシュトークンの記録の削除。
pub async fn run_maintenance(state: &AppState) -> anyhow::Result<()> {
    if let Some(retention) = state.settings.trash_retention {
        let purged = api::items::purge_expired_trash(&state.pool, retention)
            .await
            .map_err(|_| anyhow::anyhow!("ゴミ箱の掃除に失敗しました"))?;
        if purged > 0 {
            tracing::info!(purged, "保持期限を過ぎたゴミ箱のアイテムを完全削除しました");
        }
    }
    let now = db::now_ms();
    sqlx::query("DELETE FROM used_refresh_tokens WHERE expires_at <= ?")
        .bind(now)
        .execute(&state.pool)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE refresh_expires_at <= ? OR revoked_at IS NOT NULL")
        .bind(now)
        .execute(&state.pool)
        .await?;
    Ok(())
}

/// ルーター全体を組み立てる。
///
/// - `/api/v1/*`：JSON API
/// - それ以外：埋め込んだ WebUI（`web/dist`）の静的配信と SPA フォールバック
pub fn router(state: AppState) -> Router {
    Router::new()
        .nest("/api/v1", api::router())
        .fallback(web::serve)
        .with_state(state)
}
