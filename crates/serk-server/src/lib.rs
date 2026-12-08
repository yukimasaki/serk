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
}

impl AppState {
    /// DB からサーバ固有の秘密を読み（無ければ作り）、状態を組み立てる。
    pub async fn new(pool: SqlitePool, settings: Settings) -> anyhow::Result<Self> {
        let secret = db::server_secret(&pool).await?;
        Ok(Self {
            pool,
            settings: Arc::new(settings),
            server_secret: Arc::new(Zeroizing::new(secret)),
            login_limiter: Arc::new(LoginLimiter::default()),
        })
    }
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
