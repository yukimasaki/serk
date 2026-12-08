//! serk の HTTP API サーバ。
//!
//! ゼロ知識の境界（ADR 0003）を守るため、このクレートは暗号文と同期メタデータだけを扱う。
//! 平文や復号鍵を受け取る API・ログ・キャッシュを作らない。

pub mod api;
pub mod config;
pub mod db;
pub mod web;

use axum::Router;
use sqlx::SqlitePool;

/// ハンドラから参照する共有状態。
#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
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
