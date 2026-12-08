//! `/api/v1` 配下の JSON API。

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .fallback(not_found)
}

/// `GET /api/v1/health` の応答。
#[derive(Debug, Serialize)]
pub struct Health {
    pub status: &'static str,
    pub version: &'static str,
    pub database: &'static str,
}

/// サーバと DB の疎通を返す。DB に届かなければ 503 を返す。
async fn health(State(state): State<AppState>) -> (StatusCode, Json<Health>) {
    let db_ok = crate::db::ping(&state.pool).await.is_ok();
    let (code, status, database) = if db_ok {
        (StatusCode::OK, "ok", "ok")
    } else {
        tracing::warn!("health: データベースに接続できません");
        (StatusCode::SERVICE_UNAVAILABLE, "degraded", "unavailable")
    };
    (
        code,
        Json(Health {
            status,
            version: env!("CARGO_PKG_VERSION"),
            database,
        }),
    )
}

/// 未定義の API は SPA にフォールバックさせず、JSON の 404 を返す。
async fn not_found() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "not_found" })),
    )
}
