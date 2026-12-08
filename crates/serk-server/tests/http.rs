//! `serk-server` の HTTP ルーターの単体テスト（実ソケットを使わず `oneshot` で呼ぶ）。

#![allow(clippy::unwrap_used)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use serk_server::{AppState, db, router};
use tower::ServiceExt as _;

async fn app() -> axum::Router {
    let pool = db::connect_in_memory().await.unwrap();
    router(AppState { pool })
}

async fn get(app: axum::Router, uri: &str) -> (StatusCode, String) {
    let res = app
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn health_returns_ok() {
    let (status, body) = get(app().await, "/api/v1/health").await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["database"], "ok");
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn health_reports_unavailable_database() {
    let pool = db::connect_in_memory().await.unwrap();
    pool.close().await;
    let (status, body) = get(router(AppState { pool }), "/api/v1/health").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["status"], "degraded");
}

#[tokio::test]
async fn unknown_api_returns_json_404() {
    let (status, body) = get(app().await, "/api/v1/does-not-exist").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.contains("not_found"));
}

#[tokio::test]
async fn spa_fallback_serves_html() {
    for path in ["/", "/vaults/abc"] {
        let (status, body) = get(app().await, path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(body.contains("<html"), "{path}");
    }
}
