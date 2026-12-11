//! API のエラー応答。
//!
//! 応答の本文は `{"error": "<コード>"}` の形にする。入力値や DB のエラー文はクライアントに返さない。

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tracing::Instrument as _;

/// 内部エラーに route のパターンを付ける。URL のパラメータやクエリは記録しない。
pub(crate) async fn trace_request(request: Request, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("<unmatched>", MatchedPath::as_str);
    // エラーだけを出すログ設定でも、内部エラーに route を付ける。
    let span = tracing::error_span!("http_request", method = %request.method(), route);
    next.run(request).instrument(span).await
}

#[derive(Debug)]
pub enum ApiError {
    BadRequest(&'static str),
    Unauthorized,
    SessionRevoked {
        reason: String,
        at: i64,
    },
    /// 認証はできたが、このセッションには許していない操作（拡張用のセッションの範囲の外など）。
    Forbidden(&'static str),
    NotFound,
    /// 一意制約の重複など。
    Conflict(&'static str),
    /// `If-Match` の版が現在の版と違う。
    VersionConflict {
        current_version: i64,
    },
    /// Vault の削除で、`version` か `sync_cursor` が現在の値と違う。
    VaultConflict {
        current_version: i64,
        current_sync_cursor: i64,
    },
    /// Vault Key のローテーションの切り替えで、暗号化し直した暗号文がそろっていないアイテム。
    RotationIncomplete {
        missing: Vec<String>,
    },
    /// Account Key の作り直しの確定で、まだ保留の Account Key でラップしていない Vault（ADR 0019 の 1）。
    AccountKeyRotationIncomplete {
        remaining: Vec<String>,
    },
    /// 本文が大きすぎる。
    PayloadTooLarge,
    /// アカウントの保存の上限（アイテムの数・バイト数）を超える（#192）。`limit` は超えた上限。
    QuotaExceeded {
        code: &'static str,
        limit: u64,
    },
    /// 本文が JSON ではない（`Content-Type`）。
    UnsupportedMediaType,
    /// 差分同期のカーソルがサーバの値より先にある（全件を取り直す）。
    Gone(&'static str),
    /// `If-Match` が無い。
    PreconditionRequired,
    TooManyRequests {
        retry_after_secs: u64,
    },
    /// 鍵の検証などの重い処理の同時実行数が上限に達した。
    Busy,
    /// 同じ DB を使う別のプロセスが鍵導出の目標を上げ、このプロセスの検証子の層の並びが古い
    /// （ADR 0012 の 2-1）。このプロセスを起動し直すまで、登録とログインを断る。
    ServerOutdated,
    /// ポーリングの間隔が短すぎる（ADR 0015 の 3-2、RFC 8628 の `slow_down`）。
    SlowDown {
        retry_after_secs: u64,
    },
    /// 設定が無くて使えない機能（パスキーの RP の設定が無いなど）。
    Unavailable(&'static str),
    Internal,
}

impl ApiError {
    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "内部エラー");
        Self::Internal
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        Self::internal(err)
    }
}

impl From<JsonRejection> for ApiError {
    fn from(rejection: JsonRejection) -> Self {
        // serde のエラー文は入力の断片（Auth Key など）を含むことがあるので返さない。
        match rejection.status() {
            StatusCode::PAYLOAD_TOO_LARGE => Self::PayloadTooLarge,
            StatusCode::UNSUPPORTED_MEDIA_TYPE => Self::UnsupportedMediaType,
            _ => Self::BadRequest("invalid_json"),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, body) = match self {
            Self::BadRequest(code) => (
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": code }),
            ),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                serde_json::json!({ "error": "unauthorized" }),
            ),
            Self::SessionRevoked { reason, at } => (
                StatusCode::UNAUTHORIZED,
                serde_json::json!({ "error": "session_revoked", "reason": reason, "at": at }),
            ),
            Self::Forbidden(code) => (StatusCode::FORBIDDEN, serde_json::json!({ "error": code })),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                serde_json::json!({ "error": "not_found" }),
            ),
            Self::Conflict(code) => (StatusCode::CONFLICT, serde_json::json!({ "error": code })),
            Self::VersionConflict { current_version } => (
                StatusCode::CONFLICT,
                serde_json::json!({ "error": "version_conflict", "current_version": current_version }),
            ),
            Self::VaultConflict {
                current_version,
                current_sync_cursor,
            } => (
                StatusCode::CONFLICT,
                serde_json::json!({
                    "error": "version_conflict",
                    "current_version": current_version,
                    "current_sync_cursor": current_sync_cursor,
                }),
            ),
            Self::RotationIncomplete { missing } => (
                StatusCode::CONFLICT,
                serde_json::json!({ "error": "rotation_incomplete", "missing": missing }),
            ),
            Self::AccountKeyRotationIncomplete { remaining } => (
                StatusCode::CONFLICT,
                serde_json::json!({
                    "error": "account_key_rotation_incomplete",
                    "remaining": remaining,
                }),
            ),
            Self::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                serde_json::json!({ "error": "payload_too_large" }),
            ),
            Self::QuotaExceeded { code, limit } => (
                StatusCode::CONFLICT,
                serde_json::json!({ "error": code, "limit": limit }),
            ),
            Self::UnsupportedMediaType => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                serde_json::json!({ "error": "unsupported_media_type" }),
            ),
            Self::Gone(code) => (StatusCode::GONE, serde_json::json!({ "error": code })),
            Self::PreconditionRequired => (
                StatusCode::PRECONDITION_REQUIRED,
                serde_json::json!({ "error": "if_match_required" }),
            ),
            Self::TooManyRequests { retry_after_secs } => {
                let mut res = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({ "error": "too_many_attempts" })),
                )
                    .into_response();
                if let Ok(v) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
                    res.headers_mut().insert(header::RETRY_AFTER, v);
                }
                return res;
            }
            Self::SlowDown { retry_after_secs } => {
                let mut res = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({ "error": "slow_down" })),
                )
                    .into_response();
                if let Ok(v) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
                    res.headers_mut().insert(header::RETRY_AFTER, v);
                }
                return res;
            }
            Self::Busy => {
                let mut res = (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "error": "busy" })),
                )
                    .into_response();
                res.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                return res;
            }
            Self::ServerOutdated => (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({ "error": "server_outdated" }),
            ),
            Self::Unavailable(code) => (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({ "error": code }),
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                serde_json::json!({ "error": "internal" }),
            ),
        };
        (status, Json(body)).into_response()
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use axum::{Router, body::Body, middleware::from_fn, routing::get};
    use std::{
        io,
        sync::{Arc, Mutex},
    };
    use tower::ServiceExt as _;
    use tracing::instrument::WithSubscriber as _;

    #[derive(Default)]
    struct LogBuffer(Mutex<Vec<u8>>);

    impl io::Write for &LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn internal_errors_log_the_matched_route_at_error_level() {
        let output = Arc::new(LogBuffer::default());
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::ERROR)
            .with_writer(output.clone())
            .finish();
        let app = Router::new()
            .nest(
                "/api/v1",
                Router::new().route(
                    "/probe/{id}",
                    get(|| async { ApiError::internal("test error") }),
                ),
            )
            .layer(from_fn(trace_request));
        let request = Request::builder()
            .uri("/api/v1/probe/example-id?query=example-value")
            .body(Body::empty())
            .unwrap();
        let response = app
            .oneshot(request)
            .with_subscriber(subscriber)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let output = output.0.lock().unwrap();
        let log = std::str::from_utf8(&output).unwrap();
        assert!(log.contains("route=\"/api/v1/probe/{id}\""), "{log}");
        assert!(log.contains("method=GET"), "{log}");
        assert!(!log.contains("example-id"), "{log}");
        assert!(!log.contains("example-value"), "{log}");
    }
}
