//! `serk-server` の HTTP ルーターの単体テスト（実ソケットを使わず `oneshot` で呼ぶ）。

#![allow(clippy::unwrap_used)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use serk_server::config::Settings;
use serk_server::{AppState, db, router};
use tower::ServiceExt as _;

async fn app() -> axum::Router {
    let pool = db::connect_in_memory().await.unwrap();
    router(AppState::new(pool, Settings::for_tests()).await.unwrap())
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
    let state = AppState::new(pool.clone(), Settings::for_tests())
        .await
        .unwrap();
    pool.close().await;
    let (status, body) = get(router(state), "/api/v1/health").await;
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

#[tokio::test]
async fn file_database_uses_wal_and_migrations_are_idempotent() {
    let dir = std::env::temp_dir().join(format!(
        "serk-server-test-{}-{}",
        std::process::id(),
        db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite://{}?mode=rwc", dir.join("serk.db").display());

    let pool = db::connect(&url).await.unwrap();
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(mode, "wal");
    let secret = db::server_secret(&pool).await.unwrap();
    #[cfg(unix)]
    assert_owner_only(&dir);
    pool.close().await;

    // 以前の権限（0644）で残っていたファイルも、開き直すと 0600 に揃える。
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.join("serk.db"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
    }

    // 再起動を想定して開き直しても、マイグレーションとサーバの秘密がそのまま使える。
    let pool = db::connect(&url).await.unwrap();
    assert_eq!(db::server_secret(&pool).await.unwrap(), secret);
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_%' ESCAPE '\\'
         ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for t in ["item_revisions", "items", "sessions", "users", "vaults"] {
        assert!(tables.iter().any(|n| n == t), "{t}: {tables:?}");
    }
    #[cfg(unix)]
    assert_owner_only(&dir);
    pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// DB ファイルと付随ファイルが所有者だけの権限（0600）になっている。
#[cfg(unix)]
fn assert_owner_only(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let mode = entry.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{:?}", entry.file_name());
        seen += 1;
    }
    assert!(seen >= 2, "DB と WAL があるはず");
}

async fn headers_of(req: Request<Body>) -> (StatusCode, axum::http::HeaderMap) {
    let res = app().await.oneshot(req).await.unwrap();
    (res.status(), res.headers().clone())
}

fn assert_common_security_headers(h: &axum::http::HeaderMap) {
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["x-frame-options"], "DENY");
    let pp = h["permissions-policy"].to_str().unwrap();
    assert!(pp.contains("publickey-credentials-get=(self)"), "{pp}");
    assert!(pp.contains("publickey-credentials-create=(self)"), "{pp}");
    let csp = h["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(csp.contains("base-uri 'none'"), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
}

/// WebUI の画面（SPA の route と静的ファイル）に、WebUI の CSP とほかのセキュリティヘッダーが付く（#191）。
#[tokio::test]
async fn web_responses_carry_security_headers() {
    for path in ["/", "/vaults/abc", "/login/approve"] {
        let (status, h) = headers_of(Request::get(path).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_common_security_headers(&h);
        assert_eq!(
            h["content-security-policy"],
            serk_server::security_headers::WEB_CSP
        );
        let csp = h["content-security-policy"].to_str().unwrap();
        assert!(
            csp.contains("script-src 'self' 'wasm-unsafe-eval'"),
            "{csp}"
        );
        assert!(csp.contains("connect-src 'self'"), "{csp}");
    }
}

/// API の応答（成功・404・405・JSON の誤り）に、何も読み込ませない CSP とほかのヘッダーが付く（#191）。
#[tokio::test]
async fn api_responses_carry_security_headers() {
    let reqs = [
        Request::get("/api/v1/health").body(Body::empty()).unwrap(),
        Request::get("/api/v1/does-not-exist")
            .body(Body::empty())
            .unwrap(),
        Request::delete("/api/v1/health")
            .body(Body::empty())
            .unwrap(),
        Request::post("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from("{"))
            .unwrap(),
    ];
    for req in reqs {
        let uri = req.uri().clone();
        let (status, h) = headers_of(req).await;
        assert_common_security_headers(&h);
        assert_eq!(
            h["content-security-policy"],
            serk_server::security_headers::API_CSP,
            "{uri} {status}"
        );
    }
}

/// 静的ファイル（JavaScript）の応答にも WebUI の CSP が付く（#191）。鍵を持つ Worker は、自分の
/// スクリプトの応答の CSP で動くので、`'wasm-unsafe-eval'` が無いと WASM を読めない。
/// ビルドの出力はハッシュ付きの名前で、未ビルドでもテストを通すため、同じ層を掛けた route で確かめる。
#[tokio::test]
async fn static_script_responses_carry_web_csp() {
    let app = axum::Router::new()
        .route(
            "/assets/keyring.worker-abc123.js",
            axum::routing::get(|| async {
                (
                    [("content-type", "text/javascript")],
                    "self.onmessage=null;",
                )
            }),
        )
        .layer(axum::middleware::from_fn(
            serk_server::security_headers::add,
        ));
    let res = app
        .oneshot(
            Request::get("/assets/keyring.worker-abc123.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let h = res.headers();
    assert_eq!(h["content-type"], "text/javascript");
    assert_common_security_headers(h);
    assert_eq!(
        h["content-security-policy"],
        serk_server::security_headers::WEB_CSP
    );
    assert!(
        h["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("script-src 'self' 'wasm-unsafe-eval'")
    );
}

/// ビルドした WebUI（`web/dist`）の Worker のスクリプトを、本番のルーターで取る（#191）。
/// JavaScript の型（`nosniff` で断られない）と、WASM を読むための CSP が付くこと。
/// `web/dist` が無いときは確かめない。CI の WebUI のジョブはビルドのあとに
/// `SERK_REQUIRE_WEB_DIST=1` で流し、無ければ失敗させる。
#[tokio::test]
async fn built_worker_script_carries_web_csp() {
    let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist/assets");
    let worker = std::fs::read_dir(&assets).ok().and_then(|dir| {
        dir.filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .find(|n| n.starts_with("keyring.worker-") && n.ends_with(".js"))
    });
    let Some(worker) = worker else {
        assert!(
            std::env::var_os("SERK_REQUIRE_WEB_DIST").is_none(),
            "web/dist に Worker のスクリプトがありません"
        );
        eprintln!("web/dist が無いので、ビルドした Worker の確かめを飛ばす");
        return;
    };
    let res = app()
        .await
        .oneshot(
            Request::get(format!("/assets/{worker}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let h = res.headers();
    let ct = h["content-type"].to_str().unwrap();
    assert!(ct.contains("javascript"), "{ct}");
    assert_common_security_headers(h);
    assert_eq!(
        h["content-security-policy"],
        serk_server::security_headers::WEB_CSP
    );
}
