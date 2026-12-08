//! 埋め込んだ WebUI（`web/dist`）の静的配信と SPA フォールバック。
//!
//! `web/dist` が未ビルドでもコンパイルとテストが通るよう、`allow_missing` で埋め込む。
//! `index.html` が無いときは、ビルド方法を案内するプレースホルダを返す。

use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
#[allow_missing = true]
struct Assets;

/// `build.rs` が作る `web/dist` の指紋。値は使わないが、参照することで
/// `web/dist` が変わったときにこのクレートが再コンパイルされる。
const _WEB_DIST_FINGERPRINT: &str = env!("SERK_WEB_DIST_FINGERPRINT");

const PLACEHOLDER_HTML: &str = r#"<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>serk</title></head>
<body>
<h1>serk</h1>
<p>WebUI はまだビルドされていません。<code>web/</code> で <code>bun run build</code> を実行してから、<code>serk-server</code> をビルドし直してください。</p>
</body>
</html>
"#;

/// 静的ファイルを返す。見つからないパスは `index.html` を返し、クライアント側のルーティングに任せる。
pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');

    // `if let ... && let` は Rust 1.88 以降の構文なので、rust-version（1.85）に合わせて入れ子にする。
    if let Some(file) = Assets::get(path).filter(|_| !path.is_empty()) {
        let mime = mime_guess::from_path(path).first_or_octet_stream();
        let cache = if path.starts_with("assets/") {
            // Vite がハッシュ付きの名前で出力するので、長くキャッシュしてよい。
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        return (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_str(mime.as_ref())
                        .unwrap_or(HeaderValue::from_static("application/octet-stream")),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static(cache)),
            ],
            file.data,
        )
            .into_response();
    }

    index()
}

fn index() -> Response {
    match Assets::get("index.html") {
        Some(file) => (
            [(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"))],
            Html(file.data),
        )
            .into_response(),
        None => (StatusCode::OK, Html(PLACEHOLDER_HTML)).into_response(),
    }
}
