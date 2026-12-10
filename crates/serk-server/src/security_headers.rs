//! すべての応答に付けるセキュリティヘッダー（#191）。
//!
//! WebUI はブラウザの中で復号するので、画面にスクリプトを差し込まれると、マスターパスワード・
//! Secret Key・復号した平文が外へ送られうる。CSP で読み込み先と送り先を同じ origin に絞り、
//! ほかのサイトが画面を iframe に入れること（クリックジャッキング）を断る。
//!
//! HSTS と接続のタイムアウトは、TLS を終端するプロキシで付ける（`docs/server-container.md`）。

use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;

/// WebUI（静的配信と SPA の route）の CSP。
///
/// - `script-src 'wasm-unsafe-eval'`：`serk-wasm` を `WebAssembly.instantiateStreaming` で読む。
///   鍵を持つ Web Worker（`keyring.worker`）も同じ応答のヘッダーで動くので、静的ファイルにも付ける
/// - `img-src`：ビルドの出力は data URI の画像を使わないので、`'self'` だけ
/// - `style-src`・`font-src` は `'self'` だけ（`'unsafe-inline'` は入れない）。書体は `/assets/*.woff2` で配る
/// - `form-action 'none'`：WebUI のフォームは JavaScript で送り、ブラウザの送信を使わない
pub const WEB_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
    style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; \
    worker-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; \
    frame-ancestors 'none'";

/// `/api/` の応答の CSP。JSON しか返さないので、何も読み込ませない。
pub const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";

/// パスキーは同じ origin の画面だけで使い、iframe の中からは呼ばせない。使わない機能は断る。
pub const PERMISSIONS_POLICY: &str = "publickey-credentials-get=(self), \
    publickey-credentials-create=(self), camera=(), microphone=(), geolocation=(), \
    payment=(), usb=()";

/// 応答にセキュリティヘッダーを足す。ハンドラが同じ名前のヘッダーを付けていれば、そちらを残す。
pub async fn add(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut res = next.run(req).await;
    let csp = if is_api { API_CSP } else { WEB_CSP };
    let headers = res.headers_mut();
    let pairs: [(HeaderName, &'static str); 5] = [
        (header::CONTENT_SECURITY_POLICY, csp),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            HeaderName::from_static("permissions-policy"),
            PERMISSIONS_POLICY,
        ),
        // CSP の frame-ancestors を知らない古いブラウザのため
        (header::X_FRAME_OPTIONS, "DENY"),
    ];
    for (name, value) in pairs {
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
    res
}
