//! 承認と解錠の画面を WebView2 で出すときの規則（#67。設計は `docs/design/67-webview2-approval.md`）。
//!
//! OS に依存しない部分だけを置き、Linux ホストの `cargo test` で確かめる。WebView2 を呼ぶ側は
//! `win::webview`（cargo の feature `webview-ui` のときだけ）。
//!
//! - 画面は、架空のオリジン [`ORIGIN`] から配る（`.invalid` は名前解決されない予約の TLD）
//! - 要求は [`route_request`] で、埋め込んだファイルを返すか、断る（403）かを決める。ネットワークには出さない
//! - ナビゲーションは [`allow_navigation`] で、最初の 1 回（[`ENTRY_URL`]）のほかをすべて取り消す
//! - 返すすべての応答に [`CSP`] を付ける

use std::path::{Path, PathBuf};

/// 画面を配る架空のオリジン（末尾の `/` は付けない）。
pub const ORIGIN: &str = "https://approval.serk.invalid";
/// 入口の HTML のパス（Vite の出力の名前のまま。設計書の 5-1）。
pub const ENTRY_PATH: &str = "/approval.html";
/// WebView2 で最初に開く URL（[`ORIGIN`] と [`ENTRY_PATH`] をつないだもの）。
pub const ENTRY_URL: &str = "https://approval.serk.invalid/approval.html";

/// 返すすべての応答に付ける Content-Security-Policy（設計書の 5-3）。
pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
     font-src 'self'; connect-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; \
     form-action 'none'";

/// WebView2 のローダーのファイル名。実行ファイルと同じフォルダからだけ読み込む（設計書の 3-3）。
pub const LOADER_DLL: &str = "WebView2Loader.dll";

/// 埋め込んだファイル 1 つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asset {
    /// オリジンからのパス（`/` で始まる）。
    pub path: &'static str,
    /// `Content-Type` の値。
    pub mime: &'static str,
    /// 中身。
    pub body: &'static [u8],
}

/// 承認と解錠の画面（`web/` の `bun run build:approval` の出力）を埋め込んだもの。build.rs が書く。
#[cfg(feature = "webview-ui")]
mod approval_ui {
    use super::Asset;
    include!(concat!(env!("OUT_DIR"), "/approval_assets.rs"));
}

/// 承認と解錠の画面の埋め込んだファイル（feature `webview-ui` のときだけ）。
#[cfg(feature = "webview-ui")]
pub use approval_ui::APPROVAL_ASSETS;

// build.rs が埋め込んだ入口と、WebView2 で開く入口（ENTRY_PATH）が同じであることを、コンパイルのときに確かめる
#[cfg(feature = "webview-ui")]
const _: () = assert!(
    str_eq(approval_ui::APPROVAL_ENTRY, ENTRY_PATH),
    "build.rs の入口と ENTRY_PATH が違います"
);

/// const の文脈で使える、文字列の比較。
#[cfg_attr(not(feature = "webview-ui"), allow(dead_code))]
const fn str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// PR 1 の仮の画面（設計書の 14 の PR 1）。外のリンク・画像・同じオリジンの埋め込んでいない画像を並べ、
/// 外を読まない守りを実機で確かめる（`selftest webview --placeholder`）。
///
/// インラインのスクリプトとスタイルを使わない（[`CSP`] で読めないため）。見た目は WebView2 の既定のまま。
pub const PLACEHOLDER_ASSETS: &[Asset] = &[Asset {
    path: ENTRY_PATH,
    mime: "text/html; charset=utf-8",
    body: PLACEHOLDER_HTML.as_bytes(),
}];

const PLACEHOLDER_HTML: &str = "<!DOCTYPE html>
<html lang=\"ja\">
<head>
<meta charset=\"utf-8\">
<title>serk の承認（仮の画面）</title>
</head>
<body>
<h1>serk の承認（仮の画面）</h1>
<p>WebView2 の土台の確かめ用の画面です。承認や本人確認はしません。</p>
<ul>
<li><a href=\"https://example.com/\">外のページへのリンク</a>（開かないこと）</li>
<li><a href=\"https://example.com/\" target=\"_blank\">新しい窓で開くリンク</a>（開かないこと）</li>
<li><img src=\"https://example.com/favicon.ico\" alt=\"外の画像（出ないこと）\"></li>
<li><img src=\"/missing.png\" alt=\"同じオリジンの、埋め込んでいない画像（出ないこと。403 を返す）\"></li>
</ul>
<p>右クリックのメニュー、F12（DevTools）、F5（読み込み直し）、Ctrl+P（印刷）も効かないことを確かめてください。</p>
<p>確かめたら、窓を閉じてください。</p>
</body>
</html>
";

/// 要求への応え方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// 埋め込んだファイルを返す（200）。
    Serve(&'static Asset),
    /// 断る（403）。外の URL・知らないパス・形の違う URL。
    Deny,
}

/// `uri` の要求に、`assets` のどれを返すか、断るかを決める。
///
/// 返すのは、オリジンが [`ORIGIN`] と完全に一致し、パスが `assets` のどれかと完全に一致するときだけ。
/// クエリとフラグメントは見ない（付いていても同じファイルを返す）。ユーザー情報・ポート・大文字の
/// 違うオリジン・`..` を含むパスなど、少しでも形の違うものは断る。
pub fn route_request(uri: &str, assets: &'static [Asset]) -> Route {
    let Some(path) = same_origin_path(uri) else {
        return Route::Deny;
    };
    match assets.iter().find(|a| a.path == path) {
        Some(a) => Route::Serve(a),
        None => Route::Deny,
    }
}

/// `uri` へのナビゲーションを許すか。`first` は、まだ 1 回もナビゲーションを許していないとき `true`。
///
/// 許すのは、最初の 1 回の [`ENTRY_URL`] だけ。それ以外（2 回目以降、外の URL、同じオリジンの
/// ほかのパス、読み込み直し）はすべて取り消す。
pub fn allow_navigation(uri: &str, first: bool) -> bool {
    first && same_origin_path(uri) == Some(ENTRY_PATH)
}

/// `uri` が [`ORIGIN`] の URL なら、パス（クエリとフラグメントを除いたもの）を返す。
fn same_origin_path(uri: &str) -> Option<&str> {
    let rest = uri.strip_prefix(ORIGIN)?;
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    let path = &rest[..end];
    // ORIGIN のあとに `/` 以外（ポート `:443`、`.example` のような別のホスト、`@` など）が続くものは断る
    if !path.starts_with('/') {
        return None;
    }
    // 埋め込んだパスとの完全一致で比べるが、念のため、上へたどる形・エスケープ・バックスラッシュは断る
    if path.contains("..") || path.contains('%') || path.contains('\\') || path.contains("//") {
        return None;
    }
    Some(path)
}

/// WebView2 のユーザーデータのフォルダ（`%LOCALAPPDATA%\serk\webview2`）。
///
/// 既定（実行ファイルと同じフォルダ）は `Program Files` の下で書けないので、必ず指定する（設計書の 5-3）。
/// `local_app_data` は `%LOCALAPPDATA%` の値。空・相対パスなら `None`（作らない）。
pub fn user_data_folder(local_app_data: &str) -> Option<PathBuf> {
    if local_app_data.is_empty() || !is_windows_absolute(local_app_data) {
        return None;
    }
    let mut p = PathBuf::from(local_app_data);
    p.push("serk");
    p.push("webview2");
    Some(p)
}

/// ローダーのパス：実行ファイル `exe` と同じフォルダの [`LOADER_DLL`]。`exe` が絶対パスでなければ `None`。
pub fn loader_path(exe: &Path) -> Option<PathBuf> {
    let s = exe.to_str()?;
    if !is_windows_absolute(s) {
        return None;
    }
    let dir = exe.parent()?;
    Some(dir.join(LOADER_DLL))
}

/// ドライブ文字から始まる絶対パス（`C:\…`）か、UNC（`\\server\share\…`）か。
fn is_windows_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || p.starts_with("\\\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "webview-ui")]
    #[test]
    fn embedded_ui_is_served_from_the_origin() {
        assert!(APPROVAL_ASSETS.iter().any(|a| a.path == ENTRY_PATH));
        for a in APPROVAL_ASSETS {
            assert_eq!(
                route_request(&format!("{ORIGIN}{}", a.path), APPROVAL_ASSETS),
                Route::Serve(a)
            );
            assert!(!a.body.is_empty(), "{}", a.path);
        }
        assert_eq!(
            route_request(
                "https://approval.serk.invalid/.vite/manifest.json",
                APPROVAL_ASSETS
            ),
            Route::Deny,
            "マニフェストは埋め込まない"
        );
    }

    #[test]
    fn str_eq_compares_bytes() {
        assert!(str_eq("/approval.html", ENTRY_PATH));
        assert!(!str_eq("/approval.htm", ENTRY_PATH));
        assert!(!str_eq("/approval.htmx", ENTRY_PATH));
    }

    #[test]
    fn entry_url_is_origin_and_path() {
        assert_eq!(ENTRY_URL, format!("{ORIGIN}{ENTRY_PATH}"));
    }

    #[test]
    fn serves_only_embedded_paths_on_the_origin() {
        let a = &PLACEHOLDER_ASSETS[0];
        assert_eq!(
            route_request(ENTRY_URL, PLACEHOLDER_ASSETS),
            Route::Serve(a)
        );
        assert_eq!(
            route_request(&format!("{ENTRY_URL}?x=1#y"), PLACEHOLDER_ASSETS),
            Route::Serve(a)
        );
        for uri in [
            "https://example.com/",
            "https://example.com/favicon.ico",
            "http://approval.serk.invalid/approval.html",
            "https://approval.serk.invalid",
            "https://approval.serk.invalid/",
            "https://approval.serk.invalid/index.html",
            "https://approval.serk.invalid:443/approval.html",
            "https://approval.serk.invalid.example.com/approval.html",
            "https://approval.serk.invalid@example.com/approval.html",
            "https://APPROVAL.serk.invalid/approval.html",
            "https://approval.serk.invalid/../approval.html",
            "https://approval.serk.invalid/%61pproval.html",
            "https://approval.serk.invalid//approval.html",
            "https://approval.serk.invalid/x\\approval.html",
            "data:text/html,x",
            "about:blank",
            "",
        ] {
            assert_eq!(route_request(uri, PLACEHOLDER_ASSETS), Route::Deny, "{uri}");
        }
    }

    #[test]
    fn navigation_is_allowed_only_once_to_the_entry() {
        assert!(allow_navigation(ENTRY_URL, true));
        assert!(!allow_navigation(ENTRY_URL, false), "読み込み直し");
        assert!(!allow_navigation("https://example.com/", true));
        assert!(!allow_navigation(
            "https://approval.serk.invalid/other.html",
            true
        ));
        assert!(!allow_navigation("about:blank", true));
    }

    #[test]
    fn placeholder_has_no_inline_script_or_style() {
        // CSP でインラインのスクリプト・スタイル・イベント属性は読めないので、仮の画面にも書かない
        let html = PLACEHOLDER_HTML.to_ascii_lowercase();
        for bad in [
            "<script",
            "<style",
            " style=",
            " onclick=",
            " onload=",
            " onerror=",
        ] {
            assert!(!html.contains(bad), "{bad}");
        }
    }

    #[test]
    fn csp_blocks_outside_resources() {
        for d in [
            "default-src 'none'",
            "connect-src 'none'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
            "form-action 'none'",
        ] {
            assert!(CSP.contains(d), "{d}");
        }
        assert!(!CSP.contains("unsafe-inline") && !CSP.contains("unsafe-eval"));
    }

    #[test]
    fn user_data_folder_is_under_local_app_data() {
        assert_eq!(
            user_data_folder("C:\\Users\\u\\AppData\\Local"),
            Some(
                PathBuf::from("C:\\Users\\u\\AppData\\Local")
                    .join("serk")
                    .join("webview2")
            )
        );
        assert_eq!(user_data_folder(""), None);
        assert_eq!(user_data_folder("relative\\dir"), None);
    }

    #[test]
    fn loader_is_next_to_the_exe() {
        let exe = PathBuf::from("C:\\Program Files\\serk\\serk-approver.exe");
        let p = loader_path(&exe).expect("絶対パス");
        assert!(p.to_str().is_some_and(|s| s.ends_with(LOADER_DLL)));
        assert_eq!(loader_path(Path::new("serk-approver.exe")), None);
    }
}
