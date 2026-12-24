//! ブラウザ拡張の service worker と WebUI から呼ぶ、URL の照合（ADR 0014 の 3）。
//!
//! 照合の規則は `serk_core::url_match` にだけあり、ここでは型の変換だけを行う。
//! URL と一覧の版は秘密の値ではない。

use wasm_bindgen::prelude::*;

/// アイテムの URL 1 本をページの URL と照合する。
///
/// 戻り値は `"host"`（ホストが完全に一致）、`"domain"`（登録可能ドメインだけが一致）、
/// `undefined`（候補にしない）。解釈できない URL も候補にしない。
#[wasm_bindgen]
pub fn match_url(item_url: &str, host_only: bool, page_url: &str) -> Option<String> {
    serk_core::match_url(item_url, host_only, page_url).map(|m| m.as_str().to_owned())
}

/// アイテム（URL を複数持てる）を、フレームの列と照合する。
///
/// `frame_urls` は、トップのページから入力欄があるフレームまでの URL（トップ → … → 入力欄のフレーム）。
/// トップと別の origin のフレームがあるときは、すべてのフレームにホストが完全に一致する URL が
/// 同じアイテムにあるときだけ `"host"` を返す。戻り値の意味は [`match_url`] と同じ。
#[wasm_bindgen]
pub fn match_item(
    item_urls: Vec<String>,
    host_only: bool,
    frame_urls: Vec<String>,
) -> Option<String> {
    let urls: Vec<&str> = item_urls.iter().map(String::as_str).collect();
    let chain: Vec<&str> = frame_urls.iter().map(String::as_str).collect();
    serk_core::match_item(&urls, host_only, &chain).map(|m| m.as_str().to_owned())
}

/// アイテムの URL として照合に使える値か（`http`・`https` の URL か、`https://` を省いた URL）。
#[wasm_bindgen]
pub fn is_item_url(value: &str) -> bool {
    serk_core::is_item_url(value)
}

/// ホスト（ASCII の小文字）の登録可能ドメイン。求まらないときは `undefined`。
#[wasm_bindgen]
pub fn registrable_domain(host: &str) -> Option<String> {
    serk_core::registrable_domain(host)
}

/// 取り込んだ公開サフィックス一覧の版（取り込んだ時点の `VERSION`）。
#[wasm_bindgen]
pub fn public_suffix_list_version() -> String {
    serk_core::public_suffix_list_version().to_owned()
}
