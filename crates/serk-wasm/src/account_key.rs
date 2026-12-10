//! Account Key まわりの、鍵束の外で使う関数を WebUI に出す（ADR 0017・0018。規則は `serk-core` の
//! `account_key` にだけある）。
//!
//! Account Key そのものは [`crate::Keyring`] の中にだけ持ち、JavaScript には渡さない。ここで返すのは、
//! PRF の入力（秘密ではない）、復旧キー（利用者が控えるもの）、Recovery Auth Key（サーバへ送るもの）、ID だけ。

use js_sys::{JsString, Uint8Array};
use serk_core::RecoveryKey;
use wasm_bindgen::prelude::*;

use crate::{copy_in, to_js_error};

/// PRF の入力（32 バイト）。`navigator.credentials.get()` の `extensions.prf.eval.first` に渡す。
#[wasm_bindgen]
pub fn prf_unlock_input() -> Uint8Array {
    Uint8Array::from(serk_core::prf_unlock_input().as_slice())
}

/// Account Key・復旧キーの ID（16 バイトの乱数の小文字の 16 進）を作る。
#[wasm_bindgen]
pub fn generate_key_id() -> Result<String, JsError> {
    serk_core::generate_key_id().map_err(to_js_error)
}

/// 新しい復旧キー（16 バイト）を作る。使い終わったら呼び出し側で `fill(0)` すること。
#[wasm_bindgen]
pub fn generate_recovery_key() -> Result<Uint8Array, JsError> {
    let key = RecoveryKey::generate().map_err(to_js_error)?;
    Ok(Uint8Array::from(key.as_bytes().as_slice()))
}

/// 16 バイトの復旧キーを `RK-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の形にする。長さが違えばエラー。
#[wasm_bindgen]
pub fn format_recovery_key(recovery_key: &Uint8Array) -> Result<JsString, JsError> {
    let bytes = copy_in(recovery_key);
    let key = RecoveryKey::from_slice(&bytes).map_err(to_js_error)?;
    Ok(JsString::from(key.to_text().as_str()))
}

/// 入力された復旧キーを 16 バイトに戻す。`RK` が無い・形が違えば `undefined`（入力はエラーに含めない）。
///
/// 返した `Uint8Array` は、使い終わったら呼び出し側で `fill(0)` すること。
#[wasm_bindgen]
pub fn parse_recovery_key(text: &JsString) -> Option<Uint8Array> {
    let chars = char::decode_utf16(text.iter()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER));
    let key = RecoveryKey::parse_chars(chars).ok()?;
    Some(Uint8Array::from(key.as_bytes().as_slice()))
}

/// 復旧キーと Secret Key から Recovery Auth Key（32 バイト）を作る（復旧を始めるとき・復旧キーを
/// 作るときにサーバへ送る。ADR 0018 の 2）。Recovery Wrap Key は返さない。
#[wasm_bindgen]
pub fn recovery_auth_key(
    recovery_key: &Uint8Array,
    secret_key: &Uint8Array,
) -> Result<Uint8Array, JsError> {
    let keys = crate::keyring::recovery_keys(recovery_key, secret_key)?;
    Ok(Uint8Array::from(keys.auth_key.as_bytes().as_slice()))
}
