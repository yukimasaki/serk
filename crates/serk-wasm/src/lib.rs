//! `serk-core` を WebUI（ブラウザ）から呼ぶための最小の `wasm-bindgen` ラッパー。
//!
//! 暗号処理は `serk-core` にだけ書き、このクレートでは型の変換とエラーの文字列化だけを行う。
//! エラーメッセージには秘密の値を含めない（`serk-core` のエラー型がそう設計されている）。

use serk_core::{Aad, Envelope, RecordKind, SymmetricKey};
use wasm_bindgen::prelude::*;

/// `serk-wasm` のバージョンを返す。
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

fn to_js_error(err: serk_core::Error) -> JsError {
    JsError::new(&err.to_string())
}

fn aad(vault_id: &str, item_id: &str, record_kind: &str) -> Result<Aad, serk_core::Error> {
    Ok(Aad::new(
        vault_id,
        item_id,
        record_kind.parse::<RecordKind>()?,
    ))
}

fn encrypt_inner(
    key: &[u8],
    plaintext: &[u8],
    vault_id: &str,
    item_id: &str,
    record_kind: &str,
) -> Result<String, serk_core::Error> {
    let key = SymmetricKey::from_slice(key)?;
    let env = serk_core::encrypt(&key, plaintext, &aad(vault_id, item_id, record_kind)?)?;
    Ok(env.to_string())
}

fn decrypt_inner(
    key: &[u8],
    envelope: &str,
    vault_id: &str,
    item_id: &str,
    record_kind: &str,
) -> Result<Vec<u8>, serk_core::Error> {
    let key = SymmetricKey::from_slice(key)?;
    let env: Envelope = envelope.parse()?;
    let pt = serk_core::decrypt(&key, &env, &aad(vault_id, item_id, record_kind)?)?;
    Ok(pt.as_bytes().to_vec())
}

/// 平文を暗号化し、`v1:xchacha20poly1305:...` 形式の文字列を返す。
///
/// `record_kind` は `item` / `history` / `vault-key` のいずれか。
#[wasm_bindgen]
pub fn encrypt(
    key: &[u8],
    plaintext: &[u8],
    vault_id: &str,
    item_id: &str,
    record_kind: &str,
) -> Result<String, JsError> {
    encrypt_inner(key, plaintext, vault_id, item_id, record_kind).map_err(to_js_error)
}

/// エンベロープ文字列を復号し、平文のバイト列を返す。
#[wasm_bindgen]
pub fn decrypt(
    key: &[u8],
    envelope: &str,
    vault_id: &str,
    item_id: &str,
    record_kind: &str,
) -> Result<Vec<u8>, JsError> {
    decrypt_inner(key, envelope, vault_id, item_id, record_kind).map_err(to_js_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serk_core::test_vectors::{ENVELOPE_VECTOR, decode_hex};

    #[test]
    fn decrypts_golden_vector() {
        let v = &ENVELOPE_VECTOR;
        let pt = decrypt_inner(
            &decode_hex(v.key_hex),
            v.envelope,
            v.vault_id,
            v.item_id,
            v.record_kind.as_str(),
        )
        .unwrap();
        assert_eq!(pt, v.plaintext.as_bytes());
    }

    #[test]
    fn round_trip_and_rejects_unknown_record_kind() {
        let key = [3u8; 32];
        let env = encrypt_inner(&key, b"hi", "v", "i", "history").unwrap();
        assert_eq!(
            decrypt_inner(&key, &env, "v", "i", "history").unwrap(),
            b"hi"
        );
        assert!(decrypt_inner(&key, &env, "v", "i", "item").is_err());
        assert!(encrypt_inner(&key, b"hi", "v", "i", "unknown").is_err());
    }
}
