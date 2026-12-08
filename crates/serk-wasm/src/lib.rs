//! `serk-core` を WebUI（ブラウザ）から呼ぶための最小の `wasm-bindgen` ラッパー。
//!
//! 暗号処理は `serk-core` にだけ書き、このクレートでは型の変換とエラーの文字列化だけを行う。
//! エラーメッセージには秘密の値を含めない（`serk-core` のエラー型がそう設計されている）。
//!
//! ## WASM メモリに残る秘密の値
//!
//! 引数を `&[u8]` や `Vec<u8>` で受けると、`wasm-bindgen` の生成コードが WASM メモリに
//! 転送用のコピーを作り、ゼロ化せずに解放する。戻り値を `Vec<u8>` で返す場合も同じ。
//! そこで鍵と平文は `Uint8Array`（JavaScript 側のオブジェクトへの参照）で受け渡し、
//! WASM メモリ上のコピーはこのクレートが `Zeroizing` / `Plaintext` で所有して、
//! 成功時もエラー時もドロップ時にゼロ化する。
//! JavaScript 側に返した平文の `Uint8Array` は、使い終わったら呼び出し側で `fill(0)` すること。

use js_sys::Uint8Array;
use serk_core::{Aad, Envelope, Plaintext, RecordKind, SymmetricKey};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// `serk-wasm` のバージョンを返す。
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

fn to_js_error(err: serk_core::Error) -> JsError {
    JsError::new(&err.to_string())
}

/// JavaScript の `Uint8Array` を、ドロップ時にゼロ化されるバッファへ写す。
fn copy_in(bytes: &Uint8Array) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(vec![0u8; bytes.length() as usize]);
    bytes.copy_to(buf.as_mut_slice());
    buf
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
) -> Result<Plaintext, serk_core::Error> {
    let key = SymmetricKey::from_slice(key)?;
    let env: Envelope = envelope.parse()?;
    serk_core::decrypt(&key, &env, &aad(vault_id, item_id, record_kind)?)
}

/// 平文を暗号化し、`v1:xchacha20poly1305:...` 形式の文字列を返す。
///
/// `record_kind` は `item` / `history` / `vault-key` のいずれか。
#[wasm_bindgen]
pub fn encrypt(
    key: &Uint8Array,
    plaintext: &Uint8Array,
    vault_id: &str,
    item_id: &str,
    record_kind: &str,
) -> Result<String, JsError> {
    let key = copy_in(key);
    let plaintext = copy_in(plaintext);
    encrypt_inner(&key, &plaintext, vault_id, item_id, record_kind).map_err(to_js_error)
}

/// エンベロープ文字列を復号し、平文を新しい `Uint8Array` で返す。
///
/// 平文は WASM メモリから JavaScript 側の新しいバッファへ直接写し、WASM 側のコピーはゼロ化する。
#[wasm_bindgen]
pub fn decrypt(
    key: &Uint8Array,
    envelope: &str,
    vault_id: &str,
    item_id: &str,
    record_kind: &str,
) -> Result<Uint8Array, JsError> {
    let key = copy_in(key);
    let plaintext =
        decrypt_inner(&key, envelope, vault_id, item_id, record_kind).map_err(to_js_error)?;
    Ok(Uint8Array::from(plaintext.as_bytes()))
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
        assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());
    }

    #[test]
    fn round_trip_and_rejects_unknown_record_kind() {
        let key = [3u8; 32];
        let env = encrypt_inner(&key, b"hi", "v", "i", "history").unwrap();
        assert_eq!(
            decrypt_inner(&key, &env, "v", "i", "history")
                .unwrap()
                .as_bytes(),
            b"hi"
        );
        assert!(decrypt_inner(&key, &env, "v", "i", "item").is_err());
        assert!(encrypt_inner(&key, b"hi", "v", "i", "unknown").is_err());
    }
}
