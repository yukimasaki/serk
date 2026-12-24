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

mod account_encryption;
mod account_key;
mod first_stage;
mod kdf;
mod keyring;
mod secret_key;
mod totp;
mod transfer;
mod url_match;

pub use account_encryption::{AccountEncryptionBinding, AccountEncryptionKeyRecord};
pub use account_key::{
    format_recovery_key, generate_key_id, generate_recovery_key, parse_recovery_key,
    prf_unlock_input, recovery_auth_key,
};
pub use first_stage::KdfFirstStage;
pub use kdf::{check_base_kdf_cost, check_master_kdf_cost, generate_master_kdf_salt};
pub use keyring::{Keyring, WebuiPairing};
pub use secret_key::{
    format_secret_key, generate_secret_key, is_recovery_key_text, parse_secret_key,
};
pub use totp::totp_code;
pub use transfer::TransferKeypair;
pub use url_match::{
    is_item_url, match_item, match_url, public_suffix_list_version, registrable_domain,
};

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

/// 汎用の暗号化・復号に使う AAD。
///
/// 現行のアイテム（`item`）と履歴スナップショット（`item_revision`）は版番号を AAD に含める
/// 必要があるので、ここでは断る。現行のアイテムは `Keyring` の `encrypt_item` / `decrypt_item`、
/// 履歴は [`encrypt_revision`] / [`decrypt_revision`] を使わせる（ネイティブと同じ AAD にそろえるため）。
fn aad(vault_id: &str, item_id: &str, record_kind: &str) -> Result<Aad, serk_core::Error> {
    match record_kind.parse::<RecordKind>()? {
        RecordKind::Item => Err(serk_core::Error::MalformedEnvelope(
            "item は版番号つきの Keyring.encrypt_item / decrypt_item を使ってください",
        )),
        RecordKind::ItemRevision => Err(serk_core::Error::MalformedEnvelope(
            "item_revision は encrypt_revision / decrypt_revision を使ってください",
        )),
        RecordKind::AccountKeyWrap
        | RecordKind::AccountKeyPrfWrap
        | RecordKind::AccountKeyRecoveryWrap
        | RecordKind::AccountKeyPrfWrapV2
        | RecordKind::AccountKeyRecoveryWrapV2 => Err(serk_core::Error::MalformedEnvelope(
            "Account Key のラップは Keyring の Account Key の操作を使ってください",
        )),
        RecordKind::WebPairing => Err(serk_core::Error::MalformedEnvelope(
            "ペアリングには専用の Keyring の操作を使ってください",
        )),
        kind @ (RecordKind::VaultKeyWrap | RecordKind::VaultMetadata) => {
            Ok(Aad::new(vault_id, item_id, kind))
        }
    }
}

fn encrypt_with_aad(key: &[u8], plaintext: &[u8], aad: &Aad) -> Result<String, serk_core::Error> {
    let key = SymmetricKey::from_slice(key)?;
    Ok(serk_core::encrypt(&key, plaintext, aad)?.to_string())
}

fn decrypt_with_aad(key: &[u8], envelope: &str, aad: &Aad) -> Result<Plaintext, serk_core::Error> {
    let key = SymmetricKey::from_slice(key)?;
    let env: Envelope = envelope.parse()?;
    serk_core::decrypt(&key, &env, aad)
}

fn encrypt_inner(
    key: &[u8],
    plaintext: &[u8],
    vault_id: &str,
    item_id: &str,
    record_kind: &str,
) -> Result<String, serk_core::Error> {
    encrypt_with_aad(key, plaintext, &aad(vault_id, item_id, record_kind)?)
}

fn decrypt_inner(
    key: &[u8],
    envelope: &str,
    vault_id: &str,
    item_id: &str,
    record_kind: &str,
) -> Result<Plaintext, serk_core::Error> {
    decrypt_with_aad(key, envelope, &aad(vault_id, item_id, record_kind)?)
}

/// 平文を暗号化し、`v1:xchacha20poly1305:...` 形式の文字列を返す。
///
/// `record_kind` は `vault-key` / `vault-meta` のいずれか。現行のアイテムは `Keyring` の
/// `encrypt_item`、履歴スナップショットは [`encrypt_revision`] を使う。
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

/// 更新前の中身を履歴スナップショットとして暗号化する（ADR 0008）。
///
/// AAD に `record_kind = item_revision` と `revision_number`（更新前のアイテムの `revision`）を
/// 含める。ネイティブの `serk_core::encrypt_item_revision` と同じ AAD。
#[wasm_bindgen]
pub fn encrypt_revision(
    key: &Uint8Array,
    plaintext: &Uint8Array,
    vault_id: &str,
    item_id: &str,
    revision_number: u64,
) -> Result<String, JsError> {
    let key = copy_in(key);
    let plaintext = copy_in(plaintext);
    encrypt_with_aad(
        &key,
        &plaintext,
        &Aad::revision(vault_id, item_id, revision_number),
    )
    .map_err(to_js_error)
}

/// 履歴スナップショットを復号する。版番号が違えば失敗する。
#[wasm_bindgen]
pub fn decrypt_revision(
    key: &Uint8Array,
    envelope: &str,
    vault_id: &str,
    item_id: &str,
    revision_number: u64,
) -> Result<Uint8Array, JsError> {
    let key = copy_in(key);
    let plaintext = decrypt_with_aad(
        &key,
        envelope,
        &Aad::revision(vault_id, item_id, revision_number),
    )
    .map_err(to_js_error)?;
    Ok(Uint8Array::from(plaintext.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serk_core::test_vectors::{ENVELOPE_VECTOR, ITEM_VECTOR, REVISION_VECTOR, decode_hex};

    #[test]
    fn decrypts_golden_vector() {
        let v = &ENVELOPE_VECTOR;
        let key = decode_hex(v.key_hex);
        let pt = decrypt_with_aad(&key, v.envelope, &v.aad()).unwrap();
        assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());
        // 汎用の API では、版番号の無い現行のアイテムを扱わない。
        assert!(decrypt_inner(&key, v.envelope, v.vault_id, v.item_id, "item").is_err());
        assert!(encrypt_inner(&key, b"x", v.vault_id, v.item_id, "item").is_err());
    }

    #[test]
    fn decrypts_item_golden_vector_like_native() {
        let v = &ITEM_VECTOR;
        let key = decode_hex(v.key_hex);
        let revision = v.revision.unwrap();
        let pt = decrypt_with_aad(
            &key,
            v.envelope,
            &Aad::item(v.vault_id, v.item_id, revision),
        )
        .unwrap();
        assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());
        // 前の版・次の版としては読めない（巻き戻しの検知）。
        for other in [revision - 1, revision + 1] {
            let aad = Aad::item(v.vault_id, v.item_id, other);
            assert!(decrypt_with_aad(&key, v.envelope, &aad).is_err());
        }
    }

    #[test]
    fn round_trip_and_rejects_unknown_record_kind() {
        let key = [3u8; 32];
        let env = encrypt_inner(&key, b"hi", "v", "i", "vault-meta").unwrap();
        assert_eq!(
            decrypt_inner(&key, &env, "v", "i", "vault-meta")
                .unwrap()
                .as_bytes(),
            b"hi"
        );
        assert!(decrypt_inner(&key, &env, "v", "i", "item").is_err());
        assert!(encrypt_inner(&key, b"hi", "v", "i", "unknown").is_err());
        // 版番号の無い item_revision は作らせない。
        assert!(encrypt_inner(&key, b"hi", "v", "i", "item_revision").is_err());
    }

    #[test]
    fn decrypts_revision_golden_vector_like_native() {
        let v = &REVISION_VECTOR;
        let key = decode_hex(v.key_hex);
        let aad = Aad::revision(v.vault_id, v.item_id, v.revision.unwrap());
        let pt = decrypt_with_aad(&key, v.envelope, &aad).unwrap();
        assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());

        // ネイティブの履歴 API で作った暗号文を、同じ AAD で読める。
        let payload = serk_core::ItemPayload::new("login", "t");
        let sk = SymmetricKey::from_slice(&key).unwrap();
        let env = serk_core::encrypt_item_revision(&sk, "v", "i", 7, &payload).unwrap();
        let bytes = decrypt_with_aad(&key, &env.to_string(), &Aad::revision("v", "i", 7)).unwrap();
        assert!(!bytes.as_bytes().is_empty());
        assert!(decrypt_with_aad(&key, &env.to_string(), &Aad::revision("v", "i", 8)).is_err());
    }
}
