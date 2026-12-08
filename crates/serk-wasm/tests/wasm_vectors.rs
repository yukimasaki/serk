//! WASM 上で共通の golden vector を実行する（ADR 0003 / 0006）。
//!
//! `cargo test -p serk-wasm --target wasm32-unknown-unknown` で、Node.js 上の
//! `wasm-bindgen-test-runner` が実行する。ネイティブ向けのビルドでは空になる。

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used)]

use js_sys::Uint8Array;
use serk_core::test_vectors::{ENVELOPE_VECTOR, KDF_VECTOR, REVISION_VECTOR, decode_hex};
use serk_core::{Envelope, SecretKey, SymmetricKey, decrypt, derive_keys};
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
fn kdf_golden_vector() {
    let v = &KDF_VECTOR;
    let sk = SecretKey::from_slice(&decode_hex(v.secret_key_hex)).unwrap();
    let keys = derive_keys(v.password.as_bytes(), &sk, &v.params()).unwrap();
    assert_eq!(
        keys.master_key.as_bytes().to_vec(),
        decode_hex(v.master_key_hex)
    );
    assert_eq!(
        keys.auth_key.as_bytes().to_vec(),
        decode_hex(v.auth_key_hex)
    );
}

#[wasm_bindgen_test]
fn envelope_golden_vector() {
    let v = &ENVELOPE_VECTOR;
    let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
    let env =
        serk_core::envelope::encrypt_with_nonce(&key, &v.nonce(), v.plaintext.as_bytes(), &v.aad())
            .unwrap();
    assert_eq!(env.to_string(), v.envelope);

    let parsed: Envelope = v.envelope.parse().unwrap();
    let pt = decrypt(&key, &parsed, &v.aad()).unwrap();
    assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());
}

#[wasm_bindgen_test]
fn exported_api_decrypts_golden_vector_and_round_trips() {
    let v = &ENVELOPE_VECTOR;
    let key = Uint8Array::from(decode_hex(v.key_hex).as_slice());
    let pt = serk_wasm::decrypt(
        &key,
        v.envelope,
        v.vault_id,
        v.item_id,
        v.record_kind.as_str(),
    )
    .unwrap();
    assert_eq!(pt.to_vec(), v.plaintext.as_bytes());

    let input = Uint8Array::from(&b"round trip"[..]);
    let env = serk_wasm::encrypt(&key, &input, "vault", "item", "vault-meta").unwrap();
    let back = serk_wasm::decrypt(&key, &env, "vault", "item", "vault-meta").unwrap();
    assert_eq!(back.to_vec(), b"round trip");
    assert!(serk_wasm::decrypt(&key, &env, "vault", "item", "item").is_err());
}

#[wasm_bindgen_test]
fn revision_golden_vector() {
    let v = &REVISION_VECTOR;
    let sym = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
    let env =
        serk_core::envelope::encrypt_with_nonce(&sym, &v.nonce(), v.plaintext.as_bytes(), &v.aad())
            .unwrap();
    assert_eq!(env.to_string(), v.envelope);

    let key = Uint8Array::from(decode_hex(v.key_hex).as_slice());
    let revision = v.revision.unwrap();
    let pt =
        serk_wasm::decrypt_revision(&key, v.envelope, v.vault_id, v.item_id, revision).unwrap();
    assert_eq!(pt.to_vec(), v.plaintext.as_bytes());
    assert!(
        serk_wasm::decrypt_revision(&key, v.envelope, v.vault_id, v.item_id, revision + 1).is_err()
    );

    let input = Uint8Array::from(&b"snapshot"[..]);
    let env = serk_wasm::encrypt_revision(&key, &input, "vault", "item", 9).unwrap();
    let back = serk_wasm::decrypt_revision(&key, &env, "vault", "item", 9).unwrap();
    assert_eq!(back.to_vec(), b"snapshot");
}
