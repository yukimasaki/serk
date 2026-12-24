//! WASM 上で共通の golden vector を実行する（ADR 0003 / 0006）。
//!
//! `cargo test -p serk-wasm --target wasm32-unknown-unknown` で、Node.js 上の
//! `wasm-bindgen-test-runner` が実行する。ネイティブ向けのビルドでは空になる。

#![cfg(target_arch = "wasm32")]
#![allow(clippy::unwrap_used)]

use js_sys::{JsString, Uint8Array};
use serk_core::test_vectors::{
    ENVELOPE_VECTOR, ITEM_VECTOR, KDF_V2_VECTOR, KDF_VECTOR, REVISION_VECTOR,
    SECRET_KEY_TEXT_ACCEPTED, SECRET_KEY_TEXT_REJECTED, SECRET_KEY_TEXT_VECTORS, VAULT_KEY_VECTOR,
    decode_hex,
};
use serk_core::{
    Envelope, SecretKey, SymmetricKey, decrypt, derive_first_stage, derive_keys, derive_keys_v2,
};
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
fn kdf_v2_golden_vector() {
    let v1 = &KDF_VECTOR;
    let v = &KDF_V2_VECTOR;
    let sk = SecretKey::from_slice(&decode_hex(v1.secret_key_hex)).unwrap();
    let keys = derive_keys_v2(
        v1.password.as_bytes(),
        &sk,
        &v1.params(),
        &v.master_params(),
    )
    .unwrap();
    assert_eq!(
        keys.master_key.as_bytes().to_vec(),
        decode_hex(v.master_key_hex)
    );
    // Auth Key は v1 と同じ値。
    assert_eq!(
        keys.auth_key.as_bytes().to_vec(),
        decode_hex(v1.auth_key_hex)
    );

    let stage = derive_first_stage(v1.password.as_bytes(), &sk, &v1.params()).unwrap();
    assert_eq!(
        stage.master_key_v1().unwrap().as_bytes().to_vec(),
        decode_hex(v1.master_key_hex)
    );
}

fn first_stage() -> serk_wasm::KdfFirstStage {
    let v1 = &KDF_VECTOR;
    let p = v1.params();
    serk_wasm::KdfFirstStage::derive(
        &Uint8Array::from(v1.password.as_bytes()),
        &Uint8Array::from(decode_hex(v1.secret_key_hex).as_slice()),
        p.memory_kib,
        p.iterations,
        p.parallelism,
        &Uint8Array::from(p.salt.as_slice()),
    )
    .unwrap()
}

fn master_key(hex: &str) -> serk_core::MasterKey {
    serk_core::MasterKey::from_slice(&decode_hex(hex)).unwrap()
}

/// WebUI のログインの順：第 1 段 → Auth Key でログイン → 認証のあとに取った第 2 段のパラメータで鍵束。
/// パスワードを渡すのは第 1 段の 1 回だけで、ネイティブと同じ v1・v2 の Master Key になる。
#[wasm_bindgen_test]
fn first_stage_builds_keyrings_without_password_like_native() {
    let v1 = &KDF_VECTOR;
    let v = &KDF_V2_VECTOR;
    let m = v.master_params();
    let mut stage = first_stage();
    assert_eq!(
        stage.take_auth_key().unwrap().to_vec(),
        decode_hex(v1.auth_key_hex)
    );
    assert!(stage.take_auth_key().is_err());

    let keyring_v2 = |stage: &serk_wasm::KdfFirstStage, salt: &[u8]| {
        stage.keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(salt),
        )
    };

    // WASM でラップした Vault Key を、ネイティブの v2 の Master Key で取り出せる。v1 の鍵では開けない。
    let mut kr = keyring_v2(&stage, &m.salt).unwrap();
    let wrapped: Envelope = kr.create_vault_key("vault").unwrap().parse().unwrap();
    assert!(
        serk_core::unwrap_vault_key(&master_key(v.master_key_hex), "vault", 1, &wrapped).is_ok()
    );
    assert!(
        serk_core::unwrap_vault_key(&master_key(v1.master_key_hex), "vault", 1, &wrapped).is_err()
    );
    // 第 1 段から作った鍵束は Auth Key を持たない（第 1 段から一度だけ取り出す）。
    assert!(kr.take_auth_key().is_err());

    // 同じ第 1 段から、v1 の鍵束も、同じパラメータの v2 の鍵束も何度でも作れる。
    let mut kr1 = stage.keyring_v1().unwrap();
    let wrapped1: Envelope = kr1.create_vault_key("vault").unwrap().parse().unwrap();
    assert!(
        serk_core::unwrap_vault_key(&master_key(v1.master_key_hex), "vault", 1, &wrapped1).is_ok()
    );
    let mut again = keyring_v2(&stage, &m.salt).unwrap();
    assert!(again.unlock_vault("vault", 1, &wrapped.to_string()).is_ok());

    // 第 2 段のソルトが 16 バイトでなければ断る。
    assert!(keyring_v2(&stage, &m.salt[..15]).is_err());

    // 消したら、どの操作もできない。
    stage.clear();
    assert!(stage.keyring_v1().is_err());
    assert!(keyring_v2(&stage, &m.salt).is_err());
    assert!(stage.take_auth_key().is_err());
}

/// 第 2 段の切り替え（ADR 0012 の 4 節）：開いてある Vault Key を新しい Master Key でラップし直し、
/// 新しい Master Key を今の鍵束に移す。Vault Key は変わらない。
#[wasm_bindgen_test]
fn rewrap_into_new_master_and_adopt_it() {
    let v1 = &KDF_VECTOR;
    let v = &KDF_V2_VECTOR;
    let m = v.master_params();
    let stage = first_stage();
    let mut current = stage.keyring_v1().unwrap();
    let wrapped_v1 = current.create_vault_key("vault").unwrap();
    let item = current
        .encrypt_item(
            "vault",
            "item",
            1,
            &Uint8Array::from(
                br#"{"schema_version":1,"kind":"login","title":"t","tags":[],"notes":"","sections":[]}"#
                    .as_slice(),
            ),
        )
        .unwrap();
    let mut candidate = stage
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();

    // 鍵の世代は AAD に入れたまま、新しい（v2 の）Master Key でラップし直す。
    let rewrapped = current.rewrap_vault_for(&candidate, "vault", 1).unwrap();
    let env: Envelope = rewrapped.parse().unwrap();
    let native =
        serk_core::unwrap_vault_key(&master_key(v.master_key_hex), "vault", 1, &env).unwrap();
    let original: Envelope = wrapped_v1.parse().unwrap();
    assert!(
        serk_core::unwrap_vault_key(&master_key(v1.master_key_hex), "vault", 1, &original).unwrap()
            == native
    );
    assert!(serk_core::unwrap_vault_key(&master_key(v.master_key_hex), "vault", 2, &env).is_err());
    // 開いていない Vault はラップし直せない。
    assert!(current.rewrap_vault_for(&candidate, "other", 1).is_err());

    // 新しい Master Key を今の鍵束に移す。開いてある Vault Key はそのまま使え、新しいラップを開ける。
    current.adopt_master(&mut candidate).unwrap();
    assert!(!candidate.is_unlocked());
    assert!(current.decrypt_item("vault", "item", 1, &item).is_ok());
    current.close_vault("vault");
    assert!(current.unlock_vault("vault", 1, &rewrapped).is_ok());
    assert!(current.unlock_vault("vault", 1, &wrapped_v1).is_err());
    assert!(current.decrypt_item("vault", "item", 1, &item).is_ok());
    // 移し終えた（ロックされた）鍵束からは移せない。
    assert!(current.adopt_master(&mut candidate).is_err());
}

/// 作業領域を確保できないコストは、トラップせずにエラーを返す（wasm32 は 2 GiB の `Vec` を作れない）。
/// エラーのあとも、第 1 段の結果はそのまま使える。
#[wasm_bindgen_test]
fn unallocatable_cost_is_an_error_not_a_trap() {
    let stage = first_stage();
    let err = stage
        .keyring_v2(2 * 1024 * 1024, 1, 1, &Uint8Array::new_with_length(16))
        .err()
        .unwrap();
    let message = String::from(js_sys::Error::from(wasm_bindgen::JsValue::from(err)).message());
    assert_eq!(message, serk_core::Error::KeyDerivation.to_string());
    assert!(stage.keyring_v1().is_ok());

    let v = &KDF_V2_VECTOR;
    let sk = SecretKey::from_slice(&decode_hex(KDF_VECTOR.secret_key_hex)).unwrap();
    let mut m = v.master_params();
    m.memory_kib = 2 * 1024 * 1024;
    assert_eq!(
        derive_keys_v2(b"pw", &sk, &KDF_VECTOR.params(), &m).unwrap_err(),
        serk_core::Error::KeyDerivation
    );
}

#[wasm_bindgen_test]
fn exported_cost_checks_and_salt() {
    let min = serk_core::BASE_COST_RANGE.min;
    assert!(
        serk_wasm::check_base_kdf_cost(min.memory_kib, min.iterations, min.parallelism).is_ok()
    );
    assert!(
        serk_wasm::check_base_kdf_cost(min.memory_kib - 1, min.iterations, min.parallelism)
            .is_err()
    );
    let max = serk_core::MASTER_COST_RANGE.max;
    assert!(
        serk_wasm::check_master_kdf_cost(max.memory_kib, max.iterations, max.parallelism).is_ok()
    );
    assert!(
        serk_wasm::check_master_kdf_cost(max.memory_kib + 1, max.iterations, max.parallelism)
            .is_err()
    );
    let a = serk_wasm::generate_master_kdf_salt().unwrap().to_vec();
    let b = serk_wasm::generate_master_kdf_salt().unwrap().to_vec();
    assert_eq!(a.len(), 16);
    assert_ne!(a, b);
}

#[wasm_bindgen_test]
fn secret_key_text_golden_vectors() {
    for v in SECRET_KEY_TEXT_VECTORS {
        let bytes = decode_hex(v.secret_key_hex);
        let key = SecretKey::from_slice(&bytes).unwrap();
        assert_eq!(key.to_text().as_str(), v.text);
        assert_eq!(SecretKey::parse(v.text), Ok(key));
    }
    for (input, hex) in SECRET_KEY_TEXT_ACCEPTED {
        let key = SecretKey::parse(input).unwrap();
        assert_eq!(key.as_bytes().to_vec(), decode_hex(hex), "{input:?}");
    }
    for input in SECRET_KEY_TEXT_REJECTED {
        assert!(SecretKey::parse(input).is_err(), "{input:?}");
    }
}

/// WebUI が呼ぶ `format_secret_key` / `parse_secret_key`（`JsString` を 1 文字ずつ読む）も同じ結果になる。
#[wasm_bindgen_test]
fn exported_secret_key_text_follows_golden_vectors() {
    for v in SECRET_KEY_TEXT_VECTORS {
        let bytes = Uint8Array::from(decode_hex(v.secret_key_hex).as_slice());
        let text = serk_wasm::format_secret_key(&bytes).unwrap();
        assert_eq!(String::from(text), v.text);
        let back = serk_wasm::parse_secret_key(&JsString::from(v.text)).unwrap();
        assert_eq!(back.to_vec(), decode_hex(v.secret_key_hex));
    }
    for (input, hex) in SECRET_KEY_TEXT_ACCEPTED {
        let back = serk_wasm::parse_secret_key(&JsString::from(*input)).unwrap();
        assert_eq!(back.to_vec(), decode_hex(hex), "{input:?}");
    }
    for input in SECRET_KEY_TEXT_REJECTED {
        assert!(
            serk_wasm::parse_secret_key(&JsString::from(*input)).is_none(),
            "{input:?}"
        );
    }
    assert!(serk_wasm::format_secret_key(&Uint8Array::new_with_length(15)).is_err());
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
fn vault_metadata_golden_vectors() {
    use serk_core::test_vectors::VAULT_METADATA_VECTORS;
    for v in VAULT_METADATA_VECTORS {
        let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
        let env = serk_core::envelope::encrypt_with_nonce(
            &key,
            &v.nonce(),
            v.plaintext.as_bytes(),
            &v.aad(),
        )
        .unwrap();
        assert_eq!(env.to_string(), v.envelope, "{}", v.vault_id);
        let parsed: Envelope = v.envelope.parse().unwrap();
        let meta = serk_core::decrypt_vault_metadata(&key, v.vault_id, &parsed).unwrap();
        assert_eq!(meta.name, v.name);
        assert_eq!(meta.sensitive, v.sensitive);
        assert_eq!(
            serk_core::json::to_vec_zeroizing(&meta).unwrap().as_slice(),
            v.plaintext.as_bytes()
        );
    }
}

#[wasm_bindgen_test]
fn round_trip_vectors_keep_unknown_fields() {
    use serk_core::test_vectors::ROUND_TRIP_VECTORS;
    for v in ROUND_TRIP_VECTORS {
        let out = if v.kind == "vault-meta" {
            let m: serk_core::VaultMetadata = serde_json::from_str(v.plaintext).unwrap();
            serk_core::json::to_vec_zeroizing(&m).unwrap()
        } else {
            let p: serk_core::ItemPayload = serde_json::from_str(v.plaintext).unwrap();
            serk_core::json::to_vec_zeroizing(&p).unwrap()
        };
        assert_eq!(out.as_slice(), v.plaintext.as_bytes());
    }
}

#[wasm_bindgen_test]
fn exported_api_round_trips_and_refuses_unversioned_items() {
    let v = &ENVELOPE_VECTOR;
    let key = Uint8Array::from(decode_hex(v.key_hex).as_slice());
    // 現行のアイテムは版番号が要るので、汎用の API では扱わない。
    assert!(
        serk_wasm::decrypt(
            &key,
            v.envelope,
            v.vault_id,
            v.item_id,
            v.record_kind.as_str(),
        )
        .is_err()
    );

    let input = Uint8Array::from(&b"round trip"[..]);
    let env = serk_wasm::encrypt(&key, &input, "vault", "item", "vault-meta").unwrap();
    let back = serk_wasm::decrypt(&key, &env, "vault", "item", "vault-meta").unwrap();
    assert_eq!(back.to_vec(), b"round trip");
    assert!(serk_wasm::decrypt(&key, &env, "vault", "item", "item").is_err());
}

#[wasm_bindgen_test]
fn item_golden_vector() {
    let v = &ITEM_VECTOR;
    let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
    let env =
        serk_core::envelope::encrypt_with_nonce(&key, &v.nonce(), v.plaintext.as_bytes(), &v.aad())
            .unwrap();
    assert_eq!(env.to_string(), v.envelope);

    let parsed: Envelope = v.envelope.parse().unwrap();
    let revision = v.revision.unwrap();
    let pt = decrypt(&key, &parsed, &v.aad()).unwrap();
    assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());
    for other in [revision - 1, revision + 1] {
        let aad = serk_core::Aad::item(v.vault_id, v.item_id, other);
        assert!(decrypt(&key, &parsed, &aad).is_err());
    }
}

#[wasm_bindgen_test]
fn vault_key_golden_vector() {
    let v = &VAULT_KEY_VECTOR;
    let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
    let env =
        serk_core::envelope::encrypt_with_nonce(&key, &v.nonce(), v.plaintext.as_bytes(), &v.aad())
            .unwrap();
    assert_eq!(env.to_string(), v.envelope);
    let parsed: Envelope = v.envelope.parse().unwrap();
    let epoch = v.revision.unwrap();
    assert!(decrypt(&key, &parsed, &v.aad()).is_ok());
    for other in [epoch - 1, epoch + 1] {
        assert!(decrypt(&key, &parsed, &serk_core::Aad::vault_key(v.vault_id, other)).is_err());
    }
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

#[wasm_bindgen_test]
fn keyring_derives_golden_auth_key_and_round_trips_items() {
    let v = &KDF_VECTOR;
    let p = v.params();
    let password = Uint8Array::from(v.password.as_bytes());
    let secret = Uint8Array::from(decode_hex(v.secret_key_hex).as_slice());
    let salt = Uint8Array::from(p.salt.as_slice());
    let mut kr = serk_wasm::Keyring::derive(
        &password,
        &secret,
        p.memory_kib,
        p.iterations,
        p.parallelism,
        &salt,
    )
    .unwrap();
    // Auth Key はネイティブと同じ値で、一度だけ取り出せる。
    assert_eq!(
        kr.take_auth_key().unwrap().to_vec(),
        decode_hex(v.auth_key_hex)
    );
    assert!(kr.take_auth_key().is_err());

    let wrapped = kr.create_vault_key("vault").unwrap();
    // ネイティブの Master Key で取り出せる（CLI と互換）。
    let master = serk_core::MasterKey::from_slice(&decode_hex(v.master_key_hex)).unwrap();
    let env: Envelope = wrapped.parse().unwrap();
    assert!(serk_core::unwrap_vault_key(&master, "vault", 1, &env).is_ok());
    // 鍵の世代は 1 で、ほかの世代としては取り出せない。
    assert!(serk_core::unwrap_vault_key(&master, "vault", 2, &env).is_err());

    let meta = Uint8Array::from(&br#"{"name":"dev","description":""}"#[..]);
    let meta_env = kr.encrypt_vault_metadata("vault", &meta).unwrap();
    let back = kr.decrypt_vault_metadata("vault", &meta_env).unwrap();
    assert_eq!(back.to_vec(), br#"{"name":"dev","description":""}"#);
    // 高機密の印（#125）も、鍵束を通して書いて読める。偽の印は書かない。
    let marked = br#"{"name":"prod","description":"","sensitive":true}"#;
    let marked_env = kr
        .encrypt_vault_metadata("vault", &Uint8Array::from(&marked[..]))
        .unwrap();
    let back = kr.decrypt_vault_metadata("vault", &marked_env).unwrap();
    assert_eq!(back.to_vec(), marked);
    let unmarked = br#"{"name":"dev","description":"","sensitive":false}"#;
    let unmarked_env = kr
        .encrypt_vault_metadata("vault", &Uint8Array::from(&unmarked[..]))
        .unwrap();
    let back = kr.decrypt_vault_metadata("vault", &unmarked_env).unwrap();
    assert_eq!(back.to_vec(), br#"{"name":"dev","description":""}"#);

    let item = br#"{"schema_version":1,"kind":"login","title":"t","tags":["a"],"notes":"","sections":[{"name":"","fields":[{"name":"password","value":"p","type":"hidden","protected":false}]}]}"#;
    let item_env = kr
        .encrypt_item("vault", "item", 2, &Uint8Array::from(&item[..]))
        .unwrap();
    assert_eq!(
        kr.decrypt_item("vault", "item", 2, &item_env)
            .unwrap()
            .to_vec(),
        item.to_vec()
    );
    assert!(kr.decrypt_item("vault", "other", 2, &item_env).is_err());
    // 版番号 2 の暗号文を、版番号 3 の現行のアイテムとして返されたら読まない（巻き戻しの検知）。
    assert!(kr.decrypt_item("vault", "item", 3, &item_env).is_err());
    // 形の違う JSON は暗号化しない。
    assert!(
        kr.encrypt_item("vault", "item", 1, &Uint8Array::from(&b"{}"[..]))
            .is_err()
    );

    // CLI（ネイティブの serk-core）と WebUI（この鍵束）で、互いのアイテムを読める。
    let vk = serk_core::unwrap_vault_key(&master, "vault", 1, &env).unwrap();
    let payload: serk_core::ItemPayload = serde_json::from_slice(item).unwrap();
    let from_cli = serk_core::encrypt_item(&vk, "vault", "cli", 4, &payload).unwrap();
    let read = kr
        .decrypt_item("vault", "cli", 4, &from_cli.to_string())
        .unwrap()
        .to_vec();
    assert_eq!(
        serde_json::from_slice::<serk_core::ItemPayload>(&read).unwrap(),
        payload
    );
    assert!(
        kr.decrypt_item("vault", "cli", 5, &from_cli.to_string())
            .is_err()
    );
    let from_web: Envelope = item_env.parse().unwrap();
    assert_eq!(
        serk_core::decrypt_item(&vk, "vault", "item", 2, &from_web).unwrap(),
        payload
    );
    assert!(serk_core::decrypt_item(&vk, "vault", "item", 1, &from_web).is_err());

    let rev = kr
        .encrypt_item_revision("vault", "item", 3, &Uint8Array::from(&item[..]))
        .unwrap();
    assert!(kr.decrypt_item_revision("vault", "item", 3, &rev).is_ok());
    assert!(kr.decrypt_item_revision("vault", "item", 4, &rev).is_err());

    // ローテーション：平文を外に出さずに、新しい鍵で暗号化し直す。
    assert!(kr.reencrypt_item("r1", "item", 2, &item_env).is_err());
    let new_wrapped = kr.begin_rotation("r1", "vault", 2).unwrap();
    // 同じハンドルでは始め直せない（ほかのローテーションの鍵を置き換えない）。
    assert!(kr.begin_rotation("r1", "vault", 2).is_err());
    let new_env: Envelope = new_wrapped.parse().unwrap();
    let new_vk = serk_core::unwrap_vault_key(&master, "vault", 2, &new_env).unwrap();
    assert!(serk_core::unwrap_vault_key(&master, "vault", 1, &new_env).is_err());
    let re_item: Envelope = kr
        .reencrypt_item("r1", "item", 2, &item_env)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        serk_core::decrypt_item(&new_vk, "vault", "item", 2, &re_item).unwrap(),
        payload
    );
    assert!(serk_core::decrypt_item(&vk, "vault", "item", 2, &re_item).is_err());
    let re_rev: Envelope = kr
        .reencrypt_item_revision("r1", "item", 3, &rev)
        .unwrap()
        .parse()
        .unwrap();
    assert!(serk_core::decrypt_item_revision(&new_vk, "vault", "item", 3, &re_rev).is_ok());
    let re_meta: Envelope = kr
        .reencrypt_vault_metadata("r1", &meta_env)
        .unwrap()
        .parse()
        .unwrap();
    assert!(serk_core::decrypt_vault_metadata(&new_vk, "vault", &re_meta).is_ok());
    // 同じ Vault の 2 つ目のローテーションは別の鍵を持ち、1 つ目の鍵を置き換えない。
    let other_wrapped = kr.begin_rotation("r2", "vault", 2).unwrap();
    let again_first: Envelope = kr
        .reencrypt_item("r1", "item", 2, &item_env)
        .unwrap()
        .parse()
        .unwrap();
    assert!(serk_core::decrypt_item(&new_vk, "vault", "item", 2, &again_first).is_ok());
    // 切り替えの応答の確かめ：このローテーションの Vault・世代・鍵のときだけ合う。
    assert!(kr.rotation_matches("r1", "vault", 2, &new_wrapped).unwrap());
    assert!(
        !kr.rotation_matches("r1", "vault", 2, &other_wrapped)
            .unwrap()
    );
    assert!(!kr.rotation_matches("r1", "vault", 3, &new_wrapped).unwrap());
    assert!(!kr.rotation_matches("r1", "other", 2, &new_wrapped).unwrap());
    // 途中から続ける端末は、保留中のラップ済み鍵から同じ鍵を取り出す。
    kr.forget_rotation("r1");
    assert!(kr.reencrypt_item("r1", "item", 2, &item_env).is_err());
    kr.resume_rotation("r3", "vault", 2, &new_wrapped).unwrap();
    let again: Envelope = kr
        .reencrypt_item("r3", "item", 2, &item_env)
        .unwrap()
        .parse()
        .unwrap();
    assert!(serk_core::decrypt_item(&new_vk, "vault", "item", 2, &again).is_ok());
    // 違う世代としては続けられない。
    assert!(kr.resume_rotation("r4", "vault", 3, &new_wrapped).is_err());

    // 切り替えの応答が届く前に、同期で新しいラップ済み鍵を開き直しても（今の鍵だけを
    // 置き換える）、ローテーションの鍵は残り、切り替えの応答を確かめられる。
    kr.close_vault("vault");
    kr.unlock_vault("vault", 2, &new_wrapped).unwrap();
    assert!(kr.rotation_matches("r3", "vault", 2, &new_wrapped).unwrap());
    // Vault の削除では、ローテーションの鍵も捨てる。
    kr.forget_vault("vault");
    assert!(kr.rotation_matches("r3", "vault", 2, &new_wrapped).is_err());
    kr.unlock_vault("vault", 1, &wrapped).unwrap();

    // ロックしたら、どの操作もできない。
    kr.clear();
    assert!(!kr.is_unlocked());
    assert!(kr.decrypt_item("vault", "item", 2, &item_env).is_err());
    assert!(kr.unlock_vault("vault", 1, &wrapped).is_err());
}

#[wasm_bindgen_test]
fn url_match_golden_vectors() {
    use serk_core::test_vectors::URL_MATCH_VECTORS;
    for v in URL_MATCH_VECTORS {
        assert_eq!(
            serk_wasm::match_url(v.item, v.host_only, v.page).as_deref(),
            v.expected,
            "{} / host_only={} / {}",
            v.item,
            v.host_only,
            v.page
        );
    }
}

#[wasm_bindgen_test]
fn item_url_golden_vectors() {
    use serk_core::test_vectors::ITEM_URL_VECTORS;
    for (value, expected) in ITEM_URL_VECTORS {
        assert_eq!(serk_wasm::is_item_url(value), *expected, "{value:?}");
    }
}

#[wasm_bindgen_test]
fn frame_match_golden_vectors() {
    use serk_core::test_vectors::FRAME_MATCH_VECTORS;
    for v in FRAME_MATCH_VECTORS {
        let items = v.items.iter().map(|s| (*s).to_owned()).collect();
        let chain = v.chain.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            serk_wasm::match_item(items, v.host_only, chain).as_deref(),
            v.expected,
            "{:?} / {:?}",
            v.items,
            v.chain
        );
    }
}

#[wasm_bindgen_test]
fn registrable_domain_golden_vectors() {
    use serk_core::test_vectors::REGISTRABLE_DOMAIN_VECTORS;
    for v in REGISTRABLE_DOMAIN_VECTORS {
        assert_eq!(
            serk_wasm::registrable_domain(v.host).as_deref(),
            v.expected,
            "{}",
            v.host
        );
    }
    assert_eq!(
        serk_wasm::public_suffix_list_version(),
        serk_core::public_suffix_list_version()
    );
}

/// ブラウザ拡張の鍵束（ADR 0014 の 2・5）：Master Key を捨てたあとも選んだ Vault の鍵で読め、
/// 取り出した鍵を別の鍵束に戻しても同じ暗号文を読める。Master Key を持つ鍵束からは取り出せない。
#[wasm_bindgen_test]
fn vault_only_keyring_exports_and_imports_vault_keys() {
    let master = serk_core::MasterKey::from_bytes([7u8; 32]);
    let vk = serk_core::generate_vault_key().unwrap();
    let wrapped = serk_core::wrap_vault_key(&master, "vault", 3, &vk).unwrap();
    let payload: serk_core::ItemPayload = serde_json::from_slice(
        br#"{"schema_version":1,"kind":"login","title":"t","tags":[],"notes":"","sections":[]}"#,
    )
    .unwrap();
    let item_env = serk_core::encrypt_item(&vk, "vault", "item", 2, &payload)
        .unwrap()
        .to_string();

    let v = &KDF_VECTOR;
    let p = v.params();
    let mut kr = serk_wasm::Keyring::derive(
        &Uint8Array::from(v.password.as_bytes()),
        &Uint8Array::from(decode_hex(v.secret_key_hex).as_slice()),
        p.memory_kib,
        p.iterations,
        p.parallelism,
        &Uint8Array::from(p.salt.as_slice()),
    )
    .unwrap();
    // 導出した鍵束の Master Key ではこの Vault の鍵を開けないので、ネイティブで包み直す。
    let own_master = serk_core::MasterKey::from_slice(&decode_hex(v.master_key_hex)).unwrap();
    let own_wrapped = serk_core::wrap_vault_key(&own_master, "vault", 3, &vk).unwrap();
    assert!(kr.unlock_vault("vault", 3, &wrapped.to_string()).is_err());
    kr.unlock_vault("vault", 3, &own_wrapped.to_string())
        .unwrap();

    // Master Key を持つあいだは取り出せない（WebUI の鍵束からは取り出せない）。
    assert!(kr.export_vault_key("vault").is_err());
    assert!(
        kr.import_vault_key("other", &Uint8Array::new_with_length(32))
            .is_err()
    );

    kr.drop_master().unwrap();
    assert!(kr.is_vault_only());
    assert!(!kr.is_unlocked());
    assert!(kr.take_auth_key().is_err());
    // Master Key が無いので、Vault Key を開く・作ることはできない。
    assert!(
        kr.unlock_vault("vault", 3, &own_wrapped.to_string())
            .is_err()
    );
    assert!(kr.create_vault_key("new").is_err());
    assert!(kr.drop_master().is_err());
    // 開いてある鍵での復号はできる。
    assert!(kr.decrypt_item("vault", "item", 2, &item_env).is_ok());
    assert!(kr.export_vault_key("missing").is_err());

    let exported = kr.export_vault_key("vault").unwrap();
    assert_eq!(exported.to_vec(), vk.as_bytes().to_vec());

    let mut restored = serk_wasm::Keyring::vault_only();
    assert!(
        restored
            .decrypt_item("vault", "item", 2, &item_env)
            .is_err()
    );
    assert!(
        restored
            .import_vault_key("vault", &Uint8Array::new_with_length(31))
            .is_err()
    );
    restored.import_vault_key("vault", &exported).unwrap();
    assert!(restored.has_vault("vault"));
    assert!(restored.decrypt_item("vault", "item", 2, &item_env).is_ok());
    // 版番号の違う暗号文（巻き戻し）は、戻した鍵でも読まない。
    assert!(
        restored
            .decrypt_item("vault", "item", 1, &item_env)
            .is_err()
    );

    restored.forget_vault("vault");
    assert!(!restored.has_vault("vault"));
    restored.clear();
    assert!(!restored.is_vault_only());
    assert!(restored.import_vault_key("vault", &exported).is_err());
}

/// ワンタイムパスワード（TOTP）：ネイティブと同じ RFC 6238 のテストベクタを、WebUI が呼ぶ関数で確かめる。
#[wasm_bindgen_test]
fn totp_golden_vectors() {
    use js_sys::Reflect;
    use serk_core::test_vectors::{TOTP_REJECTED, TOTP_VECTORS};
    use wasm_bindgen::JsValue;
    for v in TOTP_VECTORS {
        let out = serk_wasm::totp_code(&JsString::from(v.input), v.unix_secs as f64).unwrap();
        let get = |k: &str| Reflect::get(&out, &JsValue::from_str(k)).unwrap();
        assert_eq!(
            get("code").as_string().as_deref(),
            Some(v.code),
            "{}",
            v.input
        );
        assert_eq!(get("remaining").as_f64(), Some(v.remaining as f64));
        assert_eq!(get("period").as_f64(), Some(30.0));
    }
    for (input, _) in TOTP_REJECTED {
        assert!(serk_wasm::totp_code(&JsString::from(*input), 59.0).is_err());
    }
    // ミリ秒の端数は切り捨てる。負の時刻は断る。
    let v = &TOTP_VECTORS[0];
    assert!(serk_wasm::totp_code(&JsString::from(v.input), v.unix_secs as f64 + 0.9).is_ok());
    assert!(serk_wasm::totp_code(&JsString::from(v.input), -1.0).is_err());
}

#[wasm_bindgen_test]
fn key_transfer_golden_vector() {
    use serk_core::test_vectors::key_transfer as tv;
    use serk_core::transfer::{
        TransferBindingV3, TransferSecret, wrap_for_recipient_v3_with_ephemeral,
    };
    let b = TransferBindingV3 {
        vault_id: tv::VAULT_ID,
        generation: tv::GENERATION,
        key_epoch: tv::KEY_EPOCH,
        request_nonce: tv::REQUEST_NONCE,
        origin: tv::ORIGIN,
        account_id: tv::ACCOUNT_ID,
    };
    let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
    let wrapped = wrap_for_recipient_v3_with_ephemeral(
        &TransferSecret::from_bytes(tv::SENDER_SECRET),
        &r.public_key(),
        &SymmetricKey::from_bytes(tv::VAULT_KEY),
        &tv::NONCE,
        &b,
    )
    .unwrap();
    assert_eq!(wrapped, tv::WRAPPED_V3);
    assert_eq!(
        r.unwrap_v3(tv::WRAPPED_V3, &b).unwrap().as_bytes(),
        &tv::VAULT_KEY
    );
    assert_eq!(
        serk_core::transfer::recipient_fingerprint(&r.public_key()),
        tv::RECIPIENT_FINGERPRINT
    );
}

#[wasm_bindgen_test]
fn local_checkpoint_golden_vector() {
    use serk_core::local_transfer::{PairingKey, Reply, pairing_slot, test_vector as v};
    use serk_core::test_vectors::account_key_vectors as a;

    let m = KDF_V2_VECTOR.master_params();
    let mut ring = first_stage()
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();
    ring.unlock_account_key_with_master(a::ACCOUNT_KEY_ID, a::MASTER_WRAP)
        .unwrap();
    let aad = serk_core::Aad::new(
        pairing_slot("https://example.com", v::ACCOUNT_ID).unwrap(),
        a::ACCOUNT_KEY_ID,
        serk_core::RecordKind::WebPairing,
    );
    let bytes: [u8; 32] = decode_hex(a::ACCOUNT_KEY_HEX).try_into().unwrap();
    let sealed = serk_core::encrypt(&SymmetricKey::from_bytes(bytes), &v::PAIRING, &aad)
        .unwrap()
        .to_string();
    let pending = v::pending().unwrap();
    let expected = serde_json::to_string(&pending.offer().request.scope).unwrap();
    ring.verify_local_offer(v::OFFER, &expected, &sealed, v::NOW)
        .unwrap();
    let reply: Reply = serde_json::from_str(
        &ring
            .seal_local_checkpoint(v::OFFER, &expected, &sealed, v::PIN, v::NOW)
            .unwrap(),
    )
    .unwrap();
    let pairing = PairingKey::from_slice(&v::PAIRING).unwrap();
    assert_eq!(
        pending
            .receive(&pairing, &reply, v::NOW)
            .unwrap()
            .as_slice(),
        v::PIN.as_bytes()
    );
    let fixed = serde_json::from_str(v::REPLY).unwrap();
    assert_eq!(
        v::pending()
            .unwrap()
            .receive(&pairing, &fixed, v::NOW)
            .unwrap()
            .as_slice(),
        v::PIN.as_bytes()
    );
}

/// #277：固定の vector の値で作った確認値（封じた K と receipt）を、WASM の鍵束が今までどおり扱える。
#[wasm_bindgen_test]
fn webui_pairing_golden_vector() {
    use serk_core::test_vectors::account_key_vectors as a;
    use serk_core::webui_pairing::test_vector as v;

    let m = KDF_V2_VECTOR.master_params();
    let mut ring = first_stage()
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();
    ring.unlock_account_key_with_master(a::ACCOUNT_KEY_ID, a::MASTER_WRAP)
        .unwrap();

    // ネイティブのテストと同じ vector：WebUI 側の文脈と、サービスの返事
    let response = v::browser().unwrap().respond(&v::reply()).unwrap();
    assert_eq!(response.code(), v::CODE);

    // K を今までと同じ形で封じ、WASM の鍵束で receipt を確かめる
    let ak = serk_core::AccountKey::from_slice(&decode_hex(a::ACCOUNT_KEY_HEX)).unwrap();
    let slot = serk_core::local_transfer::pairing_slot(v::ORIGIN, v::ACCOUNT_ID).unwrap();
    let aad = serk_core::Aad::new(slot, a::ACCOUNT_KEY_ID, serk_core::RecordKind::WebPairing);
    let sealed = serk_core::encrypt(
        &ak.as_symmetric_key(),
        response.pairing_key().as_bytes(),
        &aad,
    )
    .unwrap()
    .to_string();
    ring.verify_local_pairing(v::ORIGIN, v::ACCOUNT_ID, &sealed, v::RECEIPT)
        .unwrap();
    assert!(
        ring.verify_local_pairing(v::ORIGIN, v::ACCOUNT_ID, &sealed, &"A".repeat(43))
            .is_err()
    );
}

/// #277：WebuiPairing の入口（WASM）。K は JavaScript に返らず、Account Key で封じた中にだけある。
/// 鍵は毎回作るので、固定の vector ではなく、両側の値が一致することで確かめる。
#[wasm_bindgen_test]
fn webui_pairing_round_trip_through_wasm() {
    use js_sys::Reflect;
    use serk_core::test_vectors::account_key_vectors as a;
    use serk_core::webui_pairing::test_vector as v;
    use wasm_bindgen::JsCast;
    use wasm_bindgen::JsValue;

    let m = KDF_V2_VECTOR.master_params();
    let mut ring = first_stage()
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();
    ring.unlock_account_key_with_master(a::ACCOUNT_KEY_ID, a::MASTER_WRAP)
        .unwrap();

    let mut service = v::service().unwrap();
    let service_public = *service.service_public();
    let mut pairing = serk_wasm::WebuiPairing::begin(
        v::REQUEST_ID,
        v::ORIGIN,
        v::ACCOUNT_ID,
        &Uint8Array::from(service_public.as_slice()),
        v::REPLACE,
    )
    .unwrap();
    let commitment: [u8; 32] = pairing.commit().unwrap().to_vec().try_into().unwrap();
    let reply = service.commit(&commitment, v::NOW_MS).unwrap();
    let out = pairing
        .respond(&ring, &serde_json::to_string(&reply).unwrap())
        .unwrap();
    let get = |key: &str| Reflect::get(&out, &JsValue::from_str(key)).unwrap();
    let code = get("code").as_string().unwrap();
    assert_eq!(code.len(), 6);
    let browser_public: [u8; 32] = get("browser_public")
        .dyn_into::<Uint8Array>()
        .unwrap()
        .to_vec()
        .try_into()
        .unwrap();
    let browser_random: [u8; 32] = get("browser_random")
        .dyn_into::<Uint8Array>()
        .unwrap()
        .to_vec()
        .try_into()
        .unwrap();
    let sealed = get("sealed").as_string().unwrap();

    // サービス側は同じ T・K・コードになる
    let verified = service
        .reveal(&browser_public, &browser_random, v::NOW_MS)
        .unwrap();
    assert_eq!(verified.code(), code);

    // 封じた K を開くと、サービス側の K と同じ。その receipt が WASM で確かめられる。
    let ak = serk_core::AccountKey::from_slice(&decode_hex(a::ACCOUNT_KEY_HEX)).unwrap();
    let slot = serk_core::local_transfer::pairing_slot(v::ORIGIN, v::ACCOUNT_ID).unwrap();
    let aad = serk_core::Aad::new(slot, a::ACCOUNT_KEY_ID, serk_core::RecordKind::WebPairing);
    let envelope = sealed.parse::<Envelope>().unwrap();
    let key = serk_core::decrypt(&ak.as_symmetric_key(), &envelope, &aad).unwrap();
    assert_eq!(key.as_bytes(), verified.pairing_key().as_bytes());
    ring.verify_local_pairing(
        v::ORIGIN,
        v::ACCOUNT_ID,
        &sealed,
        &verified
            .pairing_key()
            .receipt(v::ORIGIN, v::ACCOUNT_ID)
            .unwrap(),
    )
    .unwrap();

    // 期待する B と違う返事は断り、そのあとは使えない（何も保存しない）。
    let mut again = serk_wasm::WebuiPairing::begin(
        v::REQUEST_ID,
        v::ORIGIN,
        v::ACCOUNT_ID,
        &Uint8Array::from(service_public.as_slice()),
        v::REPLACE,
    )
    .unwrap();
    let mut wrong = reply;
    wrong.service_public = format!("A{}", &wrong.service_public[1..]);
    assert!(
        again
            .respond(&ring, &serde_json::to_string(&wrong).unwrap())
            .is_err()
    );
    assert!(again.commit().is_err());

    // 取りやめると捨てる。
    let mut discarded = serk_wasm::WebuiPairing::begin(
        v::REQUEST_ID,
        v::ORIGIN,
        v::ACCOUNT_ID,
        &Uint8Array::from(service_public.as_slice()),
        v::REPLACE,
    )
    .unwrap();
    discarded.clear();
    assert!(discarded.commit().is_err());
}

#[wasm_bindgen_test]
fn transferred_vault_key_opens_only_in_a_vault_only_keyring() {
    use serk_core::transfer::{TransferBindingV3, wrap_for_recipient_v3};
    const ORIGIN: &str = "https://serk.example.com";
    const ACCOUNT: &str = "account";
    let vk = serk_core::generate_vault_key().unwrap();
    let payload: serk_core::ItemPayload = serde_json::from_slice(
        br#"{"schema_version":1,"kind":"login","title":"t","tags":[],"notes":"","sections":[]}"#,
    )
    .unwrap();
    let item_env = serk_core::encrypt_item(&vk, "vault", "item", 2, &payload)
        .unwrap()
        .to_string();
    let mut pair = serk_wasm::TransferKeypair::new().unwrap();
    let public: [u8; 32] = pair.public_key().unwrap().to_vec().try_into().unwrap();
    assert_eq!(
        pair.fingerprint().unwrap(),
        serk_core::transfer::recipient_fingerprint(&public)
    );
    let b = TransferBindingV3 {
        vault_id: "vault",
        generation: 1,
        key_epoch: 4,
        request_nonce: "n1",
        origin: ORIGIN,
        account_id: ACCOUNT,
    };
    let wrapped = wrap_for_recipient_v3(&public, &vk, &b).unwrap();

    let mut kr = serk_wasm::Keyring::vault_only();
    // 包んだときと違う値では開かない
    assert!(
        kr.import_transferred_v3(&pair, "vault", 1, 3, "n1", ORIGIN, ACCOUNT, &wrapped)
            .is_err()
    );
    assert!(
        kr.import_transferred_v3(&pair, "vault", 2, 4, "n1", ORIGIN, ACCOUNT, &wrapped)
            .is_err()
    );
    assert!(
        kr.import_transferred_v3(&pair, "vault", 1, 4, "n2", ORIGIN, ACCOUNT, &wrapped)
            .is_err()
    );
    assert!(
        kr.import_transferred_v3(&pair, "other", 1, 4, "n1", ORIGIN, ACCOUNT, &wrapped)
            .is_err()
    );
    for (origin, account) in [
        ("https://other.example.com", ACCOUNT),
        (ORIGIN, "other"),
        ("https://serk.example.coma", "ccount"),
        ("", ACCOUNT),
        (ORIGIN, ""),
    ] {
        assert!(
            kr.import_transferred_v3(&pair, "vault", 1, 4, "n1", origin, account, &wrapped)
                .is_err()
        );
    }
    let v1 = wrapped.replacen("v3:", "v1:", 1);
    assert!(
        kr.import_transferred_v3(&pair, "vault", 1, 4, "n1", ORIGIN, ACCOUNT, &v1)
            .is_err()
    );
    assert!(!kr.has_vault("vault"));
    kr.import_transferred_v3(&pair, "vault", 1, 4, "n1", ORIGIN, ACCOUNT, &wrapped)
        .unwrap();
    assert!(kr.decrypt_item("vault", "item", 2, &item_env).is_ok());

    // 別の鍵の組では開かない
    let other = serk_wasm::TransferKeypair::new().unwrap();
    let mut kr2 = serk_wasm::Keyring::vault_only();
    assert!(
        kr2.import_transferred_v3(&other, "vault", 1, 4, "n1", ORIGIN, ACCOUNT, &wrapped)
            .is_err()
    );

    // 捨てた鍵の組では開かない
    pair.clear();
    assert!(pair.public_key().is_err());
    assert!(
        kr2.import_transferred_v3(&pair, "vault", 1, 4, "n1", ORIGIN, ACCOUNT, &wrapped)
            .is_err()
    );

    // Master Key を持つ鍵束（WebUI）には入れない
    let v = &KDF_VECTOR;
    let p = v.params();
    let mut full = serk_wasm::Keyring::derive(
        &Uint8Array::from(v.password.as_bytes()),
        &Uint8Array::from(decode_hex(v.secret_key_hex).as_slice()),
        p.memory_kib,
        p.iterations,
        p.parallelism,
        &Uint8Array::from(p.salt.as_slice()),
    )
    .unwrap();
    let pair2 = serk_wasm::TransferKeypair::new().unwrap();
    let public2: [u8; 32] = pair2.public_key().unwrap().to_vec().try_into().unwrap();
    let wrapped2 = wrap_for_recipient_v3(&public2, &vk, &b).unwrap();
    assert!(
        full.import_transferred_v3(&pair2, "vault", 1, 4, "n1", ORIGIN, ACCOUNT, &wrapped2)
            .is_err()
    );
}

/// Account Key と、それを包む 3 つの鍵（ADR 0017・0018）。ネイティブと同じ golden vector を、
/// `serk-core` の関数と WebUI に出した関数（鍵束）の両方で確かめる。
#[wasm_bindgen_test]
fn account_key_golden_vectors() {
    use serk_core::envelope::{Aad, RecordKind, encrypt_with_nonce};
    use serk_core::test_vectors::account_key_vectors as v;
    use serk_core::{AccountKey, AccountKeyWrapFormat, PrfOutput, RecoveryKey};

    let sk_bytes = decode_hex(KDF_VECTOR.secret_key_hex);
    let sk = SecretKey::from_slice(&sk_bytes).unwrap();
    let master = master_key(KDF_V2_VECTOR.master_key_hex);
    let ak = AccountKey::from_slice(&decode_hex(v::ACCOUNT_KEY_HEX)).unwrap();

    // serk-core の関数が WASM でもネイティブと同じ値になる
    let again = encrypt_with_nonce(
        &master.as_symmetric_key(),
        &v::nonce(v::MASTER_WRAP_NONCE_START),
        ak.as_bytes(),
        &Aad::new("", v::ACCOUNT_KEY_ID, RecordKind::AccountKeyWrap),
    )
    .unwrap();
    assert_eq!(again.to_string(), v::MASTER_WRAP);
    for (key, nonce, plaintext, aad, expected) in [
        (
            ak.as_symmetric_key(),
            v::VAULT_WRAP_NONCE_START,
            v::VAULT_KEY.to_vec(),
            Aad::vault_key(v::VAULT_ID, v::KEY_EPOCH),
            v::VAULT_WRAP,
        ),
        (
            serk_core::SymmetricKey::from_slice(&decode_hex(v::PRF_WRAP_KEY_HEX)).unwrap(),
            v::PRF_WRAP_NONCE_START,
            ak.as_bytes().to_vec(),
            Aad::new("", v::CREDENTIAL_ID_B64, RecordKind::AccountKeyPrfWrap),
            v::PRF_WRAP,
        ),
        (
            serk_core::SymmetricKey::from_slice(&decode_hex(v::RECOVERY_WRAP_KEY_HEX)).unwrap(),
            v::RECOVERY_WRAP_NONCE_START,
            ak.as_bytes().to_vec(),
            Aad::new("", v::RECOVERY_KEY_ID, RecordKind::AccountKeyRecoveryWrap),
            v::RECOVERY_WRAP,
        ),
        (
            serk_core::SymmetricKey::from_slice(&decode_hex(v::PRF_WRAP_KEY_HEX)).unwrap(),
            v::PRF_WRAP_V2_NONCE_START,
            ak.as_bytes().to_vec(),
            Aad::new(
                v::ACCOUNT_KEY_ID,
                v::CREDENTIAL_ID_B64,
                RecordKind::AccountKeyPrfWrapV2,
            ),
            v::PRF_WRAP_V2,
        ),
        (
            serk_core::SymmetricKey::from_slice(&decode_hex(v::RECOVERY_WRAP_KEY_HEX)).unwrap(),
            v::RECOVERY_WRAP_V2_NONCE_START,
            ak.as_bytes().to_vec(),
            Aad::new(
                v::ACCOUNT_KEY_ID,
                v::RECOVERY_KEY_ID,
                RecordKind::AccountKeyRecoveryWrapV2,
            ),
            v::RECOVERY_WRAP_V2,
        ),
    ] {
        let env = encrypt_with_nonce(&key, &v::nonce(nonce), &plaintext, &aad).unwrap();
        assert_eq!(env.to_string(), expected);
    }
    assert_eq!(
        serk_core::prf_unlock_input().to_vec(),
        decode_hex(v::PRF_UNLOCK_INPUT_HEX)
    );
    let cred = decode_hex(v::CREDENTIAL_ID_HEX);
    let prf_bytes = decode_hex(v::PRF_OUTPUT_HEX);
    let wk =
        serk_core::derive_prf_wrap_key(&PrfOutput::from_slice(&prf_bytes).unwrap(), &sk, &cred)
            .unwrap();
    assert_eq!(wk.as_bytes().to_vec(), decode_hex(v::PRF_WRAP_KEY_HEX));
    let rk_bytes = decode_hex(v::RECOVERY_KEY_HEX);
    let rk = RecoveryKey::from_slice(&rk_bytes).unwrap();
    let keys = serk_core::derive_recovery_keys(&rk, &sk).unwrap();
    assert_eq!(
        keys.wrap_key.as_bytes().to_vec(),
        decode_hex(v::RECOVERY_WRAP_KEY_HEX)
    );
    assert_eq!(
        keys.auth_key.as_bytes().to_vec(),
        decode_hex(v::RECOVERY_AUTH_KEY_HEX)
    );

    // WebUI に出した関数
    assert_eq!(
        serk_wasm::prf_unlock_input().to_vec(),
        decode_hex(v::PRF_UNLOCK_INPUT_HEX)
    );
    let rk_js = Uint8Array::from(rk_bytes.as_slice());
    let sk_js = Uint8Array::from(sk_bytes.as_slice());
    let text = serk_wasm::format_recovery_key(&rk_js).unwrap();
    assert_eq!(String::from(text), v::RECOVERY_KEY_TEXT);
    assert_eq!(
        serk_wasm::parse_recovery_key(&JsString::from(v::RECOVERY_KEY_TEXT))
            .unwrap()
            .to_vec(),
        rk_bytes
    );
    assert!(serk_wasm::parse_recovery_key(&JsString::from(&v::RECOVERY_KEY_TEXT[3..])).is_none());
    assert!(serk_wasm::is_recovery_key_text(&JsString::from(
        v::RECOVERY_KEY_TEXT
    )));
    let expanded = JsString::from(v::RECOVERY_KEY_TEXT_WITH_EXPANSION);
    assert!(serk_wasm::is_recovery_key_text(&expanded));
    assert!(serk_wasm::parse_recovery_key(&expanded).is_some());
    let secret_starting_with_rk = JsString::from(v::SECRET_KEY_STARTING_WITH_RK);
    assert!(!serk_wasm::is_recovery_key_text(&secret_starting_with_rk));
    assert!(serk_wasm::parse_secret_key(&secret_starting_with_rk).is_some());
    assert!(serk_wasm::recovery_auth_key(&sk_js, &sk_js).is_err());
    assert_eq!(
        serk_wasm::recovery_auth_key(&rk_js, &sk_js)
            .unwrap()
            .to_vec(),
        decode_hex(v::RECOVERY_AUTH_KEY_HEX)
    );
    assert_eq!(serk_wasm::generate_key_id().unwrap().len(), 32);

    // 鍵束：v2 の Master Key で包んだ Account Key を開き、Account Key でラップした Vault Key を開く
    let m = KDF_V2_VECTOR.master_params();
    let stage = first_stage();
    let mut kr = stage
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();
    kr.unlock_account_key_with_master(v::ACCOUNT_KEY_ID, v::MASTER_WRAP)
        .unwrap();
    assert_eq!(kr.account_key_id().as_deref(), Some(v::ACCOUNT_KEY_ID));
    kr.unlock_vault_with_account_key(v::VAULT_ID, v::KEY_EPOCH, v::VAULT_WRAP)
        .unwrap();
    assert!(
        kr.unlock_vault_with_account_key(v::VAULT_ID, v::KEY_EPOCH + 1, v::VAULT_WRAP)
            .is_err()
    );

    // 鍵束で包み直したものを、ネイティブの関数で開ける
    let cred_js = Uint8Array::from(cred.as_slice());
    let prf_js = Uint8Array::from(prf_bytes.as_slice());
    let prf_wrapped: Envelope = kr
        .wrap_account_key_with_prf(&prf_js, &sk_js, &cred_js)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        serk_core::unwrap_account_key_with_prf(&wk, &cred, v::ACCOUNT_KEY_ID, &prf_wrapped)
            .unwrap(),
        (ak.clone(), AccountKeyWrapFormat::V2)
    );
    let rec_wrapped: Envelope = kr
        .wrap_account_key_with_recovery(&rk_js, &sk_js, v::RECOVERY_KEY_ID)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        serk_core::unwrap_account_key_with_recovery(
            &keys.wrap_key,
            v::RECOVERY_KEY_ID,
            v::ACCOUNT_KEY_ID,
            &rec_wrapped
        )
        .unwrap(),
        (ak.clone(), AccountKeyWrapFormat::V2)
    );
    let master_wrapped: Envelope = kr.wrap_account_key_for(&kr).unwrap().parse().unwrap();
    assert_eq!(
        serk_core::unwrap_account_key_with_master(&master, v::ACCOUNT_KEY_ID, &master_wrapped)
            .unwrap(),
        ak
    );
    let vault_rewrapped: Envelope = kr
        .rewrap_vault_with_account_key(v::VAULT_ID, v::KEY_EPOCH)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        serk_core::unwrap_vault_key_with_account_key(
            &ak,
            v::VAULT_ID,
            v::KEY_EPOCH,
            &vault_rewrapped
        )
        .unwrap()
        .as_bytes(),
        v::VAULT_KEY
    );

    // Master Key の無い鍵束で、PRF と復旧キーから Account Key を開き、Vault を開ける
    let mut by_prf = serk_wasm::Keyring::empty();
    assert!(!by_prf.is_unlocked());
    by_prf
        .unlock_account_key_with_prf(&prf_js, &sk_js, &cred_js, v::ACCOUNT_KEY_ID, v::PRF_WRAP)
        .unwrap();
    assert!(by_prf.is_unlocked());
    by_prf
        .unlock_vault_with_account_key(v::VAULT_ID, v::KEY_EPOCH, v::VAULT_WRAP)
        .unwrap();
    // 別のクレデンシャル ID では開けない
    let mut other = serk_wasm::Keyring::empty();
    assert!(
        other
            .unlock_account_key_with_prf(
                &prf_js,
                &sk_js,
                &Uint8Array::from(&b"other"[..]),
                v::ACCOUNT_KEY_ID,
                v::PRF_WRAP
            )
            .is_err()
    );
    let mut by_rec = serk_wasm::Keyring::empty();
    by_rec
        .unlock_account_key_with_recovery(
            &rk_js,
            &sk_js,
            v::RECOVERY_KEY_ID,
            v::ACCOUNT_KEY_ID,
            v::RECOVERY_WRAP,
        )
        .unwrap();
    by_rec
        .unlock_vault_with_account_key(v::VAULT_ID, v::KEY_EPOCH, v::VAULT_WRAP)
        .unwrap();
    by_rec.clear();
    assert!(!by_rec.is_unlocked());
    assert!(by_rec.account_key_id().is_none());

    assert!(by_prf.has_vault(v::VAULT_ID));
    assert!(!by_prf.has_master_key());
    // 違う recovery_key_id では開けない
    assert!(
        serk_wasm::Keyring::empty()
            .unlock_account_key_with_recovery(
                &rk_js,
                &sk_js,
                v::ACCOUNT_KEY_ID,
                v::ACCOUNT_KEY_ID,
                v::RECOVERY_WRAP,
            )
            .is_err()
    );
    // 別の ID の Account Key には置き換えない
    assert!(
        by_prf
            .unlock_account_key_with_prf(&prf_js, &sk_js, &cred_js, "other-id", v::PRF_WRAP)
            .is_err()
    );

    // 版 2 の鍵束（Account Key を持つ）では、Vault Key を Master Key で包む操作を断り、
    // ローテーションの新しい鍵は Account Key で包む
    assert!(kr.create_vault_key("vault-new").is_err());
    assert!(kr.rewrap_vault_for(&kr, v::VAULT_ID, v::KEY_EPOCH).is_err());
    let rot: Envelope = kr
        .begin_rotation("h1", v::VAULT_ID, v::KEY_EPOCH + 1)
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        serk_core::unwrap_vault_key_with_account_key(&ak, v::VAULT_ID, v::KEY_EPOCH + 1, &rot)
            .is_ok()
    );
    assert!(serk_core::unwrap_vault_key(&master, v::VAULT_ID, v::KEY_EPOCH + 1, &rot).is_err());
    assert!(
        kr.rotation_matches("h1", v::VAULT_ID, v::KEY_EPOCH + 1, &rot.to_string())
            .unwrap()
    );
    let created: Envelope = kr
        .create_vault_key_with_account_key("vault-new")
        .unwrap()
        .parse()
        .unwrap();
    assert!(serk_core::unwrap_vault_key_with_account_key(&ak, "vault-new", 1, &created).is_ok());

    // Vault Key だけの鍵束にしたら Account Key も捨てる
    kr.drop_master().unwrap();
    assert!(kr.account_key_id().is_none());
    assert!(
        kr.unlock_account_key_with_prf(&prf_js, &sk_js, &cred_js, v::ACCOUNT_KEY_ID, v::PRF_WRAP)
            .is_err()
    );

    // 汎用の encrypt は Account Key のラップの種類を受け付けない
    assert!(
        serk_wasm::encrypt(
            &Uint8Array::from(&[0u8; 32][..]),
            &Uint8Array::from(&b"x"[..]),
            "",
            "id",
            "account_key"
        )
        .is_err()
    );
}

/// 版 1 → 版 2 の切り替えの途中（Master Key と保留の Account Key を持ち、Vault は Master Key で
/// ラップされたまま）と、切り替えに失敗したあと・確定したあとの鍵束（ADR 0017 の 1）。
#[wasm_bindgen_test]
fn account_key_switch_keeps_version_1_until_committed() {
    let master = master_key(KDF_V2_VECTOR.master_key_hex);
    let m = KDF_V2_VECTOR.master_params();
    let stage = first_stage();
    let mut kr = stage
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();
    // 版 1 の Vault と、版 1 で始めたローテーション
    let v1_wrapped = kr.create_vault_key("vault").unwrap();
    let rot_v1: Envelope = kr
        .begin_rotation("r1", "vault", 2)
        .unwrap()
        .parse()
        .unwrap();
    assert!(serk_core::unwrap_vault_key(&master, "vault", 2, &rot_v1).is_ok());

    // 切り替えを始める：Account Key は保留で、鍵束は版 1 のまま
    let id = kr.create_account_key().unwrap();
    assert!(kr.create_account_key().is_err());
    assert_eq!(kr.pending_account_key_id().as_deref(), Some(id.as_str()));
    assert!(kr.account_key_id().is_none());
    // 保留のあいだも、Master Key で包む操作は使える
    let other: Envelope = kr.create_vault_key("vault-2").unwrap().parse().unwrap();
    assert!(serk_core::unwrap_vault_key(&master, "vault-2", 1, &other).is_ok());
    assert!(kr.rewrap_vault_for(&kr, "vault", 1).is_ok());
    let rot_mid: Envelope = kr
        .begin_rotation("r2", "vault-2", 2)
        .unwrap()
        .parse()
        .unwrap();
    assert!(serk_core::unwrap_vault_key(&master, "vault-2", 2, &rot_mid).is_ok());
    // 切り替えに送るラップは、切り替え用のメソッドで保留の Account Key から作る
    let ak_wrap: Envelope = kr
        .wrap_pending_account_key_for(&kr)
        .unwrap()
        .parse()
        .unwrap();
    let pending_ak = serk_core::unwrap_account_key_with_master(&master, &id, &ak_wrap).unwrap();
    let rewrapped: Envelope = kr
        .rewrap_vault_with_pending_account_key("vault", 1)
        .unwrap()
        .parse()
        .unwrap();
    // 確定した鍵だけを使うメソッドは、保留の鍵を黙って使わない
    assert!(kr.wrap_account_key_for(&kr).is_err());
    assert!(kr.rewrap_vault_with_account_key("vault", 1).is_err());
    assert!(
        serk_core::unwrap_vault_key_with_account_key(&pending_ak, "vault", 1, &rewrapped).is_ok()
    );
    // 保留のあいだは、別の Account Key を開かない
    assert!(
        kr.unlock_account_key_with_master(&id, &ak_wrap.to_string())
            .is_err()
    );

    // 切り替えが断られた：保留だけを捨て、clear() なしで版 1 のまま続けられる
    assert!(kr.commit_account_key("other-id").is_err());
    kr.discard_account_key();
    assert!(kr.pending_account_key_id().is_none());
    assert!(kr.is_unlocked());
    assert!(kr.create_vault_key("vault-3").is_ok());
    // ほかの端末が勝った：その端末の Account Key を開ける
    kr.unlock_account_key_with_master(&id, &ak_wrap.to_string())
        .unwrap();
    assert_eq!(kr.account_key_id().as_deref(), Some(id.as_str()));
    kr.clear();

    // 確定する流れ：作る → 確定 → 版 2
    let mut kr = stage
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();
    kr.unlock_vault("vault", 1, &v1_wrapped).unwrap();
    // ほかの端末が版 1 で始めたローテーションを、版 1 のうちに再開する
    kr.resume_rotation("r1", "vault", 2, &rot_v1.to_string())
        .unwrap();
    let id = kr.create_account_key().unwrap();
    kr.commit_account_key(&id).unwrap();
    assert_eq!(kr.account_key_id().as_deref(), Some(id.as_str()));
    assert!(kr.pending_account_key_id().is_none());
    // 版 1 で始めたローテーションは、確定したあとも始めたときの包み方（Master Key）で照らす
    assert!(
        kr.rotation_matches("r1", "vault", 2, &rot_v1.to_string())
            .unwrap()
    );
    // 確定したあと（版 2 の鍵束）に再開するときは、Master Key で包んだローテーションを断る
    kr.forget_rotation("r1");
    assert!(
        kr.resume_rotation("r1", "vault", 2, &rot_v1.to_string())
            .is_err()
    );
    // 確定したあとは、切り替え用のメソッドは使えず、確定した鍵のメソッドで包む
    assert!(kr.wrap_pending_account_key_for(&kr).is_err());
    assert!(
        kr.rewrap_vault_with_pending_account_key("vault", 1)
            .is_err()
    );
    // 確定したあとに始めるローテーションは Account Key で包む
    let ak_wrap: Envelope = kr.wrap_account_key_for(&kr).unwrap().parse().unwrap();
    let ak = serk_core::unwrap_account_key_with_master(&master, &id, &ak_wrap).unwrap();
    let rot_v2: Envelope = kr
        .begin_rotation("r3", "vault", 3)
        .unwrap()
        .parse()
        .unwrap();
    assert!(serk_core::unwrap_vault_key_with_account_key(&ak, "vault", 3, &rot_v2).is_ok());
    assert!(serk_core::unwrap_vault_key(&master, "vault", 3, &rot_v2).is_err());
    assert!(kr.create_vault_key("vault-4").is_err());
    // 版 2 の鍵束では、Account Key で包んだローテーションを再開できる
    kr.forget_rotation("r3");
    kr.resume_rotation("r3", "vault", 3, &rot_v2.to_string())
        .unwrap();
    assert!(
        kr.rotation_matches("r3", "vault", 3, &rot_v2.to_string())
            .unwrap()
    );
}

/// 版 2 への切り替えの保留のあいだに、鍵束を捨てる・Vault Key だけにする・第 2 段の Master Key に
/// 移る（ADR 0017 の 1、ADR 0012 の 6）。
#[wasm_bindgen_test]
fn pending_account_key_survives_adopt_master_and_is_dropped_by_clear() {
    let m = KDF_V2_VECTOR.master_params();
    let stage = first_stage();
    let v2 = || {
        stage
            .keyring_v2(
                m.memory_kib,
                m.iterations,
                m.parallelism,
                &Uint8Array::from(m.salt.as_slice()),
            )
            .unwrap()
    };

    // clear() は保留の Account Key も捨てる
    let mut kr = v2();
    kr.create_account_key().unwrap();
    kr.clear();
    assert!(kr.pending_account_key_id().is_none());
    assert!(kr.wrap_pending_account_key_for(&v2()).is_err());

    // drop_master() は保留の Account Key も捨て、確定できなくなる
    let mut kr = v2();
    kr.create_vault_key("vault").unwrap();
    let id = kr.create_account_key().unwrap();
    kr.drop_master().unwrap();
    assert!(kr.is_vault_only());
    assert!(kr.pending_account_key_id().is_none());
    assert!(kr.commit_account_key(&id).is_err());
    assert!(kr.account_key_id().is_none());

    // 保留のあいだに第 2 段の Master Key へ移っても、保留はそのままで、確定できる。
    // 確定したあとの Account Key は、移った先の Master Key で包める
    let mut kr = stage.keyring_v1().unwrap();
    kr.create_vault_key("vault").unwrap();
    let id = kr.create_account_key().unwrap();
    let mut candidate = v2();
    kr.adopt_master(&mut candidate).unwrap();
    assert_eq!(kr.pending_account_key_id().as_deref(), Some(id.as_str()));
    let ak_wrap: Envelope = kr
        .wrap_pending_account_key_for(&kr)
        .unwrap()
        .parse()
        .unwrap();
    let new_master = master_key(KDF_V2_VECTOR.master_key_hex);
    let ak = serk_core::unwrap_account_key_with_master(&new_master, &id, &ak_wrap).unwrap();
    kr.commit_account_key(&id).unwrap();
    assert_eq!(kr.account_key_id().as_deref(), Some(id.as_str()));
    assert!(kr.pending_account_key_id().is_none());
    let rewrapped: Envelope = kr
        .rewrap_vault_with_account_key("vault", 1)
        .unwrap()
        .parse()
        .unwrap();
    assert!(serk_core::unwrap_vault_key_with_account_key(&ak, "vault", 1, &rewrapped).is_ok());
}

/// Account Key の作り直し（ADR 0019）：保留の Account Key を作って包み、作り直しのあいだは保留の鍵で
/// ローテーションと Vault の作成を包み、Vault ごとに今か保留の鍵で開き、確定で保留を今に移す。
#[wasm_bindgen_test]
fn account_key_rotation_keeps_two_account_keys_until_committed() {
    let master = master_key(KDF_V2_VECTOR.master_key_hex);
    let m = KDF_V2_VECTOR.master_params();
    let stage = first_stage();
    let keyring = || {
        stage
            .keyring_v2(
                m.memory_kib,
                m.iterations,
                m.parallelism,
                &Uint8Array::from(m.salt.as_slice()),
            )
            .unwrap()
    };
    // 版 2 のアカウント：今の Account Key と、それでラップした Vault
    let mut kr = keyring();
    let current = kr.create_account_key().unwrap();
    kr.commit_account_key(&current).unwrap();
    let current_wrap = kr.wrap_account_key_for(&kr).unwrap();
    let vault_wrap = kr.create_vault_key_with_account_key("vault").unwrap();
    // Master Key か Account Key が無ければ作れない
    assert!(
        serk_wasm::Keyring::empty()
            .create_next_account_key()
            .is_err()
    );

    let next = kr.create_next_account_key().unwrap();
    assert_ne!(next, current);
    assert!(kr.create_next_account_key().is_err());
    assert_eq!(kr.next_account_key_id().as_deref(), Some(next.as_str()));
    assert_eq!(kr.account_key_id().as_deref(), Some(current.as_str()));
    let next_wrap = kr.wrap_next_account_key_for(&kr).unwrap();
    let next_env: Envelope = next_wrap.parse().unwrap();
    let next_ak = serk_core::unwrap_account_key_with_master(&master, &next, &next_env).unwrap();

    // 作り直しのあいだのローテーションと Vault の作成は、保留の鍵で包む
    let rot: Envelope = kr.begin_rotation("r", "vault", 2).unwrap().parse().unwrap();
    assert!(serk_core::unwrap_vault_key_with_account_key(&next_ak, "vault", 2, &rot).is_ok());
    assert!(
        kr.rotation_matches("r", "vault", 2, &rot.to_string())
            .unwrap()
    );
    let created: Envelope = kr
        .create_vault_key_with_next_account_key("vault-new")
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        serk_core::unwrap_vault_key_with_account_key(&next_ak, "vault-new", 1, &created).is_ok()
    );

    // 確定の照合：違う ID・保留の鍵と違うラップは断る
    assert!(kr.commit_next_account_key(&current, &current_wrap).is_err());
    assert!(kr.commit_next_account_key(&next, &current_wrap).is_err());
    assert_eq!(kr.account_key_id().as_deref(), Some(current.as_str()));

    // 作り直しの途中でログインした端末：今と保留の 2 つを開き、Vault ごとに選んで開く
    let mut other = keyring();
    other
        .unlock_account_key_with_master(&current, &current_wrap)
        .unwrap();
    // 今の鍵と同じ ID は、保留として受け付けない
    assert!(
        other
            .unlock_next_account_key_with_master(&current, &current_wrap)
            .is_err()
    );
    other
        .unlock_next_account_key_with_master(&next, &next_wrap)
        .unwrap();
    other
        .unlock_vault_with_account_key("vault", 1, &vault_wrap)
        .unwrap();
    other
        .unlock_vault_with_next_account_key("vault", 2, &rot.to_string())
        .unwrap();
    assert!(
        other
            .unlock_vault_with_next_account_key("vault", 1, &vault_wrap)
            .is_err()
    );
    // 途中で止まったローテーションの続きは、保留の鍵で開く
    other
        .resume_rotation("r", "vault", 2, &rot.to_string())
        .unwrap();
    // 取りやめ：保留の鍵と、その鍵で包んだローテーションの鍵を捨てる。今の鍵はそのまま
    other.discard_next_account_key();
    assert!(other.next_account_key_id().is_none());
    assert!(
        other
            .rotation_matches("r", "vault", 2, &rot.to_string())
            .is_err()
    );
    assert!(
        other
            .unlock_vault_with_next_account_key("vault", 2, &rot.to_string())
            .is_err()
    );
    assert_eq!(other.account_key_id().as_deref(), Some(current.as_str()));
    other.clear();

    // 確定：保留を今に移す。古い鍵では開けなくなる
    kr.commit_next_account_key(&next, &next_wrap).unwrap();
    assert_eq!(kr.account_key_id().as_deref(), Some(next.as_str()));
    assert!(kr.next_account_key_id().is_none());
    kr.unlock_vault_with_account_key("vault", 2, &rot.to_string())
        .unwrap();
    assert!(
        kr.unlock_vault_with_account_key("vault", 1, &vault_wrap)
            .is_err()
    );
    // ラップした鍵を Vault Key だけの鍵束に持ち込まない
    kr.drop_master().unwrap();
    assert!(kr.next_account_key_id().is_none());
}

/// 作り直しの保留の鍵で始めたローテーションは、照合を待つあいだに作り直しが確定して保留の鍵が確定に
/// 移っても、同じ鍵で照らせる。包んだ鍵の ID を返す（始める API に送る ID とそろえる）。
#[wasm_bindgen_test]
fn rotation_with_next_account_key_survives_commit() {
    let m = KDF_V2_VECTOR.master_params();
    let stage = first_stage();
    let mut kr = stage
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();
    let current = kr.create_account_key().unwrap();
    kr.commit_account_key(&current).unwrap();
    kr.create_vault_key_with_account_key("vault").unwrap();
    let before = kr.begin_rotation("old", "vault", 2).unwrap();
    assert_eq!(
        kr.rotation_account_key_id("old").unwrap().as_deref(),
        Some(current.as_str())
    );

    let next = kr.create_next_account_key().unwrap();
    let next_wrap = kr.wrap_next_account_key_for(&kr).unwrap();
    let rot = kr.begin_rotation("r", "vault", 2).unwrap();
    assert_eq!(
        kr.rotation_account_key_id("r").unwrap().as_deref(),
        Some(next.as_str())
    );
    kr.commit_next_account_key(&next, &next_wrap).unwrap();
    assert!(kr.rotation_matches("r", "vault", 2, &rot).unwrap());
    // 確定で捨てた古い Account Key で包んだローテーションは、もう照らせない。
    assert!(!kr.rotation_matches("old", "vault", 2, &before).unwrap());

    // 取りやめで捨てるのは、保留の鍵で包んだローテーションだけ。
    let mut kr2 = stage
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();
    let id = kr2.create_account_key().unwrap();
    kr2.commit_account_key(&id).unwrap();
    kr2.create_vault_key_with_account_key("a").unwrap();
    kr2.create_vault_key_with_account_key("b").unwrap();
    kr2.begin_rotation("keep", "a", 2).unwrap();
    kr2.create_next_account_key().unwrap();
    kr2.begin_rotation("drop", "b", 2).unwrap();
    kr2.discard_next_account_key();
    assert!(kr2.rotation_account_key_id("keep").is_ok());
    assert!(kr2.rotation_account_key_id("drop").is_err());
}

/// パスキーの PRF で Account Key だけを開いた鍵束に、パスワードから導出した Master Key を移す。サーバの
/// `wrapped_account_key` をその Master Key で開いて同じ鍵のときだけ移す。
#[wasm_bindgen_test]
fn adopt_master_verified_into_prf_keyring() {
    use serk_core::test_vectors::account_key_vectors as v;
    let m = KDF_V2_VECTOR.master_params();
    let stage = first_stage();
    let derive = || {
        stage
            .keyring_v2(
                m.memory_kib,
                m.iterations,
                m.parallelism,
                &Uint8Array::from(m.salt.as_slice()),
            )
            .unwrap()
    };
    let prf_keyring = || {
        let mut kr = serk_wasm::Keyring::empty();
        kr.unlock_account_key_with_prf(
            &Uint8Array::from(decode_hex(v::PRF_OUTPUT_HEX).as_slice()),
            &Uint8Array::from(decode_hex(KDF_VECTOR.secret_key_hex).as_slice()),
            &Uint8Array::from(decode_hex(v::CREDENTIAL_ID_HEX).as_slice()),
            v::ACCOUNT_KEY_ID,
            v::PRF_WRAP,
        )
        .unwrap();
        kr
    };

    // 別の Account Key を包んだもの（同じ ID で包み直した偽物）では移さない。
    let mut other = derive();
    let fake_id = other.create_account_key().unwrap();
    other.commit_account_key(&fake_id).unwrap();
    let fake = other.wrap_account_key_for(&other).unwrap();
    let mut kr = prf_keyring();
    assert!(!kr.has_master_key());
    let mut source = derive();
    assert!(kr.adopt_master_verified(&mut source, &fake).is_err());
    assert!(!kr.has_master_key());
    // 違う Master Key（別のパスワード）では開けないので移さない。
    let mut wrong = stage.keyring_v1().unwrap();
    assert!(
        kr.adopt_master_verified(&mut wrong, v::MASTER_WRAP)
            .is_err()
    );
    assert!(!kr.has_master_key());

    // 正しいパスワードの Master Key なら移し、作り直しの保留の鍵を作れる。
    let mut source = derive();
    kr.adopt_master_verified(&mut source, v::MASTER_WRAP)
        .unwrap();
    assert!(kr.has_master_key());
    assert!(!source.is_unlocked());
    assert!(kr.create_next_account_key().is_ok());
    // すでに Master Key があれば断る。
    let mut again = derive();
    assert!(
        kr.adopt_master_verified(&mut again, v::MASTER_WRAP)
            .is_err()
    );
}

/// PRF・復旧キーのラップの形式と、v2 のラップを作れる鍵束（ADR 0017 の 1、ADR 0018 の 2）。
#[wasm_bindgen_test]
fn only_verified_account_keys_make_v2_wraps() {
    use serk_core::test_vectors::account_key_vectors as v;
    use serk_wasm::Keyring;

    let js = |hex: &str| Uint8Array::from(decode_hex(hex).as_slice());
    let sk = js(KDF_VECTOR.secret_key_hex);
    let prf = js(v::PRF_OUTPUT_HEX);
    let cred = js(v::CREDENTIAL_ID_HEX);
    let rk = js(v::RECOVERY_KEY_HEX);
    let m = KDF_V2_VECTOR.master_params();
    let stage = first_stage();
    let derive = || {
        stage
            .keyring_v2(
                m.memory_kib,
                m.iterations,
                m.parallelism,
                &Uint8Array::from(m.salt.as_slice()),
            )
            .unwrap()
    };
    let by_prf = |kr: &mut Keyring, id: &str, wrapped: &str| {
        kr.unlock_account_key_with_prf(&prf, &sk, &cred, id, wrapped)
    };
    let by_recovery = |kr: &mut Keyring, id: &str, wrapped: &str| {
        kr.unlock_account_key_with_recovery(&rk, &sk, v::RECOVERY_KEY_ID, id, wrapped)
    };
    // 包めたら、どちらのラップも v2 として開ける。Master Key で包めるかも、同じ印で決まる。
    let makes_v2 = |kr: &Keyring| {
        let by_master = kr.wrap_account_key_for(&derive()).is_ok();
        let wraps = (
            kr.wrap_account_key_with_prf(&prf, &sk, &cred),
            kr.wrap_account_key_with_recovery(&rk, &sk, v::RECOVERY_KEY_ID),
        );
        let (Ok(p), Ok(r)) = &wraps else {
            assert!(wraps.0.is_err() && wraps.1.is_err() && !by_master);
            return false;
        };
        assert!(by_master);
        let id = kr.account_key_id().unwrap();
        assert_eq!(by_prf(&mut Keyring::empty(), &id, p).unwrap(), 2);
        assert_eq!(by_recovery(&mut Keyring::empty(), &id, r).unwrap(), 2);
        true
    };

    // v2 で開いた鍵からは作れる。「今の ID ＋ 古いラップ」は開かない。
    let mut kr = Keyring::empty();
    assert_eq!(
        by_prf(&mut kr, v::ACCOUNT_KEY_ID, v::PRF_WRAP_V2).unwrap(),
        2
    );
    assert!(makes_v2(&kr));
    let mut kr = Keyring::empty();
    assert_eq!(
        by_recovery(&mut kr, v::ACCOUNT_KEY_ID, v::RECOVERY_WRAP_V2).unwrap(),
        2
    );
    assert!(makes_v2(&kr));
    let mut kr = Keyring::empty();
    assert!(by_prf(&mut kr, "current-id", v::PRF_WRAP_V2).is_err());
    assert!(by_recovery(&mut kr, "current-id", v::RECOVERY_WRAP_V2).is_err());
    assert!(!kr.is_unlocked());

    // v1 は開けるが、v2 は作れない。v1 で開き直しても変わらない。
    let mut kr = Keyring::empty();
    assert_eq!(
        by_recovery(&mut kr, v::ACCOUNT_KEY_ID, v::RECOVERY_WRAP).unwrap(),
        1
    );
    assert!(!makes_v2(&kr));
    assert_eq!(by_prf(&mut kr, v::ACCOUNT_KEY_ID, v::PRF_WRAP).unwrap(), 1);
    assert!(!makes_v2(&kr));
    // 同じ鍵を v2 で開き直したら作れる。そのあと v1 で開いても変わらない。
    assert_eq!(
        by_prf(&mut kr, v::ACCOUNT_KEY_ID, v::PRF_WRAP_V2).unwrap(),
        2
    );
    assert!(makes_v2(&kr));
    assert_eq!(by_prf(&mut kr, v::ACCOUNT_KEY_ID, v::PRF_WRAP).unwrap(), 1);
    assert!(makes_v2(&kr));

    // Master Key を持っていても、Master Key のラップで確かめるまでは作れない。
    let mut kr = derive();
    assert_eq!(by_prf(&mut kr, v::ACCOUNT_KEY_ID, v::PRF_WRAP).unwrap(), 1);
    kr.adopt_master(&mut derive()).unwrap();
    assert!(!makes_v2(&kr));
    kr.unlock_account_key_with_master(v::ACCOUNT_KEY_ID, v::MASTER_WRAP)
        .unwrap();
    assert!(makes_v2(&kr));

    // パスキーで開いた鍵束は、パスワードの Master Key を確かめて移したら作れる。確かめに失敗したら作れない。
    let mut kr = Keyring::empty();
    assert_eq!(by_prf(&mut kr, v::ACCOUNT_KEY_ID, v::PRF_WRAP).unwrap(), 1);
    assert!(
        kr.adopt_master_verified(&mut stage.keyring_v1().unwrap(), v::MASTER_WRAP)
            .is_err()
    );
    assert!(!makes_v2(&kr));
    kr.adopt_master_verified(&mut derive(), v::MASTER_WRAP)
        .unwrap();
    assert!(makes_v2(&kr));

    // 作り直しで確定した鍵からは作れる（この端末が鍵と ID を作った）。
    let mut kr = derive();
    by_prf(&mut kr, v::ACCOUNT_KEY_ID, v::PRF_WRAP).unwrap();
    let id = kr.create_next_account_key().unwrap();
    let wrapped = kr.wrap_next_account_key_for(&kr).unwrap();
    assert!(!makes_v2(&kr));
    kr.commit_next_account_key(&id, &wrapped).unwrap();
    assert!(makes_v2(&kr));

    // 版 2 への切り替えで確定した鍵からも作れる。
    let mut kr = derive();
    let id = kr.create_account_key().unwrap();
    assert!(!makes_v2(&kr));
    kr.commit_account_key(&id).unwrap();
    assert!(makes_v2(&kr));

    // v1 の復旧キーで開いた鍵は、復旧専用のメソッドでだけ Master Key で包める。包んだラップから開くと
    // v2 を作れてしまう（v1 を読むあいだの制約。ADR 0018 の 2）。
    let mut kr = Keyring::empty();
    by_recovery(&mut kr, v::ACCOUNT_KEY_ID, v::RECOVERY_WRAP).unwrap();
    let mut recovered = derive();
    assert!(kr.wrap_account_key_for(&recovered).is_err());
    let wrapped = kr.wrap_recovered_account_key_for(&recovered).unwrap();
    recovered
        .unlock_account_key_with_master(v::ACCOUNT_KEY_ID, &wrapped)
        .unwrap();
    assert!(makes_v2(&recovered));
}

/// 公開鍵ラップの Vault の鍵を、常駐サービスの預託の要求に封じる（ADR 0020）。
#[wasm_bindgen_test]
fn created_vault_key_is_sealed_only_for_the_verified_wrap() {
    use serk_core::account_encryption::{
        AccountEncryptionBinding as CoreBinding, PublicVaultKeyBinding,
    };
    use serk_core::creator::{CreatorRegistry, CreatorSigner, CreatorSigningKey};
    use serk_core::local_transfer::{
        CreatedVaultDeposit, PairingKey, Pending, Scope, Subject, pairing_slot, test_vector as t,
        wrapped_key_digest,
    };
    use serk_core::test_vectors::{account_key_vectors as a, creator as cv};
    use serk_wasm::AccountEncryptionBinding;

    const KEY_ID: &str = "0123456789abcdef0123456789abcdef";
    let mut ring = account_ring();
    let binding = || AccountEncryptionBinding::new(t::ACCOUNT_ID.into(), KEY_ID.into(), 3);
    let recipient = ring.create_account_encryption_key(&binding()).unwrap();
    let account = serk_core::AccountKey::from_slice(&decode_hex(a::ACCOUNT_KEY_HEX)).unwrap();

    // 常駐サービスが作ったラップと、WebUI が検証する一覧
    let signer = CreatorSigningKey::generate().unwrap();
    let vault_key = serk_core::generate_vault_key().unwrap();
    let core_binding = PublicVaultKeyBinding {
        recipient: CoreBinding {
            account_id: t::ACCOUNT_ID,
            key_id: KEY_ID,
            generation: 3,
        },
        vault_id: "vault-1",
        key_epoch: 2,
    };
    let public: [u8; 32] = recipient.public_key().to_vec().try_into().unwrap();
    let wrap = |key: &SymmetricKey| {
        let inner =
            serk_core::account_encryption::wrap_vault_key(&public, key, &core_binding).unwrap();
        let signed = signer
            .sign_vault_wrap(
                &signer.signer_id(),
                a::ACCOUNT_KEY_ID,
                &core_binding,
                &inner,
            )
            .unwrap();
        (inner, signed)
    };
    let (unsigned, wrapped) = wrap(&vault_key);
    let mut registry = CreatorRegistry {
        account_id: t::ACCOUNT_ID.into(),
        account_key_id: a::ACCOUNT_KEY_ID.into(),
        version: 1,
        signers: vec![CreatorSigner {
            signer_id: signer.signer_id(),
            service_id: cv::SERVICE_ID.into(),
            public_key: signer.public_key(),
            revoked: false,
        }],
        mac: String::new(),
    };
    let pin = registry.authenticate(&account).unwrap();
    let pin_json = serde_json::to_string(&pin).unwrap();
    let json = |registry: &CreatorRegistry| serde_json::to_string(registry).unwrap();

    let origin = "https://example.com";
    let aad = serk_core::Aad::new(
        pairing_slot(origin, t::ACCOUNT_ID).unwrap(),
        a::ACCOUNT_KEY_ID,
        serk_core::RecordKind::WebPairing,
    );
    let sealing = SymmetricKey::from_slice(&decode_hex(a::ACCOUNT_KEY_HEX)).unwrap();
    let sealed = serk_core::encrypt(&sealing, &t::PAIRING, &aad)
        .unwrap()
        .to_string();
    let pairing = PairingKey::from_slice(&t::PAIRING).unwrap();
    let scope_for = |wrapped: &str| Scope {
        origin: origin.into(),
        account_id: t::ACCOUNT_ID.into(),
        account_key_id: a::ACCOUNT_KEY_ID.into(),
        subject: Subject::CreatedVaultKey {
            vault_id: "vault-1".into(),
            generation: 7,
            key_epoch: 2,
            recipient_key_id: KEY_ID.into(),
            recipient_generation: 3,
            signer_id: signer.signer_id(),
            wrapped_key_sha256: wrapped_key_digest(wrapped),
            extension: true,
        },
    };
    let seal = |ring: &serk_wasm::Keyring, scope: &Scope, wrapped: &str, registry: &str| {
        let pending = Pending::begin(scope.clone(), &pairing, t::NOW).unwrap();
        let reply = ring.seal_local_created_vault(
            &serde_json::to_string(pending.offer()).unwrap(),
            &serde_json::to_string(scope).unwrap(),
            &sealed,
            wrapped,
            &recipient.public_key(),
            &recipient.public_key_mac(),
            &recipient.wrapped_private_key(),
            registry,
            &pin_json,
            t::NOW,
        );
        reply.ok().map(|reply| {
            pending
                .receive(&pairing, &serde_json::from_str(&reply).unwrap(), t::NOW)
                .unwrap()
        })
    };
    let scope = scope_for(&wrapped);
    // 開いていない Vault の鍵は預けない
    assert!(seal(&ring, &scope, &wrapped, &json(&registry)).is_none());
    ring.unlock_vault_with_account_encryption_key(
        &binding(),
        "vault-1",
        2,
        &recipient.public_key(),
        &recipient.public_key_mac(),
        &recipient.wrapped_private_key(),
        &wrapped,
        &json(&registry),
        &pin_json,
    )
    .unwrap();
    let received = seal(&ring, &scope, &wrapped, &json(&registry)).unwrap();
    let deposit = CreatedVaultDeposit::from_slice(&received).unwrap();
    assert!(deposit.key().unwrap() == vault_key);
    assert_eq!(deposit.wrapped_key, wrapped);
    assert_eq!(deposit.registry, pin);

    // 要求のラップと違う・署名が無い・署名が合わない
    let (_, other) = wrap(&serk_core::generate_vault_key().unwrap());
    assert!(seal(&ring, &scope, &other, &json(&registry)).is_none());
    // 署名は正しいが、開いてある鍵と違う
    assert!(seal(&ring, &scope_for(&other), &other, &json(&registry)).is_none());
    assert!(seal(&ring, &scope_for(&unsigned), &unsigned, &json(&registry)).is_none());
    let signature = wrapped.splitn(6, ':').nth(4).unwrap();
    let forged = wrapped.replacen(signature, &"A".repeat(86), 1);
    assert!(seal(&ring, &scope_for(&forged), &forged, &json(&registry)).is_none());
    // 一覧の MAC が合わない・署名の鍵が失効している
    let mut bad = registry.clone();
    bad.mac = "A".repeat(43);
    assert!(seal(&ring, &scope, &wrapped, &json(&bad)).is_none());
    let mut revoked = registry.clone();
    revoked.signers[0].revoked = true;
    revoked.version += 1;
    revoked.authenticate(&account).unwrap();
    assert!(seal(&ring, &scope, &wrapped, &json(&revoked)).is_none());
}

/// 公開鍵ラップの Vault は、ローテーションが確定して新しい鍵を開くまで、対称ラップの道では預けられない（#387）。
#[wasm_bindgen_test]
fn public_vault_is_sealed_as_symmetric_only_after_the_rotated_key_is_opened() {
    use serk_core::account_encryption::{
        AccountEncryptionBinding as CoreBinding, PublicVaultKeyBinding, wrap_vault_key,
    };
    use serk_core::creator::{CreatorRegistry, CreatorSigner, CreatorSigningKey};
    use serk_core::local_transfer::{
        PairingKey, Pending, Scope, Subject, pairing_slot, test_vector as t,
    };
    use serk_core::test_vectors::{account_key_vectors as a, creator as cv};
    use serk_wasm::AccountEncryptionBinding;

    const KEY_ID: &str = "0123456789abcdef0123456789abcdef";
    const VAULT: &str = "vault-1";
    const EPOCH: u64 = 1;
    const NEXT: u64 = 2;
    let mut ring = account_ring();
    let binding = AccountEncryptionBinding::new(t::ACCOUNT_ID.into(), KEY_ID.into(), 3);
    let recipient = ring.create_account_encryption_key(&binding).unwrap();
    let signer = CreatorSigningKey::generate().unwrap();
    let core_binding = PublicVaultKeyBinding {
        recipient: CoreBinding {
            account_id: t::ACCOUNT_ID,
            key_id: KEY_ID,
            generation: 3,
        },
        vault_id: VAULT,
        key_epoch: EPOCH,
    };
    let public: [u8; 32] = recipient.public_key().to_vec().try_into().unwrap();
    let vault_key = serk_core::generate_vault_key().unwrap();
    let inner = wrap_vault_key(&public, &vault_key, &core_binding).unwrap();
    let signed = signer
        .sign_vault_wrap(
            &signer.signer_id(),
            a::ACCOUNT_KEY_ID,
            &core_binding,
            &inner,
        )
        .unwrap();
    let mut registry = CreatorRegistry {
        account_id: t::ACCOUNT_ID.into(),
        account_key_id: a::ACCOUNT_KEY_ID.into(),
        version: 1,
        signers: vec![CreatorSigner {
            signer_id: signer.signer_id(),
            service_id: cv::SERVICE_ID.into(),
            public_key: signer.public_key(),
            revoked: false,
        }],
        mac: String::new(),
    };
    let account = serk_core::AccountKey::from_slice(&decode_hex(a::ACCOUNT_KEY_HEX)).unwrap();
    let pin = serde_json::to_string(&registry.authenticate(&account).unwrap()).unwrap();
    let registry = serde_json::to_string(&registry).unwrap();
    let open_public = |ring: &mut serk_wasm::Keyring| {
        ring.unlock_vault_with_account_encryption_key(
            &binding,
            VAULT,
            EPOCH,
            &recipient.public_key(),
            &recipient.public_key_mac(),
            &recipient.wrapped_private_key(),
            &signed,
            &registry,
            &pin,
        )
        .unwrap();
    };

    let origin = "https://example.com";
    let aad = serk_core::Aad::new(
        pairing_slot(origin, t::ACCOUNT_ID).unwrap(),
        a::ACCOUNT_KEY_ID,
        serk_core::RecordKind::WebPairing,
    );
    let sealing = SymmetricKey::from_slice(&decode_hex(a::ACCOUNT_KEY_HEX)).unwrap();
    let sealed = serk_core::encrypt(&sealing, &t::PAIRING, &aad)
        .unwrap()
        .to_string();
    let pairing = PairingKey::from_slice(&t::PAIRING).unwrap();
    let seal = |ring: &serk_wasm::Keyring, key_epoch: u64, wrapped: &str| {
        let scope = Scope {
            origin: origin.into(),
            account_id: t::ACCOUNT_ID.into(),
            account_key_id: a::ACCOUNT_KEY_ID.into(),
            subject: Subject::VaultKey {
                vault_id: VAULT.into(),
                generation: 7,
                key_epoch,
            },
        };
        let pending = Pending::begin(scope.clone(), &pairing, t::NOW).unwrap();
        ring.seal_local_vault(
            &serde_json::to_string(pending.offer()).unwrap(),
            &serde_json::to_string(&scope).unwrap(),
            &sealed,
            wrapped,
            t::NOW,
        )
        .is_ok()
    };
    // 開いてある公開鍵ラップの鍵を、対称ラップに包み直したもの。中身は合うので、印が無ければ預けられる
    let rewrapped =
        |ring: &serk_wasm::Keyring| ring.rewrap_vault_with_account_key(VAULT, EPOCH).unwrap();

    open_public(&mut ring);
    let old = rewrapped(&ring);
    assert!(!seal(&ring, EPOCH, &old));

    // 始めただけ・取りやめたローテーションでは変わらない
    let staged = ring.begin_rotation("one", VAULT, NEXT).unwrap();
    assert!(!seal(&ring, EPOCH, &old));
    assert!(!seal(&ring, NEXT, &staged));
    ring.resume_rotation("two", VAULT, NEXT, &staged).unwrap();
    ring.forget_rotation("one");
    assert!(ring.rotation_matches("two", VAULT, NEXT, &staged).unwrap());
    assert!(!seal(&ring, EPOCH, &old));

    // 新しい鍵を開けなければ変わらない。公開鍵ラップで開き直しても同じ
    ring.close_vault(VAULT);
    assert!(
        ring.unlock_vault_with_account_key(VAULT, EPOCH, &staged)
            .is_err()
    );
    assert!(!seal(&ring, EPOCH, &old));
    open_public(&mut ring);
    assert!(!seal(&ring, EPOCH, &old));

    // 確定した行を開き直すと、ロックせずに預けられる
    ring.close_vault(VAULT);
    ring.unlock_vault_with_account_key(VAULT, NEXT, &staged)
        .unwrap();
    assert!(seal(&ring, NEXT, &staged));
    assert!(!seal(&ring, EPOCH, &old));

    // そのあと公開鍵ラップの行に戻されたら、また断る
    ring.close_vault(VAULT);
    open_public(&mut ring);
    assert!(!seal(&ring, EPOCH, &rewrapped(&ring)));
}

#[wasm_bindgen_test]
fn public_vault_wrap_golden_vectors_in_keyring() {
    use serk_core::test_vectors::{
        account_encryption as v, account_key_vectors as old, creator as cv,
    };
    use serk_wasm::AccountEncryptionBinding;

    let metadata_json = r#"{"name":"Golden Vault","description":""}"#;
    let metadata: serk_core::VaultMetadata = serde_json::from_str(metadata_json).unwrap();
    let envelope = serk_core::encrypt_vault_metadata(
        &SymmetricKey::from_bytes(v::VAULT_KEY),
        v::VAULT_ID,
        &metadata,
    )
    .unwrap()
    .to_string();
    let assert_vault_key = |keyring: &serk_wasm::Keyring| {
        assert_eq!(
            keyring
                .decrypt_vault_metadata(v::VAULT_ID, &envelope)
                .unwrap()
                .to_vec(),
            metadata_json.as_bytes()
        );
    };

    let m = KDF_V2_VECTOR.master_params();
    let mut keyring = first_stage()
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();
    keyring
        .unlock_account_key_with_master(old::ACCOUNT_KEY_ID, old::MASTER_WRAP)
        .unwrap();
    let binding =
        AccountEncryptionBinding::new(v::ACCOUNT_ID.into(), v::KEY_ID.into(), v::GENERATION);
    let public_key = Uint8Array::from(decode_hex(v::PUBLIC_KEY_HEX).as_slice());
    keyring
        .verify_account_encryption_public_key(&binding, &public_key, v::PUBLIC_MAC)
        .unwrap();
    keyring
        .verify_account_encryption_keypair(&binding, &public_key, v::PRIVATE_WRAP)
        .unwrap();
    let registry = serde_json::to_string(&cv::registry()).unwrap();
    let pin = serde_json::to_string(&cv::pin()).unwrap();
    keyring
        .unlock_vault_with_account_encryption_key(
            &binding,
            v::VAULT_ID,
            v::KEY_EPOCH,
            &public_key,
            v::PUBLIC_MAC,
            v::PRIVATE_WRAP,
            cv::SIGNED,
            &registry,
            &pin,
        )
        .unwrap();
    assert_vault_key(&keyring);

    let mut bad_registry = cv::registry();
    bad_registry.mac = "invalid-mac".into();
    let bad_registry = serde_json::to_string(&bad_registry).unwrap();
    for (vault_id, epoch, wrapped, registry) in [
        (v::VAULT_ID, v::KEY_EPOCH + 1, cv::SIGNED, registry.as_str()),
        ("other", v::KEY_EPOCH, cv::SIGNED, registry.as_str()),
        (v::VAULT_ID, v::KEY_EPOCH, v::VAULT_WRAP, registry.as_str()),
        (v::VAULT_ID, v::KEY_EPOCH, cv::SIGNED, bad_registry.as_str()),
    ] {
        assert!(
            keyring
                .unlock_vault_with_account_encryption_key(
                    &binding,
                    vault_id,
                    epoch,
                    &public_key,
                    v::PUBLIC_MAC,
                    v::PRIVATE_WRAP,
                    wrapped,
                    registry,
                    &pin,
                )
                .is_err()
        );
    }
    let signature_text = cv::SIGNED.splitn(6, ':').nth(4).unwrap();
    let mismatched_signature = cv::SIGNED.replacen(signature_text, &"A".repeat(86), 1);
    assert!(
        keyring
            .unlock_vault_with_account_encryption_key(
                &binding,
                v::VAULT_ID,
                v::KEY_EPOCH,
                &public_key,
                v::PUBLIC_MAC,
                v::PRIVATE_WRAP,
                &mismatched_signature,
                &registry,
                &pin,
            )
            .is_err()
    );
    assert!(!keyring.has_vault("other"));
    assert_vault_key(&keyring);

    let fresh_binding = AccountEncryptionBinding::new(
        v::ACCOUNT_ID.into(),
        serk_wasm::generate_key_id().unwrap(),
        v::GENERATION + 1,
    );
    let fresh = keyring
        .create_account_encryption_key(&fresh_binding)
        .unwrap();
    let fresh_public = fresh.public_key();
    keyring
        .verify_account_encryption_public_key(
            &fresh_binding,
            &fresh_public,
            &fresh.public_key_mac(),
        )
        .unwrap();
    // 解錠中でも別の公開鍵、受取先鍵 ID、世代には MAC を流用できない。
    let wrong_generation =
        AccountEncryptionBinding::new(v::ACCOUNT_ID.into(), v::KEY_ID.into(), v::GENERATION + 1);
    let wrong_id = AccountEncryptionBinding::new(
        v::ACCOUNT_ID.into(),
        "fedcba9876543210fedcba9876543210".into(),
        v::GENERATION,
    );
    for (target, recipient) in [
        (&binding, &fresh_public),
        (&wrong_generation, &public_key),
        (&wrong_id, &public_key),
    ] {
        assert!(
            keyring
                .wrap_vault_key_for_account(
                    target,
                    v::VAULT_ID,
                    v::KEY_EPOCH,
                    recipient,
                    v::PUBLIC_MAC,
                )
                .is_err()
        );
    }
    let wrapped = keyring
        .wrap_vault_key_for_account(
            &fresh_binding,
            v::VAULT_ID,
            v::KEY_EPOCH,
            &fresh_public,
            &fresh.public_key_mac(),
        )
        .unwrap();
    keyring.close_vault(v::VAULT_ID);
    assert!(!keyring.has_vault(v::VAULT_ID));
    assert!(
        keyring
            .unlock_vault_with_account_encryption_key(
                &fresh_binding,
                v::VAULT_ID,
                v::KEY_EPOCH,
                &fresh_public,
                &fresh.public_key_mac(),
                &fresh.wrapped_private_key(),
                &wrapped,
                &registry,
                &pin,
            )
            .is_err()
    );
    assert!(!keyring.has_vault(v::VAULT_ID));
    assert!(
        keyring
            .verify_account_encryption_keypair(&binding, &fresh_public, v::PRIVATE_WRAP)
            .is_err()
    );
}

#[wasm_bindgen_test]
fn vault_creation_receipt_golden_vector() {
    use serk_core::test_vectors::vault_creation as v;
    use serk_core::vault_creation::{VaultReceiptKey, VaultReceiptVerifier};

    let draft = serde_json::from_str(v::DRAFT).unwrap();
    let key = VaultReceiptKey::derive(&v::SERVER_SECRET).unwrap();
    assert_eq!(key.public_key(), v::PUBLIC_KEY);
    assert_eq!(
        key.issue(v::ACCOUNT_ID, v::GENERATION, &draft).unwrap(),
        v::RECEIPT
    );
    let verifier = VaultReceiptVerifier::parse(v::PUBLIC_KEY).unwrap();
    verifier
        .verify(v::ACCOUNT_ID, v::GENERATION, &draft, v::RECEIPT)
        .unwrap();
}

/// 署名鍵を一覧に登録する。`previous` は、今の一覧とその確認値。
fn register_creator(
    ring: &serk_wasm::Keyring,
    signer_id: &str,
    public_key: &str,
    previous: Option<(
        &serk_core::creator::CreatorRegistry,
        &serk_core::creator::CreatorRegistryPin,
    )>,
) -> Option<(
    serk_core::creator::CreatorRegistry,
    serk_core::creator::CreatorRegistryPin,
)> {
    use serk_core::local_transfer::{
        PairingKey, Pending, Scope, Subject, pairing_slot, test_vector as v,
    };
    use serk_core::test_vectors::{account_key_vectors as a, creator as cv};

    let origin = "https://example.com";
    let scope = Scope {
        origin: origin.into(),
        account_id: v::ACCOUNT_ID.into(),
        account_key_id: a::ACCOUNT_KEY_ID.into(),
        subject: Subject::CreatorRegistration {
            account_tag: "0123456789ab".into(),
            signer_id: signer_id.into(),
            service_id: cv::SERVICE_ID.into(),
            public_key: public_key.into(),
            initialize: previous.is_none(),
        },
    };
    let aad = serk_core::Aad::new(
        pairing_slot(origin, v::ACCOUNT_ID).unwrap(),
        a::ACCOUNT_KEY_ID,
        serk_core::RecordKind::WebPairing,
    );
    let account = SymmetricKey::from_slice(&decode_hex(a::ACCOUNT_KEY_HEX)).unwrap();
    let sealed = serk_core::encrypt(&account, &v::PAIRING, &aad)
        .unwrap()
        .to_string();
    let pairing = PairingKey::from_slice(&v::PAIRING).unwrap();
    let pending = Pending::begin(scope.clone(), &pairing, v::NOW).unwrap();
    ring.prepare_local_creator_registry(
        &serde_json::to_string(pending.offer()).unwrap(),
        &serde_json::to_string(&scope).unwrap(),
        &sealed,
        previous.map(|(registry, _)| serde_json::to_string(registry).unwrap()),
        previous.map(|(_, pin)| serde_json::to_string(pin).unwrap()),
        v::NOW,
    )
    .ok()
    .map(|out| serde_json::from_str(&out).unwrap())
}

/// 確定した Account Key（共通の vector の値）を持つ鍵束。
fn account_ring() -> serk_wasm::Keyring {
    use serk_core::test_vectors::account_key_vectors as a;

    let m = KDF_V2_VECTOR.master_params();
    let mut ring = first_stage()
        .keyring_v2(
            m.memory_kib,
            m.iterations,
            m.parallelism,
            &Uint8Array::from(m.salt.as_slice()),
        )
        .unwrap();
    ring.unlock_account_key_with_master(a::ACCOUNT_KEY_ID, a::MASTER_WRAP)
        .unwrap();
    ring
}

/// 署名鍵の ID は公開鍵から決まり、同じ署名鍵は 1 つの ID でだけ登録できる（#331）。
#[wasm_bindgen_test]
fn creator_registration_binds_the_signer_id_to_the_public_key() {
    use serk_core::creator::CreatorSigningKey;
    use serk_core::test_vectors::account_key_vectors as a;

    let ring = account_ring();
    let first = CreatorSigningKey::from_slice(&[42; 32]).unwrap();
    let second = CreatorSigningKey::from_slice(&[43; 32]).unwrap();
    let other_id = "0123456789abcdef0123456789abcdef";

    // 公開鍵と合わない ID は、最初の登録でも断る
    assert!(register_creator(&ring, other_id, &first.public_key(), None).is_none());
    assert!(register_creator(&ring, &second.signer_id(), &first.public_key(), None).is_none());

    // 正しい登録と、別の署名鍵の追加（同じ端末での交換を含む）は通る
    let (registry, pin) =
        register_creator(&ring, &first.signer_id(), &first.public_key(), None).unwrap();
    assert_eq!(registry.signers.len(), 1);
    let previous = Some((&registry, &pin));
    let (added, _) =
        register_creator(&ring, &second.signer_id(), &second.public_key(), previous).unwrap();
    assert_eq!((added.signers.len(), added.version), (2, 2));

    // 同じものの再送は、一覧を変えずに通る
    let resent =
        register_creator(&ring, &first.signer_id(), &first.public_key(), previous).unwrap();
    assert_eq!(resent, (registry.clone(), pin.clone()));

    // 登録済みの公開鍵を、別の ID では登録できない
    assert!(register_creator(&ring, other_id, &first.public_key(), previous).is_none());

    // 失効した公開鍵は、同じ ID でも別の ID でも登録し直せない
    let account = serk_core::AccountKey::from_slice(&decode_hex(a::ACCOUNT_KEY_HEX)).unwrap();
    let mut revoked = registry.clone();
    revoked.signers[0].revoked = true;
    revoked.version += 1;
    let pin = revoked.authenticate(&account).unwrap();
    let previous = Some((&revoked, &pin));
    for id in [first.signer_id().as_str(), other_id] {
        assert!(register_creator(&ring, id, &first.public_key(), previous).is_none());
    }
}

/// 同じ ID で中身の違う Account Key は、確定した鍵も保留の鍵も上書きしない（#330）。
#[wasm_bindgen_test]
fn account_key_is_not_replaced_by_another_key_with_the_same_id() {
    use serk_core::test_vectors::account_key_vectors as a;

    let master = master_key(KDF_V2_VECTOR.master_key_hex);
    let wrap = |id: &str, key: &serk_core::AccountKey| {
        serk_core::wrap_account_key_with_master(&master, id, key)
            .unwrap()
            .to_string()
    };
    let other = serk_core::AccountKey::generate().unwrap();
    let mut ring = account_ring();
    let vault = ring.create_vault_key_with_account_key("vault").unwrap();

    // 確定した鍵：別の鍵は断り、元の鍵がそのまま使える。同じ鍵なら成功する
    assert!(
        ring.unlock_account_key_with_master(a::ACCOUNT_KEY_ID, &wrap(a::ACCOUNT_KEY_ID, &other))
            .is_err()
    );
    ring.close_vault("vault");
    ring.unlock_vault_with_account_key("vault", 1, &vault)
        .unwrap();
    ring.unlock_account_key_with_master(a::ACCOUNT_KEY_ID, a::MASTER_WRAP)
        .unwrap();
    ring.unlock_vault_with_account_key("vault", 1, &vault)
        .unwrap();

    // 作り直しの保留の鍵も同じ
    let next = serk_core::AccountKey::generate().unwrap();
    ring.unlock_next_account_key_with_master("next", &wrap("next", &next))
        .unwrap();
    let vault = ring
        .create_vault_key_with_next_account_key("vault-next")
        .unwrap();
    assert!(
        ring.unlock_next_account_key_with_master("next", &wrap("next", &other))
            .is_err()
    );
    ring.unlock_vault_with_next_account_key("vault-next", 1, &vault)
        .unwrap();
    ring.unlock_next_account_key_with_master("next", &wrap("next", &next))
        .unwrap();
    ring.commit_next_account_key("next", &wrap("next", &next))
        .unwrap();
    ring.unlock_vault_with_account_key("vault-next", 1, &vault)
        .unwrap();
}
