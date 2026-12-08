//! WebUI のセッションのあいだ、鍵を WASM メモリの中だけに持つ鍵束。
//!
//! - Master Key と、解錠した Vault の Vault Key は [`Keyring`] が所有し、JavaScript には渡さない。
//!   JavaScript から見えるのは、暗号文（エンベロープ文字列）と、復号した平文の `Uint8Array` だけ
//! - Auth Key はログインと登録のために一度だけ取り出せる（[`Keyring::take_auth_key`]）。
//!   取り出したら鍵束の中のコピーは消す
//! - ロックとログアウトでは [`Keyring::clear`] を呼んでから `free()` する。どちらでも鍵はゼロ化される
//!   （`MasterKey`・`SymmetricKey` は `ZeroizeOnDrop`）
//!
//! アイテムと Vault メタデータは `serk-core` の型（`ItemPayload`・`VaultMetadata`）で形を確かめてから
//! 暗号化する。ネイティブ（CLI）と同じ JSON の形になり、互いに読める。

use std::collections::BTreeMap;

use js_sys::Uint8Array;
use serk_core::{
    AuthKey, Envelope, ItemPayload, KdfCost, KdfParams, MasterKdfParams, MasterKey, SecretKey,
    SymmetricKey, VaultMetadata,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::{copy_in, to_js_error};

/// セッションのあいだの鍵束。
#[wasm_bindgen]
pub struct Keyring {
    master: Option<MasterKey>,
    auth: Option<AuthKey>,
    vaults: BTreeMap<String, SymmetricKey>,
}

fn locked() -> JsError {
    JsError::new("鍵束はロックされています")
}

fn unknown_vault() -> JsError {
    JsError::new("Vault の鍵がありません")
}

fn parse_envelope(value: &str) -> Result<Envelope, JsError> {
    value.parse::<Envelope>().map_err(to_js_error)
}

/// 平文の JSON を、WASM メモリのコピーをゼロ化しながら `Uint8Array` で返す。
fn to_js_bytes(json: &Zeroizing<Vec<u8>>) -> Uint8Array {
    Uint8Array::from(json.as_slice())
}

fn parse_item(json: &Uint8Array) -> Result<ItemPayload, JsError> {
    let bytes = copy_in(json);
    serde_json::from_slice::<ItemPayload>(&bytes)
        .map_err(|_| to_js_error(serk_core::Error::MalformedPayload))
}

fn item_json(payload: &ItemPayload) -> Result<Uint8Array, JsError> {
    let json = serk_core::json::to_vec_zeroizing(payload).map_err(to_js_error)?;
    Ok(to_js_bytes(&json))
}

impl Keyring {
    fn master(&self) -> Result<&MasterKey, JsError> {
        self.master.as_ref().ok_or_else(locked)
    }

    fn vault_key(&self, vault_id: &str) -> Result<&SymmetricKey, JsError> {
        if self.master.is_none() {
            return Err(locked());
        }
        self.vaults.get(vault_id).ok_or_else(unknown_vault)
    }

    fn from_keys(keys: serk_core::DerivedKeys) -> Self {
        let serk_core::DerivedKeys {
            master_key,
            auth_key,
        } = keys;
        Self {
            master: Some(master_key),
            auth: Some(auth_key),
            vaults: BTreeMap::new(),
        }
    }
}

#[wasm_bindgen]
impl Keyring {
    /// マスターパスワードと Secret Key から鍵を導出して、鍵束を作る（ADR 0003 / 0007）。
    ///
    /// `password` は UTF-8 のバイト列、`secret_key` は 16 バイト。どちらも呼び出し側で
    /// 使い終わったら `fill(0)` すること。
    pub fn derive(
        password: &Uint8Array,
        secret_key: &Uint8Array,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        salt: &Uint8Array,
    ) -> Result<Keyring, JsError> {
        let password = copy_in(password);
        let secret_key = {
            let bytes = copy_in(secret_key);
            SecretKey::from_slice(&bytes).map_err(to_js_error)?
        };
        let params = KdfParams {
            memory_kib,
            iterations,
            parallelism,
            salt: salt.to_vec(),
        };
        let keys = serk_core::derive_keys(&password, &secret_key, &params).map_err(to_js_error)?;
        Ok(Self::from_keys(keys))
    }

    /// v2（第 2 段あり、ADR 0012）で鍵を導出して、鍵束を作る。
    ///
    /// 第 1 段の引数は [`Keyring::derive`] と同じ。`master_*` は第 2 段のパラメータで、
    /// `master_salt` は 16 バイト。Auth Key は [`Keyring::derive`] と同じ値になる。
    /// コストの範囲は検査しないので、サーバから受け取った値は先に
    /// [`crate::check_base_kdf_cost`] と [`crate::check_master_kdf_cost`] で検査すること。
    #[allow(clippy::too_many_arguments)]
    pub fn derive_v2(
        password: &Uint8Array,
        secret_key: &Uint8Array,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        salt: &Uint8Array,
        master_memory_kib: u32,
        master_iterations: u32,
        master_parallelism: u32,
        master_salt: &Uint8Array,
    ) -> Result<Keyring, JsError> {
        let password = copy_in(password);
        let secret_key = {
            let bytes = copy_in(secret_key);
            SecretKey::from_slice(&bytes).map_err(to_js_error)?
        };
        let params = KdfParams {
            memory_kib,
            iterations,
            parallelism,
            salt: salt.to_vec(),
        };
        let master = MasterKdfParams::new(
            KdfCost {
                memory_kib: master_memory_kib,
                iterations: master_iterations,
                parallelism: master_parallelism,
            },
            &master_salt.to_vec(),
        )
        .map_err(to_js_error)?;
        let keys = serk_core::derive_keys_v2(&password, &secret_key, &params, &master)
            .map_err(to_js_error)?;
        Ok(Self::from_keys(keys))
    }

    /// Auth Key を一度だけ取り出す（ログイン・登録でサーバへ送るため）。
    ///
    /// 取り出したあとは鍵束から消える。二度目はエラー。
    pub fn take_auth_key(&mut self) -> Result<Uint8Array, JsError> {
        let key = self
            .auth
            .take()
            .ok_or_else(|| JsError::new("Auth Key は取り出し済みです"))?;
        Ok(Uint8Array::from(key.as_bytes().as_slice()))
    }

    /// 鍵束がロックされていない（Master Key を持っている）。
    pub fn is_unlocked(&self) -> bool {
        self.master.is_some()
    }

    /// すべての鍵をゼロ化して捨てる。このあとの操作はエラーになる。
    pub fn clear(&mut self) {
        self.master = None;
        self.auth = None;
        self.vaults.clear();
    }

    /// ラップ済みの Vault Key を Master Key で取り出し、鍵束に入れる。
    pub fn unlock_vault(&mut self, vault_id: &str, wrapped_key: &str) -> Result<(), JsError> {
        let wrapped = parse_envelope(wrapped_key)?;
        let key =
            serk_core::unwrap_vault_key(self.master()?, vault_id, &wrapped).map_err(to_js_error)?;
        self.vaults.insert(vault_id.to_owned(), key);
        Ok(())
    }

    /// 新しい Vault Key を作って鍵束に入れ、Master Key でラップした暗号文を返す。
    pub fn create_vault_key(&mut self, vault_id: &str) -> Result<String, JsError> {
        let key = serk_core::generate_vault_key().map_err(to_js_error)?;
        let wrapped =
            serk_core::wrap_vault_key(self.master()?, vault_id, &key).map_err(to_js_error)?;
        self.vaults.insert(vault_id.to_owned(), key);
        Ok(wrapped.to_string())
    }

    /// Vault Key を持っている。
    pub fn has_vault(&self, vault_id: &str) -> bool {
        self.master.is_some() && self.vaults.contains_key(vault_id)
    }

    /// Vault Key を捨てる（Vault が削除されたとき）。
    pub fn forget_vault(&mut self, vault_id: &str) {
        self.vaults.remove(vault_id);
    }

    /// Vault のメタデータ（`{"name": ..., "description": ...}` の JSON）を暗号化する。
    pub fn encrypt_vault_metadata(
        &self,
        vault_id: &str,
        json: &Uint8Array,
    ) -> Result<String, JsError> {
        let bytes = copy_in(json);
        let meta: VaultMetadata = serde_json::from_slice(&bytes)
            .map_err(|_| to_js_error(serk_core::Error::MalformedPayload))?;
        serk_core::encrypt_vault_metadata(self.vault_key(vault_id)?, vault_id, &meta)
            .map(|env| env.to_string())
            .map_err(to_js_error)
    }

    /// Vault のメタデータを復号し、JSON のバイト列で返す。
    pub fn decrypt_vault_metadata(
        &self,
        vault_id: &str,
        envelope: &str,
    ) -> Result<Uint8Array, JsError> {
        let env = parse_envelope(envelope)?;
        let meta = serk_core::decrypt_vault_metadata(self.vault_key(vault_id)?, vault_id, &env)
            .map_err(to_js_error)?;
        let json = serk_core::json::to_vec_zeroizing(&meta).map_err(to_js_error)?;
        Ok(to_js_bytes(&json))
    }

    /// アイテム（`ItemPayload` の JSON）を暗号化する。
    ///
    /// `revision` は保存したあとのアイテムの版番号（作成なら 1、更新なら更新前の `revision` + 1）。
    pub fn encrypt_item(
        &self,
        vault_id: &str,
        item_id: &str,
        revision: u64,
        json: &Uint8Array,
    ) -> Result<String, JsError> {
        let payload = parse_item(json)?;
        serk_core::encrypt_item(
            self.vault_key(vault_id)?,
            vault_id,
            item_id,
            revision,
            &payload,
        )
        .map(|env| env.to_string())
        .map_err(to_js_error)
    }

    /// アイテムを、サーバが返した版番号（`revision`）で復号し、`ItemPayload` の JSON のバイト列で
    /// 返す。暗号文が別の版のもの（サーバによる巻き戻し）なら失敗する。
    pub fn decrypt_item(
        &self,
        vault_id: &str,
        item_id: &str,
        revision: u64,
        envelope: &str,
    ) -> Result<Uint8Array, JsError> {
        let env = parse_envelope(envelope)?;
        let payload =
            serk_core::decrypt_item(self.vault_key(vault_id)?, vault_id, item_id, revision, &env)
                .map_err(to_js_error)?;
        item_json(&payload)
    }

    /// 更新前の中身を、履歴スナップショットとして暗号化する（版番号は更新前の `revision`）。
    pub fn encrypt_item_revision(
        &self,
        vault_id: &str,
        item_id: &str,
        revision_number: u64,
        json: &Uint8Array,
    ) -> Result<String, JsError> {
        let payload = parse_item(json)?;
        serk_core::encrypt_item_revision(
            self.vault_key(vault_id)?,
            vault_id,
            item_id,
            revision_number,
            &payload,
        )
        .map(|env| env.to_string())
        .map_err(to_js_error)
    }

    /// 履歴スナップショットを復号する。版番号が違えば失敗する。
    pub fn decrypt_item_revision(
        &self,
        vault_id: &str,
        item_id: &str,
        revision_number: u64,
        envelope: &str,
    ) -> Result<Uint8Array, JsError> {
        let env = parse_envelope(envelope)?;
        let payload = serk_core::decrypt_item_revision(
            self.vault_key(vault_id)?,
            vault_id,
            item_id,
            revision_number,
            &env,
        )
        .map_err(to_js_error)?;
        item_json(&payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keyring() -> Keyring {
        Keyring::from_keys(serk_core::DerivedKeys {
            master_key: MasterKey::from_bytes([7u8; 32]),
            auth_key: AuthKey::from_bytes([8u8; 32]),
        })
    }

    #[test]
    fn vault_key_round_trip_and_clear() {
        let mut kr = keyring();
        let vk = serk_core::generate_vault_key().unwrap();
        let wrapped = serk_core::wrap_vault_key(kr.master().ok().unwrap(), "v1", &vk).unwrap();
        assert!(kr.unlock_vault_inner("v1", &wrapped.to_string()).is_ok());
        assert!(kr.has_vault("v1"));
        // 別の Vault の ID では取り出せない。
        assert!(kr.unlock_vault_inner("v2", &wrapped.to_string()).is_err());

        kr.clear();
        assert!(!kr.is_unlocked());
        assert!(!kr.has_vault("v1"));
        assert!(kr.vaults.is_empty());
    }

    impl Keyring {
        fn unlock_vault_inner(&mut self, vault_id: &str, wrapped: &str) -> serk_core::Result<()> {
            let env: Envelope = wrapped.parse()?;
            let master = self.master.as_ref().ok_or(serk_core::Error::Decryption)?;
            let key = serk_core::unwrap_vault_key(master, vault_id, &env)?;
            self.vaults.insert(vault_id.to_owned(), key);
            Ok(())
        }
    }
}
