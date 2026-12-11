//! アカウントの公開鍵ラップに使う識別情報と、サーバへ送る鍵レコード（ADR 0020）。

use js_sys::Uint8Array;
use serk_core::account_encryption as core_encryption;
use wasm_bindgen::prelude::*;

use crate::to_js_error;

/// アカウント ID、暗号化鍵 ID、暗号化鍵の世代。照合済みの値を呼び出し側が指定する。
#[wasm_bindgen]
pub struct AccountEncryptionBinding {
    account_id: String,
    key_id: String,
    generation: u64,
}

#[wasm_bindgen]
impl AccountEncryptionBinding {
    #[wasm_bindgen(constructor)]
    pub fn new(account_id: String, key_id: String, generation: u64) -> Self {
        Self {
            account_id,
            key_id,
            generation,
        }
    }
}

impl AccountEncryptionBinding {
    pub(crate) fn as_core(&self) -> core_encryption::AccountEncryptionBinding<'_> {
        core_encryption::AccountEncryptionBinding {
            account_id: &self.account_id,
            key_id: &self.key_id,
            generation: self.generation,
        }
    }

    pub(crate) fn for_vault<'a>(
        &'a self,
        vault_id: &'a str,
        key_epoch: u64,
    ) -> core_encryption::PublicVaultKeyBinding<'a> {
        core_encryption::PublicVaultKeyBinding {
            recipient: self.as_core(),
            vault_id,
            key_epoch,
        }
    }
}

/// 新しい鍵ペアのうち、JavaScript とサーバへ渡せる情報。
#[wasm_bindgen]
pub struct AccountEncryptionKeyRecord {
    pub(crate) public_key: [u8; core_encryption::PUBLIC_KEY_LEN],
    pub(crate) wrapped_private_key: String,
    pub(crate) public_key_mac: String,
}

#[wasm_bindgen]
impl AccountEncryptionKeyRecord {
    #[wasm_bindgen(getter)]
    pub fn public_key(&self) -> Uint8Array {
        Uint8Array::from(self.public_key.as_slice())
    }

    #[wasm_bindgen(getter)]
    pub fn wrapped_private_key(&self) -> String {
        self.wrapped_private_key.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn public_key_mac(&self) -> String {
        self.public_key_mac.clone()
    }
}

pub(crate) fn public_key_from_js(
    input: &Uint8Array,
) -> Result<[u8; core_encryption::PUBLIC_KEY_LEN], JsError> {
    let mut public_key = [0; core_encryption::PUBLIC_KEY_LEN];
    if input.length() as usize != public_key.len() {
        return Err(to_js_error(serk_core::Error::InvalidLength {
            what: "X25519 public key",
            expected: public_key.len(),
        }));
    }
    input.copy_to(&mut public_key);
    Ok(public_key)
}
