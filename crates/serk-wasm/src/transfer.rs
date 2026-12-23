//! 常駐エージェントから Vault Key を受け取る使い捨ての鍵の組（ブラウザ拡張。ADR 0014 の 6）。
//!
//! 拡張は解錠を求めるたびに [`TransferKeypair`] を作り、公開鍵だけを要求に入れる。常駐エージェントが
//! この公開鍵で包んだ Vault Key は、[`crate::Keyring::import_transferred_v3`]（公開鍵でラップした
//! Vault は [`crate::Keyring::import_transferred_v2`]）で鍵束の中で開き、
//! JavaScript には渡さない。秘密鍵は WASM メモリの中だけにあり、`clear` かドロップでゼロ化される。

use js_sys::Uint8Array;
use serk_core::transfer::TransferSecret;
use wasm_bindgen::prelude::*;

use crate::to_js_error;

/// 受取先の使い捨ての鍵の組。
#[wasm_bindgen]
pub struct TransferKeypair {
    // `Box` で持つ理由は `Keyring` と同じ（移したあとに、元の領域へ写しを残さない）。
    secret: Option<Box<TransferSecret>>,
}

#[wasm_bindgen]
impl TransferKeypair {
    /// 新しい鍵の組を作る。
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<TransferKeypair, JsError> {
        Ok(Self {
            secret: Some(Box::new(TransferSecret::generate().map_err(to_js_error)?)),
        })
    }

    /// 公開鍵（32 バイト）。
    pub fn public_key(&self) -> Result<Uint8Array, JsError> {
        Ok(Uint8Array::from(self.secret()?.public_key().as_slice()))
    }

    /// 公開鍵の指紋（`1a2b 3c4d 5e6f 7a8b` の形）。常駐エージェントの承認の画面の「受取先の指紋」と
    /// 同じ値になるので、ポップアップに出して見比べてもらう（#135）。
    pub fn fingerprint(&self) -> Result<String, JsError> {
        Ok(serk_core::transfer::recipient_fingerprint(
            &self.secret()?.public_key(),
        ))
    }

    /// 秘密鍵を捨てる（ゼロ化する）。以後は鍵を開けない。
    pub fn clear(&mut self) {
        self.secret = None;
    }
}

impl TransferKeypair {
    pub(crate) fn secret(&self) -> Result<&TransferSecret, JsError> {
        self.secret
            .as_deref()
            .ok_or_else(|| JsError::new("受け取りの鍵はもう捨てられています"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 秘密鍵は外から読めず、値の残留を調べられないので、持ち方（`Box`）を型で確かめる。
    #[test]
    fn secret_is_boxed() {
        let pair = TransferKeypair {
            secret: Some(Box::new(TransferSecret::generate().unwrap())),
        };
        let _: &Option<Box<TransferSecret>> = &pair.secret;
    }
}
