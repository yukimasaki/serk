//! 鍵導出の第 1 段の結果を WASM の中に持ち、認証のあとにパスワードなしで鍵束を作る（ADR 0012）。
//!
//! 第 2 段のパラメータは、ログインしたセッションにだけ返る。WebUI のログインは次の順になる。
//!
//! 1. [`KdfFirstStage::derive`] でパスワードから第 1 段を計算する。ここでパスワードの
//!    `Uint8Array` は `fill(0)` してよい（第 1 段の結果はパスワードを持たない）
//! 2. [`KdfFirstStage::take_auth_key`] で Auth Key を取り出してログインする
//! 3. 第 2 段のパラメータを取り、[`KdfFirstStage::keyring_v2`]（第 2 段なしなら
//!    [`KdfFirstStage::keyring_v1`]）で鍵束を作る。世代が変わったときや切り替えのときは、
//!    同じ第 1 段から別のパラメータで何度でも作れる
//! 4. 使い終わったら [`KdfFirstStage::clear`] を呼んでから `free()` する。どちらでもゼロ化される

use js_sys::Uint8Array;
use serk_core::{AuthKey, FirstStage, KdfCost, KdfParams, MasterKdfParams, SecretKey};
use wasm_bindgen::prelude::*;

use crate::{Keyring, copy_in, to_js_error};

/// 鍵導出の第 1 段の結果（パスワードは持たない）。
#[wasm_bindgen]
pub struct KdfFirstStage {
    // `Box` で持つ理由は `Keyring` と同じ（移したあとに、元の領域へ写しを残さない）。
    stage: Option<Box<FirstStage>>,
    auth: Option<Box<AuthKey>>,
}

fn cleared() -> JsError {
    JsError::new("鍵導出の結果は消去済みです")
}

impl KdfFirstStage {
    fn from_stage(stage: FirstStage) -> Result<Self, serk_core::Error> {
        let auth = stage.auth_key()?;
        Ok(Self {
            stage: Some(Box::new(stage)),
            auth: Some(Box::new(auth)),
        })
    }

    fn stage(&self) -> Result<&FirstStage, JsError> {
        self.stage.as_deref().ok_or_else(cleared)
    }

    fn master_v2(
        &self,
        cost: KdfCost,
        master_salt: &[u8],
    ) -> Result<serk_core::MasterKey, JsError> {
        let params = MasterKdfParams::new(cost, master_salt).map_err(to_js_error)?;
        self.stage()?.master_key_v2(&params).map_err(to_js_error)
    }
}

#[wasm_bindgen]
impl KdfFirstStage {
    /// マスターパスワードと Secret Key から第 1 段を計算する（引数は [`Keyring::derive`] と同じ）。
    ///
    /// コストの範囲は検査しないので、サーバから受け取った値は先に
    /// [`crate::check_base_kdf_cost`] で検査すること。`password` と `secret_key` は、
    /// 呼び出し側で使い終わったら `fill(0)` すること。
    pub fn derive(
        password: &Uint8Array,
        secret_key: &Uint8Array,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        salt: &Uint8Array,
    ) -> Result<KdfFirstStage, JsError> {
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
        let stage =
            serk_core::derive_first_stage(&password, &secret_key, &params).map_err(to_js_error)?;
        Self::from_stage(stage).map_err(to_js_error)
    }

    /// Auth Key を一度だけ取り出す（ログイン・登録でサーバへ送るため）。二度目はエラー。
    pub fn take_auth_key(&mut self) -> Result<Uint8Array, JsError> {
        self.stage()?;
        let key = self
            .auth
            .take()
            .ok_or_else(|| JsError::new("Auth Key は取り出し済みです"))?;
        Ok(Uint8Array::from(key.as_bytes().as_slice()))
    }

    /// v1（第 2 段なし）の Master Key で鍵束を作る。
    pub fn keyring_v1(&self) -> Result<Keyring, JsError> {
        let master = self.stage()?.master_key_v1().map_err(to_js_error)?;
        Ok(Keyring::from_master_key(master))
    }

    /// v2 の Master Key（第 2 段を `master_*` で計算する）で鍵束を作る。`master_salt` は 16 バイト。
    ///
    /// コストの範囲は検査しないので、サーバから受け取った値は先に
    /// [`crate::check_master_kdf_cost`] で検査すること。
    pub fn keyring_v2(
        &self,
        master_memory_kib: u32,
        master_iterations: u32,
        master_parallelism: u32,
        master_salt: &Uint8Array,
    ) -> Result<Keyring, JsError> {
        let master = self.master_v2(
            KdfCost {
                memory_kib: master_memory_kib,
                iterations: master_iterations,
                parallelism: master_parallelism,
            },
            &master_salt.to_vec(),
        )?;
        Ok(Keyring::from_master_key(master))
    }

    /// 第 1 段の結果と Auth Key をゼロ化して捨てる。このあとの操作はエラーになる。
    pub fn clear(&mut self) {
        self.stage = None;
        self.auth = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 鍵を直接持つ形に戻ったら、コンパイルで気づけるようにする。値の残留は `keyring` のテストで
    /// 調べるが、最適化しないビルドでは、残った写しが偶然に上書きされて見つからないことがある。
    #[test]
    fn secrets_are_boxed() {
        let held = KdfFirstStage {
            stage: None,
            auth: Some(Box::new(AuthKey::from_bytes([1; 32]))),
        };
        let _: &Option<Box<FirstStage>> = &held.stage;
        let _: &Option<Box<AuthKey>> = &held.auth;
    }
}
