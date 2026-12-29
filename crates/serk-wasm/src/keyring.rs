//! WebUI のセッションのあいだ、鍵を WASM メモリの中だけに持つ鍵束。
//!
//! - Master Key と、解錠した Vault の Vault Key は [`Keyring`] が所有し、JavaScript には渡さない。
//!   JavaScript から見えるのは、暗号文（エンベロープ文字列）と、復号した平文の `Uint8Array` だけ
//! - Auth Key はログインと登録のために一度だけ取り出せる（[`Keyring::take_auth_key`]）。
//!   取り出したら鍵束の中のコピーは消す
//! - ロックとログアウトでは [`Keyring::clear`] を呼んでから `free()` する。どちらでも鍵はゼロ化される
//!   （`MasterKey`・`SymmetricKey` は `ZeroizeOnDrop`）
//! - 鍵は `Box` に入れて持つ。`Option::take` や `BTreeMap` の挿入・削除は値を写し、元の領域の
//!   バイト列を消さないので、鍵を直接持つと移したあとに写しが残る。`Box` なら動くのはポインタだけになる
//!
//! アイテムと Vault メタデータは `serk-core` の型（`ItemPayload`・`VaultMetadata`）で形を確かめてから
//! 暗号化する。ネイティブ（CLI）と同じ JSON の形になり、互いに読める。

use std::collections::{BTreeMap, BTreeSet};

use js_sys::{JsString, Object, Reflect, Uint8Array};
use serk_core::account_encryption::{self, AccountEncryptionSecret};
use serk_core::local_transfer::{Offer, PairingKey, Scope, Subject, pairing_slot};
use serk_core::webui_pairing::{BrowserPairing, CommitReply};
use serk_core::{
    AccountKey, AuthKey, Envelope, ItemPayload, KdfParams, MasterKey, PrfOutput, RecoveryKey,
    SecretKey, SymmetricKey, VaultMetadata,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::account_encryption::{
    AccountEncryptionBinding, AccountEncryptionKeyRecord, public_key_from_js,
};
use crate::{copy_in, to_js_error};

/// Account Key と、その ID。
type HeldAccountKey = (String, Box<AccountKey>);

/// ローテーションの Vault の ID・鍵の世代・新しい Vault Key・その包み方。
type Rotation = (String, u64, Box<SymmetricKey>, Wrap);

/// セッションのあいだの鍵束。
#[wasm_bindgen]
pub struct Keyring {
    master: Option<Box<MasterKey>>,
    auth: Option<Box<AuthKey>>,
    vaults: BTreeMap<String, Box<SymmetricKey>>,
    /// `vaults` のうち、公開鍵ラップから開いたもの。対称ラップの道では預けない（ADR 0020）。鍵と一緒に
    /// [`Keyring::hold_vault`] だけが書く。
    public_vaults: BTreeSet<String>,
    /// ローテーション中の新しい Vault Key（ローテーションの `handle` ごとに、Vault の ID・
    /// 鍵の世代と一緒に持つ。ADR 0013）。
    rotations: BTreeMap<String, Rotation>,
    /// Master Key を捨て、Vault Key だけで動く鍵束（ブラウザ拡張。ADR 0014 の 2・5）。
    vault_only: bool,
    /// 確定した Account Key と、その ID（鍵の階層の版 2。ADR 0017 の 1）。これがあるときだけ、
    /// 鍵束は版 2 として Vault Key を Account Key で包む。
    account: Option<HeldAccountKey>,
    /// 版 1 → 版 2 の切り替えで作り、サーバの確定を待っている Account Key
    /// （[`Keyring::create_account_key`] → [`Keyring::commit_account_key`] か [`Keyring::discard_account_key`]）。
    /// 確定するまで、鍵束は版 1 のまま Master Key で包む。
    pending_account: Option<HeldAccountKey>,
    /// Account Key の作り直し（ADR 0019）の保留の Account Key と、その ID。これがあるあいだ、新しく作る
    /// ローテーションの新しい鍵はこの鍵で包む（サーバは保留の ID のラップだけを受け付ける）。
    /// 確定（[`Keyring::commit_next_account_key`]）で `account` に移し、取りやめで捨てる。
    next_account: Option<HeldAccountKey>,
}

/// ローテーションの新しい Vault Key を、どの鍵で包んだか。照合と再開は、始めたときの包み方で行う。
///
/// Account Key は ID で持つ（確定した鍵か、作り直しの保留の鍵か、という置き場所では持たない）。照合を
/// 待つあいだに作り直しが確定して保留の鍵が確定に移っても、同じ鍵で照らす（ADR 0019 の 5）。
#[derive(Clone, PartialEq, Eq)]
enum Wrap {
    /// Master Key（鍵の階層の版 1）。
    Master,
    /// その ID の Account Key（版 2。確定した鍵か、作り直しの保留の鍵）。
    Account(String),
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

fn secret_key_from(bytes: &Uint8Array) -> Result<SecretKey, JsError> {
    let bytes = copy_in(bytes);
    SecretKey::from_slice(&bytes).map_err(to_js_error)
}

/// JavaScript の `Uint8Array` から、32 バイトの公開鍵を読む。
fn copy_public(bytes: &Uint8Array) -> Result<[u8; 32], JsError> {
    if bytes.length() as usize != 32 {
        return Err(JsError::new("公開鍵の長さが不正です"));
    }
    let mut out = [0; 32];
    bytes.copy_to(&mut out);
    Ok(out)
}

/// 32 バイトのダイジェストを読む。長さが違えば、何の値か（`what`）を返す。
///
/// `JsError` は wasm32 以外では作れないので、`Uint8Array` から読む側（`copy_digest`）で
/// メッセージにする。ここはユニットテストできるように純 Rust にする。
fn digest32(bytes: &[u8], what: &'static str) -> Result<[u8; 32], &'static str> {
    bytes.try_into().map_err(|_| what)
}

/// JavaScript の `Uint8Array` から、32 バイトのダイジェストを読む。
fn copy_digest(bytes: &Uint8Array, what: &'static str) -> Result<[u8; 32], JsError> {
    let bytes = copy_in(bytes);
    digest32(&bytes, what).map_err(|what| JsError::new(&format!("{what}の長さが不正です")))
}

/// PRF の出力・Secret Key・クレデンシャル ID から PRF Wrap Key を作る。写しはドロップ時にゼロ化する。
fn prf_wrap_key(
    prf_output: &Uint8Array,
    secret_key: &Uint8Array,
    credential_id: &[u8],
) -> Result<SymmetricKey, JsError> {
    let prf = {
        let bytes = copy_in(prf_output);
        PrfOutput::from_slice(&bytes).map_err(to_js_error)?
    };
    let secret_key = secret_key_from(secret_key)?;
    serk_core::derive_prf_wrap_key(&prf, &secret_key, credential_id).map_err(to_js_error)
}

/// 復旧キーと Secret Key から Recovery Wrap Key と Recovery Auth Key を作る。
pub(crate) fn recovery_keys(
    recovery_key: &Uint8Array,
    secret_key: &Uint8Array,
) -> Result<serk_core::RecoveryKeys, JsError> {
    let recovery_key = {
        let bytes = copy_in(recovery_key);
        RecoveryKey::from_slice(&bytes).map_err(to_js_error)?
    };
    let secret_key = secret_key_from(secret_key)?;
    serk_core::derive_recovery_keys(&recovery_key, &secret_key).map_err(to_js_error)
}

/// Account Key を Master Key で包み、開き直して元の鍵と一致することを確かめてから文字列で返す。
fn wrap_account_key_checked(
    master: &MasterKey,
    id: &str,
    key: &AccountKey,
) -> Result<String, JsError> {
    let wrapped = serk_core::wrap_account_key_with_master(master, id, key).map_err(to_js_error)?;
    let reopened =
        serk_core::unwrap_account_key_with_master(master, id, &wrapped).map_err(to_js_error)?;
    if reopened != *key {
        return Err(JsError::new("包んだ Account Key を確かめられませんでした"));
    }
    Ok(wrapped.to_string())
}

/// 同じ ID で開いた Account Key が、すでに持っている鍵と同じか。違えば断る（ID はサーバが返した値で、
/// 鍵の中身を確かめたことにはならない）。比較は定数時間で行う。
fn same_account_key(held: &AccountKey, opened: &AccountKey) -> Result<(), JsError> {
    if held.ct_matches(opened) {
        Ok(())
    } else {
        Err(JsError::new("同じ ID の別の Account Key がすでにあります"))
    }
}

/// Vault Key を Account Key でラップし、取り出して元の鍵と一致することを確かめてから文字列で返す。
fn rewrap_vault_checked(
    account: &AccountKey,
    vault_id: &str,
    key_epoch: u64,
    key: &SymmetricKey,
) -> Result<String, JsError> {
    let wrapped = serk_core::wrap_vault_key_with_account_key(account, vault_id, key_epoch, key)
        .map_err(to_js_error)?;
    let reopened =
        serk_core::unwrap_vault_key_with_account_key(account, vault_id, key_epoch, &wrapped)
            .map_err(to_js_error)?;
    if reopened != *key {
        return Err(JsError::new(
            "ラップし直した Vault Key を確かめられませんでした",
        ));
    }
    Ok(wrapped.to_string())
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
        self.master.as_deref().ok_or_else(locked)
    }

    fn web_pairing(
        &self,
        origin: &str,
        account_id: &str,
        wrapped: &str,
    ) -> Result<PairingKey, JsError> {
        let (id, key) = self.account.as_ref().ok_or_else(locked)?;
        if self.next_account.is_some() {
            return Err(JsError::new("Account Key を確認できません"));
        }
        let slot = pairing_slot(origin, account_id).map_err(to_js_error)?;
        let aad = serk_core::Aad::new(slot, id, serk_core::RecordKind::WebPairing);
        let plaintext =
            serk_core::decrypt(&key.as_symmetric_key(), &parse_envelope(wrapped)?, &aad)
                .map_err(to_js_error)?;
        PairingKey::from_slice(plaintext.as_bytes()).map_err(to_js_error)
    }

    /// 開いた Vault Key を鍵束に入れる。`public` は、公開鍵ラップから開いたか。
    ///
    /// ローテーションが確定すると、同期が新しい対称ラップを開いてここを通るので、公開鍵ラップの印が外れる
    /// （#387）。確定の前の新しい鍵は `rotations` に持ち、ここを通らない。
    fn hold_vault(&mut self, vault_id: &str, key: SymmetricKey, public: bool) {
        if public {
            self.public_vaults.insert(vault_id.to_owned());
        } else {
            self.public_vaults.remove(vault_id);
        }
        self.vaults.insert(vault_id.to_owned(), Box::new(key));
    }

    fn local_transfer_pairing(&self, scope: &Scope, wrapped: &str) -> Result<PairingKey, JsError> {
        if self.account.as_ref().map(|(id, _)| id) != Some(&scope.account_key_id) {
            return Err(JsError::new("Account Key を確認できません"));
        }
        self.web_pairing(&scope.origin, &scope.account_id, wrapped)
    }

    /// ペアリング鍵を Account Key で封じる。AAD は origin とアカウント ID の slot（保存の形は変えない）。
    fn seal_pairing(
        &self,
        origin: &str,
        account_id: &str,
        pairing: &PairingKey,
    ) -> Result<String, JsError> {
        let (id, key) = self.account.as_ref().ok_or_else(locked)?;
        if self.next_account.is_some() {
            return Err(JsError::new(
                "Account Key のローテーションを完了してください",
            ));
        }
        let slot = pairing_slot(origin, account_id).map_err(to_js_error)?;
        let aad = serk_core::Aad::new(slot, id, serk_core::RecordKind::WebPairing);
        let sealed = serk_core::encrypt(&key.as_symmetric_key(), pairing.as_bytes(), &aad)
            .map_err(to_js_error)?;
        Ok(sealed.to_string())
    }

    fn vault_key(&self, vault_id: &str) -> Result<&SymmetricKey, JsError> {
        if self.master.is_none() && self.account.is_none() && !self.vault_only {
            return Err(locked());
        }
        self.vaults
            .get(vault_id)
            .map(|key| &**key)
            .ok_or_else(unknown_vault)
    }

    fn from_keys(keys: serk_core::DerivedKeys) -> Self {
        let serk_core::DerivedKeys {
            master_key,
            auth_key,
        } = keys;
        Self {
            master: Some(Box::new(master_key)),
            auth: Some(Box::new(auth_key)),
            vaults: BTreeMap::new(),
            public_vaults: BTreeSet::new(),
            rotations: BTreeMap::new(),
            vault_only: false,
            account: None,
            pending_account: None,
            next_account: None,
        }
    }

    /// Master Key だけを持つ鍵束を作る（Auth Key は [`crate::KdfFirstStage`] から取り出す）。
    pub(crate) fn from_master_key(master_key: MasterKey) -> Self {
        Self {
            master: Some(Box::new(master_key)),
            auth: None,
            vaults: BTreeMap::new(),
            public_vaults: BTreeSet::new(),
            rotations: BTreeMap::new(),
            vault_only: false,
            account: None,
            pending_account: None,
            next_account: None,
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

    /// 鍵束がロックされていない（Master Key か Account Key を持っている）。
    pub fn is_unlocked(&self) -> bool {
        self.master.is_some() || self.account.is_some()
    }

    /// すべての鍵をゼロ化して捨てる。このあとの操作はエラーになる。
    pub fn clear(&mut self) {
        self.master = None;
        self.auth = None;
        self.vaults.clear();
        self.public_vaults.clear();
        self.rotations.clear();
        self.vault_only = false;
        self.account = None;
        self.pending_account = None;
        self.next_account = None;
    }

    /// 開いた Vault Key だけを残し、Master Key・Auth Key・ローテーション中の鍵をゼロ化して捨てる
    /// （ブラウザ拡張。選んだ Vault の鍵を開いたあと。ADR 0014 の 2）。
    ///
    /// このあとは Vault Key での暗号化・復号だけができ、Vault Key を開く・作る操作はエラーになる。
    pub fn drop_master(&mut self) -> Result<(), JsError> {
        if self.master.is_none() {
            return Err(locked());
        }
        self.master = None;
        self.auth = None;
        self.rotations.clear();
        self.account = None;
        self.pending_account = None;
        self.next_account = None;
        self.vault_only = true;
        Ok(())
    }

    /// 初回の登録に使うコードと、このブラウザに保存する封印済みの控え。
    pub fn prepare_local_pairing(
        &self,
        origin: &str,
        account_id: &str,
    ) -> Result<Uint8Array, JsError> {
        let pairing = PairingKey::generate().map_err(to_js_error)?;
        let sealed = self.seal_pairing(origin, account_id, &pairing)?;
        let code = pairing.code();
        let bytes = serk_core::json::to_vec_zeroizing(&(code.as_str(), sealed))
            .map_err(|_| JsError::new("ペアリングコードを準備できません"))?;
        Ok(Uint8Array::from(bytes.as_slice()))
    }

    /// 途中で閉じた初回登録を、同じペアリングコードで再開する。
    pub fn check_local_pairing_envelope(
        &self,
        origin: &str,
        account_id: &str,
        sealed: &str,
    ) -> bool {
        self.web_pairing(origin, account_id, sealed).is_ok()
    }

    pub fn resume_local_pairing(
        &self,
        origin: &str,
        account_id: &str,
        sealed: &str,
    ) -> Result<Uint8Array, JsError> {
        let code = self.web_pairing(origin, account_id, sealed)?.code();
        Ok(Uint8Array::from(code.as_bytes()))
    }

    pub fn verify_local_pairing(
        &self,
        origin: &str,
        account_id: &str,
        sealed: &str,
        receipt: &str,
    ) -> Result<(), JsError> {
        self.web_pairing(origin, account_id, sealed)?
            .verify_receipt(origin, account_id, receipt)
            .map_err(|_| JsError::new("Windows サービスの登録確認コードが一致しません"))
    }

    /// 現在の Vault Key を、認証したサービスの要求に応じて封じる。
    pub fn seal_local_vault(
        &self,
        offer_json: &str,
        expected_json: &str,
        sealed_pairing: &str,
        wrapped_vault_key: &str,
        now_ms: u64,
    ) -> Result<String, JsError> {
        let offer: Offer = serde_json::from_str(offer_json)
            .map_err(|_| to_js_error(serk_core::Error::MalformedPayload))?;
        let scope: Scope = serde_json::from_str(expected_json)
            .map_err(|_| to_js_error(serk_core::Error::MalformedPayload))?;
        let Subject::VaultKey {
            vault_id,
            key_epoch,
            ..
        } = &scope.subject
        else {
            return Err(JsError::new("Vault の預託要求が必要です"));
        };
        if self.public_vaults.contains(vault_id) {
            return Err(JsError::new(
                "公開鍵でラップされた Vault Key は預けられません",
            ));
        }
        let pairing = self.local_transfer_pairing(&scope, sealed_pairing)?;
        // ローカルへの預託は対称ラップの Vault に限定する。一般の鍵束の状態から鍵は取り出さない。
        let envelope = parse_envelope(wrapped_vault_key)?;
        let (_, account) = self.account_key()?;
        let key =
            serk_core::unwrap_vault_key_with_account_key(account, vault_id, *key_epoch, &envelope)
                .map_err(to_js_error)?;
        if self.vault_key(vault_id)? != &key {
            return Err(JsError::new("現在の Vault Key と一致しません"));
        }
        let reply = offer
            .respond(&pairing, &scope, now_ms, key.as_bytes())
            .map_err(to_js_error)?;
        serde_json::to_string(&reply).map_err(|_| to_js_error(serk_core::Error::MalformedPayload))
    }

    /// 相互認証した登録要求が指定するサービスだけを、Account Key で認証した一覧に追加する。
    pub fn prepare_local_creator_registry(
        &self,
        offer_json: &str,
        expected_json: &str,
        sealed: &str,
        previous: Option<String>,
        checkpoint: Option<String>,
        now_ms: u64,
    ) -> Result<String, JsError> {
        use serk_core::creator::{CreatorRegistry, CreatorRegistryPin, CreatorSigner};
        let malformed = || to_js_error(serk_core::Error::MalformedPayload);
        let invalid = || to_js_error(serk_core::Error::Decryption);
        let expected: Scope = serde_json::from_str(expected_json).map_err(|_| malformed())?;
        let Subject::CreatorRegistration {
            signer_id,
            service_id,
            public_key,
            initialize,
            ..
        } = &expected.subject
        else {
            return Err(malformed());
        };
        self.verify_local_offer(offer_json, expected_json, sealed, now_ms)?;
        let (id, key) = self.account_key()?;
        if self.next_account.is_some() || *id != expected.account_key_id {
            return Err(invalid());
        }
        let mut registry = match (previous, checkpoint) {
            (Some(previous), Some(pin)) => {
                let registry: CreatorRegistry =
                    serde_json::from_str(&previous).map_err(|_| malformed())?;
                let pin: CreatorRegistryPin =
                    serde_json::from_str(&pin).map_err(|_| malformed())?;
                registry
                    .verify(key, &expected.account_id, id, &pin)
                    .map_err(to_js_error)?;
                registry
            }
            (None, None) if *initialize => CreatorRegistry {
                account_id: expected.account_id.clone(),
                account_key_id: id.clone(),
                version: 0,
                signers: Vec::new(),
                mac: String::new(),
            },
            _ => return Err(invalid()),
        };
        let signer = CreatorSigner {
            signer_id: signer_id.clone(),
            service_id: service_id.clone(),
            public_key: public_key.clone(),
            revoked: false,
        };
        if registry.register(signer).map_err(|_| invalid())? {
            registry.version = registry.version.checked_add(1).ok_or_else(malformed)?;
        }
        let pin = registry.authenticate(key).map_err(to_js_error)?;
        serde_json::to_string(&(registry, pin)).map_err(|_| malformed())
    }

    /// WebUI が検証済みの確認値を、確認値専用の要求に応じて封じる。
    pub fn seal_local_checkpoint(
        &self,
        offer_json: &str,
        expected_json: &str,
        sealed_pairing: &str,
        checkpoint: &str,
        now_ms: u64,
    ) -> Result<String, JsError> {
        let offer: Offer = serde_json::from_str(offer_json)
            .map_err(|_| to_js_error(serk_core::Error::MalformedPayload))?;
        let scope: Scope = serde_json::from_str(expected_json)
            .map_err(|_| to_js_error(serk_core::Error::MalformedPayload))?;
        if !scope.subject.is_creator_transfer() {
            return Err(JsError::new("確認値の登録要求が必要です"));
        }
        let pairing = self.local_transfer_pairing(&scope, sealed_pairing)?;
        let reply = offer
            .respond(&pairing, &scope, now_ms, checkpoint.as_bytes())
            .map_err(to_js_error)?;
        serde_json::to_string(&reply).map_err(|_| to_js_error(serk_core::Error::MalformedPayload))
    }

    /// 要求の出所を確認してから WebUI に対象を表示する。
    pub fn verify_local_offer(
        &self,
        offer_json: &str,
        expected_json: &str,
        sealed_pairing: &str,
        now_ms: u64,
    ) -> Result<(), JsError> {
        let offer: Offer = serde_json::from_str(offer_json)
            .map_err(|_| to_js_error(serk_core::Error::MalformedPayload))?;
        let scope: Scope = serde_json::from_str(expected_json)
            .map_err(|_| to_js_error(serk_core::Error::MalformedPayload))?;
        let pairing = self.local_transfer_pairing(&scope, sealed_pairing)?;
        offer.verify(&pairing, &scope, now_ms).map_err(to_js_error)
    }

    /// `chrome.storage.session` の鍵を [`Keyring::import_vault_key`] で戻すため。ADR 0014 の 5）。
    pub fn vault_only() -> Keyring {
        Self {
            master: None,
            auth: None,
            vaults: BTreeMap::new(),
            public_vaults: BTreeSet::new(),
            rotations: BTreeMap::new(),
            vault_only: true,
            account: None,
            pending_account: None,
            next_account: None,
        }
    }

    /// Master Key を持たない鍵束（[`Keyring::drop_master`] のあと、[`Keyring::vault_only`]）。
    pub fn is_vault_only(&self) -> bool {
        self.vault_only
    }

    /// Vault Key のバイト列を返す（ブラウザ拡張が `chrome.storage.session` に置くため。ADR 0014 の 5）。
    ///
    /// Master Key を持たない鍵束でだけ使える（WebUI の鍵束からは取り出せない）。受け取った側は、
    /// 置いたらすぐに `fill(0)` すること。
    pub fn export_vault_key(&self, vault_id: &str) -> Result<Uint8Array, JsError> {
        if !self.vault_only {
            return Err(JsError::new("この鍵束からは Vault Key を取り出せません"));
        }
        let key = self.vaults.get(vault_id).ok_or_else(unknown_vault)?;
        Ok(Uint8Array::from(key.as_bytes().as_slice()))
    }

    /// [`Keyring::export_vault_key`] で取り出した Vault Key を鍵束に戻す。`key` は 32 バイト。
    ///
    /// Master Key を持たない鍵束でだけ使える。`key` は呼び出し側で `fill(0)` すること。
    pub fn import_vault_key(&mut self, vault_id: &str, key: &Uint8Array) -> Result<(), JsError> {
        if !self.vault_only {
            return Err(JsError::new("この鍵束には Vault Key を戻せません"));
        }
        let bytes = copy_in(key);
        let key = SymmetricKey::from_slice(&bytes).map_err(to_js_error)?;
        self.hold_vault(vault_id, key, false);
        Ok(())
    }

    /// 常駐エージェントが `recipient` の公開鍵で形 3 で包んだ Vault Key を開き、鍵束に入れる
    /// （ADR 0014 の 6・9-2）。
    ///
    /// Master Key を持たない鍵束でだけ使える。`generation`・`key_epoch`・`request_nonce`・`origin`・
    /// `account_id` は、包んだときの値と 1 つでも違えば開けない。`origin` と `account_id` には、応答の値では
    /// なく、ログイン中のアカウントの値を渡すこと。開いた鍵は JavaScript に渡さない。
    #[allow(clippy::too_many_arguments)]
    pub fn import_transferred_v3(
        &mut self,
        recipient: &crate::TransferKeypair,
        vault_id: &str,
        generation: u64,
        key_epoch: u64,
        request_nonce: &str,
        origin: &str,
        account_id: &str,
        wrapped: &str,
    ) -> Result<(), JsError> {
        if !self.vault_only {
            return Err(JsError::new("この鍵束には Vault Key を戻せません"));
        }
        let key = recipient
            .secret()?
            .unwrap_v3(
                wrapped,
                &serk_core::transfer::TransferBindingV3 {
                    vault_id,
                    generation,
                    key_epoch,
                    request_nonce,
                    origin,
                    account_id,
                },
            )
            .map_err(to_js_error)?;
        self.hold_vault(vault_id, key, false);
        Ok(())
    }

    /// 形 2（`:c:` の公開鍵でラップした Vault Key）の受け渡しを開き、鍵束に入れる
    /// （ADR 0014 の 9-2）。
    ///
    /// Master Key を持たない鍵束でだけ使える。形 3 の項目（`vault_id`・`generation`・`key_epoch`・
    /// `request_nonce`・`origin`・`account_id`）に加えて、各鍵の ID・ラップと署名の鍵の一覧の
    /// ダイジェストも照合する。1 つでも包んだときと違えば開けない。開いた鍵は JavaScript に渡さない。
    #[allow(clippy::too_many_arguments)]
    pub fn import_transferred_v2(
        &mut self,
        recipient: &crate::TransferKeypair,
        vault_id: &str,
        generation: u64,
        key_epoch: u64,
        request_nonce: &str,
        origin: &str,
        account_id: &str,
        account_key_id: &str,
        recipient_key_id: &str,
        recipient_key_epoch: u64,
        signing_key_id: &str,
        wrapped_key_sha256: &Uint8Array,
        registry_version: u64,
        registry_digest: &Uint8Array,
        wrapped: &str,
    ) -> Result<(), JsError> {
        if !self.vault_only {
            return Err(JsError::new("この鍵束には Vault Key を戻せません"));
        }
        let wrapped_key_sha256 = copy_digest(wrapped_key_sha256, "ラップした鍵のダイジェスト")?;
        let registry_digest = copy_digest(registry_digest, "署名の鍵の一覧のダイジェスト")?;
        let key = recipient
            .secret()?
            .unwrap_v2(
                wrapped,
                &serk_core::transfer::TransferBindingV2 {
                    vault_id,
                    generation,
                    key_epoch,
                    request_nonce,
                    origin,
                    account_id,
                    account_key_id,
                    recipient_key_id,
                    recipient_key_epoch,
                    signing_key_id,
                    wrapped_key_sha256: &wrapped_key_sha256,
                    registry_version,
                    registry_digest: &registry_digest,
                },
            )
            .map_err(to_js_error)?;
        self.hold_vault(vault_id, key, true);
        Ok(())
    }

    /// 鍵を何も持たない鍵束を作る（パスキーの PRF や復旧キーで Account Key を開くため。ADR 0017 の 4、
    /// ADR 0018 の 5）。
    pub fn empty() -> Keyring {
        Self {
            master: None,
            auth: None,
            vaults: BTreeMap::new(),
            public_vaults: BTreeSet::new(),
            rotations: BTreeMap::new(),
            vault_only: false,
            account: None,
            pending_account: None,
            next_account: None,
        }
    }

    /// 確定した Account Key の ID。無ければ `undefined`。
    pub fn account_key_id(&self) -> Option<String> {
        self.account.as_ref().map(|(id, _)| id.clone())
    }

    /// 切り替えで作り、確定を待っている Account Key の ID。無ければ `undefined`。
    pub fn pending_account_key_id(&self) -> Option<String> {
        self.pending_account.as_ref().map(|(id, _)| id.clone())
    }

    /// 新しい Account Key を作って保留に置き、その ID を返す（鍵の階層の版 2 への切り替え。ADR 0017 の 1）。
    ///
    /// Master Key を持つ鍵束でだけ使える。確定した Account Key か、保留の Account Key がすでにあれば断る。
    /// 保留のあいだ、鍵束は版 1 のまま（Vault Key は Master Key で包む）。切り替えに送るラップは、保留の
    /// 鍵を使う切り替え用のメソッド（[`Keyring::wrap_pending_account_key_for`] と
    /// [`Keyring::rewrap_vault_with_pending_account_key`]）で作る。サーバが確定したら
    /// [`Keyring::commit_account_key`]、断られたら [`Keyring::discard_account_key`] を呼ぶ。
    pub fn create_account_key(&mut self) -> Result<String, JsError> {
        self.master()?;
        if self.account.is_some() || self.pending_account.is_some() {
            return Err(JsError::new("Account Key はすでにあります"));
        }
        let key = serk_core::generate_account_key().map_err(to_js_error)?;
        let id = serk_core::generate_key_id().map_err(to_js_error)?;
        self.pending_account = Some((id.clone(), Box::new(key)));
        Ok(id)
    }

    /// Account Key の作り直し（ADR 0019）の保留の Account Key の ID。無ければ `undefined`。
    pub fn next_account_key_id(&self) -> Option<String> {
        self.next_account.as_ref().map(|(id, _)| id.clone())
    }

    /// 作り直しの新しい Account Key を作って保留に置き、その ID を返す（ADR 0019 の 2）。
    ///
    /// Master Key と確定した Account Key を持つ鍵束でだけ使える。保留の鍵（作り直し・版 2 への切り替え）が
    /// すでにあれば断る。始める API（`POST /account/account-key/rotation`）に送るラップは
    /// [`Keyring::wrap_next_account_key_for`] で作る。サーバが断ったら [`Keyring::discard_next_account_key`]。
    pub fn create_next_account_key(&mut self) -> Result<String, JsError> {
        self.master()?;
        self.account_key()?;
        if self.next_account.is_some() || self.pending_account.is_some() {
            return Err(JsError::new("Account Key の作り直しはすでに始まっています"));
        }
        let key = serk_core::generate_account_key().map_err(to_js_error)?;
        let id = serk_core::generate_key_id().map_err(to_js_error)?;
        self.next_account = Some((id.clone(), Box::new(key)));
        Ok(id)
    }

    /// 作り直しの保留の Account Key を、`target` の Master Key で包んだ暗号文を返す（始める API の
    /// `pending_wrapped_account_key`）。`target` に自分を渡せば、今の Master Key で包む。
    ///
    /// 包んだものを開き直し、元の Account Key と一致することを確かめてから返す。
    pub fn wrap_next_account_key_for(&self, target: &Keyring) -> Result<String, JsError> {
        let (id, key) = self.next_account_key()?;
        wrap_account_key_checked(target.master()?, id, key)
    }

    /// Master Key で包んだ、作り直しの保留の Account Key を取り出して鍵束に入れる（作り直しの途中で
    /// ログイン・解錠した。ADR 0019 の 5）。
    ///
    /// 確定した Account Key を先に開いておく。確定した鍵と同じ ID、別の ID の保留の鍵がすでにある、
    /// 同じ ID の保留の鍵と中身が違う、Vault Key だけの鍵束では断る。
    pub fn unlock_next_account_key_with_master(
        &mut self,
        account_key_id: &str,
        wrapped: &str,
    ) -> Result<(), JsError> {
        if self.vault_only {
            return Err(JsError::new("この鍵束には Account Key を入れられません"));
        }
        let (current, _) = self.account_key()?;
        if current == account_key_id {
            return Err(JsError::new(
                "保留の Account Key の ID が、今の ID と同じです",
            ));
        }
        if let Some((id, _)) = &self.next_account {
            if id != account_key_id {
                return Err(JsError::new("別の保留の Account Key がすでにあります"));
            }
        }
        let env = parse_envelope(wrapped)?;
        let key = serk_core::unwrap_account_key_with_master(self.master()?, account_key_id, &env)
            .map_err(to_js_error)?;
        if let Some((_, held)) = &self.next_account {
            return same_account_key(held, &key);
        }
        self.next_account = Some((account_key_id.to_owned(), Box::new(key)));
        Ok(())
    }

    /// 作り直しの確定を受け付け、保留の Account Key を確定した Account Key に移す（ADR 0019 の 5）。
    /// 古い Account Key はゼロ化して捨てる。
    ///
    /// `wrapped` はサーバの今の `wrapped_account_key`（確定のあとの `GET /account/master-kdf`）。今の
    /// Master Key で開き、保留の鍵と同じ ID・同じ鍵のときだけ受け付ける（サーバが作った鍵や、捨てた
    /// 古い鍵を新しい Account Key として受け付けない）。
    pub fn commit_next_account_key(
        &mut self,
        account_key_id: &str,
        wrapped: &str,
    ) -> Result<(), JsError> {
        let (id, key) = self.next_account_key()?;
        if id != account_key_id {
            return Err(JsError::new("確定できる Account Key がありません"));
        }
        let env = parse_envelope(wrapped)?;
        let opened =
            serk_core::unwrap_account_key_with_master(self.master()?, account_key_id, &env)
                .map_err(to_js_error)?;
        if opened != **key {
            return Err(JsError::new(
                "確定した Account Key を確かめられませんでした",
            ));
        }
        self.account = self.next_account.take();
        Ok(())
    }

    /// 作り直しの保留の Account Key を捨てる（取りやめた・始める API が断られた）。確定した Account Key と、
    /// Master Key・開いた Vault Key はそのまま残す。保留の鍵で包んだローテーションの鍵も捨てる。
    pub fn discard_next_account_key(&mut self) {
        if let Some((id, _)) = self.next_account.take() {
            self.rotations
                .retain(|_, (_, _, _, wrap)| *wrap != Wrap::Account(id.clone()));
        }
    }

    /// ローテーションの新しい鍵を包んだ Account Key の ID（Master Key で包んだものは `undefined`）。
    /// 始める API に付ける `account_key_id` は、これと同じにする（ラップに使った鍵と送る ID をそろえる）。
    pub fn rotation_account_key_id(&self, handle: &str) -> Result<Option<String>, JsError> {
        Ok(match &self.rotation(handle)?.3 {
            Wrap::Master => None,
            Wrap::Account(id) => Some(id.clone()),
        })
    }

    /// 作り直しの保留の Account Key でラップした Vault Key を取り出し、鍵束に入れる（作り直しの途中で、
    /// ローテーションを終えた Vault。ADR 0019 の 5）。
    pub fn unlock_vault_with_next_account_key(
        &mut self,
        vault_id: &str,
        key_epoch: u64,
        wrapped_key: &str,
    ) -> Result<(), JsError> {
        let wrapped = parse_envelope(wrapped_key)?;
        let (_, next) = self.next_account_key()?;
        let key = serk_core::unwrap_vault_key_with_account_key(next, vault_id, key_epoch, &wrapped)
            .map_err(to_js_error)?;
        self.hold_vault(vault_id, key, false);
        Ok(())
    }

    /// 新しい Vault Key を作って鍵束に入れ、作り直しの保留の Account Key でラップした暗号文を返す
    /// （作り直しのあいだの Vault の作成。ADR 0019 の 3。鍵の世代は 1）。
    pub fn create_vault_key_with_next_account_key(
        &mut self,
        vault_id: &str,
    ) -> Result<String, JsError> {
        let key = serk_core::generate_vault_key().map_err(to_js_error)?;
        let (_, next) = self.next_account_key()?;
        let wrapped = serk_core::wrap_vault_key_with_account_key(next, vault_id, 1, &key)
            .map_err(to_js_error)?;
        self.hold_vault(vault_id, key, false);
        Ok(wrapped.to_string())
    }

    /// 保留の Account Key を確定に移す（サーバが版 2 への切り替えを確定したあと）。`account_key_id` が
    /// 保留の ID と違えば断る（ほかの端末の切り替えが勝ったときに、自分の鍵を確定しない）。
    ///
    /// 確定の要求の応答が届かなかったとき（通信が切れた・時間切れ）は、確定したかどうかが分からない。
    /// そのときは保留を捨てずに `GET /account/master-kdf` を取り直し、応答の `account_key_id` が保留の ID
    /// （[`Keyring::pending_account_key_id`]）と同じなら、サーバは自分の切り替えを確定しているので
    /// このメソッドを呼ぶ。違えば（版 1 のまま、またはほかの端末の Account Key）
    /// [`Keyring::discard_account_key`] を呼ぶ。先に捨てると、確定していた場合に自分の Account Key を
    /// 失い、版 2 の Vault を開けなくなる。
    pub fn commit_account_key(&mut self, account_key_id: &str) -> Result<(), JsError> {
        match &self.pending_account {
            Some((id, _)) if id == account_key_id => {}
            _ => return Err(JsError::new("確定できる Account Key がありません")),
        }
        if self.account.is_some() {
            return Err(JsError::new("Account Key はすでにあります"));
        }
        self.account = self.pending_account.take();
        Ok(())
    }

    /// 保留の Account Key を捨てる（切り替えが断られた・ほかの端末に負けたとき）。確定した
    /// Account Key と、Master Key・開いた Vault Key はそのまま残す。
    ///
    /// 確定の要求の応答が届かなかったときは、すぐには呼ばない。`GET /account/master-kdf` の
    /// `account_key_id` を取り直し、保留の ID と違うと分かってから呼ぶ（同じなら
    /// [`Keyring::commit_account_key`]）。ほかの端末に負けたときは、このあと勝った端末の Account Key を
    /// [`Keyring::unlock_account_key_with_master`] で開く。
    pub fn discard_account_key(&mut self) {
        self.pending_account = None;
    }

    /// Master Key で包んだ Account Key を取り出し、鍵束に入れる。
    pub fn unlock_account_key_with_master(
        &mut self,
        account_key_id: &str,
        wrapped: &str,
    ) -> Result<(), JsError> {
        let env = parse_envelope(wrapped)?;
        let key = serk_core::unwrap_account_key_with_master(self.master()?, account_key_id, &env)
            .map_err(to_js_error)?;
        self.set_account(account_key_id, key)
    }

    /// 確定した Account Key を `target` の Master Key で包んだ暗号文を返す（版 2 のアカウントでの
    /// パスワードの変更、第 2 段の切り替え）。`target` に自分を渡せば、今の Master Key で包む。
    /// 保留の Account Key は包まない（版 2 への切り替えでは [`Keyring::wrap_pending_account_key_for`]）。
    ///
    /// 包んだものを開き直し、元の Account Key と一致することを確かめてから返す。
    pub fn wrap_account_key_for(&self, target: &Keyring) -> Result<String, JsError> {
        let (id, key) = self.account_key()?;
        wrap_account_key_checked(target.master()?, id, key)
    }

    /// 版 2 への切り替えで作った保留の Account Key を、`target` の Master Key で包んだ暗号文を返す
    /// （`POST /account/key-hierarchy` の `wrapped_account_key`。ADR 0017 の 1）。保留が無ければ断る。
    ///
    /// 包んだものを開き直し、元の Account Key と一致することを確かめてから返す。
    pub fn wrap_pending_account_key_for(&self, target: &Keyring) -> Result<String, JsError> {
        let (id, key) = self.pending_account_key()?;
        wrap_account_key_checked(target.master()?, id, key)
    }

    /// PRF の出力と Secret Key で、開いている Account Key を包んだ暗号文を返す（ADR 0017 の 2-1）。
    ///
    /// `prf_output`（32 バイト）と `secret_key`（16 バイト）は、呼び出し側で使い終わったら `fill(0)` すること。
    pub fn wrap_account_key_with_prf(
        &self,
        prf_output: &Uint8Array,
        secret_key: &Uint8Array,
        credential_id: &Uint8Array,
    ) -> Result<String, JsError> {
        let (id, key) = self.account_key()?;
        let credential_id = credential_id.to_vec();
        let wrap_key = prf_wrap_key(prf_output, secret_key, &credential_id)?;
        let wrapped = serk_core::wrap_account_key_with_prf(&wrap_key, &credential_id, id, key)
            .map_err(to_js_error)?;
        let reopened =
            serk_core::unwrap_account_key_with_prf(&wrap_key, &credential_id, id, &wrapped)
                .map_err(to_js_error)?;
        if reopened != **key {
            return Err(JsError::new("包んだ Account Key を確かめられませんでした"));
        }
        Ok(wrapped.to_string())
    }

    /// PRF の出力と Secret Key で、包んだ Account Key を取り出して鍵束に入れる（ADR 0017 の 4・5）。
    /// `account_key_id` がラップと違えば開けない。
    pub fn unlock_account_key_with_prf(
        &mut self,
        prf_output: &Uint8Array,
        secret_key: &Uint8Array,
        credential_id: &Uint8Array,
        account_key_id: &str,
        wrapped: &str,
    ) -> Result<(), JsError> {
        let env = parse_envelope(wrapped)?;
        let credential_id = credential_id.to_vec();
        let wrap_key = prf_wrap_key(prf_output, secret_key, &credential_id)?;
        let key =
            serk_core::unwrap_account_key_with_prf(&wrap_key, &credential_id, account_key_id, &env)
                .map_err(to_js_error)?;
        self.set_account(account_key_id, key)
    }

    /// 復旧キーと Secret Key で、開いている Account Key を包んだ暗号文を返す（ADR 0018 の 4）。
    ///
    /// `recovery_key`（16 バイト）と `secret_key` は、呼び出し側で使い終わったら `fill(0)` すること。
    pub fn wrap_account_key_with_recovery(
        &self,
        recovery_key: &Uint8Array,
        secret_key: &Uint8Array,
        recovery_key_id: &str,
    ) -> Result<String, JsError> {
        let (id, key) = self.account_key()?;
        let keys = recovery_keys(recovery_key, secret_key)?;
        let wrapped =
            serk_core::wrap_account_key_with_recovery(&keys.wrap_key, recovery_key_id, id, key)
                .map_err(to_js_error)?;
        let reopened = serk_core::unwrap_account_key_with_recovery(
            &keys.wrap_key,
            recovery_key_id,
            id,
            &wrapped,
        )
        .map_err(to_js_error)?;
        if reopened != **key {
            return Err(JsError::new("包んだ Account Key を確かめられませんでした"));
        }
        Ok(wrapped.to_string())
    }

    /// 復旧キーと Secret Key で、包んだ Account Key を取り出して鍵束に入れる（ADR 0018 の 5）。
    /// `account_key_id` がラップと違えば開けない。
    pub fn unlock_account_key_with_recovery(
        &mut self,
        recovery_key: &Uint8Array,
        secret_key: &Uint8Array,
        recovery_key_id: &str,
        account_key_id: &str,
        wrapped: &str,
    ) -> Result<(), JsError> {
        let env = parse_envelope(wrapped)?;
        let keys = recovery_keys(recovery_key, secret_key)?;
        let key = serk_core::unwrap_account_key_with_recovery(
            &keys.wrap_key,
            recovery_key_id,
            account_key_id,
            &env,
        )
        .map_err(to_js_error)?;
        self.set_account(account_key_id, key)
    }

    /// 鍵ペアを生成し、確定済みの Account Key で秘密鍵を封印して公開鍵を認証する。
    pub fn create_account_encryption_key(
        &self,
        binding: &AccountEncryptionBinding,
    ) -> Result<AccountEncryptionKeyRecord, JsError> {
        let (_, account) = self.account_key()?;
        Self::make_account_encryption_key(binding, account)
    }

    pub fn create_next_account_encryption_key(
        &self,
        binding: &AccountEncryptionBinding,
        expected: &str,
    ) -> Result<AccountEncryptionKeyRecord, JsError> {
        let (_, account) = self
            .next_account
            .as_ref()
            .filter(|(id, _)| id == expected)
            .ok_or_else(locked)?;
        Self::make_account_encryption_key(binding, account)
    }

    fn make_account_encryption_key(
        binding: &AccountEncryptionBinding,
        account: &AccountKey,
    ) -> Result<AccountEncryptionKeyRecord, JsError> {
        let binding = binding.as_core();
        let secret = AccountEncryptionSecret::generate().map_err(to_js_error)?;
        Ok(AccountEncryptionKeyRecord {
            public_key: secret.public_key(),
            wrapped_private_key: secret.seal(account, &binding).map_err(to_js_error)?,
            public_key_mac: secret
                .authenticate_public_key(account, &binding)
                .map_err(to_js_error)?,
        })
    }

    /// 公開鍵の MAC を検証する。受取先鍵の世代は呼び出し側で照合する。
    pub fn verify_account_encryption_public_key(
        &self,
        binding: &AccountEncryptionBinding,
        public_key: &Uint8Array,
        mac: &str,
    ) -> Result<(), JsError> {
        self.verified_account_encryption_public_key(binding, public_key, mac)?;
        Ok(())
    }

    /// 秘密鍵の封印を開き、レコードの公開鍵と一致することを確認する。秘密鍵は WASM 内で破棄する。
    pub fn verify_account_encryption_keypair(
        &self,
        binding: &AccountEncryptionBinding,
        public_key: &Uint8Array,
        wrapped_private_key: &str,
    ) -> Result<(), JsError> {
        let public_key = public_key_from_js(public_key)?;
        self.open_account_encryption_key(binding, &public_key, wrapped_private_key)?;
        Ok(())
    }

    /// Account Key で受取先の公開鍵と識別情報を検証し、開いてある Vault Key をラップする。
    pub fn wrap_vault_key_for_account(
        &self,
        binding: &AccountEncryptionBinding,
        vault_id: &str,
        key_epoch: u64,
        public_key: &Uint8Array,
        mac: &str,
    ) -> Result<String, JsError> {
        let public_key = self.verified_account_encryption_public_key(binding, public_key, mac)?;
        account_encryption::wrap_vault_key(
            &public_key,
            self.vault_key(vault_id)?,
            &binding.for_vault(vault_id, key_epoch),
        )
        .map_err(to_js_error)
    }

    /// Account Key で秘密鍵を開き、公開鍵ラップを検証できた場合にだけ Vault Key を鍵束に入れる。
    #[allow(clippy::too_many_arguments)]
    pub fn unlock_vault_with_account_encryption_key(
        &mut self,
        binding: &AccountEncryptionBinding,
        vault_id: &str,
        key_epoch: u64,
        public_key: &Uint8Array,
        public_key_mac: &str,
        wrapped_private_key: &str,
        wrapped_vault_key: &str,
        creator_registry: &str,
        creator_pin: &str,
    ) -> Result<String, JsError> {
        let (vault_key, pin) = self.open_signed_vault_key(
            binding,
            vault_id,
            key_epoch,
            public_key,
            public_key_mac,
            wrapped_private_key,
            wrapped_vault_key,
            creator_registry,
            creator_pin,
        )?;
        let new_pin = serde_json::to_string(&pin)
            .map_err(|_| JsError::new("署名鍵一覧の版を保存できません"))?;
        self.hold_vault(vault_id, vault_key, true);
        Ok(new_pin)
    }

    /// 公開鍵ラップの Vault Key を、常駐サービスの預託の要求に応じて封じる（ADR 0020）。
    ///
    /// 一覧の MAC と作成者の署名を確かめ、ラップから開いた鍵だけを入れる。要求の受取先・署名の鍵・ラップの
    /// ダイジェストは、開いたラップと一致しなければ断る。
    #[allow(clippy::too_many_arguments)]
    pub fn seal_local_created_vault(
        &self,
        offer_json: &str,
        expected_json: &str,
        sealed_pairing: &str,
        wrapped_vault_key: &str,
        public_key: &Uint8Array,
        public_key_mac: &str,
        wrapped_private_key: &str,
        creator_registry: &str,
        creator_pin: &str,
        now_ms: u64,
    ) -> Result<String, JsError> {
        use serk_core::local_transfer::CreatedVaultDeposit;

        let malformed = || to_js_error(serk_core::Error::MalformedPayload);
        let offer: Offer = serde_json::from_str(offer_json).map_err(|_| malformed())?;
        let scope: Scope = serde_json::from_str(expected_json).map_err(|_| malformed())?;
        let Subject::CreatedVaultKey {
            vault_id,
            key_epoch,
            recipient_key_id,
            recipient_generation,
            signer_id,
            wrapped_key_sha256,
            ..
        } = &scope.subject
        else {
            return Err(JsError::new("Vault の預託要求が必要です"));
        };
        let signed =
            serk_core::creator::SignedVaultWrap::parse(wrapped_vault_key).map_err(to_js_error)?;
        let digest = serk_core::local_transfer::wrapped_key_digest(wrapped_vault_key);
        let (account_key_id, _) = self.account_key()?;
        if signed.signer_id != signer_id
            || digest != *wrapped_key_sha256
            || *account_key_id != scope.account_key_id
        {
            return Err(JsError::new("現在の Vault Key と一致しません"));
        }
        let pairing = self.local_transfer_pairing(&scope, sealed_pairing)?;
        let binding = AccountEncryptionBinding::new(
            scope.account_id.clone(),
            recipient_key_id.clone(),
            *recipient_generation,
        );
        let (key, pin) = self.open_signed_vault_key(
            &binding,
            vault_id,
            *key_epoch,
            public_key,
            public_key_mac,
            wrapped_private_key,
            wrapped_vault_key,
            creator_registry,
            creator_pin,
        )?;
        if self.vault_key(vault_id)? != &key {
            return Err(JsError::new("現在の Vault Key と一致しません"));
        }
        let payload = CreatedVaultDeposit::new(&key, wrapped_vault_key.to_owned(), pin)
            .to_vec()
            .map_err(to_js_error)?;
        let reply = offer
            .respond(&pairing, &scope, now_ms, &payload)
            .map_err(to_js_error)?;
        serde_json::to_string(&reply).map_err(|_| malformed())
    }

    /// 署名鍵 ID ごとの状態を、確認値と一緒にペアリング鍵で封じて返す（ADR 0020）。
    ///
    /// 要求の `scope` は完全一致を求め、一覧の MAC は Account Key で確かめる。状態は要求された ID だけを返す。
    pub fn seal_local_creator_key_states(
        &self,
        offer_json: &str,
        expected_json: &str,
        sealed_pairing: &str,
        creator_registry: &str,
        creator_pin: &str,
        now_ms: u64,
    ) -> Result<String, JsError> {
        use serk_core::local_transfer::CreatorStatesResponse;

        let malformed = || to_js_error(serk_core::Error::MalformedPayload);
        let offer: Offer = serde_json::from_str(offer_json).map_err(|_| malformed())?;
        let scope: Scope = serde_json::from_str(expected_json).map_err(|_| malformed())?;
        let requested = scope
            .subject
            .key_state_signer_ids()
            .ok_or_else(|| JsError::new("署名鍵の状態の要求が必要です"))?;
        if offer.request.scope != scope {
            return Err(malformed());
        }
        let pairing = self.local_transfer_pairing(&scope, sealed_pairing)?;
        let registry: serk_core::creator::CreatorRegistry = serde_json::from_str(creator_registry)
            .map_err(|_| JsError::new("署名鍵一覧の形式が不正です"))?;
        let pin: serk_core::creator::CreatorRegistryPin = serde_json::from_str(creator_pin)
            .map_err(|_| JsError::new("署名鍵一覧の確認済みの版が不正です"))?;
        let (account_key_id, account) = self.account_key()?;
        if *account_key_id != scope.account_key_id {
            return Err(malformed());
        }
        let verified = registry
            .verify(account, &scope.account_id, account_key_id, &pin)
            .map_err(to_js_error)?;
        let response =
            CreatorStatesResponse::for_verified(&verified, requested).map_err(to_js_error)?;
        let payload = response.to_vec().map_err(to_js_error)?;
        let reply = offer
            .respond(&pairing, &scope, now_ms, &payload)
            .map_err(to_js_error)?;
        serde_json::to_string(&reply).map_err(|_| malformed())
    }

    /// 受取先の登録と、署名鍵 ID ごとの状態を一緒に封じて返す（ADR 0020）。
    #[allow(clippy::too_many_arguments)]
    pub fn seal_local_creator_registration_key_states(
        &self,
        offer_json: &str,
        expected_json: &str,
        sealed_pairing: &str,
        setup_json: &str,
        creator_registry: &str,
        creator_pin: &str,
        now_ms: u64,
    ) -> Result<String, JsError> {
        use serk_core::local_transfer::CreatorRegistrationKeyStatesPayload;

        let malformed = || to_js_error(serk_core::Error::MalformedPayload);
        let offer: Offer = serde_json::from_str(offer_json).map_err(|_| malformed())?;
        let scope: Scope = serde_json::from_str(expected_json).map_err(|_| malformed())?;
        let (account_tag, signer_id, initialize, requested) = match &scope.subject {
            Subject::CreatorRegistrationKeyStates {
                account_tag,
                signer_id,
                initialize,
                signer_ids,
                ..
            } => (account_tag, signer_id, *initialize, signer_ids),
            _ => return Err(JsError::new("受取先の登録の要求が必要です")),
        };
        if offer.request.scope != scope {
            return Err(malformed());
        }
        let setup: serk_core::vault_creation::CreatorSetup =
            serde_json::from_str(setup_json).map_err(|_| malformed())?;
        if setup.account_tag != *account_tag
            || setup.signer_id != *signer_id
            || setup.scope.subject != Subject::CreatorCheckpoint
            || setup.scope.origin != scope.origin
            || setup.scope.account_id != scope.account_id
            || setup.scope.account_key_id != scope.account_key_id
            || setup.checkpoint.account_key_id != scope.account_key_id
        {
            return Err(malformed());
        }
        if initialize && setup.checkpoint.version != 1 {
            return Err(malformed());
        }
        let pairing = self.local_transfer_pairing(&scope, sealed_pairing)?;
        let registry: serk_core::creator::CreatorRegistry = serde_json::from_str(creator_registry)
            .map_err(|_| JsError::new("署名鍵一覧の形式が不正です"))?;
        let pin: serk_core::creator::CreatorRegistryPin = serde_json::from_str(creator_pin)
            .map_err(|_| JsError::new("署名鍵一覧の確認済みの版が不正です"))?;
        let (account_key_id, account) = self.account_key()?;
        if *account_key_id != scope.account_key_id || pin != setup.checkpoint {
            return Err(malformed());
        }
        let verified = registry
            .verify(account, &scope.account_id, account_key_id, &pin)
            .map_err(to_js_error)?;
        let states =
            serk_core::local_transfer::CreatorStatesResponse::for_verified(&verified, requested)
                .map_err(to_js_error)?;
        let payload = CreatorRegistrationKeyStatesPayload { setup, states }
            .to_vec()
            .map_err(to_js_error)?;
        let reply = offer
            .respond(&pairing, &scope, now_ms, &payload)
            .map_err(to_js_error)?;
        serde_json::to_string(&reply).map_err(|_| malformed())
    }
}

impl Keyring {
    /// 一覧の MAC と作成者の署名を確かめてから、公開鍵ラップの Vault Key を開く。確かめた一覧の版も返す。
    #[allow(clippy::too_many_arguments)]
    fn open_signed_vault_key(
        &self,
        binding: &AccountEncryptionBinding,
        vault_id: &str,
        key_epoch: u64,
        public_key: &Uint8Array,
        public_key_mac: &str,
        wrapped_private_key: &str,
        wrapped_vault_key: &str,
        creator_registry: &str,
        creator_pin: &str,
    ) -> Result<(SymmetricKey, serk_core::creator::CreatorRegistryPin), JsError> {
        use serk_core::creator::{CreatorRegistry, CreatorRegistryPin, SignedVaultWrap};

        let registry: CreatorRegistry = serde_json::from_str(creator_registry)
            .map_err(|_| JsError::new("署名鍵一覧の形式が不正です"))?;
        let pin: CreatorRegistryPin = serde_json::from_str(creator_pin)
            .map_err(|_| JsError::new("署名鍵一覧の確認済みの版が不正です"))?;
        let (account_key_id, account) = self.account_key()?;
        let vault_binding = binding.for_vault(vault_id, key_epoch);
        let verified = registry
            .verify(
                account,
                vault_binding.recipient.account_id,
                account_key_id,
                &pin,
            )
            .map_err(to_js_error)?;
        let signed = SignedVaultWrap::parse(wrapped_vault_key).map_err(to_js_error)?;
        verified
            .verify_vault_wrap(account_key_id, &vault_binding, &signed)
            .map_err(to_js_error)?;

        let public_key =
            self.verified_account_encryption_public_key(binding, public_key, public_key_mac)?;
        let secret = self.open_account_encryption_key(binding, &public_key, wrapped_private_key)?;
        let vault_key = secret
            .open_vault_key(signed.wrapped, &vault_binding)
            .map_err(to_js_error)?;
        Ok((vault_key, verified.pin))
    }
}

#[wasm_bindgen]
impl Keyring {
    /// 一覧の版だけを検証する。個別の署名鍵の失効で Vault が開けなくても、確認済みの版を保持できる。
    pub fn verify_creator_registry(
        &self,
        account_id: &str,
        registry: &str,
        pin: &str,
    ) -> Result<String, JsError> {
        let registry: serk_core::creator::CreatorRegistry = serde_json::from_str(registry)
            .map_err(|_| JsError::new("署名鍵一覧の形式が不正です"))?;
        let pin: serk_core::creator::CreatorRegistryPin = serde_json::from_str(pin)
            .map_err(|_| JsError::new("署名鍵一覧の確認済みの版が不正です"))?;
        let (id, account) = self.account_key()?;
        let verified = registry
            .verify(account, account_id, id, &pin)
            .map_err(to_js_error)?;
        serde_json::to_string(&verified.pin)
            .map_err(|_| JsError::new("署名鍵一覧の版を保存できません"))
    }

    /// 前に確かめた一覧の写し `copy` で失効しているのに、`registry` で失効になっていない署名鍵の ID。
    ///
    /// `registry` は、先に [`Keyring::verify_creator_registry`] で確かめておく。写しは MAC を確かめてから
    /// 残すので、ここでは見ない。合わない写しは書き換えられたもので、検査から外さずに止まる側に倒す。
    pub fn lost_creator_revocations(
        &self,
        account_id: &str,
        copy: &str,
        registry: &str,
    ) -> Result<Vec<String>, JsError> {
        use serk_core::creator::CreatorRegistry;

        let registry: CreatorRegistry = serde_json::from_str(registry)
            .map_err(|_| JsError::new("署名鍵一覧の形式が不正です"))?;
        let (id, _) = self.account_key()?;
        let copy = serde_json::from_str::<CreatorRegistry>(copy)
            .ok()
            .filter(|copy| copy.account_id == account_id && copy.account_key_id == *id);
        // 読めない写しと、作り直す前の Account Key の写しは、無いものとして扱う
        let Some(copy) = copy else {
            return Ok(Vec::new());
        };
        Ok(copy
            .lost_revocations(&registry)
            .into_iter()
            .map(str::to_owned)
            .collect())
    }

    /// 解錠済みの鍵束で、利用者が信頼済みの経路で確かめた署名公開鍵一覧に MAC を付ける。
    /// 秘密の Account Key は WASM の外に出さない。
    pub fn authenticate_creator_registry(&self, draft: &str) -> Result<String, JsError> {
        let mut registry: serk_core::creator::CreatorRegistry =
            serde_json::from_str(draft).map_err(|_| JsError::new("署名鍵一覧の形式が不正です"))?;
        let (id, account) = self.account_key()?;
        if registry.account_key_id != *id {
            return Err(to_js_error(serk_core::Error::Decryption));
        }
        let pin = registry.authenticate(account).map_err(to_js_error)?;
        serde_json::to_string(&(registry, pin))
            .map_err(|_| JsError::new("署名鍵一覧を保存できません"))
    }

    /// 新しい Account Key の署名鍵一覧を初期化する。各サービスは信頼済みの接続から再登録する。
    pub fn initialize_next_creator_registry(
        &self,
        account_id: &str,
        expected: &str,
    ) -> Result<String, JsError> {
        let (id, account) = self
            .next_account
            .as_ref()
            .filter(|(id, _)| id == expected)
            .ok_or_else(locked)?;
        let mut registry = serk_core::creator::CreatorRegistry {
            account_id: account_id.into(),
            account_key_id: id.clone(),
            version: 1,
            signers: Vec::new(),
            mac: String::new(),
        };
        let pin = registry.authenticate(account).map_err(to_js_error)?;
        serde_json::to_string(&(registry, pin))
            .map_err(|_| JsError::new("署名鍵一覧を保存できません"))
    }

    /// Account Key でラップした Vault Key を取り出し、鍵束に入れる（鍵の階層の版 2）。
    pub fn unlock_vault_with_account_key(
        &mut self,
        vault_id: &str,
        key_epoch: u64,
        wrapped_key: &str,
    ) -> Result<(), JsError> {
        let wrapped = parse_envelope(wrapped_key)?;
        let (_, account) = self.account_key()?;
        let key =
            serk_core::unwrap_vault_key_with_account_key(account, vault_id, key_epoch, &wrapped)
                .map_err(to_js_error)?;
        self.hold_vault(vault_id, key, false);
        Ok(())
    }

    /// 新しい Vault Key を作って鍵束に入れ、Account Key でラップした暗号文を返す（鍵の世代は 1）。
    pub fn create_vault_key_with_account_key(&mut self, vault_id: &str) -> Result<String, JsError> {
        let key = serk_core::generate_vault_key().map_err(to_js_error)?;
        let (_, account) = self.account_key()?;
        let wrapped = serk_core::wrap_vault_key_with_account_key(account, vault_id, 1, &key)
            .map_err(to_js_error)?;
        self.hold_vault(vault_id, key, false);
        Ok(wrapped.to_string())
    }

    /// 開いてある Vault Key を、確定した Account Key でラップし直した暗号文を返す。保留の Account Key は
    /// 使わない（版 2 への切り替えでは [`Keyring::rewrap_vault_with_pending_account_key`]）。
    ///
    /// ラップしたものを取り出し、元の Vault Key と一致することを確かめてから返す。
    pub fn rewrap_vault_with_account_key(
        &self,
        vault_id: &str,
        key_epoch: u64,
    ) -> Result<String, JsError> {
        let key = self.vault_key(vault_id)?;
        let (_, account) = self.account_key()?;
        rewrap_vault_checked(account, vault_id, key_epoch, key)
    }

    /// 開いてある Vault Key を、版 2 への切り替えで作った保留の Account Key でラップし直した暗号文を
    /// 返す（`POST /account/key-hierarchy` の各 Vault の `wrapped_key`。ADR 0017 の 1）。保留が無ければ断る。
    ///
    /// ラップしたものを取り出し、元の Vault Key と一致することを確かめてから返す。
    pub fn rewrap_vault_with_pending_account_key(
        &self,
        vault_id: &str,
        key_epoch: u64,
    ) -> Result<String, JsError> {
        let key = self.vault_key(vault_id)?;
        let (_, account) = self.pending_account_key()?;
        rewrap_vault_checked(account, vault_id, key_epoch, key)
    }

    /// ラップ済みの Vault Key を Master Key で取り出し、鍵束に入れる。
    ///
    /// `key_epoch` は Vault の鍵の世代（ラップ済み鍵の AAD に入っている。ADR 0013）。
    pub fn unlock_vault(
        &mut self,
        vault_id: &str,
        key_epoch: u64,
        wrapped_key: &str,
    ) -> Result<(), JsError> {
        let wrapped = parse_envelope(wrapped_key)?;
        let key = serk_core::unwrap_vault_key(self.master()?, vault_id, key_epoch, &wrapped)
            .map_err(to_js_error)?;
        self.hold_vault(vault_id, key, false);
        Ok(())
    }

    /// 新しい Vault Key を作って鍵束に入れ、Master Key でラップした暗号文を返す（鍵の世代は 1）。
    ///
    /// Account Key を持つ鍵束（版 2）では断る。[`Keyring::create_vault_key_with_account_key`] を使う。
    pub fn create_vault_key(&mut self, vault_id: &str) -> Result<String, JsError> {
        let key = serk_core::generate_vault_key().map_err(to_js_error)?;
        let wrapped = serk_core::wrap_vault_key(self.master_for_vault_wrap()?, vault_id, 1, &key)
            .map_err(to_js_error)?;
        self.hold_vault(vault_id, key, false);
        Ok(wrapped.to_string())
    }

    /// ローテーションを始める。新しい Vault Key を作り、`key_epoch` でラップした暗号文を返す。
    ///
    /// Account Key の作り直しの途中（保留の Account Key がある）なら保留の Account Key で、確定した
    /// Account Key を持つ鍵束（版 2）では Account Key で、そうでなければ Master Key でラップする
    /// （作り直しのあいだ、サーバは保留の ID のローテーションだけを受け付ける。ADR 0019 の 3）。
    /// 切り替えの保留の Account Key では包まない（サーバはまだ版 1）。包み方はローテーションごとに覚え、
    /// あとで確定しても、照合は始めたときの包み方で行う。
    ///
    /// 新しい鍵は、呼び出し側が決めた `handle`（ローテーションごとに別の値）で持つ。同じ Vault の
    /// ローテーションが重なっても、ほかのローテーションの鍵で暗号化し直すことはない。
    /// 同じ `handle` がすでにあれば断る（ほかのローテーションの鍵を置き換えない）。
    pub fn begin_rotation(
        &mut self,
        handle: &str,
        vault_id: &str,
        key_epoch: u64,
    ) -> Result<String, JsError> {
        self.check_new_handle(handle, vault_id)?;
        let key = serk_core::generate_vault_key().map_err(to_js_error)?;
        let wrap = self.current_wrap()?;
        let wrapped = self.wrap_rotation_key(&wrap, vault_id, key_epoch, &key)?;
        self.rotations.insert(
            handle.to_owned(),
            (vault_id.to_owned(), key_epoch, Box::new(key), wrap),
        );
        Ok(wrapped.to_string())
    }

    /// 途中で止まったローテーションの新しい Vault Key を取り出し、`handle` で持つ。
    ///
    /// 今の鍵束の版で決まる 1 つの包み方（作り直しの保留の Account Key があればそれ、確定した Account Key
    /// があれば Account Key、無ければ Master Key）だけで開く。版 2 の鍵束では、Master Key で包んだローテーションは断る。正しいサーバでは、版 2 への
    /// 切り替えは保留中のローテーションがあれば断られるので、版 2 のアカウントに版 1 のローテーションは
    /// 残らない。受け付けると、サーバの不具合や改ざんで、版 2 の Vault に Master Key で包んだ鍵が確定しうる。
    /// 開けた包み方を覚えて、あとの照合（[`Keyring::rotation_matches`]）に使う。
    pub fn resume_rotation(
        &mut self,
        handle: &str,
        vault_id: &str,
        key_epoch: u64,
        wrapped_key: &str,
    ) -> Result<(), JsError> {
        self.check_new_handle(handle, vault_id)?;
        let wrapped = parse_envelope(wrapped_key)?;
        let wrap = self.current_wrap()?;
        let key = self.unwrap_rotation_key(&wrap, vault_id, key_epoch, &wrapped)?;
        self.rotations.insert(
            handle.to_owned(),
            (vault_id.to_owned(), key_epoch, Box::new(key), wrap),
        );
        Ok(())
    }

    /// ローテーションの新しい鍵を捨てる（切り替えたあと・取りやめたあと）。
    pub fn forget_rotation(&mut self, handle: &str) {
        self.rotations.remove(handle);
    }

    /// 切り替えの応答のラップ済み鍵が、このローテーションの Vault・鍵の世代・新しい鍵か。
    pub fn rotation_matches(
        &self,
        handle: &str,
        vault_id: &str,
        key_epoch: u64,
        wrapped_key: &str,
    ) -> Result<bool, JsError> {
        let (vault, epoch, key, wrap) = self.rotation(handle)?;
        if vault != vault_id || *epoch != key_epoch {
            return Ok(false);
        }
        let Ok(wrapped) = wrapped_key.parse::<Envelope>() else {
            return Ok(false);
        };
        Ok(self
            .unwrap_rotation_key(wrap, vault_id, key_epoch, &wrapped)
            .is_ok_and(|k| k == **key))
    }

    /// Vault Key を Master Key で包む操作の前に呼ぶ。Account Key を持つ鍵束（鍵の階層の版 2）では、
    /// Vault Key は Account Key で包むので断る（ADR 0017 の 1）。
    fn master_for_vault_wrap(&self) -> Result<&MasterKey, JsError> {
        if self.account.is_some() {
            return Err(JsError::new(
                "Account Key を持つ鍵束では、Vault Key を Account Key で包む操作を使ってください",
            ));
        }
        self.master()
    }

    /// Account Key を鍵束に入れる。違う ID の Account Key がすでにあれば断る（開いた Vault Key が
    /// 2 つの Account Key のものに混ざらないように）。同じ ID でも、鍵が違えば上書きせずに断る。
    /// Vault Key だけの鍵束には入れない。
    ///
    /// 渡してよいのは、ID が AAD に入ったラップから開いた鍵だけ。サーバが返した ID を付けただけの鍵を入れると、
    /// 捨てたはずの Account Key を今の ID で包み直せてしまう（ADR 0017 の 1）。
    fn set_account(&mut self, id: &str, key: AccountKey) -> Result<(), JsError> {
        if self.vault_only {
            return Err(JsError::new("この鍵束には Account Key を入れられません"));
        }
        if self.pending_account.is_some() {
            return Err(JsError::new(
                "版 2 への切り替えの途中です。確定するか捨ててから開いてください",
            ));
        }
        if let Some((current, held)) = &self.account {
            if current != id {
                return Err(JsError::new("別の Account Key がすでにあります"));
            }
            return same_account_key(held, &key);
        }
        self.account = Some((id.to_owned(), Box::new(key)));
        Ok(())
    }

    /// 新しいローテーションの包み方。作り直しの保留の Account Key があればそれ、確定した Account Key が
    /// あれば Account Key（版 2）、無ければ Master Key（版 1）。
    fn current_wrap(&self) -> Result<Wrap, JsError> {
        if let Some((id, _)) = self.next_account.as_ref().or(self.account.as_ref()) {
            Ok(Wrap::Account(id.clone()))
        } else {
            self.master()?;
            Ok(Wrap::Master)
        }
    }

    fn wrap_rotation_key(
        &self,
        wrap: &Wrap,
        vault_id: &str,
        key_epoch: u64,
        key: &SymmetricKey,
    ) -> Result<Envelope, JsError> {
        match wrap {
            Wrap::Account(id) => serk_core::wrap_vault_key_with_account_key(
                self.account_key_by_id(id)?,
                vault_id,
                key_epoch,
                key,
            ),
            Wrap::Master => serk_core::wrap_vault_key(self.master()?, vault_id, key_epoch, key),
        }
        .map_err(to_js_error)
    }

    fn unwrap_rotation_key(
        &self,
        wrap: &Wrap,
        vault_id: &str,
        key_epoch: u64,
        wrapped: &Envelope,
    ) -> Result<SymmetricKey, JsError> {
        match wrap {
            Wrap::Account(id) => serk_core::unwrap_vault_key_with_account_key(
                self.account_key_by_id(id)?,
                vault_id,
                key_epoch,
                wrapped,
            ),
            Wrap::Master => {
                serk_core::unwrap_vault_key(self.master()?, vault_id, key_epoch, wrapped)
            }
        }
        .map_err(to_js_error)
    }

    fn verified_account_encryption_public_key(
        &self,
        binding: &AccountEncryptionBinding,
        public_key: &Uint8Array,
        mac: &str,
    ) -> Result<[u8; account_encryption::PUBLIC_KEY_LEN], JsError> {
        let (_, account) = self.account_key()?;
        let public_key = public_key_from_js(public_key)?;
        account_encryption::verify_public_key(account, &binding.as_core(), &public_key, mac)
            .map_err(to_js_error)?;
        Ok(public_key)
    }

    fn open_account_encryption_key(
        &self,
        binding: &AccountEncryptionBinding,
        public_key: &[u8; account_encryption::PUBLIC_KEY_LEN],
        wrapped_private_key: &str,
    ) -> Result<AccountEncryptionSecret, JsError> {
        let (_, account) = self.account_key()?;
        AccountEncryptionSecret::open(account, &binding.as_core(), wrapped_private_key, public_key)
            .map_err(to_js_error)
    }

    fn pending_account_key(&self) -> Result<&HeldAccountKey, JsError> {
        self.pending_account
            .as_ref()
            .ok_or_else(|| JsError::new("版 2 への切り替えの Account Key がありません"))
    }

    fn next_account_key(&self) -> Result<&HeldAccountKey, JsError> {
        self.next_account
            .as_ref()
            .ok_or_else(|| JsError::new("作り直しの Account Key がありません"))
    }

    /// その ID の Account Key（確定した鍵か、作り直しの保留の鍵）。どちらでもなければエラー。
    fn account_key_by_id(&self, id: &str) -> Result<&AccountKey, JsError> {
        [self.account.as_ref(), self.next_account.as_ref()]
            .into_iter()
            .flatten()
            .find(|(k, _)| k == id)
            .map(|(_, key)| &**key)
            .ok_or_else(|| JsError::new("ローテーションを包んだ Account Key がありません"))
    }

    fn account_key(&self) -> Result<&HeldAccountKey, JsError> {
        self.account
            .as_ref()
            .ok_or_else(|| JsError::new("Account Key がありません"))
    }

    fn check_new_handle(&self, handle: &str, vault_id: &str) -> Result<(), JsError> {
        self.vault_key(vault_id)?;
        if self.rotations.contains_key(handle) {
            return Err(JsError::new("このローテーションはすでに始まっています"));
        }
        Ok(())
    }

    fn rotation(&self, handle: &str) -> Result<&Rotation, JsError> {
        self.rotations
            .get(handle)
            .ok_or_else(|| JsError::new("ローテーションの新しい鍵がありません"))
    }

    /// ローテーションの Vault の ID・今の鍵・新しい鍵。
    fn rotation_keys(&self, handle: &str) -> Result<(&str, &SymmetricKey, &SymmetricKey), JsError> {
        let (vault_id, _, new, _) = self.rotation(handle)?;
        let old = self.vault_key(vault_id)?;
        Ok((vault_id, old, new))
    }

    /// Vault のメタデータを、今の鍵で復号して新しい鍵で暗号化し直す（平文は外に出さない）。
    pub fn reencrypt_vault_metadata(
        &self,
        handle: &str,
        envelope: &str,
    ) -> Result<String, JsError> {
        let (vault_id, old, new) = self.rotation_keys(handle)?;
        let env = parse_envelope(envelope)?;
        let meta = serk_core::decrypt_vault_metadata(old, vault_id, &env).map_err(to_js_error)?;
        serk_core::encrypt_vault_metadata(new, vault_id, &meta)
            .map(|e| e.to_string())
            .map_err(to_js_error)
    }

    /// 現行のアイテムを、今の鍵で復号して新しい鍵で暗号化し直す（版番号はそのまま）。
    pub fn reencrypt_item(
        &self,
        handle: &str,
        item_id: &str,
        revision: u64,
        envelope: &str,
    ) -> Result<String, JsError> {
        let (vault_id, old, new) = self.rotation_keys(handle)?;
        let env = parse_envelope(envelope)?;
        let payload =
            serk_core::decrypt_item(old, vault_id, item_id, revision, &env).map_err(to_js_error)?;
        serk_core::encrypt_item(new, vault_id, item_id, revision, &payload)
            .map(|e| e.to_string())
            .map_err(to_js_error)
    }

    /// 履歴を、今の鍵で復号して新しい鍵で暗号化し直す。
    pub fn reencrypt_item_revision(
        &self,
        handle: &str,
        item_id: &str,
        revision_number: u64,
        envelope: &str,
    ) -> Result<String, JsError> {
        let (vault_id, old, new) = self.rotation_keys(handle)?;
        let env = parse_envelope(envelope)?;
        let payload =
            serk_core::decrypt_item_revision(old, vault_id, item_id, revision_number, &env)
                .map_err(to_js_error)?;
        serk_core::encrypt_item_revision(new, vault_id, item_id, revision_number, &payload)
            .map(|e| e.to_string())
            .map_err(to_js_error)
    }

    /// 開いてある Vault Key を、`target` の Master Key でラップし直した暗号文を返す（ADR 0012 の
    /// 4 節の手順 4）。
    ///
    /// AAD は今と同じ（`record_kind = vault-key`、`vault_id`、`key_epoch`）。ラップしたものを
    /// `target` の Master Key で取り出し、元の Vault Key と一致することを確かめてから返す
    /// （サーバは送られたラップが正しいかを確かめられないため）。`target` の鍵束には何も入れない。
    pub fn rewrap_vault_for(
        &self,
        target: &Keyring,
        vault_id: &str,
        key_epoch: u64,
    ) -> Result<String, JsError> {
        let key = self.vault_key(vault_id)?;
        self.master_for_vault_wrap()?;
        let new_master = target.master()?;
        let wrapped =
            serk_core::wrap_vault_key(new_master, vault_id, key_epoch, key).map_err(to_js_error)?;
        let reopened = serk_core::unwrap_vault_key(new_master, vault_id, key_epoch, &wrapped)
            .map_err(to_js_error)?;
        if reopened != *key {
            return Err(JsError::new(
                "ラップし直した Vault Key を確かめられませんでした",
            ));
        }
        Ok(wrapped.to_string())
    }

    /// `source` の Master Key をこの鍵束に移し、`source` はロックする（第 2 段を切り替えた・
    /// ほかの端末が切り替えた世代に追従するとき。ADR 0012 の 6 節）。
    ///
    /// Vault Key とローテーション中の鍵はそのまま残す（第 2 段の切り替えでは Vault Key は変わらない）。
    pub fn adopt_master(&mut self, source: &mut Keyring) -> Result<(), JsError> {
        if self.master.is_none() {
            return Err(locked());
        }
        let master = source.master.take().ok_or_else(locked)?;
        source.clear();
        self.master = Some(master);
        Ok(())
    }

    /// `source` の Master Key を、Master Key を持たない鍵束（パスキーの PRF で Account Key を開いた鍵束。
    /// ADR 0017 の 4）に移し、`source` はロックする。`wrapped` はサーバの今の `wrapped_account_key`。
    /// `source` の Master Key でそれを開き、鍵束の Account Key と同じ鍵のときだけ移す（違うパスワードや、
    /// 別のアカウントの Master Key を入れない）。Account Key の作り直し（ADR 0019）は Master Key が要るため。
    pub fn adopt_master_verified(
        &mut self,
        source: &mut Keyring,
        wrapped: &str,
    ) -> Result<(), JsError> {
        if self.vault_only {
            return Err(JsError::new("この鍵束には Master Key を入れられません"));
        }
        if self.master.is_some() {
            return Err(JsError::new("Master Key はすでにあります"));
        }
        let (id, key) = self.account_key()?;
        let env = parse_envelope(wrapped)?;
        let opened = serk_core::unwrap_account_key_with_master(source.master()?, id, &env)
            .map_err(to_js_error)?;
        if opened != **key {
            return Err(JsError::new("Account Key を確かめられませんでした"));
        }
        let master = source.master.take().ok_or_else(locked)?;
        source.clear();
        self.master = Some(master);
        Ok(())
    }

    /// Vault Key を持っている。
    pub fn has_vault(&self, vault_id: &str) -> bool {
        (self.master.is_some() || self.account.is_some() || self.vault_only)
            && self.vaults.contains_key(vault_id)
    }

    /// Master Key を持っている（パスワードから開いた鍵束）。PRF や復旧キーで Account Key だけを開いた
    /// 鍵束は [`Keyring::is_unlocked`] が真でも、これは偽になる。Master Key が要る操作の前に見る。
    pub fn has_master_key(&self) -> bool {
        self.master.is_some()
    }

    /// 今の Vault Key だけを捨てる（同期で開き直す前）。ローテーション中の新しい鍵は残す。
    ///
    /// サーバが切り替えたあと、その応答が届く前に同期で新しいラップ済み鍵を開き直しても、
    /// 切り替えの応答の確かめ（[`Keyring::rotation_matches`]）に新しい鍵が要るため（ADR 0013）。
    pub fn close_vault(&mut self, vault_id: &str) {
        self.vaults.remove(vault_id);
    }

    /// Vault Key と、その Vault のローテーション中の鍵を捨てる（Vault が削除されたとき）。
    pub fn forget_vault(&mut self, vault_id: &str) {
        self.vaults.remove(vault_id);
        self.rotations.retain(|_, (v, _, _, _)| v != vault_id);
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

/// WebUI 側のペアリングの途中の状態（#277）。鍵 K は JavaScript に返さず、Account Key で封じる。
///
/// ロック・取りやめのときは JavaScript が [`Self::clear`] を呼ぶ（中の鍵と乱数はドロップでゼロ化される）。
#[wasm_bindgen]
pub struct WebuiPairing {
    inner: Option<BrowserPairing>,
}

#[wasm_bindgen]
impl WebuiPairing {
    /// 始める。要求の ID と、URL の `#` の後ろで受け取ったサービスの公開鍵（B）から状態を作り、C を返す。
    pub fn begin(
        request_id: &str,
        origin: &str,
        account_id: &str,
        service_public: &Uint8Array,
        replace: bool,
    ) -> Result<WebuiPairing, JsError> {
        let service_public = copy_public(service_public)?;
        let inner = BrowserPairing::begin(request_id, origin, account_id, &service_public, replace)
            .map_err(to_js_error)?;
        Ok(Self { inner: Some(inner) })
    }

    /// サービスへ送る C。
    pub fn commit(&self) -> Result<Uint8Array, JsError> {
        Ok(Uint8Array::from(self.inner()?.commitment().as_slice()))
    }

    /// サービスの返事を受け、A・rA・6 桁のコードと、K を Account Key で封じた文字列を返す。
    ///
    /// 返事が期待する B と違う・replace が違うなどで失敗したときも、この状態は捨てる。
    pub fn respond(&mut self, keyring: &Keyring, reply_json: &str) -> Result<Object, JsError> {
        let pairing = self
            .inner
            .take()
            .ok_or_else(|| JsError::new("ペアリングの状態がありません"))?;
        let origin = pairing.origin().to_owned();
        let account_id = pairing.account_id().to_owned();
        let reply: CommitReply = serde_json::from_str(reply_json)
            .map_err(|_| to_js_error(serk_core::Error::MalformedPayload))?;
        let response = pairing.respond(&reply).map_err(to_js_error)?;
        let sealed = keyring.seal_pairing(&origin, &account_id, response.pairing_key())?;
        let out = Object::new();
        let set = |key: &str, value: JsValue| Reflect::set(&out, &JsValue::from_str(key), &value);
        set(
            "browser_public",
            Uint8Array::from(response.browser_public().as_slice()).into(),
        )
        .and_then(|_| {
            set(
                "browser_random",
                Uint8Array::from(response.browser_random().as_slice()).into(),
            )
        })
        .and_then(|_| set("code", JsString::from(response.code()).into()))
        .and_then(|_| set("sealed", JsString::from(sealed).into()))
        .map_err(|_| JsError::new("ペアリングの結果を返せませんでした"))?;
        Ok(out)
    }

    /// 状態を捨てる（ロック・取りやめ）。以後このオブジェクトは使えない。
    pub fn clear(&mut self) {
        self.inner = None;
    }

    fn inner(&self) -> Result<&BrowserPairing, JsError> {
        self.inner
            .as_ref()
            .ok_or_else(|| JsError::new("ペアリングの状態がありません"))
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
        let wrapped = serk_core::wrap_vault_key(kr.master().ok().unwrap(), "v1", 1, &vk).unwrap();
        assert!(kr.unlock_vault_inner("v1", &wrapped.to_string()).is_ok());
        assert!(kr.has_vault("v1"));
        // 別の Vault の ID では取り出せない。
        assert!(kr.unlock_vault_inner("v2", &wrapped.to_string()).is_err());

        kr.clear();
        assert!(!kr.is_unlocked());
        assert!(!kr.has_vault("v1"));
        assert!(kr.vaults.is_empty());
    }

    /// 鍵を直接持つ形に戻ったら、コンパイルで気づけるようにする（値の残留は `residue_tests`）。
    #[test]
    fn secrets_are_boxed() {
        let kr = keyring();
        let _: &Option<Box<MasterKey>> = &kr.master;
        let _: &Option<Box<AuthKey>> = &kr.auth;
        let _: &BTreeMap<String, Box<SymmetricKey>> = &kr.vaults;
        let _: &BTreeMap<String, (String, u64, Box<SymmetricKey>, Wrap)> = &kr.rotations;
        let _: Option<&(String, Box<AccountKey>)> = kr.account.as_ref();
        let _: [&Option<(String, Box<AccountKey>)>; 2] = [&kr.pending_account, &kr.next_account];
    }

    #[test]
    fn drop_master_keeps_only_vault_keys() {
        let mut kr = keyring();
        let vk = serk_core::generate_vault_key().unwrap();
        let wrapped = serk_core::wrap_vault_key(kr.master().ok().unwrap(), "v1", 1, &vk).unwrap();
        kr.unlock_vault_inner("v1", &wrapped.to_string()).unwrap();
        assert!(!kr.is_vault_only());

        kr.drop_master().ok().unwrap();
        assert!(kr.master.is_none());
        assert!(kr.auth.is_none());
        assert!(kr.is_vault_only());
        assert!(kr.has_vault("v1"));
        assert!(kr.vault_key("v1").is_ok());

        kr.clear();
        assert!(!kr.is_vault_only());
        assert!(!kr.has_vault("v1"));
        assert!(kr.vaults.is_empty());
    }

    #[test]
    fn vault_only_keyring_has_no_master() {
        let kr = Keyring::vault_only();
        assert!(kr.is_vault_only());
        assert!(!kr.is_unlocked());
        assert!(!kr.has_vault("v1"));
    }

    fn binding_v2<'a>(
        wrapped_key_sha256: &'a [u8; 32],
        registry_digest: &'a [u8; 32],
    ) -> serk_core::transfer::TransferBindingV2<'a> {
        serk_core::transfer::TransferBindingV2 {
            vault_id: "vault-1",
            generation: 1,
            key_epoch: 1,
            request_nonce: "nonce",
            origin: "https://vault.example.com",
            account_id: "account",
            account_key_id: "account-key",
            recipient_key_id: "recipient-key",
            recipient_key_epoch: 1,
            signing_key_id: "signing-key",
            wrapped_key_sha256,
            registry_version: 3,
            registry_digest,
        }
    }

    #[test]
    fn digest32_accepts_only_32_bytes() {
        assert_eq!(digest32(&[7u8; 32], "ラップした鍵"), Ok([7u8; 32]));
        assert_eq!(
            digest32(&[7u8; 31], "署名の鍵の一覧"),
            Err("署名の鍵の一覧")
        );
        assert_eq!(digest32(&[], "空"), Err("空"));
    }

    #[test]
    fn transfer_v2_round_trip_and_binding_mismatch() {
        let recipient = serk_core::transfer::TransferSecret::generate().unwrap();
        let vault_key = serk_core::generate_vault_key().unwrap();
        let sha256 = [9u8; 32];
        let digest = [4u8; 32];
        let binding = binding_v2(&sha256, &digest);
        let wrapped = serk_core::transfer::wrap_for_recipient_v2(
            &recipient.public_key(),
            &vault_key,
            &binding,
        )
        .unwrap();
        assert_eq!(recipient.unwrap_v2(&wrapped, &binding).unwrap(), vault_key);

        // AAD の項目が 1 つでも違えば開けない。
        let other_sha256 = [8u8; 32];
        for changed in [
            serk_core::transfer::TransferBindingV2 {
                origin: "https://other.example.com",
                ..binding
            },
            serk_core::transfer::TransferBindingV2 {
                wrapped_key_sha256: &other_sha256,
                ..binding
            },
        ] {
            assert!(recipient.unwrap_v2(&wrapped, &changed).is_err());
        }
    }

    /// 確認値と署名鍵 ID ごとの状態を、Account Key で検証した一覧から返す。
    #[test]
    fn creator_key_states_reply_verifies_the_registry_mac_and_scope() {
        use serk_core::creator::{CreatorRegistry, CreatorSigner};
        use serk_core::local_transfer::{
            CreatorSignerState, CreatorStatesResponse, PairingKey, Pending, Subject,
        };

        let mut kr = keyring();
        let account_id = "AAECAwQFBgcICQoLDA0ODw";
        let account_key_id = "a".repeat(32);
        let account = serk_core::keys::AccountKey::from_bytes([7; 32]);
        kr.set_account(&account_key_id, account.clone()).unwrap();

        let active_key = serk_core::creator::CreatorSigningKey::generate().unwrap();
        let revoked_key = serk_core::creator::CreatorSigningKey::generate().unwrap();
        let mut registry = CreatorRegistry {
            account_id: account_id.into(),
            account_key_id: account_key_id.clone(),
            version: 1,
            signers: Vec::new(),
            mac: String::new(),
        };
        registry
            .register(CreatorSigner {
                signer_id: active_key.signer_id(),
                service_id: "ab".repeat(16),
                public_key: active_key.public_key(),
                revoked: false,
            })
            .unwrap();
        #[cfg_attr(not(target_arch = "wasm32"), allow(unused_mut))]
        let mut revoked_signer = CreatorSigner {
            signer_id: revoked_key.signer_id(),
            service_id: "cd".repeat(16),
            public_key: revoked_key.public_key(),
            revoked: true,
        };
        registry.register(revoked_signer.clone()).unwrap();
        let pin = registry.authenticate(&account).unwrap();
        let absent = "f".repeat(32);
        let requested = vec![
            active_key.signer_id(),
            revoked_key.signer_id(),
            absent.clone(),
        ];
        let scope = Scope {
            origin: "https://example.com".into(),
            account_id: account_id.into(),
            account_key_id: account_key_id.clone(),
            subject: Subject::CreatorKeyStates {
                signer_ids: requested.clone(),
            },
        };
        let pairing = PairingKey::generate().unwrap();
        let sealed = kr
            .seal_pairing(&scope.origin, account_id, &pairing)
            .unwrap();
        let pending = Pending::begin(scope.clone(), &pairing, 10).unwrap();
        let scope_json = serde_json::to_string(&scope).unwrap();
        let offer_json = serde_json::to_string(pending.offer()).unwrap();
        let reply_json = kr
            .seal_local_creator_key_states(
                &offer_json,
                &scope_json,
                &sealed,
                &serde_json::to_string(&registry).unwrap(),
                &serde_json::to_string(&pin).unwrap(),
                11,
            )
            .unwrap();
        let reply: serk_core::local_transfer::Reply = serde_json::from_str(&reply_json).unwrap();
        let plaintext = pending.receive(&pairing, &reply, 11).unwrap();
        let response = CreatorStatesResponse::from_slice(&plaintext).unwrap();
        assert_eq!(response.registry, pin);
        assert_eq!(
            response.states.get(&active_key.signer_id()),
            Some(&CreatorSignerState::Active)
        );
        assert_eq!(
            response.states.get(&revoked_key.signer_id()),
            Some(&CreatorSignerState::Revoked)
        );
        assert_eq!(
            response.states.get(&absent),
            Some(&CreatorSignerState::Absent)
        );

        // `JsError::new` は wasm 以外では呼べないので、否定の検査は wasm32 のテストだけで行う
        #[cfg(target_arch = "wasm32")]
        {
            // 要求の scope が 1 文字でも違えば応答を作らない
            let mut changed = scope.clone();
            changed.subject = Subject::CreatorKeyStates {
                signer_ids: requested[..2].to_vec(),
            };
            assert!(
                kr.seal_local_creator_key_states(
                    &offer_json,
                    &serde_json::to_string(&changed).unwrap(),
                    &sealed,
                    &serde_json::to_string(&registry).unwrap(),
                    &serde_json::to_string(&pin).unwrap(),
                    11,
                )
                .is_err()
            );
            // 一覧の MAC が合わなければ応答を作らない
            let mut forged = registry.clone();
            revoked_signer.revoked = false;
            forged.signers = vec![revoked_signer];
            assert!(
                kr.seal_local_creator_key_states(
                    &offer_json,
                    &scope_json,
                    &sealed,
                    &serde_json::to_string(&forged).unwrap(),
                    &serde_json::to_string(&pin).unwrap(),
                    11,
                )
                .is_err()
            );
        }
    }

    impl Keyring {
        fn unlock_vault_inner(&mut self, vault_id: &str, wrapped: &str) -> serk_core::Result<()> {
            let env: Envelope = wrapped.parse()?;
            let master = self.master.as_ref().ok_or(serk_core::Error::Decryption)?;
            let key = serk_core::unwrap_vault_key(master, vault_id, 1, &env)?;
            self.hold_vault(vault_id, key, false);
            Ok(())
        }
    }
}

/// 移した鍵のバイト列が元の領域に残らないこと（#329）。
///
/// 構造体の領域は、Rust のポインタではなく JavaScript の `WebAssembly.Memory` から読む。`None` に
/// なった `Option` の中身やパディングは Rust では未初期化の扱いなので、`unsafe` で読むと未定義動作に
/// なるが、JavaScript からは線形メモリの今の内容がそのまま読める。
#[cfg(all(test, target_arch = "wasm32"))]
mod residue_tests {
    // `#[wasm_bindgen_test]` の関数は、clippy.toml のテストの除外に当たらない。
    #![allow(clippy::unwrap_used)]

    use js_sys::WebAssembly::Memory;
    use wasm_bindgen::JsCast;
    use wasm_bindgen_test::wasm_bindgen_test;

    use super::*;
    use crate::KdfFirstStage;

    /// 線形メモリの領域（開始の番地と長さ）。
    #[derive(Clone, Copy)]
    struct Region(u32, u32);

    fn region<T>(value: &T) -> Region {
        Region(
            core::ptr::from_ref(value) as usize as u32,
            size_of::<T>() as u32,
        )
    }

    impl Region {
        fn bytes(self) -> Vec<u8> {
            let memory: Memory = wasm_bindgen::memory().unchecked_into();
            Uint8Array::new_with_byte_offset_and_length(&memory.buffer(), self.0, self.1).to_vec()
        }

        /// `key` の全体が領域に残っているか。
        ///
        /// 断片は数えない。最適化しないビルドでは、`None` の枠の未初期化の中身に、無関係な
        /// スタックの断片（テストが作った鍵の一時的な写しなど）が入ることがある。
        fn contains(self, key: &[u8]) -> bool {
            self.bytes().windows(key.len()).any(|window| window == key)
        }

        /// `key` の 8 バイト以上の並びが領域に残っているか。解放したヒープは、アロケータが先頭を
        /// 上書きするので、断片でも見つける。
        fn contains_part(self, key: &[u8]) -> bool {
            let bytes = self.bytes();
            key.chunks_exact(8)
                .any(|part| bytes.windows(8).any(|window| window == part))
        }
    }

    /// テスト用の鍵。`seed` が違えば、どの 8 バイトの並びも一致しない。
    fn pattern(seed: u8) -> [u8; 32] {
        core::array::from_fn(|i| if i % 4 == 0 { seed } else { 0x80 | i as u8 })
    }

    const MASTER: u8 = 1;
    const AUTH: u8 = 2;
    const ACCOUNT: u8 = 3;
    const NEXT: u8 = 4;

    fn keyring() -> Keyring {
        Keyring::from_keys(serk_core::DerivedKeys {
            master_key: MasterKey::from_bytes(pattern(MASTER)),
            auth_key: AuthKey::from_bytes(pattern(AUTH)),
        })
    }

    fn wrapped(id: &str, seed: u8) -> String {
        serk_core::wrap_account_key_with_master(
            &MasterKey::from_bytes(pattern(MASTER)),
            id,
            &AccountKey::from_bytes(pattern(seed)),
        )
        .unwrap()
        .to_string()
    }

    fn assert_clean(region: Region, seeds: &[u8]) {
        for seed in seeds {
            assert!(!region.contains(&pattern(*seed)), "鍵 {seed} が残っている");
        }
    }

    /// 読み方そのものが、残っている鍵を見つけられること。
    #[wasm_bindgen_test]
    fn region_finds_a_key_that_is_there() {
        let key = MasterKey::from_bytes(pattern(MASTER));
        assert!(region(&key).contains(&pattern(MASTER)));
        assert!(region(&key).contains_part(&pattern(MASTER)));
        assert!(!region(&key).contains(&pattern(AUTH)));
        assert!(!region(&key).contains_part(&pattern(AUTH)));
    }

    #[wasm_bindgen_test]
    fn take_auth_key_leaves_no_copy() {
        let mut kr = keyring();
        assert_eq!(kr.take_auth_key().unwrap().to_vec(), pattern(AUTH));
        assert_clean(region(&kr), &[AUTH]);
        kr.clear();
        assert_clean(region(&kr), &[MASTER, AUTH]);
    }

    #[wasm_bindgen_test]
    fn adopt_master_leaves_no_copy_in_source() {
        let mut target = keyring();
        let mut source = keyring();
        target.adopt_master(&mut source).unwrap();
        assert_clean(region(&source), &[MASTER, AUTH]);
        assert!(target.has_master_key());

        let mut target = Keyring::empty();
        target
            .set_account("a", AccountKey::from_bytes(pattern(ACCOUNT)))
            .unwrap();
        let mut source = keyring();
        target
            .adopt_master_verified(&mut source, &wrapped("a", ACCOUNT))
            .unwrap();
        assert_clean(region(&source), &[MASTER, AUTH]);
        assert!(target.has_master_key());
    }

    #[wasm_bindgen_test]
    fn committed_and_discarded_account_keys_leave_no_copy() {
        // 作り直しの確定
        let mut kr = keyring();
        kr.unlock_account_key_with_master("a", &wrapped("a", ACCOUNT))
            .unwrap();
        kr.unlock_next_account_key_with_master("n", &wrapped("n", NEXT))
            .unwrap();
        kr.commit_next_account_key("n", &wrapped("n", NEXT))
            .unwrap();
        assert_eq!(kr.account_key_id().as_deref(), Some("n"));
        assert_clean(region(&kr), &[ACCOUNT, NEXT]);
        kr.clear();
        assert_clean(region(&kr), &[MASTER, AUTH, ACCOUNT, NEXT]);

        // 作り直しの取りやめ
        let mut kr = keyring();
        kr.unlock_account_key_with_master("a", &wrapped("a", ACCOUNT))
            .unwrap();
        kr.unlock_next_account_key_with_master("n", &wrapped("n", NEXT))
            .unwrap();
        kr.discard_next_account_key();
        assert_clean(region(&kr), &[NEXT]);

        // 版 2 への切り替えの確定（鍵は乱数で作られるので、包んだものを開いて比べる）
        let mut kr = keyring();
        let id = kr.create_account_key().unwrap();
        let env = parse_envelope(&kr.wrap_pending_account_key_for(&kr).unwrap()).unwrap();
        let key = serk_core::unwrap_account_key_with_master(
            &MasterKey::from_bytes(pattern(MASTER)),
            &id,
            &env,
        )
        .unwrap();
        kr.commit_account_key(&id).unwrap();
        kr.clear();
        assert!(!region(&kr).contains(key.as_bytes()));
    }

    /// `BTreeMap` は挿入と削除で値を動かすので、Vault Key とローテーションの鍵が置かれていた番地を見る。
    #[wasm_bindgen_test]
    fn vault_and_rotation_keys_leave_no_copy() {
        let ids = ["v1", "v2", "v3", "v4"];
        let mut kr = Keyring::vault_only();
        for (i, id) in ids.iter().enumerate() {
            let key = Uint8Array::from(pattern(10 + i as u8).as_slice());
            kr.import_vault_key(id, &key).unwrap();
        }
        let regions = ids.map(|id| region(kr.vaults[id].as_bytes()));
        kr.forget_vault("v1");
        kr.clear();
        for region in regions {
            for seed in 10..14 {
                assert!(!region.contains_part(&pattern(seed)));
            }
        }

        let mut kr = keyring();
        kr.create_vault_key("v").unwrap();
        for handle in ids {
            kr.begin_rotation(handle, "v", 2).unwrap();
        }
        let keys = ids.map(|id| *kr.rotations[id].2.as_bytes());
        let regions = ids.map(|id| region(kr.rotations[id].2.as_bytes()));
        kr.forget_rotation("v1");
        kr.clear();
        for region in regions {
            for key in &keys {
                assert!(!region.contains_part(key));
            }
        }
    }

    #[wasm_bindgen_test]
    fn first_stage_leaves_no_copy() {
        let bytes = |b: &[u8]| Uint8Array::from(b);
        let mut stage = KdfFirstStage::derive(
            &bytes(b"password"),
            &bytes(&[5; 16]),
            8,
            1,
            1,
            &bytes(&[6; 16]),
        )
        .unwrap();
        let auth = stage.take_auth_key().unwrap().to_vec();
        assert!(!region(&stage).contains(&auth));
    }

    #[wasm_bindgen_test]
    fn pairing_leaves_no_copy() {
        use serk_core::webui_pairing::test_vector as v;

        let mut kr = keyring();
        kr.set_account("a", AccountKey::from_bytes(pattern(ACCOUNT)))
            .unwrap();
        let mut service = v::service().unwrap();
        let mut pairing = WebuiPairing::begin(
            v::REQUEST_ID,
            v::ORIGIN,
            v::ACCOUNT_ID,
            &Uint8Array::from(service.service_public().as_slice()),
            v::REPLACE,
        )
        .unwrap();
        let commitment = pairing.commit().unwrap().to_vec().try_into().unwrap();
        let reply = service.commit(&commitment, v::NOW_MS).unwrap();
        let out = pairing
            .respond(&kr, &serde_json::to_string(&reply).unwrap())
            .unwrap();
        let random: Uint8Array = Reflect::get(&out, &JsValue::from_str("browser_random"))
            .unwrap()
            .unchecked_into();
        assert!(!region(&pairing).contains(&random.to_vec()));
    }

    #[wasm_bindgen_test]
    fn clear_forgets_public_vaults() {
        let mut kr = keyring();
        kr.public_vaults.insert("v".to_owned());
        kr.clear();
        assert!(kr.public_vaults.is_empty());
    }
}
