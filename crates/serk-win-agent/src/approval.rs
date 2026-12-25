//! サービスモードの承認（ADR 0011 の 3）：承認の要求の正規化、保留の表、署名の検証（OS に依存しない）。
//!
//! サービスは利用者のデスクトップに画面を出せず、利用者の Windows Hello の鍵も使えない。そこで、
//! 承認が要る要求には、正規化した承認の要求（[`ApprovalChallenge`]）を返す。利用者のセッションの
//! 承認ヘルパーが内容を画面に出し、利用者が選んだ許可の範囲（`choice`）と一緒に、Windows Hello の
//! 鍵（`serk-approval-v1`）で [`signed_message`] に署名させる。クライアントは同じ要求に署名
//! （[`ApprovalProof`]）を付けて送り直し、サービスは登録済みの公開鍵で確かめてから実行する。
//!
//! - 署名の対象は、サービスが作った正規化した要求のバイト列の SHA-256 と `choice`
//! - 送り直された要求から作った [`Subject`] が、要求を作ったときのものと一致しなければ実行しない
//!   （署名の対象に無い値を使わない。エンベロープ・平文・Vault 鍵は SHA-256 で結び付ける）
//! - ノンスは 1 回だけ使える（確かめに失敗しても消す）。期限は [`APPROVAL_TTL`]
//! - 要求を作ったあとに `lock` されたら（ロックの世代番号が変わったら）、署名は通らない

use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rsa::PublicKey;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::traits::PublicKeyParts;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::engine::{AccessRequest, BatchBind, ConfirmText, ForgetRequest};
use crate::protocol::{
    BatchManifestEntry, BatchMode, DeclaredCaller, KeySelector, Operation, RecordKind,
};

/// 正規化した承認の要求の形の名前。形を変えたら上げる（承認ヘルパーはこれを見て断れる）。
pub const REQUEST_FORMAT: &str = "serk-approval-request/v2";
/// 承認の鍵の名前（`KeyCredentialManager`）。`enroll` が作り、承認ヘルパーが署名に使う。
pub const APPROVAL_KEY_NAME: &str = "serk-approval-v1";
/// 署名の対象の先頭に置く区切り。ほかの用途の署名と取り違えないため。
pub const SIGNATURE_DOMAIN: &[u8] = b"serk-approval/v1\n";
/// ブラウザ拡張の解錠（ADR 0014 の 6）の、正規化した要求の形の名前。
///
/// 拡張の解錠の署名は、ほかの承認（[`REQUEST_FORMAT`]）と形の名前も署名の区切りも分ける。鍵を外へ
/// 渡す承認なので、ほかの承認の署名を流用されないようにし、承認ヘルパーも形の名前で見分ける。
pub const EXTENSION_REQUEST_FORMAT: &str = "serk-extension-unlock-request/v3";
/// ブラウザ拡張の解錠の署名の区切り。
pub const EXTENSION_SIGNATURE_DOMAIN: &[u8] = b"serk-extension-unlock/v1\n";
/// 承認の要求の期限。
pub const APPROVAL_TTL: Duration = Duration::from_secs(120);
/// 利用者ごとに保留できる承認の要求の数。超えたら古いものから捨てる。
pub const MAX_PENDING: usize = 16;
/// 受け付ける RSA の鍵の長さの下限（ビット）。Windows Hello の鍵は 2048 ビット。
pub const MIN_RSA_BITS: usize = 2048;
/// 今回のみの許可。
pub const CHOICE_ONCE: &str = "once";
/// ノンスの長さ（バイト）。16 進で送る。
pub const NONCE_LEN: usize = 16;
/// 署名の上限（バイト）。4096 ビットの RSA まで。
pub const MAX_SIGNATURE_LEN: usize = 512;
/// `choice` の上限（バイト）。
pub const MAX_CHOICE_LEN: usize = 32;

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

/// バイト列の SHA-256（16 進）。ポリシーの本文に使う（`sha256sum` と同じ値になる）。
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// 承認の要求に入れる、秘密の値や大きな値の SHA-256（16 進）。
///
/// `label` で値の種類を分ける（同じバイト列でも、平文とエンベロープで別の値になる）。
pub fn payload_digest(label: &str, bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"serk-approval/payload/v1\0");
    h.update(label.as_bytes());
    h.update(b"\0");
    h.update(bytes);
    hex(&h.finalize())
}

/// 文字列の一覧の SHA-256（16 進）。区切りを入れて、並べ方の違う一覧と取り違えない。
fn list_digest(label: &str, items: &[String]) -> String {
    let mut h = Sha256::new();
    h.update(b"serk-approval/list/v1\0");
    h.update(label.as_bytes());
    h.update(b"\0");
    for i in items {
        h.update((i.len() as u64).to_be_bytes());
        h.update(i.as_bytes());
    }
    hex(&h.finalize())
}

/// バッチで承認する暗号文の一覧の SHA-256（16 進）。
///
/// `(item_id, revision)` の昇順にそろえ、長さ前置で結合する（走査順の違いを区別し、境界を一意にする）。
/// [`payload_digest`] や [`list_digest`] とドメインを分ける。
pub fn batch_list_digest(
    mode: BatchMode,
    vault_id: &str,
    target_title: Option<&str>,
    entries: &[BatchManifestEntry],
) -> String {
    let mut sorted: Vec<&BatchManifestEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| (&a.item_id, a.revision).cmp(&(&b.item_id, b.revision)));
    let mut h = Sha256::new();
    h.update(b"serk-approval/batch-list/v1\0");
    h.update(mode.as_str().as_bytes());
    h.update(b"\0");
    h.update(vault_id.as_bytes());
    h.update(b"\0");
    h.update(target_title.unwrap_or("").as_bytes());
    h.update(b"\0");
    h.update((sorted.len() as u64).to_be_bytes());
    for e in sorted {
        h.update((e.item_id.len() as u64).to_be_bytes());
        h.update(e.item_id.as_bytes());
        h.update(e.revision.to_be_bytes());
        h.update(e.sha256.as_bytes());
    }
    hex(&h.finalize())
}

/// 何の承認か。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    /// 解錠。
    Unlock,
    /// Vault の操作（`authorize`・`store_key`・`decrypt`・`encrypt`）。
    Access,
    /// 預けた鍵の削除（`forget_keys`）。
    Forget,
    /// ポリシーの変更（`set_policy`）。
    Policy,
    /// ブラウザ拡張への鍵の受け渡し（`extension_unlock`。ADR 0014 の 6）。
    ExtensionUnlock,
    /// アカウントの署名鍵を新規作成。
    CreatorEnrollment,
    LocalTransfer,
    VaultCreation,
}

impl ApprovalKind {
    /// 正規化した要求の形の名前。
    pub fn format(self) -> &'static str {
        match self {
            ApprovalKind::ExtensionUnlock => EXTENSION_REQUEST_FORMAT,
            _ => REQUEST_FORMAT,
        }
    }
}

/// 形の名前に当たる署名の区切り。知らない形なら `None`。
pub fn signature_domain(format: &str) -> Option<&'static [u8]> {
    match format {
        REQUEST_FORMAT => Some(SIGNATURE_DOMAIN),
        EXTENSION_REQUEST_FORMAT => Some(EXTENSION_SIGNATURE_DOMAIN),
        _ => None,
    }
}

/// 正規化した要求（`{"format":"…",…}` で始まる）の形の名前を読む。知らない形なら `None`。
pub fn request_format(canonical: &[u8]) -> Option<&'static str> {
    [REQUEST_FORMAT, EXTENSION_REQUEST_FORMAT]
        .into_iter()
        .find(|f| canonical.starts_with(format!("{{\"format\":\"{f}\"").as_bytes()))
}

/// 消す鍵の指定（`forget_keys`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectorSubject {
    /// `key_ids` の一覧の SHA-256。
    KeyIds(String),
    /// `key_prefix`。
    KeyPrefix(String),
}

/// 承認の対象：サービスが実行する内容のうち、要求から来る値のすべて。
///
/// 署名つきで送り直された要求から作り直し、承認の要求を作ったときのものと一致したときだけ実行する。
/// フィールドの順は正規化した要求の順になるので、並べ替えない。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Subject {
    pub kind: ApprovalKind,
    pub operation: Option<Operation>,
    pub vault_id: Option<String>,
    pub item_id: Option<String>,
    pub key_id: Option<String>,
    pub record_kind: Option<RecordKind>,
    pub revision: Option<u64>,
    pub persist: Option<bool>,
    /// エンベロープ・平文・Vault 鍵の SHA-256（[`payload_digest`]）。
    pub payload_sha256: Option<String>,
    pub key_selector: Option<SelectorSubject>,
    /// 削除の対象として確かめた鍵の数と、その `key_id` の一覧の SHA-256。
    pub targets: Option<usize>,
    pub targets_sha256: Option<String>,
    pub declared_caller: Option<DeclaredCaller>,
    pub intent: Option<String>,
    pub grant_secs: Option<u64>,
    /// `set_policy` の本文の SHA-256（16 進。[`sha256_hex`]）。ほかの承認では書かない
    /// （前からある承認の要求の形を変えないため）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    /// `set_policy` で適用する版番号。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
    /// 高機密の印からの変更で、差分を作った時点のポリシーの版。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_base_version: Option<u64>,
    /// `extension_unlock` の受取先（拡張の使い捨ての X25519 の公開鍵、base64）。署名を確かめたあと、
    /// この公開鍵でだけ包む。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    /// `extension_unlock` の要求のノンス（拡張が作る。包んだ鍵の AAD に入る）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_nonce: Option<String>,
    /// `extension_unlock` で鍵を渡す Vault（ID・作成世代・鍵の世代）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_vaults: Option<Vec<crate::protocol::ExtensionVaultRef>>,
    /// `extension_unlock` で鍵を使う相手（サーバの origin とアカウント ID。#368）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_account_id: Option<String>,
    /// `extension_unlock` で、ロック中の常駐エージェントも解錠するか。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlock_agent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creator_account_id: Option<String>,
    /// `batch_approve` の処理の種別（`find_by_title` / `list_metadata`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_mode: Option<BatchMode>,
    /// `find_by_title` の検索対象の生のタイトル。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_title: Option<String>,
    /// 封印した一覧の件数。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_count: Option<usize>,
    /// 封印した一覧のダイジェスト（[`batch_list_digest`]）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list_digest: Option<String>,
}

impl Subject {
    fn empty(kind: ApprovalKind) -> Self {
        Self {
            kind,
            operation: None,
            vault_id: None,
            item_id: None,
            key_id: None,
            record_kind: None,
            revision: None,
            persist: None,
            payload_sha256: None,
            key_selector: None,
            targets: None,
            targets_sha256: None,
            declared_caller: None,
            intent: None,
            grant_secs: None,
            policy_sha256: None,
            policy_version: None,
            policy_base_version: None,
            recipient: None,
            request_nonce: None,
            extension_vaults: None,
            extension_origin: None,
            extension_account_id: None,
            unlock_agent: None,
            creator_account_id: None,
            batch_mode: None,
            target_title: None,
            item_count: None,
            list_digest: None,
        }
    }

    pub fn vault_creation(operation: &str, binding: &[u8]) -> Self {
        Self {
            payload_sha256: Some(payload_digest(operation, binding)),
            ..Self::empty(ApprovalKind::VaultCreation)
        }
    }

    pub fn local_transfer(kind: &str, binding: &[u8]) -> Self {
        Self {
            payload_sha256: Some(payload_digest(kind, binding)),
            ..Self::empty(ApprovalKind::LocalTransfer)
        }
    }

    /// ブラウザ拡張への鍵の受け渡し（ADR 0014 の 6）。受取先の公開鍵・要求のノンス・Vault の一覧・
    /// 相手（origin とアカウント ID）・常駐エージェントも解錠するかに署名させる。
    pub fn extension_unlock(
        recipient: &[u8],
        request_nonce: &str,
        vaults: &[crate::protocol::ExtensionVaultRef],
        peer: &serk_core::local_transfer::ServerAccount,
        unlock_agent: bool,
    ) -> Self {
        use base64::Engine;
        Self {
            recipient: Some(base64::engine::general_purpose::STANDARD.encode(recipient)),
            request_nonce: Some(request_nonce.to_string()),
            extension_vaults: Some(vaults.to_vec()),
            extension_origin: Some(peer.origin().to_string()),
            extension_account_id: Some(peer.account_id().to_string()),
            unlock_agent: Some(unlock_agent),
            ..Self::empty(ApprovalKind::ExtensionUnlock)
        }
    }

    pub fn creator_enrollment(account_id: &str, nonce: &[u8; 32]) -> Self {
        use base64::Engine as _;
        Self {
            creator_account_id: Some(account_id.to_owned()),
            request_nonce: Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce)),
            ..Self::empty(ApprovalKind::CreatorEnrollment)
        }
    }

    /// 解錠。
    pub fn unlock() -> Self {
        Self::empty(ApprovalKind::Unlock)
    }

    /// Vault の操作。`revision`・`persist`・`payload_sha256` は、そのコマンドにあるときだけ渡す。
    pub fn access(
        req: &AccessRequest,
        revision: Option<u64>,
        persist: Option<bool>,
        payload_sha256: Option<String>,
    ) -> Self {
        Self {
            operation: Some(req.operation),
            vault_id: Some(req.vault_id.clone()),
            item_id: req.item_id.clone(),
            key_id: req.key_id.clone(),
            record_kind: req.record_kind,
            revision,
            persist,
            payload_sha256,
            declared_caller: req.declared_caller.clone(),
            intent: req.intent.clone(),
            grant_secs: req.grant_secs,
            ..Self::empty(ApprovalKind::Access)
        }
    }

    /// バッチ検索・一覧。`Subject::access` の末尾に、封印済み一覧の要約を 4 フィールド足す。
    pub fn batch(
        req: &AccessRequest,
        bind: &BatchBind,
        revision: Option<u64>,
        persist: Option<bool>,
        payload_sha256: Option<String>,
    ) -> Self {
        Self {
            batch_mode: Some(bind.mode),
            target_title: bind.target_title.clone(),
            item_count: Some(bind.item_count),
            list_digest: Some(bind.list_digest.clone()),
            ..Self::access(req, revision, persist, payload_sha256)
        }
    }

    /// ポリシーの変更。本文の SHA-256 と、適用する版番号に署名させる（ADR 0011 の 4）。
    pub fn policy(body: &[u8], version: u64) -> Self {
        Self {
            policy_sha256: Some(sha256_hex(body)),
            policy_version: Some(version),
            ..Self::empty(ApprovalKind::Policy)
        }
    }

    /// 高機密の印からの変更を、本文・元の版・Vault の預託状態に結び付ける。
    pub fn policy_from_marks(body: &[u8], base: u64, version: u64, targets: &[String]) -> Self {
        Self {
            policy_base_version: Some(base),
            targets_sha256: Some(list_digest("policy-from-marks", targets)),
            ..Self::policy(body, version)
        }
    }

    /// 拡張に出す Vault の変更を、変更後の本文・元の版・次の版・増える Vault の鍵に結び付ける
    /// （ADR 0014 の 9-3）。`body_sha256` は変更後の本文の SHA-256。`added_metadata` は、増える Vault の
    /// ID と、画面に出す名前を読んだメタデータを順に並べる。
    pub fn set_extension_vaults(
        from_version: u64,
        next_version: u64,
        body_sha256: [u8; 32],
        added_key_ids: &[String],
        added_metadata: &[String],
    ) -> Self {
        Self {
            policy_base_version: Some(from_version),
            policy_version: Some(next_version),
            policy_sha256: Some(hex(&body_sha256)),
            targets_sha256: Some(list_digest("set-extension-vaults", added_key_ids)),
            payload_sha256: Some(list_digest("set-extension-vaults-metadata", added_metadata)),
            ..Self::empty(ApprovalKind::Policy)
        }
    }

    /// 鍵の削除。`targets` と `vaults` は、承認画面に出す時点で対象だった鍵の ID と、それぞれの Vault
    /// （同じ ID の鍵を、承認のあとに別の Vault の鍵として預け直されても、前の承認で消させないため）。
    pub fn forget(req: &ForgetRequest, targets: &[String], vaults: &[String]) -> Self {
        let key_selector = match &req.selector {
            KeySelector::Ids(ids) => SelectorSubject::KeyIds(list_digest("key_ids", ids)),
            KeySelector::Prefix(p) => SelectorSubject::KeyPrefix(p.clone()),
        };
        Self {
            operation: Some(Operation::Write),
            key_selector: Some(key_selector),
            targets: Some(targets.len()),
            targets_sha256: Some(list_digest(
                "targets",
                &targets
                    .iter()
                    .zip(vaults)
                    .map(|(k, v)| format!("{k}\0{v}"))
                    .collect::<Vec<_>>(),
            )),
            declared_caller: req.declared_caller.clone(),
            intent: req.intent.clone(),
            ..Self::empty(ApprovalKind::Forget)
        }
    }
}

/// 提示する許可の範囲。`timed` は、時間付きの許可を提示するときの長さ。
pub fn choices_for(timed: Option<Duration>) -> Vec<String> {
    let mut v = vec![CHOICE_ONCE.to_string()];
    if let Some(d) = timed.filter(|d| !d.is_zero()) {
        v.push(format!("grant:{}", d.as_secs()));
    }
    v
}

/// 署名の対象（`RequestSignAsync` に渡すバイト列）。
///
/// `SIGNATURE_DOMAIN || SHA-256(正規化した要求) || "\n" || choice`。Windows Hello は、これを
/// SHA-256 で要約して RSASSA-PKCS1-v1_5 で署名する。ブラウザ拡張の解錠は
/// [`signed_message_for`] で、区切りを [`EXTENSION_SIGNATURE_DOMAIN`] にする。
pub fn signed_message(canonical: &[u8], choice: &str) -> Vec<u8> {
    message_with(SIGNATURE_DOMAIN, canonical, choice)
}

/// 形の名前に当たる区切りで、署名の対象を作る。知らない形なら `None`。
pub fn signed_message_for(format: &str, canonical: &[u8], choice: &str) -> Option<Vec<u8>> {
    signature_domain(format).map(|d| message_with(d, canonical, choice))
}

fn message_with(domain: &[u8], canonical: &[u8], choice: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(domain.len() + 32 + 1 + choice.len());
    m.extend_from_slice(domain);
    m.extend_from_slice(&Sha256::digest(canonical));
    m.push(b'\n');
    m.extend_from_slice(choice.as_bytes());
    m
}

/// 登録した承認の鍵（公開鍵）。
#[derive(Clone)]
pub struct ApprovalKey {
    // rsa 0.10 は sha2 0.11 の型でハッシュを指す。署名の対象を作る所（sha2 0.10）と同じ SHA-256
    verifying: VerifyingKey<rsa::sha2::Sha256>,
}

impl std::fmt::Debug for ApprovalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApprovalKey(..)")
    }
}

impl ApprovalKey {
    /// SubjectPublicKeyInfo（DER）の RSA 公開鍵を読む。[`MIN_RSA_BITS`] より短い鍵は断る。
    ///
    /// Windows Hello の `RetrievePublicKey` の既定の形（`X509SubjectPublicKeyInfo`）と同じ。
    pub fn from_spki_der(der: &[u8]) -> Result<Self, String> {
        let key = PublicKey::from_public_key_der(der)
            .map_err(|_| "公開鍵を RSA の SubjectPublicKeyInfo として読めません".to_string())?;
        let bits = key.n().bit_width() as usize;
        if bits < MIN_RSA_BITS {
            return Err(format!(
                "公開鍵が {bits} ビットで短すぎます（{MIN_RSA_BITS} ビット以上）"
            ));
        }
        Ok(Self {
            verifying: VerifyingKey::new(key),
        })
    }

    /// RSASSA-PKCS1-v1_5・SHA-256 の署名を確かめる。
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        Signature::try_from(signature)
            .map(|s| self.verifying.verify(message, &s).is_ok())
            .unwrap_or(false)
    }
}

/// 送り直された要求に付いた署名。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalProof {
    pub nonce: String,
    pub choice: String,
    pub signature: Vec<u8>,
}

/// クライアントに返す承認の要求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalChallenge {
    /// 正規化した要求（JSON の文字列）。承認ヘルパーはこのバイト列の SHA-256 に署名させる。
    pub request: String,
    pub nonce: String,
    pub choices: Vec<String>,
    pub expires_in_secs: u64,
}

/// 正規化した要求。フィールドの順と型を固定し、空白なしの JSON にする（浮動小数を使わない）。
#[derive(Serialize)]
struct Canonical<'a> {
    format: &'static str,
    user_sid: &'a str,
    service_instance: &'a str,
    nonce: &'a str,
    issued_at: u64,
    expires_at: u64,
    lock_epoch: u64,
    generation: Option<u64>,
    subject: &'a Subject,
    choices: &'a [String],
    /// 承認ウィンドウの中身。画面に出すものは、すべてここに入れて署名の対象にする。
    prompt: &'a ConfirmText,
}

/// 保留中の承認の要求。
#[derive(Debug, Clone)]
pub struct PendingApproval {
    nonce: String,
    canonical: Vec<u8>,
    subject: Subject,
    choices: Vec<String>,
    lock_epoch: u64,
    generation: Option<u64>,
    expires: Instant,
}

impl PendingApproval {
    pub fn lock_epoch(&self) -> u64 {
        self.lock_epoch
    }

    pub fn generation(&self) -> Option<u64> {
        self.generation
    }
}

/// 承認の要求を作るときの値。
pub struct Issue<'a> {
    pub user_sid: &'a str,
    pub service_instance: &'a str,
    pub subject: Subject,
    pub prompt: &'a ConfirmText,
    pub choices: Vec<String>,
    pub lock_epoch: u64,
    pub generation: Option<u64>,
}

/// 署名を確かめられなかった理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalError {
    /// ノンスに当たる要求が無い（使用済み・別の利用者・捨てられた）。
    UnknownNonce,
    /// 期限を過ぎた。
    Expired,
    /// 要求を作ったあとにロックされた。
    Locked,
    /// 要求を作ったあとに解錠し直されたか、ポリシーが変わった（`set_policy`）。
    SessionChanged,
    /// 送り直された要求の中身が、承認の要求と違う。
    Mismatch,
    /// `choice` が提示した選択肢に無い。
    BadChoice,
    /// 署名が合わない。
    BadSignature,
}

impl ApprovalError {
    pub fn message(self) -> &'static str {
        match self {
            ApprovalError::UnknownNonce => {
                "承認の要求が見つかりません（使用済みか、期限切れで捨てられました）。やり直してください"
            }
            ApprovalError::Expired => "承認の要求の期限が切れました。やり直してください",
            ApprovalError::Locked => {
                "承認のあいだにロックされたので、中止しました。ロックを解除してからやり直してください"
            }
            ApprovalError::SessionChanged => {
                "承認中にロックまたは再度ロック解除されたか、ポリシーが変更されたため、中止しました。やり直してください"
            }
            ApprovalError::Mismatch => "承認した要求と、送り直された要求の中身が違います",
            ApprovalError::BadChoice => "選ばれた許可の範囲が、提示した選択肢にありません",
            ApprovalError::BadSignature => "承認の署名を確認できません",
        }
    }
}

/// 利用者ごとの保留の表。
#[derive(Debug, Default)]
pub struct PendingTable {
    entries: VecDeque<PendingApproval>,
}

fn new_nonce() -> Result<String, String> {
    let mut n = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut n).map_err(|_| "乱数を取れません".to_string())?;
    Ok(hex(&n))
}

/// サービスの起動ごとの乱数（正規化した要求に入れ、前の起動の要求と取り違えないため）。
pub fn new_instance_id() -> Result<String, String> {
    new_nonce()
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl PendingTable {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// すべて捨てる（ロックしたとき）。
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// `kind` の承認の要求を捨てる（解錠したときに、残りの解錠の要求を捨てる）。
    pub fn discard_kind(&mut self, kind: ApprovalKind) {
        self.entries.retain(|p| p.subject.kind != kind);
    }

    /// 期限を過ぎたものを捨てる。
    pub fn purge(&mut self, now: Instant) {
        self.entries.retain(|p| now < p.expires);
    }

    /// 承認の要求を作って保留する。
    pub fn issue(&mut self, now: Instant, issue: Issue<'_>) -> Result<ApprovalChallenge, String> {
        self.purge(now);
        let nonce = new_nonce()?;
        let issued_at = unix_secs();
        let canonical = serde_json::to_vec(&Canonical {
            format: issue.subject.kind.format(),
            user_sid: issue.user_sid,
            service_instance: issue.service_instance,
            nonce: &nonce,
            issued_at,
            expires_at: issued_at + APPROVAL_TTL.as_secs(),
            lock_epoch: issue.lock_epoch,
            generation: issue.generation,
            subject: &issue.subject,
            choices: &issue.choices,
            prompt: issue.prompt,
        })
        .map_err(|e| format!("承認の要求を作れません: {e}"))?;
        let request = String::from_utf8(canonical.clone())
            .map_err(|_| "承認の要求が UTF-8 ではありません".to_string())?;
        while self.entries.len() >= MAX_PENDING {
            self.entries.pop_front();
        }
        let challenge = ApprovalChallenge {
            request,
            nonce: nonce.clone(),
            choices: issue.choices.clone(),
            expires_in_secs: APPROVAL_TTL.as_secs(),
        };
        self.entries.push_back(PendingApproval {
            nonce,
            canonical,
            subject: issue.subject,
            choices: issue.choices,
            lock_epoch: issue.lock_epoch,
            generation: issue.generation,
            expires: now + APPROVAL_TTL,
        });
        Ok(challenge)
    }

    /// ノンスに当たる要求を取り出す（表から消す。確かめに失敗しても戻さない）。
    pub fn take(&mut self, nonce: &str, now: Instant) -> Result<PendingApproval, ApprovalError> {
        let pos = self
            .entries
            .iter()
            .position(|p| p.nonce == nonce)
            .ok_or(ApprovalError::UnknownNonce)?;
        let p = self
            .entries
            .remove(pos)
            .ok_or(ApprovalError::UnknownNonce)?;
        if now >= p.expires {
            return Err(ApprovalError::Expired);
        }
        Ok(p)
    }
}

/// 取り出した承認の要求と署名を確かめる。通ったら、時間付きの許可が選ばれたかを返す。
///
/// `lock_epoch` と `generation` は、いまのロックの世代番号と解錠の世代（解錠の要求では `None`）。
/// `subject` は、送り直された要求から作ったもの。
pub fn verify(
    pending: &PendingApproval,
    key: &ApprovalKey,
    proof: &ApprovalProof,
    subject: &Subject,
    lock_epoch: u64,
    generation: Option<u64>,
) -> Result<bool, ApprovalError> {
    if pending.lock_epoch != lock_epoch {
        return Err(ApprovalError::Locked);
    }
    if pending.generation != generation {
        return Err(ApprovalError::SessionChanged);
    }
    if &pending.subject != subject {
        return Err(ApprovalError::Mismatch);
    }
    if !pending.choices.iter().any(|c| c == &proof.choice) {
        return Err(ApprovalError::BadChoice);
    }
    let Some(message) = signed_message_for(
        pending.subject.kind.format(),
        &pending.canonical,
        &proof.choice,
    ) else {
        return Err(ApprovalError::BadSignature);
    };
    if !key.verify(&message, &proof.signature) {
        return Err(ApprovalError::BadSignature);
    }
    Ok(proof.choice != CHOICE_ONCE)
}

/// テスト用：ソフトウェアの RSA 鍵で、承認ヘルパーの代わりに署名する。
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::unwrap_used)]
pub mod testing {
    use std::sync::OnceLock;

    use rsa::PrivateKey;
    use rsa::pkcs1v15::SigningKey;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::rand_core::{TryCryptoRng, TryRng};
    use rsa::sha2::Sha256;
    use rsa::signature::{SignatureEncoding, Signer};

    use super::{
        ApprovalChallenge, ApprovalKey, ApprovalProof, request_format, signed_message_for,
    };

    /// テストの中で作る鍵。秘密鍵はリポジトリに置かない。
    pub struct TestKey {
        private: PrivateKey,
    }

    /// `getrandom` を、rsa が受け取る RNG にする。
    struct OsRng;

    impl TryRng for OsRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            getrandom::getrandom(dst).unwrap();
            Ok(())
        }
    }

    impl TryCryptoRng for OsRng {}

    fn generate(bits: usize) -> TestKey {
        TestKey {
            private: PrivateKey::new(&mut OsRng, bits).unwrap(),
        }
    }

    /// 2048 ビットの鍵（テストのあいだ使い回す）。
    pub fn key() -> &'static TestKey {
        static K: OnceLock<TestKey> = OnceLock::new();
        K.get_or_init(|| generate(2048))
    }

    /// 登録していない、別の 2048 ビットの鍵。
    pub fn other_key() -> &'static TestKey {
        static K: OnceLock<TestKey> = OnceLock::new();
        K.get_or_init(|| generate(2048))
    }

    /// 短すぎる鍵。
    pub fn weak_key() -> &'static TestKey {
        static K: OnceLock<TestKey> = OnceLock::new();
        K.get_or_init(|| generate(1024))
    }

    impl TestKey {
        pub fn spki_der(&self) -> Vec<u8> {
            self.private
                .to_public_key()
                .to_public_key_der()
                .unwrap()
                .as_bytes()
                .to_vec()
        }

        pub fn public(&self) -> ApprovalKey {
            ApprovalKey::from_spki_der(&self.spki_der()).unwrap()
        }

        pub fn sign(&self, message: &[u8]) -> Vec<u8> {
            SigningKey::<Sha256>::new(self.private.clone())
                .sign(message)
                .to_vec()
        }

        /// 承認の要求に、`choice` を選んで署名する。
        pub fn approve(&self, c: &ApprovalChallenge, choice: &str) -> ApprovalProof {
            ApprovalProof {
                nonce: c.nonce.clone(),
                choice: choice.to_string(),
                signature: self.sign(
                    &signed_message_for(
                        request_format(c.request.as_bytes()).unwrap(),
                        c.request.as_bytes(),
                        choice,
                    )
                    .unwrap(),
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{key, other_key, weak_key};
    use super::*;

    fn prompt() -> ConfirmText {
        ConfirmText::unlock()
    }

    fn issue(table: &mut PendingTable, now: Instant, subject: Subject) -> ApprovalChallenge {
        let p = prompt();
        table
            .issue(
                now,
                Issue {
                    user_sid: "S-1-5-21-1-2-3-1001",
                    service_instance: "00",
                    subject,
                    prompt: &p,
                    choices: choices_for(Some(Duration::from_secs(300))),
                    lock_epoch: 3,
                    generation: Some(7),
                },
            )
            .unwrap()
    }

    fn access_req() -> AccessRequest {
        AccessRequest {
            action: crate::engine::Action::Decrypt,
            vault_id: "prod".into(),
            item_id: None,
            key_id: Some("acc:v:1".into()),
            record_kind: Some(RecordKind::Item),
            operation: Operation::Read,
            declared_caller: Some(DeclaredCaller {
                pid: Some(42),
                command: Some("serk item get db".into()),
            }),
            intent: Some("確認".into()),
            grant_secs: Some(300),
            pipe_client_pid: 555,
            generation: Some(7),
            metadata_name: None,
            batch: None,
        }
    }

    #[test]
    fn batch_list_digest_binds_mode_vault_title_and_sorted_entries() {
        let a = BatchManifestEntry {
            item_id: "a".into(),
            revision: 1,
            sha256: "a".repeat(64),
        };
        let b = BatchManifestEntry {
            item_id: "b".into(),
            revision: 2,
            sha256: "b".repeat(64),
        };
        let one = batch_list_digest(
            BatchMode::FindByTitle,
            "prod",
            Some("db"),
            &[a.clone(), b.clone()],
        );
        // 並べ替え順に依存しない
        assert_eq!(
            one,
            batch_list_digest(
                BatchMode::FindByTitle,
                "prod",
                Some("db"),
                &[b.clone(), a.clone()]
            )
        );
        assert_eq!(one.len(), 64);
        // モード・Vault・タイトル・一覧のどれが変わっても別の値になる
        assert_ne!(
            one,
            batch_list_digest(
                BatchMode::ListMetadata,
                "prod",
                None,
                &[a.clone(), b.clone()]
            )
        );
        assert_ne!(
            one,
            batch_list_digest(
                BatchMode::FindByTitle,
                "dev",
                Some("db"),
                &[a.clone(), b.clone()]
            )
        );
        assert_ne!(
            one,
            batch_list_digest(
                BatchMode::FindByTitle,
                "prod",
                Some("other"),
                &[a.clone(), b]
            )
        );
        assert_ne!(
            one,
            batch_list_digest(BatchMode::FindByTitle, "prod", Some("db"), &[a])
        );
        // 既存の list_digest とドメインが違う
        assert_ne!(
            one,
            list_digest("batch", &["a\x001\0{}".into(), "b\x002\0{}".into()])
        );
    }

    #[test]
    fn batch_subject_keeps_v2_format_and_existing_canonical_is_unchanged() {
        let mut t = PendingTable::default();
        let now = Instant::now();
        let req = access_req();
        let plain = Subject::access(&req, None, None, None);
        let c = issue(&mut t, now, plain);
        let v: serde_json::Value = serde_json::from_str(&c.request).unwrap();
        assert_eq!(v["format"], REQUEST_FORMAT);
        assert_eq!(v["subject"]["kind"], "access");
        assert!(v["subject"].get("batch_mode").is_none());
        assert!(v["subject"].get("target_title").is_none());
        assert!(v["subject"].get("item_count").is_none());
        assert!(v["subject"].get("list_digest").is_none());
        assert!(c.request.starts_with(
            r#"{"format":"serk-approval-request/v2","user_sid":"S-1-5-21-1-2-3-1001""#
        ));

        let batch = Subject {
            batch_mode: Some(BatchMode::FindByTitle),
            target_title: Some("db".into()),
            item_count: Some(200),
            list_digest: Some(batch_list_digest(
                BatchMode::FindByTitle,
                "prod",
                Some("db"),
                &[],
            )),
            ..Subject::access(&req, None, None, None)
        };
        let c = issue(&mut t, now, batch);
        let v: serde_json::Value = serde_json::from_str(&c.request).unwrap();
        assert_eq!(v["format"], REQUEST_FORMAT);
        assert_eq!(v["subject"]["batch_mode"], "find_by_title");
        assert_eq!(v["subject"]["target_title"], "db");
        assert_eq!(v["subject"]["item_count"], 200);
        assert_eq!(v["subject"]["list_digest"].as_str().unwrap().len(), 64);
        assert_eq!(v["subject"]["key_id"], "acc:v:1");
        assert_eq!(request_format(c.request.as_bytes()), Some(REQUEST_FORMAT));
    }

    #[test]
    fn canonical_request_is_fixed_json_with_every_field() {
        let mut t = PendingTable::default();
        let c = issue(&mut t, Instant::now(), Subject::unlock());
        let v: serde_json::Value = serde_json::from_str(&c.request).unwrap();
        assert_eq!(v["format"], REQUEST_FORMAT);
        assert_eq!(v["user_sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(v["nonce"], c.nonce.as_str());
        assert_eq!(v["lock_epoch"], 3);
        assert_eq!(v["generation"], 7);
        assert_eq!(v["subject"]["kind"], "unlock");
        assert_eq!(v["choices"], serde_json::json!(["once", "grant:300"]));
        assert_eq!(v["prompt"]["approve_label"], "ロックを解除");
        assert_eq!(c.nonce.len(), NONCE_LEN * 2);
        // 空白を入れない。キーの順は固定（format が先頭）
        assert!(
            c.request
                .starts_with(r#"{"format":"serk-approval-request/v2","user_sid":"#)
        );
        assert!(!c.request.contains(": "));
    }

    #[test]
    fn valid_signature_passes_and_reports_the_choice() {
        let mut t = PendingTable::default();
        let now = Instant::now();
        let c = issue(&mut t, now, Subject::unlock());
        let proof = key().approve(&c, "grant:300");
        let p = t.take(&c.nonce, now).unwrap();
        assert_eq!(
            verify(&p, &key().public(), &proof, &Subject::unlock(), 3, Some(7)),
            Ok(true)
        );
        let c = issue(&mut t, now, Subject::unlock());
        let proof = key().approve(&c, CHOICE_ONCE);
        let p = t.take(&c.nonce, now).unwrap();
        assert_eq!(
            verify(&p, &key().public(), &proof, &Subject::unlock(), 3, Some(7)),
            Ok(false)
        );
    }

    /// 送り直す署名・対象・ロックの世代番号・解錠の世代を書き換える。
    type Edit = dyn Fn(&mut ApprovalProof, &mut Subject, &mut u64, &mut Option<u64>);

    #[test]
    fn every_mismatch_is_refused() {
        let now = Instant::now();
        let k = key().public();
        let check = |edit: &Edit, want: ApprovalError| {
            let mut t = PendingTable::default();
            let c = issue(&mut t, now, Subject::unlock());
            let mut proof = key().approve(&c, CHOICE_ONCE);
            let (mut subject, mut epoch, mut generation) = (Subject::unlock(), 3, Some(7));
            edit(&mut proof, &mut subject, &mut epoch, &mut generation);
            let p = t.take(&c.nonce, now).unwrap();
            assert_eq!(
                verify(&p, &k, &proof, &subject, epoch, generation),
                Err(want)
            );
        };
        check(&|_, _, e, _| *e = 4, ApprovalError::Locked);
        check(&|_, _, _, g| *g = Some(8), ApprovalError::SessionChanged);
        check(
            &|_, s, _, _| s.kind = ApprovalKind::Forget,
            ApprovalError::Mismatch,
        );
        // 秒数を書き換えた choice（提示していない値）
        check(
            &|p, _, _, _| p.choice = "grant:3600".into(),
            ApprovalError::BadChoice,
        );
        // 選択肢にはあるが、署名した choice と違う
        check(
            &|p, _, _, _| p.choice = "grant:300".into(),
            ApprovalError::BadSignature,
        );
        check(
            &|p, _, _, _| p.signature[10] ^= 1,
            ApprovalError::BadSignature,
        );
        check(
            &|p, _, _, _| p.signature.truncate(10),
            ApprovalError::BadSignature,
        );
    }

    #[test]
    fn signature_of_another_key_or_request_is_refused() {
        let now = Instant::now();
        let mut t = PendingTable::default();
        let c = issue(&mut t, now, Subject::unlock());
        let proof = other_key().approve(&c, CHOICE_ONCE);
        let p = t.take(&c.nonce, now).unwrap();
        assert_eq!(
            verify(&p, &key().public(), &proof, &Subject::unlock(), 3, Some(7)),
            Err(ApprovalError::BadSignature)
        );
        // 別の要求に付けた署名を、この要求のノンスで使う
        let a = issue(&mut t, now, Subject::unlock());
        let b = issue(&mut t, now, Subject::unlock());
        let mut proof = key().approve(&a, CHOICE_ONCE);
        proof.nonce = b.nonce.clone();
        let p = t.take(&b.nonce, now).unwrap();
        assert_eq!(
            verify(&p, &key().public(), &proof, &Subject::unlock(), 3, Some(7)),
            Err(ApprovalError::BadSignature)
        );
    }

    #[test]
    fn nonce_is_single_use_and_expires() {
        let now = Instant::now();
        let mut t = PendingTable::default();
        let c = issue(&mut t, now, Subject::unlock());
        assert!(t.take(&c.nonce, now).is_ok());
        assert_eq!(
            t.take(&c.nonce, now).unwrap_err(),
            ApprovalError::UnknownNonce
        );
        let c = issue(&mut t, now, Subject::unlock());
        assert_eq!(
            t.take(&c.nonce, now + APPROVAL_TTL).unwrap_err(),
            ApprovalError::Expired
        );
        // 期限切れも消える
        assert_eq!(
            t.take(&c.nonce, now).unwrap_err(),
            ApprovalError::UnknownNonce
        );
    }

    #[test]
    fn table_is_bounded_and_drops_the_oldest() {
        let now = Instant::now();
        let mut t = PendingTable::default();
        let first = issue(&mut t, now, Subject::unlock());
        for _ in 0..MAX_PENDING {
            issue(&mut t, now, Subject::unlock());
        }
        assert_eq!(t.len(), MAX_PENDING);
        assert_eq!(
            t.take(&first.nonce, now).unwrap_err(),
            ApprovalError::UnknownNonce
        );
        t.clear();
        assert!(t.is_empty());
    }

    #[test]
    fn short_or_malformed_keys_are_refused() {
        assert!(ApprovalKey::from_spki_der(&weak_key().spki_der()).is_err());
        assert!(ApprovalKey::from_spki_der(b"not a key").is_err());
        assert!(ApprovalKey::from_spki_der(&key().spki_der()).is_ok());
    }

    /// 別の実装（OpenSSL の `openssl dgst -sha256 -sign`）で作った、2048 ビットの公開鍵（SPKI の DER）と
    /// RSASSA-PKCS1-v1_5・SHA-256 の署名。rsa の版を上げても、確かめる中身（鍵の形式・パディング・
    /// ハッシュ）が変わらないことを見る（#161）。秘密鍵は作ったあと捨てた。
    const VECTOR_SPKI_HEX: &[&str] = &[
        "30820122300d06092a864886f70d01010105000382010f003082010a02820101",
        "00a492220a785de0000bd5b220db024eb459e7cb7936615e40e9d7d86c93ac71",
        "4f2e5b914fe00389d03ca511d407b03bdd79f00737704b9db541da8ece67bc5a",
        "3155146b564b29272a01db9629b1bd4d87836c35b134595ea04367de68d68978",
        "43b096453c98d83c3711e4f2107031b9d6e19c3f8c78bd8e0fc4357390d8e2e2",
        "856d37eef51d8555ec95b2055308e6a855ff132331071aedb976189954fe5a3c",
        "cd2628d42935698f1b9c5fa55ab33726eb724094c50972ac5a7962f300dc6f6e",
        "db963124f65952931cfba9b2de102a73e6756fab456985d0b6d65efc2bcd5c54",
        "e128f1aa364ef1878c17f5673d4062c1a81354c6c4da7291a32039375d53415e",
        "070203010001",
    ];
    const VECTOR_MESSAGE: &[u8] = b"serk approval vector";
    const VECTOR_SIGNATURE_HEX: &[&str] = &[
        "963b2bb1758b3f82f829ec8b22fcb1bd696d20ebd87993dd8a94663052fa5434",
        "aee9b6a12d76281b0a16f20c66e67c8203541913488467d757194bbdb71f589d",
        "72ea1bbb76f1811ba87ed35af122667aa945f3703c9ae269a6bacec82e17a89e",
        "66de5885b795776135e9018b0509ca7f2ddf240743b59423f2388bae95299d23",
        "2a8572d4d68127aebf7c4f2afe9a4b733bfb124d2db7b09230b1ed0863860faf",
        "045e75c12bed7515f4861599e97baf8eb8b5e4d7cfbf8069b201239e7d9d4e4c",
        "6ff6a7634fe7da33eee49bc01785a19601afa44bb3658a72e0ca9b23b161ae18",
        "6b4b0f7f0f101f7f7faaabb57ec099dcb0d4c3f601fbe14fc05c1ab6ed9bff2b",
    ];

    fn unhex(parts: &[&str]) -> Vec<u8> {
        let s = parts.concat();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn signature_made_by_another_implementation_is_accepted() {
        let key = ApprovalKey::from_spki_der(&unhex(VECTOR_SPKI_HEX)).unwrap();
        let sig = unhex(VECTOR_SIGNATURE_HEX);
        assert!(key.verify(VECTOR_MESSAGE, &sig));
        assert!(!key.verify(b"serk approval vectors", &sig));
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(!key.verify(VECTOR_MESSAGE, &bad));
    }

    #[test]
    fn signed_message_binds_domain_digest_and_choice() {
        let m = signed_message(b"{}", "once");
        assert!(m.starts_with(SIGNATURE_DOMAIN));
        assert!(m.ends_with(b"\nonce"));
        assert_eq!(m.len(), SIGNATURE_DOMAIN.len() + 32 + 1 + 4);
        assert_ne!(
            signed_message(b"{}", "once"),
            signed_message(b"{ }", "once")
        );
    }

    #[test]
    fn policy_subject_binds_body_and_version_and_other_subjects_keep_their_form() {
        let a = Subject::policy(b"{}", 2);
        assert_eq!(a.kind, ApprovalKind::Policy);
        assert_eq!(
            a.policy_sha256.as_deref(),
            Some("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")
        );
        assert_ne!(a, Subject::policy(b"{ }", 2));
        assert_ne!(a, Subject::policy(b"{}", 3));
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["kind"], "policy");
        assert_eq!(v["policy_version"], 2);
        // ほかの承認の要求には、ポリシーのフィールドを書かない
        let v = serde_json::to_value(Subject::unlock()).unwrap();
        assert!(v.get("policy_sha256").is_none());
        assert!(v.get("policy_version").is_none());
    }

    #[test]
    fn subjects_bind_payload_and_targets() {
        assert_ne!(
            payload_digest("envelope", b"a"),
            payload_digest("plaintext", b"a")
        );
        assert_eq!(payload_digest("x", b"a").len(), 64);
        let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_ne!(
            list_digest("t", &ids(&["ab", "c"])),
            list_digest("t", &ids(&["a", "bc"]))
        );
        assert_eq!(choices_for(None), vec!["once".to_string()]);
        assert_eq!(choices_for(Some(Duration::ZERO)), vec!["once".to_string()]);
    }
}
