//! 1 行のリクエストを処理する層（OS に依存しない）。
//!
//! Windows Hello・DPAPI・ディスクへの読み書きは [`Platform`] の向こうに置く。
//! Windows では `win::WinPlatform` を、テストではモックを渡す。
//!
//! 承認ダイアログは時間がかかるので、状態（[`AgentCore`]）のロックを外してから出す。
//! ダイアログは同時に 1 つだけにする（解錠とポリシーの承認も同じ）。ほかの接続の `ping`・`status`・
//! `lock` はダイアログのあいだも止まらない。
//!
//! 封印した鍵のファイル（`keys.json`）を、ロック中に書き換えるのは `forget_keys` だけ。解錠が
//! ファイルを読んでからメモリに載せ終えるまでと、ロック中の `forget_keys` がファイルを読み書きする
//! あいだは、[`Service`] の `sealed_lock` で互いを待たせる（消した鍵が、並んで進んだ解錠で
//! メモリに戻り、次の保存でファイルにも書き戻されるのを防ぐ）。
//!
//! # 2 つの動き方
//!
//! - **user モード**（[`Service::new`]）：利用者のユーザーで動くエージェント。プロトコル v1。承認は
//!   [`Platform::approve`] と [`Platform::obtain_unlock_key`] の中で、確認のウィンドウと Windows Hello で取る
//! - **サービスモード**（[`Service::into_signed`]、ADR 0011）：Windows サービスの中で、利用者 1 人ぶんの状態を
//!   持つ。プロトコル v2。承認が要る要求には承認の要求を返し、署名つきで送り直されたら、登録した公開鍵で
//!   確かめてから実行する（[`crate::approval`]）。[`Platform::approve`] は呼ばない。ポリシーは利用者が
//!   書けないフォルダから読むので信頼し、MAC（`policy.mac`）は使わない。ポリシーの変更は `set_policy` で、
//!   本文の SHA-256 と版番号への署名を確かめ、今の版より大きい版番号のときだけ適用する（ADR 0011 の 4）。
//!   高機密の Vault には、ポリシーでその Vault に `allow_timed_grant` を許したときだけ時間付きの許可を
//!   提示し、ほかは今回のみの許可だけを提示する（ADR 0011 の 3）

mod created_deposit;
mod local_transfer;
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::unwrap_used)]
#[cfg_attr(not(test), allow(dead_code))]
mod mock;
#[cfg(feature = "test-support")]
#[allow(clippy::unwrap_used)]
pub mod test_support;
mod vault_creation;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use serk_core::creator::CreatorRegistryPin;
use serk_core::creator::CreatorSigningKey;
use serk_core::local_transfer::{Scope, ServerAccount, Subject as TransferSubject};
use serk_core::vault_creation::{CreatorServiceAccount, CreatorSetup};
use serk_core::{Envelope, SymmetricKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::approval::{
    APPROVAL_TTL, ApprovalError, ApprovalKey, ApprovalKind, ApprovalProof, Issue, PendingTable,
    Subject, batch_list_digest, choices_for, new_instance_id, payload_digest,
};
use crate::approver::MAX_REQUEST_LEN;
use crate::confirm_text::ConfirmVault;
use crate::creator_checkpoint_source::{
    CreatorCheckpointSource, CreatorCheckpointSources, SealedCheckpointSources, scope_key,
};
use crate::creator_key_states::{CreatorKeyStates, SealedCreatorKeyStates};
use crate::engine::{
    AccessRequest, Action, AgentCore, Allowed, BatchBind, ConfirmText, DEVICE_ITEM_VAULT_NAMES,
    DEVICE_SEALED_REVISION, Decision, EngineError, ExtensionMetadataKey, ForgetRequest, Forgotten,
    KeyTarget, MarkKeys, MarkRefusal, PromptText, StoreKeyCheck, StoredKey, UnlockMaterial, Via,
    extension_changes, extension_groups, is_deposited_key_id, is_device_key_id, is_device_vault,
    policy_version_item,
};
use crate::key_records::{CreatorSetupSource, CreatorState, KeyRecord, KeyRecords, SealedRecords};
use crate::pairing_numbers::PairingNumbers;
use crate::policy::PolicyConfig;
use crate::protocol::{
    BatchChunkEntry, BatchManifestEntry, BatchMode, CallerContext, Command, DecryptedPayload,
    DenyReason, ErrorCode, ExtensionVaultAdd, ExtensionVaultRef, KeySelector, MAX_LINE_BYTES,
    MAX_PAGE_BYTES, MAX_PAGE_ENTRIES, MAX_PLAINTEXT_LEN, MAX_POLICY_LEN, MAX_POLICY_VERSION,
    MAX_TAG_LEN, MAX_TAGS, MAX_TITLE_LEN, Operation, PROTOCOL_VERSION, Payload, RecordKind,
    Request, Response, SERVICE_PROTOCOL_VERSION, SealedNames, SecretString, VAULT_KEY_LEN,
    base64_len, is_valid_id, parse_request_version, serialized_json_len,
};
use crate::sealed::{
    SealedFile, UnlockKey, decode_policy_mac, encode_policy_mac, unseal, verify_policy_mac,
};
use crate::vault_names::VaultNames;

/// OS ごとの処理の失敗。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformError {
    pub code: ErrorCode,
    pub message: String,
    /// `denied` のときの理由。
    pub reason: Option<DenyReason>,
}

impl PlatformError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            reason: None,
        }
    }

    /// 承認されなかった（理由つき）。文面は理由から作る。
    pub fn denied(reason: DenyReason) -> Self {
        Self {
            code: ErrorCode::Denied,
            message: reason.message(),
            reason: Some(reason),
        }
    }
}

/// 承認ダイアログの結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    /// 承認された。`timed` は、利用者が時間付き許可を選んだか（提示したときだけ真になり得る）。
    Approved { timed: bool },
    /// 拒否・時間切れ・本人確認の失敗など。
    Denied(DenyReason),
}

#[derive(serde::Serialize)]
pub struct CreatorEnrollment {
    pub signer_id: String,
    pub service_id: String,
    pub public_key: String,
    pub proof: String,
}

/// OS ごとの処理。
pub trait Platform: Send + Sync {
    /// Windows Hello で本人確認し、ローカルのアンロック鍵を取り出す（初回は作って保護する）。
    fn obtain_unlock_key(&self) -> Result<UnlockKey, PlatformError>;
    fn creator_enrollment(
        &self,
        _account_id: &str,
        _nonce: &[u8; 32],
        _create: bool,
    ) -> Result<CreatorEnrollment, PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "署名鍵の登録はサービスモードで行います",
        ))
    }

    fn creator_signing_key(
        &self,
        _account_id: &str,
    ) -> Result<(CreatorSigningKey, String), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "署名鍵はサービスモードで使います",
        ))
    }
    fn load_creator_setup(
        &self,
        _account: &CreatorServiceAccount,
    ) -> Result<Option<CreatorSetup>, PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "Vault の作成にはサービスモードが必要です",
        ))
    }
    fn save_creator_setup(&self, _setup: &CreatorSetup) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "Vault の作成にはサービスモードが必要です",
        ))
    }

    /// 受取先の登録が届いた経路の控え。無い・読めないときは `None`（登録し直しを案内する）。
    fn load_creator_setup_source(
        &self,
        _account: &CreatorServiceAccount,
    ) -> Result<Option<CreatorSetupSource>, PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "Vault の作成にはサービスモードが必要です",
        ))
    }
    fn save_creator_setup_source(
        &self,
        _account: &CreatorServiceAccount,
        _source: &CreatorSetupSource,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "Vault の作成にはサービスモードが必要です",
        ))
    }

    fn load_creator_checkpoint(
        &self,
        _scope: &Scope,
    ) -> Result<Option<CreatorRegistryPin>, PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "チェックポイントの登録はサービスモードで行います",
        ))
    }
    fn save_creator_checkpoint(
        &self,
        _scope: &Scope,
        _pin: &CreatorRegistryPin,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "チェックポイントの登録はサービスモードで行います",
        ))
    }

    /// 確認値を届けたペアリングの控え（ADR 0020）。無ければ `None`。
    fn load_creator_checkpoint_sources(
        &self,
    ) -> Result<Option<SealedCheckpointSources>, PlatformError> {
        Ok(None)
    }
    /// 確認値を届けたペアリングの控えを書く（置き換える）。
    fn save_creator_checkpoint_sources(
        &self,
        _sources: &SealedCheckpointSources,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "サービスモードが必要です",
        ))
    }

    /// 承認ダイアログを出す。時間付き許可を提示するとき（`prompt.timed` がある）は、
    /// 本人確認の前に、今回のみ・時間付き・拒否を利用者に選ばせる。
    fn approve(&self, prompt: &PromptText) -> Result<Approval, PlatformError>;
    /// 封印した鍵のファイルを読む。無ければ `None`。
    fn load_sealed(&self) -> Result<Option<SealedFile>, PlatformError>;
    /// 封印した鍵のファイルを書く（置き換える）。
    fn save_sealed(&self, file: &SealedFile) -> Result<(), PlatformError>;
    /// 預かった鍵の記録のファイルを読む。無ければ `None`。
    fn load_key_records(&self) -> Result<Option<SealedRecords>, PlatformError> {
        Ok(None)
    }
    /// 預かった鍵の記録のファイルを書く（置き換える）。
    fn save_key_records(&self, _records: &SealedRecords) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "サービスモードが必要です",
        ))
    }
    /// 失効一覧と署名鍵の状態（封印・MAC つき）。無ければ `None`。
    fn load_creator_key_states(&self) -> Result<Option<SealedCreatorKeyStates>, PlatformError> {
        Ok(None)
    }
    /// 失効一覧を先に保存する（状態より前）。
    fn save_creator_revocations(
        &self,
        _states: &SealedCreatorKeyStates,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "サービスモードが必要です",
        ))
    }
    /// 状態を保存する（失効一覧のあと、チェックポイント控えより前）。
    fn save_creator_key_states(
        &self,
        _states: &SealedCreatorKeyStates,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "サービスモードが必要です",
        ))
    }
    /// ポリシーの MAC のファイルを読む。無ければ `None`。
    fn load_policy_mac(&self) -> Result<Option<Vec<u8>>, PlatformError>;
    /// ポリシーの MAC のファイルを書く（置き換える）。
    fn save_policy_mac(&self, file: &[u8]) -> Result<(), PlatformError>;
    fn load_web_pairing(
        &self,
        _slot: &str,
    ) -> Result<Option<serk_core::local_transfer::PairingKey>, PlatformError> {
        Ok(None)
    }

    fn save_web_pairing(
        &self,
        _slot: &str,
        _key: &serk_core::local_transfer::PairingKey,
    ) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "サービスモードが必要です",
        ))
    }

    /// ペアリングのやり直しの番号を読む。無ければ空（すべて最初の番号）。読めなければエラー
    /// （最初の番号とみなさない）。
    fn load_pairing_numbers(&self) -> Result<PairingNumbers, PlatformError> {
        Ok(PairingNumbers::default())
    }

    /// ペアリングのやり直しの番号を書く（置き換える）。
    fn save_pairing_numbers(&self, _numbers: &PairingNumbers) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "サービスモードが必要です",
        ))
    }

    /// 保存した Vault の名前を読む。無ければ空。
    fn load_vault_names(&self) -> Result<VaultNames, PlatformError> {
        Ok(VaultNames::default())
    }

    /// Vault の名前を書く（置き換える）。
    fn save_vault_names(&self, _names: &VaultNames) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "サービスモードが必要です",
        ))
    }

    /// `scope`（origin とアカウント ID の組）のペアリングの `slot` を、ファイルから列挙する。
    fn list_web_pairing_slots(&self, _scope: &str) -> Result<Vec<String>, PlatformError> {
        Ok(Vec::new())
    }

    /// 署名を確かめたポリシーの本文と版番号を書く（サービスモードの `set_policy`）。版番号を先に書く。
    fn save_policy(&self, _version: u64, _body: &[u8]) -> Result<(), PlatformError> {
        Err(PlatformError::new(
            ErrorCode::Unsupported,
            "ポリシーを書き換えられるのはサービスモードだけです",
        ))
    }
}

/// 接続の情報（Windows 側で確かめたもの）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// パイプの相手の PID。WSL から使うときはブリッジの PID で、WSL 側の要求元ではない。
    pub pipe_client_pid: u32,
}

/// 応答を返したあとにすること。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Continue,
    /// 応答を書いたらエージェントを終了する。
    Shutdown,
}

type Clock = Box<dyn Fn() -> Instant + Send + Sync>;

/// サービスモードの承認の状態（利用者 1 人ぶん）。
struct Signed {
    /// 登録した承認の鍵（公開鍵）。
    key: ApprovalKey,
    user_sid: String,
    /// サービスの起動ごとの乱数（承認の要求に入れる）。
    instance: String,
    pending: Mutex<PendingTable>,
    local_transfers: Mutex<local_transfer::LocalTransfers>,
    /// WebUI とのペアリングの要求（利用者ごとに 1 つ）と、登録できた要求の控え（#277）。
    webui_pairing: Mutex<local_transfer::WebuiPairing>,
    /// `pair_commit` で rB を返した回数（10 分に 5 回まで）。ロックでは消さない（#277）。
    pair_commits: Mutex<local_transfer::PairCommitLimit>,
    /// やり直しの番号のファイルの、読み込みから保存までを直列化する（失われた更新と、
    /// 一時ファイル名の衝突を防ぐ。#277 のレビュー P2）。ほかのロックを持ったまま取ってよい。
    pairing_numbers_lock: Mutex<()>,
    /// 今のポリシーの版番号（`policy.version`）。`set_policy` は、確かめてから適用するまでこれを押さえる。
    /// `core` を持ったまま取らない（`set_policy` はこれを持ったまま `core` を取る）。
    policy_version: Mutex<u64>,
    /// 利用者のフォルダに `policy.json` があるか（`enroll --policy` で置いたものを含む）。`status` の
    /// `policy_present` で返す。`serk agent migrate` が、既にあるポリシーを上書きしないため。
    policy_present: std::sync::atomic::AtomicBool,
}

/// 承認の取り方。
enum ApprovalMode {
    /// user モード：確認のウィンドウと Windows Hello（[`Platform`] の中）。
    Interactive,
    /// サービスモード：承認の要求を返し、署名を確かめる。
    Signed(Box<Signed>),
}

/// 解錠の本体（[`Service::open_session`]）の結果。
struct Opened {
    expires_in: std::time::Duration,
    policy_trusted: bool,
    restored: usize,
    skipped: usize,
}

/// 承認の対象に、コマンドから足す値（[`Subject::access`] / [`Subject::batch`]）。
#[derive(Default)]
struct Bind {
    revision: Option<u64>,
    persist: Option<bool>,
    payload_sha256: Option<String>,
    batch: Option<BatchBind>,
}

/// 利用者 SID ごとに保留できるバッチの数。
const MAX_PENDING_BATCHES: usize = 4;
/// バッチの有効時間（承認の要求と同じ。承認から結果取得まで通して使う）。
const BATCH_TTL: Duration = APPROVAL_TTL;
/// バッチが結果として保持するメタ情報・ID の合計バイト上限。
const MAX_RESULT_BYTES: usize = 32 * 1024 * 1024;

/// バッチの現在の段階。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchPhase {
    /// 事前ハッシュの一覧を受け取っている。
    Manifest,
    /// 一覧を封印し、承認を待っている。
    Sealed,
    /// 承認済み。暗号文のチャンクを受け取っている。
    Approved,
    /// 結果が揃い、`batch_result` を返せる。
    Result,
    /// 期限切れ。中身はゼロ化済みで、次に触られたとき `batch_expired` を返して消える。
    Expired,
}

/// バッチを束縛する接続と解錠の状態。
#[derive(Debug, Clone, PartialEq, Eq)]
struct BatchOwner {
    user_sid: String,
    pipe_client_pid: u32,
    lock_epoch: u64,
    generation: Option<u64>,
}

impl BatchOwner {
    fn matches(&self, sid: &str, pid: u32, epoch: u64, generation: Option<u64>) -> bool {
        self.user_sid == sid
            && self.pipe_client_pid == pid
            && self.lock_epoch == epoch
            && self.generation == generation
    }
}

/// `list_metadata` の 1 件。破棄時に値をゼロ化する。
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
struct BatchItemMeta {
    item_id: String,
    title: String,
    kind: String,
    tags: Vec<String>,
}

/// バッチの結果。破棄時に平文・メタ情報をゼロ化する。
#[derive(Debug, Clone, PartialEq, Eq)]
enum BatchResult {
    Found(DecryptedPayload),
    NotFound,
    Ambiguous(Vec<String>),
    Metadata(Vec<BatchItemMeta>),
}

impl Drop for BatchResult {
    fn drop(&mut self) {
        match self {
            BatchResult::Found(p) => p.plaintext_b64.zeroize(),
            BatchResult::Ambiguous(ids) => {
                for id in ids {
                    id.zeroize();
                }
            }
            BatchResult::Metadata(items) => {
                for item in items {
                    item.zeroize();
                }
            }
            BatchResult::NotFound => {}
        }
    }
}

/// 保留中のバッチ。`Drop` で結果と一覧をゼロ化する。
struct Batch {
    owner: BatchOwner,
    key_id: String,
    vault_id: String,
    mode: BatchMode,
    target_title: Option<String>,
    item_count: usize,
    expires: Instant,
    phase: BatchPhase,
    /// 次に受け付ける `chunk_index`（manifest と chunks で別に数える）。
    manifest_next: usize,
    chunk_next: usize,
    /// `(item_id, revision)` の昇順に封印した一覧。
    entries: Vec<BatchManifestEntry>,
    /// 暗号文を受信済みか（`entries` と同じ順）。
    received: Vec<bool>,
    list_digest: String,
    result: Option<BatchResult>,
    result_offset: usize,
    result_bytes: usize,
    approved_via: &'static str,
}

impl Batch {
    /// 一覧の ID・暗号文ハッシュをゼロ化してから空にする。
    fn clear_entries(&mut self) {
        for entry in &mut self.entries {
            entry.item_id.zeroize();
            entry.sha256.zeroize();
        }
        self.entries.clear();
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        self.list_digest.zeroize();
        if let Some(title) = &mut self.target_title {
            title.zeroize();
        }
        self.clear_entries();
        self.result.take();
    }
}

/// バッチの要求を検証するときに取り出す、平文を含まない要約。
#[derive(Debug, Clone)]
struct BatchMeta {
    generation: u64,
    key_id: String,
    vault_id: String,
    mode: BatchMode,
    bind: BatchBind,
}

fn approval_err(id: Option<u64>, e: ApprovalError) -> Response {
    let code = match e {
        ApprovalError::Locked | ApprovalError::SessionChanged => ErrorCode::Locked,
        ApprovalError::Mismatch | ApprovalError::BadChoice => ErrorCode::BadRequest,
        ApprovalError::UnknownNonce | ApprovalError::Expired | ApprovalError::BadSignature => {
            ErrorCode::Denied
        }
    };
    Response::err(id, code, e.message())
}

/// リクエストの処理。接続ごとのスレッドから共有して使う。
pub struct Service<P> {
    core: Mutex<AgentCore>,
    prompt_lock: Mutex<()>,
    /// ロック中に `keys.json` を書き換えるあいだと、解錠が `keys.json` を読んでから
    /// メモリに載せ終えるまでを排他にする。`prompt_lock` を持ったまま取ってよいが、逆はしない。
    sealed_lock: Mutex<()>,
    creator_lock: Mutex<()>,
    vault_drafts: Mutex<vault_creation::Drafts>,
    /// 保留中のバッチ（`batch_id` → 状態）。全接続から共有し、要求ごとに束縛を確かめる。
    batches: Mutex<HashMap<String, Batch>>,
    /// 起動時に読んだ `policy.json` の中身（無ければ `None`）。MAC の対象。
    policy_bytes: Option<Vec<u8>>,
    platform: P,
    clock: Clock,
    agent_pid: u32,
    mode: ApprovalMode,
}

fn lock_ignoring_poison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn engine_err(id: Option<u64>, e: &EngineError) -> Response {
    let code = match e {
        EngineError::Locked | EngineError::SessionChanged => ErrorCode::Locked,
        EngineError::NotFound => ErrorCode::NotFound,
        EngineError::KeyConflict | EngineError::RecordConflict => ErrorCode::BadRequest,
        EngineError::Crypto => ErrorCode::CryptoFailed,
        EngineError::VaultKeyMismatch => ErrorCode::VaultKeyMismatch,
        EngineError::MetadataRequired => ErrorCode::BadRequest,
        EngineError::Seal(_) | EngineError::Persist(_) => ErrorCode::Internal,
    };
    Response::err(id, code, e.to_string())
}

fn platform_err(id: Option<u64>, e: PlatformError) -> Response {
    platform_err_as(id, "要求", e)
}

/// `what` は、承認されなかったときにエージェントの標準エラーに出す、何の承認か。
fn platform_err_as(id: Option<u64>, what: &str, e: PlatformError) -> Response {
    match e.reason {
        Some(reason) if e.code == ErrorCode::Denied => denied(id, what, reason, e.message),
        _ => Response::err(id, e.code, e.message),
    }
}

/// 承認されなかったときの応答。エージェントの標準エラーにも 1 行出す（秘密の値は含めない）。
fn denied(id: Option<u64>, what: &str, reason: DenyReason, message: String) -> Response {
    eprintln!(
        "serk-win-agent: {what}が承認されませんでした（{}）: {message}",
        reason.as_str()
    );
    Response::denied(id, reason, message)
}

fn bad(id: Option<u64>, m: &str) -> Response {
    Response::err(id, ErrorCode::BadRequest, format!("invalid request: {m}"))
}

/// 断りの文に出す Vault の数。CLI は 300 文字で切るので、長い ID でも、理由までが収まる数にする。
const MAX_REFUSALS_SHOWN: usize = 2;

/// 高機密の印を反映できない Vault と理由。末尾が切れても意味が変わらないよう、結果を先頭に置く。
fn mark_refusal_message(refused: &[(String, MarkRefusal)]) -> String {
    let mut text = String::from("ポリシーは変えていません");
    for (vault, reason) in refused.iter().take(MAX_REFUSALS_SHOWN) {
        let reason = match reason {
            MarkRefusal::Missing => "今の世代の鍵が保存されていません",
            MarkRefusal::DifferentKeys => "保存されている鍵の値が一致しません",
            MarkRefusal::OtherAccount => {
                "同じ ID の Vault の鍵が、別のアカウントか、別の SERK_HOME にもあります"
            }
            MarkRefusal::NotRestored => "復元できない鍵があります",
            MarkRefusal::OtherNotRestored => {
                "別のアカウントか、別の SERK_HOME の鍵を復元できません"
            }
        };
        text.push_str(&format!("。Vault {vault}: {reason}"));
    }
    if refused.len() > MAX_REFUSALS_SHOWN {
        text.push_str(&format!("。ほか {} 件", refused.len() - MAX_REFUSALS_SHOWN));
    }
    // 次の操作は、Vault ごとに繰り返さない。
    let any = |reasons: &[MarkRefusal]| refused.iter().any(|(_, r)| reasons.contains(r));
    if any(&[MarkRefusal::Missing]) {
        text.push_str("。鍵は `serk agent deposit-vault <Vault ID>` で保存できます");
    }
    if any(&[MarkRefusal::DifferentKeys, MarkRefusal::NotRestored]) {
        text.push_str("。一致しない鍵と復元できない鍵は、`serk agent forget --vault <Vault ID>` で削除して保存し直してください");
    }
    text
}

fn allowed_fields(a: &Allowed) -> (Value, Value) {
    (
        json!(a.via.as_str()),
        json!(a.grant_expires_in.map(|d| d.as_secs())),
    )
}

/// base64 を、再確保しないバッファに解く。
fn decode_secret(b64: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(b64.len()));
    B64.decode_vec(b64, &mut out).ok()?;
    Some(out)
}

impl<P: Platform> Service<P> {
    pub fn new(config: PolicyConfig, policy_bytes: Option<Vec<u8>>, platform: P) -> Self {
        Self::with_clock(config, policy_bytes, platform, Box::new(Instant::now))
    }

    /// 時刻の取り方を差し替える（テスト用）。
    pub fn with_clock(
        config: PolicyConfig,
        policy_bytes: Option<Vec<u8>>,
        platform: P,
        clock: Clock,
    ) -> Self {
        Self {
            core: Mutex::new(AgentCore::new(config)),
            prompt_lock: Mutex::new(()),
            sealed_lock: Mutex::new(()),
            creator_lock: Mutex::new(()),
            vault_drafts: Mutex::default(),
            batches: Mutex::default(),
            policy_bytes,
            platform,
            clock,
            agent_pid: std::process::id(),
            mode: ApprovalMode::Interactive,
        }
    }

    /// サービスモードにする（ADR 0011）。`key` は利用者が登録した承認の鍵、`user_sid` はその利用者、
    /// `policy_version` は読んだポリシーの版番号（`policy.version`）、`policy_present` は `policy.json` があったか。
    ///
    /// ポリシーは利用者が書けないフォルダから読んだものとして信頼する。`policy_bytes` は使わない。
    pub fn into_signed(
        mut self,
        key: ApprovalKey,
        user_sid: String,
        policy_version: u64,
        policy_present: bool,
    ) -> Result<Self, String> {
        self.policy_bytes = None;
        // 読めなければ空から始める。名前は、次にメタデータを開いたときに控え直す
        match self.platform.load_vault_names() {
            Ok(names) => self.core().set_names(names),
            Err(e) => eprintln!(
                "serk-win-agent: 保存した Vault の名前を読めません: {}",
                e.message
            ),
        }
        self.mode = ApprovalMode::Signed(Box::new(Signed {
            key,
            user_sid,
            instance: new_instance_id()?,
            pending: Mutex::new(PendingTable::default()),
            local_transfers: Mutex::default(),
            webui_pairing: Mutex::default(),
            pair_commits: Mutex::default(),
            pairing_numbers_lock: Mutex::default(),
            policy_version: Mutex::new(policy_version),
            policy_present: std::sync::atomic::AtomicBool::new(policy_present),
        }));
        Ok(self)
    }

    fn signed(&self) -> Option<&Signed> {
        match &self.mode {
            ApprovalMode::Signed(s) => Some(s),
            ApprovalMode::Interactive => None,
        }
    }

    /// 受け付けるプロトコルの版（user モードは 1、サービスモードは 2）。
    pub fn protocol_version(&self) -> u32 {
        match self.mode {
            ApprovalMode::Interactive => PROTOCOL_VERSION,
            ApprovalMode::Signed(_) => SERVICE_PROTOCOL_VERSION,
        }
    }

    /// 保留中の承認の要求を捨てる（終了・ログオフのとき）。
    ///
    /// `lock` では捨てない。ロックの世代番号が変わるので、保留中の要求に付けた署名は `locked` で
    /// 断られる（捨てると、理由の分からない `denied` になる）。
    fn drop_pending(&self) {
        lock_ignoring_poison(&self.batches).clear();
        lock_ignoring_poison(&self.vault_drafts).clear();
        if let Some(s) = self.signed() {
            lock_ignoring_poison(&s.pending).clear();
            lock_ignoring_poison(&s.local_transfers).clear();
            lock_ignoring_poison(&s.webui_pairing).clear_pending();
        }
    }

    /// サービスモードの承認の関門。`proof` が無ければ承認の要求を作って `approval_required` を返し、
    /// あれば確かめる。通ったら、時間付きの許可が選ばれたかを返す。
    #[allow(clippy::too_many_arguments)]
    fn signed_gate(
        &self,
        s: &Signed,
        id: Option<u64>,
        subject: Subject,
        prompt: &ConfirmText,
        timed: Option<std::time::Duration>,
        epoch: u64,
        generation: Option<u64>,
        proof: Option<&ApprovalProof>,
    ) -> Result<bool, Response> {
        let now = self.now();
        match proof {
            None => {
                let challenge = lock_ignoring_poison(&s.pending)
                    .issue(
                        now,
                        Issue {
                            user_sid: &s.user_sid,
                            service_instance: &s.instance,
                            subject,
                            prompt,
                            choices: choices_for(timed),
                            lock_epoch: epoch,
                            generation,
                        },
                    )
                    .map_err(|m| Response::err(id, ErrorCode::Internal, m))?;
                // 承認ヘルパーが受け付けない長さの要求は返さない（ヘルパーで断られて、理由が分からなくなる）
                if challenge.request.len() > MAX_REQUEST_LEN {
                    return Err(Response::err(
                        id,
                        ErrorCode::BadRequest,
                        format!(
                            "承認の要求が {MAX_REQUEST_LEN} バイトを超え、承認ヘルパーに出せません"
                        ),
                    ));
                }
                Err(Response::approval_required(id, challenge))
            }
            Some(p) => {
                let pending = lock_ignoring_poison(&s.pending)
                    .take(&p.nonce, now)
                    .map_err(|e| approval_err(id, e))?;
                crate::approval::verify(&pending, &s.key, p, &subject, epoch, generation)
                    .map_err(|e| approval_err(id, e))
            }
        }
    }

    /// サービスモードで、承認が要らなくなった要求に付いた署名を確かめる（承認の要求は作らない）。
    fn verify_signed(
        &self,
        id: Option<u64>,
        subject: Subject,
        generation: u64,
        proof: &ApprovalProof,
    ) -> Result<bool, Response> {
        let Some(s) = self.signed() else {
            return Err(bad(
                id,
                "approval is only accepted by the service (protocol v2)",
            ));
        };
        let epoch = self.core().lock_epoch();
        let pending = lock_ignoring_poison(&s.pending)
            .take(&proof.nonce, self.now())
            .map_err(|e| approval_err(id, e))?;
        crate::approval::verify(&pending, &s.key, proof, &subject, epoch, Some(generation))
            .map_err(|e| approval_err(id, e))
    }

    /// 承認ダイアログ（user モード）か、署名の確かめ（サービスモード）で承認を取る。
    /// 承認されたら、時間付きの許可が選ばれたかを返す。
    fn approve(
        &self,
        id: Option<u64>,
        what: &str,
        text: &PromptText,
        subject: impl FnOnce() -> Subject,
        generation: u64,
        proof: Option<&ApprovalProof>,
    ) -> Result<bool, Response> {
        match &self.mode {
            ApprovalMode::Interactive => match self.platform.approve(text) {
                Ok(Approval::Approved { timed }) => Ok(timed),
                Ok(Approval::Denied(reason)) => Err(denied(id, what, reason, reason.message())),
                Err(e) => Err(platform_err(id, e)),
            },
            ApprovalMode::Signed(s) => {
                // 高機密の Vault には、ポリシーでその Vault に時間付きの許可を許したとき
                // （allow_timed_grant）だけ時間付きの許可を提示し、ほかは今回のみの許可だけを提示する
                // （ADR 0011 の 3）。秒数は、エンジンが max_grant_secs で切り詰めたもの
                let subject = subject();
                let (epoch, allow_timed) = {
                    let core = self.core();
                    let allow = subject
                        .vault_id
                        .as_deref()
                        .is_some_and(|v| core.config().vault(v).allow_timed_grant);
                    (core.lock_epoch(), allow)
                };
                let mut text = text.clone();
                if !allow_timed {
                    text.timed = None;
                }
                let timed = text.timed.as_ref().map(|t| t.duration);
                self.signed_gate(
                    s,
                    id,
                    subject,
                    &text.confirm_text(),
                    timed,
                    epoch,
                    Some(generation),
                    proof,
                )
            }
        }
    }

    fn now(&self) -> Instant {
        (self.clock)()
    }

    fn core(&self) -> MutexGuard<'_, AgentCore> {
        lock_ignoring_poison(&self.core)
    }

    /// 期限を過ぎていればロックしてゼロ化する。定期的に呼ぶ。いまロックしたなら真。
    pub fn tick(&self) -> bool {
        let now = self.now();
        let (locked, generation) = {
            let mut core = self.core();
            (core.tick(now), core.generation(now).ok())
        };
        self.expire_vault_drafts(now, generation);
        // 期限切れのバッチを消し、ロックしたなら進行中のバッチもすべてゼロ化する
        {
            let mut batches = lock_ignoring_poison(&self.batches);
            if locked {
                batches.clear();
            } else {
                batches.retain(|_, b| now < b.expires);
            }
        }
        if let Some(s) = self.signed() {
            lock_ignoring_poison(&s.pending).purge(now);
            let mut transfers = lock_ignoring_poison(&s.local_transfers);
            if locked {
                transfers.clear();
            } else {
                transfers.purge();
            }
            drop(transfers);
            let mut pairing = lock_ignoring_poison(&s.webui_pairing);
            if locked {
                pairing.clear_pending();
            } else {
                pairing.purge(now, local_transfer::now_ms());
            }
        }
        locked
    }

    /// ロックしてゼロ化する（終了時など）。
    pub fn wipe(&self) {
        self.core().lock();
        self.drop_pending();
    }

    /// 1 行（改行を含まない）を解釈して処理する。
    pub fn handle_line(&self, line: &[u8], conn: &ConnectionInfo) -> (Response, Control) {
        match parse_request_version(line, self.protocol_version()) {
            Ok(req) => self.handle(req, conn),
            Err(resp) => (resp, Control::Continue),
        }
    }

    /// 解釈済みのリクエストを処理する。
    pub fn handle(&self, req: Request, conn: &ConnectionInfo) -> (Response, Control) {
        let id = req.id;
        let proof = req.approval.as_ref();
        let now = self.now();
        let generation = self.core().generation(now).ok();
        self.expire_vault_drafts(now, generation);
        self.sweep_batches(now);
        if proof.is_some() && self.signed().is_none() {
            // user モードは署名での承認を受け付けない（v1 の解釈でも断っている）
            return (
                bad(id, "approval is only accepted by the service (protocol v2)"),
                Control::Continue,
            );
        }
        let resp = match req.command {
            Command::Ping => Response::ok(
                id,
                json!({
                    "pong": true,
                    "protocol_version": self.protocol_version(),
                    "agent_version": env!("CARGO_PKG_VERSION"),
                    // どちらの動き方か（ADR 0011 の 2）。サービスモードの応答は、承認の鍵を
                    // 登録した利用者にだけ返る
                    "mode": if self.signed().is_some() { "service" } else { "user" },
                    "enrolled": self.signed().is_some().then_some(true),
                    // 受け付ける平文と 1 行の上限（古いエージェントには無い）
                    "max_plaintext_bytes": MAX_PLAINTEXT_LEN,
                    "max_line_bytes": MAX_LINE_BYTES,
                    "vault_metadata": true,
                    // `encrypt` の `current_metadata` を確かめるか（古いエージェントは読み飛ばす）
                    "encrypt_checks_current_metadata": true,
                    // Vault の鍵の ID に、サーバとアカウントを入れた形を使うか（#368）
                    "scoped_key_ids": true,
                    // batch_begin からの 6 コマンドに対応するか（古いエージェントには無い）
                    "batch_query": true,
                    // 署名鍵の状態を運ぶ新用途（CreatorKeyStates / CreatorRegistrationKeyStates）に対応するか
                    "creator_key_states": true,
                    "agent_pid": self.agent_pid,
                    // パイプの相手（WSL から使うときは Windows 側のブリッジ）の PID。
                    // WSL 側で要求を出したプロセスの PID ではない
                    "pipe_client_pid": conn.pipe_client_pid,
                }),
            ),
            Command::CreatorSetup { account } => self.creator_setup(id, &account),
            Command::BeginVaultCreation {
                request,
                resume_existing,
            } => self.begin_vault_creation(id, &request, resume_existing, conn, proof),
            Command::CommitVaultCreation {
                account,
                draft,
                server_generation,
                receipt,
            } => {
                self.commit_vault_creation(id, &account, &draft, server_generation, &receipt, conn)
            }
            Command::CreatedVaultMetadata {
                key_id,
                envelope,
                ctx,
            } => self.read_created_vault_metadata(id, conn, key_id, &envelope, ctx, proof),
            Command::CreatorEnrollment { account_id, nonce } => {
                self.creator_enrollment(id, &account_id, &nonce, proof)
            }
            Command::CreatorCheckpoint { scope, request_id } => {
                self.creator_checkpoint(id, &scope, request_id.as_deref())
            }
            Command::LocalCheckpointOffer { origin, request_id } => {
                self.local_checkpoint_offer(id, &origin, &request_id)
            }
            Command::Status { account_tag } => self.status(id, account_tag.as_deref()),
            Command::CheckKeys { key_ids } => match self.core().check_keys(self.now(), &key_ids) {
                Ok(available) => Response::ok(id, json!({"available": available})),
                Err(e) => engine_err(id, &e),
            },
            Command::VaultKeyIds { vault_id } => {
                match self.core().vault_key_ids(self.now(), &vault_id) {
                    Ok(key_ids) => Response::ok(id, json!({"key_ids": key_ids})),
                    Err(e) => engine_err(id, &e),
                }
            }
            Command::LocalPair {
                origin,
                account_id,
                account_tag,
                material,
                replace,
            } => self.local_pair(
                id,
                &origin,
                &account_id,
                &account_tag,
                &material,
                replace,
                proof,
            ),
            Command::LocalTransferBegin {
                scope,
                account_tag,
                vault_deposit,
            } => self.local_transfer_begin(id, scope, account_tag, vault_deposit),
            Command::BeginCreatorKeyStates {
                scope,
                account_tag,
                signer_ids,
            } => self.begin_creator_key_states(id, scope, account_tag, &signer_ids),
            Command::CheckpointBegin {
                origin,
                account_id,
                account_key_id,
            } => self.checkpoint_begin(id, &origin, &account_id, &account_key_id),
            Command::LocalTransferFinish {
                reply,
                checkpoint_origin,
            } => self.local_transfer_finish(id, &reply, proof, checkpoint_origin.as_deref()),
            Command::LocalTransferCommit { request_id } => {
                self.local_transfer_commit(id, &request_id)
            }
            Command::LocalPairBegin {
                origin,
                account_id,
                account_tag,
                replace,
            } => self.local_pair_begin(id, &origin, &account_id, &account_tag, replace),
            Command::PairCommit {
                origin,
                request_id,
                commitment,
            } => self.pair_commit(id, &origin, &request_id, &commitment),
            Command::PairReveal {
                origin,
                request_id,
                browser_public,
                browser_random,
            } => self.pair_reveal(
                id,
                &origin,
                &request_id,
                &browser_public,
                &browser_random,
                proof,
            ),
            Command::PairCancel { origin, request_id } => {
                self.pair_cancel(id, &origin, &request_id)
            }
            Command::LocalPairStatus { request_id } => self.local_pair_status(id, &request_id),
            Command::Unlock => self.unlock(id, proof),
            Command::Lock => {
                // 保留中の承認の要求は、ロックの世代番号が変わるので通らなくなる（ADR 0011 の 3）
                let was = self.core().lock();
                lock_ignoring_poison(&self.batches).clear();
                lock_ignoring_poison(&self.vault_drafts).clear();
                if let Some(signed) = self.signed() {
                    lock_ignoring_poison(&signed.local_transfers).clear();
                    // ペアリングの途中の鍵と K も捨てる（#277）
                    lock_ignoring_poison(&signed.webui_pairing).clear_pending();
                }
                Response::ok(id, json!({"locked": true, "was_unlocked": was}))
            }
            Command::ApprovePolicy { .. } if self.signed().is_some() => Response::err(
                id,
                ErrorCode::Unsupported,
                "サービスモードでは approve_policy を使いません（ポリシーは利用者が書けないフォルダに置きます）",
            ),
            Command::ApprovePolicy { names, upcoming } => self.approve_policy(id, names, &upcoming),
            Command::ExtensionStatus => match self.signed() {
                Some(s) => self.extension_status(s, id),
                None => Response::err(
                    id,
                    ErrorCode::Unsupported,
                    "user モードではブラウザ拡張機能に接続できません（サービスモードだけ）",
                ),
            },
            Command::ExtensionUnlock {
                recipient,
                request_nonce,
                vaults,
                v2_vault_ids,
                account,
            } => match self.signed() {
                Some(s) => self.extension_unlock(
                    s,
                    id,
                    &recipient,
                    &request_nonce,
                    &vaults,
                    &v2_vault_ids,
                    &account,
                    proof,
                ),
                None => Response::err(
                    id,
                    ErrorCode::Unsupported,
                    "user モードではブラウザ拡張機能に接続できません（サービスモードだけ）",
                ),
            },
            Command::SetPolicyFromMarks {
                account,
                account_tag,
                vaults,
            } => match self.signed() {
                Some(s) => {
                    self.set_policy_from_marks(s, id, &account, &account_tag, &vaults, proof)
                }
                None => Response::err(
                    id,
                    ErrorCode::Unsupported,
                    "高機密の設定の反映にはサービスモードが必要です",
                ),
            },
            Command::SetExtensionVaults {
                account,
                add,
                remove,
            } => match self.signed() {
                Some(s) => self.set_extension_vaults(s, id, account.as_ref(), &add, &remove, proof),
                None => Response::err(
                    id,
                    ErrorCode::Unsupported,
                    "拡張機能で使う Vault の変更にはサービスモードが必要です",
                ),
            },
            Command::SetPolicy { policy, version } => match self.signed() {
                Some(s) => self.set_policy(s, id, &policy, version, proof),
                None => Response::err(
                    id,
                    ErrorCode::Unsupported,
                    "user モードでは set_policy を使えません（policy.json を書き、approve_policy で承認します）",
                ),
            },
            Command::Authorize {
                vault_id,
                item_id,
                operation,
                ctx,
            } => {
                let req = access(
                    Action::Authorize,
                    vault_id,
                    item_id,
                    None,
                    None,
                    operation,
                    ctx,
                    conn,
                    None,
                );
                match self.authorize(id, &req, Bind::default(), proof) {
                    Ok(a) => {
                        let (via, grant) = allowed_fields(&a);
                        Response::ok(
                            id,
                            json!({"allowed": true, "via": via, "grant_expires_in_secs": grant}),
                        )
                    }
                    Err(resp) => resp,
                }
            }
            Command::StoreKey {
                key_id,
                vault_id,
                material,
                persist,
                ctx,
            } => self.store_key(id, conn, key_id, vault_id, material, persist, ctx, proof),
            Command::Decrypt {
                key_id,
                item_id,
                record_kind,
                revision,
                envelope,
                ctx,
            } => self.decrypt(
                id,
                conn,
                key_id,
                item_id,
                record_kind,
                revision,
                &envelope,
                ctx,
                proof,
            ),
            Command::Encrypt {
                key_id,
                item_id,
                record_kind,
                revision,
                plaintext,
                current_metadata,
                ctx,
            } => self.encrypt(
                id,
                conn,
                key_id,
                item_id,
                record_kind,
                revision,
                plaintext,
                current_metadata.as_deref(),
                ctx,
                proof,
            ),
            Command::ForgetKeys { selector, ctx } => {
                self.forget_keys(id, conn, selector, ctx, proof)
            }
            Command::Shutdown if self.signed().is_some() => {
                // サービスはほかの利用者のものでもあるので止めない。この利用者の状態だけをロックする
                let was = self.core().lock();
                // lock と同じく、作りかけの Vault の平文の鍵と、承認済みの預託の平文の鍵も消す
                lock_ignoring_poison(&self.batches).clear();
                lock_ignoring_poison(&self.vault_drafts).clear();
                if let Some(signed) = self.signed() {
                    lock_ignoring_poison(&signed.local_transfers).clear();
                    lock_ignoring_poison(&signed.webui_pairing).clear_pending();
                }
                Response::ok(
                    id,
                    json!({"shutting_down": false, "locked": true, "was_unlocked": was}),
                )
            }
            Command::Shutdown => {
                self.wipe();
                return (
                    Response::ok(
                        id,
                        json!({"shutting_down": true, "agent_pid": self.agent_pid}),
                    ),
                    Control::Shutdown,
                );
            }
            Command::BatchBegin {
                key_id,
                vault_id,
                batch_mode,
                target_title,
                item_count,
            } => self.batch_begin(
                id,
                conn,
                proof.is_some(),
                key_id,
                vault_id,
                batch_mode,
                target_title,
                item_count,
            ),
            Command::BatchManifest {
                batch_id,
                chunk_index,
                entries,
            } => self.batch_manifest(id, conn, proof.is_some(), batch_id, chunk_index, entries),
            Command::BatchApprove { batch_id, ctx } => {
                self.batch_approve(id, conn, batch_id, ctx, proof)
            }
            Command::BatchChunks {
                batch_id,
                chunk_index,
                entries,
            } => self.batch_chunks(id, conn, proof.is_some(), batch_id, chunk_index, entries),
            Command::BatchResult { batch_id, offset } => {
                self.batch_result(id, conn, proof.is_some(), batch_id, offset)
            }
            Command::BatchAbort { batch_id } => {
                self.batch_abort(id, conn, proof.is_some(), batch_id)
            }
        };
        (resp, Control::Continue)
    }

    fn status(&self, id: Option<u64>, account_tag: Option<&str>) -> Response {
        // core を取る前に読む（set_policy は版番号を持ったまま core を取る）
        let policy_version = self
            .signed()
            .map(|s| *lock_ignoring_poison(&s.policy_version));
        let policy_present = self
            .signed()
            .map(|s| s.policy_present.load(std::sync::atomic::Ordering::SeqCst));
        let now = self.now();
        let mut core = self.core();
        let method = if self.signed().is_some() {
            "signed"
        } else {
            core.config().unlock_method.as_str()
        };
        let s = core.status(now);
        // 名前を控えていない Vault（#414）。CLI は、1 つ目のメタデータの復号を頼み、2 つ目は案内する
        let unnamed = account_tag
            .filter(|_| self.signed().is_some())
            .map(|tag| core.unnamed_vaults(now, tag));
        Response::ok(
            id,
            json!({
                "unnamed_vaults": unnamed.as_ref().map(|(free, _)| free),
                "unnamed_vaults_needing_approval": unnamed.as_ref().map(|(_, asks)| asks),
                "locked": s.locked,
                "expires_in_secs": s.expires_in.map(|d| d.as_secs()),
                "unlock_timeout_secs": s.unlock_timeout.as_secs(),
                "unlock_method": method,
                "policy_trusted": s.policy_trusted,
                // サービスモードのポリシーの版番号（user モードは null）
                "policy_version": policy_version,
                // サービスモードで、利用者のフォルダに policy.json があるか（user モードは null）
                "policy_present": policy_present,
                "key_count": s.key_count,
                "unrestored_keys": s.unrestored_count,
                "grants": s.grants.iter().map(|(v, op, d)| json!({
                    "vault_id": v,
                    "operation": op,
                    "expires_in_secs": d.as_secs(),
                })).collect::<Vec<_>>(),
            }),
        )
    }

    fn unlock(&self, id: Option<u64>, proof: Option<&ApprovalProof>) -> Response {
        // approve_policy の要約に、CLI がこのあと預ける Vault（upcoming_vaults）を出せる（#64）。
        // CLI はこれを見てから、鍵を預ける前にポリシーの承認を求める。サービスモードは approve_policy を
        // 使わない
        let upcoming_supported = self.signed().is_none();
        let already = |core: &mut AgentCore, now| {
            let trusted = core.policy_trusted(now);
            core.status(now).expires_in.map(|d| {
                Response::ok(
                    id,
                    json!({
                        "unlocked": true,
                        "already_unlocked": true,
                        "expires_in_secs": d.as_secs(),
                        "policy_trusted": trusted,
                        "policy_summary_upcoming": upcoming_supported,
                    }),
                )
            })
        };
        // 要求を受けた時点の lock の世代を控える。ここから先で lock が来たら、
        // 順番待ちのあいだでも、ダイアログの最中でも、この解錠は取りやめる
        let epoch = {
            let mut core = self.core();
            if let Some(r) = already(&mut core, self.now()) {
                return r;
            }
            core.lock_epoch()
        };
        let cancelled = || {
            Response::err(
                id,
                ErrorCode::Locked,
                "ロック解除のあいだにロックが要求されたので、ロック解除を中止しました",
            )
        };
        let _prompt = lock_ignoring_poison(&self.prompt_lock);
        {
            let mut core = self.core();
            // 順番を待つあいだに lock されたら、ダイアログを出さずに取りやめる
            if core.lock_epoch() != epoch {
                return cancelled();
            }
            // 順番を待つあいだに、別の接続が解錠したかもしれない
            if let Some(r) = already(&mut core, self.now()) {
                return r;
            }
        }
        // サービスモードでは、解錠の要求への署名を確かめてから、アンロック鍵を取り出す
        if let Some(s) = self.signed() {
            if let Err(resp) = self.signed_gate(
                s,
                id,
                Subject::unlock(),
                &ConfirmText::unlock(),
                None,
                epoch,
                None,
                proof,
            ) {
                return resp;
            }
        }
        match self.open_session(id, epoch) {
            Ok(o) => Response::ok(
                id,
                json!({
                    "unlocked": true,
                    "already_unlocked": false,
                    "expires_in_secs": o.expires_in.as_secs(),
                    "policy_trusted": o.policy_trusted,
                    "policy_summary_upcoming": upcoming_supported,
                    "restored_keys": o.restored,
                    "unrestored_keys": o.skipped,
                }),
            ),
            Err(resp) => resp,
        }
    }

    /// 承認を通したあとの解錠の本体：アンロック鍵を取り出し、封印した鍵を戻して解錠する。
    /// `epoch` は要求を受けた時点のロックの世代で、そのあとにロックされていれば取りやめる。
    fn open_session(&self, id: Option<u64>, epoch: u64) -> Result<Opened, Response> {
        let cancelled = || {
            Response::err(
                id,
                ErrorCode::Locked,
                "ロック解除のあいだにロックが要求されたので、ロック解除を中止しました",
            )
        };
        let unlock_key = self
            .platform
            .obtain_unlock_key()
            .map_err(|e| platform_err_as(id, "ロック解除", e))?;
        // keys.json を読んでからメモリに載せ終えるまで、ロック中の forget_keys を待たせる
        let _sealed = lock_ignoring_poison(&self.sealed_lock);
        let sealed = self
            .platform
            .load_sealed()
            .map_err(|e| platform_err(id, e))?
            .unwrap_or_default();
        let policy_trusted = if self.signed().is_some() {
            // 利用者が書けないフォルダのポリシーなので、MAC を使わずに信頼する
            true
        } else {
            let mac = self
                .platform
                .load_policy_mac()
                .map_err(|e| platform_err(id, e))?
                .and_then(|f| decode_policy_mac(&f));
            mac.is_some_and(|m| verify_policy_mac(&unlock_key, self.policy_bytes.as_deref(), &m))
        };
        let mut keys = BTreeMap::new();
        let mut unrestored = BTreeMap::new();
        for (key_id, entry) in sealed.keys {
            let restored = (is_valid_id(&key_id) && is_valid_id(&entry.vault_id))
                .then(|| unseal(&unlock_key, &key_id, &entry).ok())
                .flatten()
                .and_then(|m| SymmetricKey::from_slice(&m).ok());
            match restored {
                Some(key) => {
                    keys.insert(
                        key_id,
                        StoredKey {
                            vault_id: entry.vault_id,
                            key,
                            persist: true,
                        },
                    );
                }
                None => {
                    unrestored.insert(key_id, entry);
                }
            }
        }
        let (restored, skipped) = (keys.len(), unrestored.len());
        let material = UnlockMaterial {
            unlock_key,
            keys,
            unrestored,
            policy_trusted,
        };
        let unlocked = self.core().unlock(self.now(), epoch, material);
        if unlocked.is_ok() {
            self.prune_web_key_records();
            self.prune_names();
            if let Some(s) = self.signed() {
                // 残りの解錠の要求を捨てる。期限でのロックはロックの世代番号を変えないので、
                // 残すと、この解錠が期限で切れたあとに古い署名で解錠し直せてしまう。ロック中に作った
                // 拡張の解錠の要求（同じ承認で解錠もする）も同じ理由で捨てる。解錠中に作ったものは
                // 解錠の世代の照合で通らないので、まとめて捨ててよい
                let mut pending = lock_ignoring_poison(&s.pending);
                pending.discard_kind(ApprovalKind::Unlock);
                pending.discard_kind(ApprovalKind::ExtensionUnlock);
            }
        }
        match unlocked {
            Ok(expires_in) => Ok(Opened {
                expires_in,
                policy_trusted,
                restored,
                skipped,
            }),
            Err(_) => Err(cancelled()),
        }
    }

    /// 拡張に渡す鍵の記録を読む（ADR 0014 の 9-1）。読めなければ、預け直しを案内する応答を返す。
    fn load_extension_records(&self, id: Option<u64>) -> Result<KeyRecords, Response> {
        let unreadable = || {
            Response::err(
                id,
                ErrorCode::Internal,
                "保存した鍵の記録を読めません。CLI と WebUI で保存し直してください",
            )
        };
        match self.platform.load_key_records() {
            Ok(None) => Ok(KeyRecords::default()),
            Ok(Some(sealed)) => {
                let unlock_key = self
                    .platform
                    .obtain_unlock_key()
                    .map_err(|_| unreadable())?;
                sealed.open(&unlock_key).map_err(|_| unreadable())
            }
            Err(_) => Err(unreadable()),
        }
    }

    /// 記録が今のペアリングで作られたものか（ADR 0020 の「ペアリングをやり直したとき」）。
    /// ペアリングをやり直すと番号が上がるので、前のペアリングの記録は無いものとして扱う。
    fn is_current_pairing(&self, record: &KeyRecord) -> bool {
        self.pairing_is_current(
            &record.origin,
            &record.account_id,
            &record.account_tag,
            &record.pairing_id,
            record.pairing_number,
        )
    }

    /// 控えたペアリングの ID とやり直しの番号が、その識別子の今のペアリングのものか。
    fn pairing_is_current(
        &self,
        origin: &str,
        account_id: &str,
        account_tag: &str,
        pairing_id: &str,
        pairing_number: u64,
    ) -> bool {
        let Ok(scope) = serk_core::local_transfer::pairing_slot(origin, account_id) else {
            return false;
        };
        let slot = format!("{scope}-{account_tag}");
        let (Ok(Some(pairing)), Ok(numbers)) = (
            self.platform.load_web_pairing(&slot),
            self.platform.load_pairing_numbers(),
        ) else {
            return false;
        };
        numbers.is_current(&scope, &slot)
            && pairing.service_id(origin, account_id).ok().as_deref() == Some(pairing_id)
            && numbers.current(&scope) == pairing_number
    }

    /// 同じ origin とアカウント ID の、今のやり直し番号のペアリングのいずれかで届いたものか。
    /// 署名鍵の状態は、同じアカウントの別の識別子の記録にも使う（ADR 0020）。
    fn pairing_is_current_any_slot(
        &self,
        origin: &str,
        account_id: &str,
        pairing_id: &str,
        pairing_number: u64,
    ) -> bool {
        let Ok(scope) = serk_core::local_transfer::pairing_slot(origin, account_id) else {
            return false;
        };
        let (Ok(slots), Ok(numbers)) = (
            self.platform.list_web_pairing_slots(&scope),
            self.platform.load_pairing_numbers(),
        ) else {
            return false;
        };
        numbers.current(&scope) == pairing_number
            && slots.into_iter().any(|slot| {
                numbers.is_current(&scope, &slot)
                    && self
                        .platform
                        .load_web_pairing(&slot)
                        .ok()
                        .flatten()
                        .and_then(|pairing| pairing.service_id(origin, account_id).ok())
                        .as_deref()
                        == Some(pairing_id)
            })
    }

    /// `list_web_pairing_slots` が返したスロットのペアリングが今の番号のものか。
    fn pairing_is_current_from_slot(&self, origin: &str, account_id: &str, slot: &str) -> bool {
        let Ok(scope) = serk_core::local_transfer::pairing_slot(origin, account_id) else {
            return false;
        };
        let (Ok(Some(pairing)), Ok(numbers)) = (
            self.platform.load_web_pairing(slot),
            self.platform.load_pairing_numbers(),
        ) else {
            return false;
        };
        numbers.is_current(&scope, slot) && pairing.service_id(origin, account_id).ok().is_some()
    }

    /// 記録を作ったあとに、ペアリングをやり直した（`--replace`）と確かめられるか。
    ///
    /// やり直しの番号は `--replace` のたびに必ず上がる。番号を読めなければ、確かめられないので偽
    /// （[`Self::is_current_pairing`] の否定ではない）。
    fn pairing_was_replaced(&self, record: &KeyRecord) -> bool {
        let (Ok(scope), Ok(numbers)) = (
            serk_core::local_transfer::pairing_slot(&record.origin, &record.account_id),
            self.platform.load_pairing_numbers(),
        ) else {
            return false;
        };
        numbers.current(&scope) > record.pairing_number
    }

    /// ブラウザ拡張のための状態（ADR 0014 の 6）。ホストが定期的に照会し、変わったら拡張に知らせる。
    fn extension_status(&self, s: &Signed, id: Option<u64>) -> Response {
        // 版と許可の一覧を同じ時点でそろえるため、版のロックを持ったまま core を取る（set_policy と同じ順）
        let policy_version = lock_ignoring_poison(&s.policy_version);
        let now = self.now();
        let mut core = self.core();
        let generation = core.generation(now).ok();
        Response::ok(
            id,
            json!({
                "locked": generation.is_none(),
                "lock_epoch": core.lock_epoch(),
                "unlock_generation": generation,
                "unlock_session": core.unlock_session(now),
                "policy_version": *policy_version,
                "extension_permissions": core
                    .config()
                    .extension_permissions()
                    .map(|(vault_id, a)| json!({
                        "vault_id": vault_id, "origin": a.origin(), "account_id": a.account_id(),
                    }))
                    .collect::<Vec<_>>(),
                // 対応している受け渡しの形（ADR 0014 の 9-2）。形 3 が無ければ、拡張は鍵を求めない
                "transfer_formats": [2, 3],
                // 拡張が、これより長い自動ロックの時間を出さないために使う（ADR 0014 の 5）
                "unlock_timeout_secs": core.unlock_timeout().as_secs(),
            }),
        )
    }

    /// ブラウザ拡張に Vault の鍵を渡す（ADR 0014 の 6）。
    ///
    /// 1 回目は、受取先の公開鍵・要求のノンス・Vault の一覧・相手・常駐エージェントも解錠するかを対象にした
    /// 承認の要求（[`crate::approval::EXTENSION_REQUEST_FORMAT`]）を返す。署名つきの送り直しでは、署名を
    /// 確かめ、ロック中なら解錠してから、署名の対象に書かれた公開鍵で、ポリシーで拡張に出す Vault の鍵
    /// だけを包んで返す。拡張に出さない Vault を 1 つでも含む要求は断る（承認の画面も出さない）。
    ///
    /// `v2_vault_ids` に入れた Vault は形 2（ADR 0014 の 9-2）で包み、署名の鍵の一覧の版とダイジェストも
    /// 返す。入っていない Vault は形 3 で包む。求めた形と鍵の種別が合わなければ `wrapped` を `null` に
    /// する（形 2 の Vault を形 3 で渡すことはしない）。
    ///
    /// `peer` は拡張が申告した相手（サーバの origin とアカウント ID。#368）。承認の対象と画面、AAD、応答に
    /// 入れ、渡す鍵もこの相手のものだけから選ぶ。別の相手の鍵しか無ければ `null` にする。
    #[allow(clippy::too_many_arguments)]
    fn extension_unlock(
        &self,
        s: &Signed,
        id: Option<u64>,
        recipient: &[u8; crate::protocol::EXTENSION_RECIPIENT_LEN],
        request_nonce: &str,
        vaults: &[crate::protocol::ExtensionVaultRef],
        v2_vault_ids: &[String],
        peer: &ServerAccount,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let refuse = |core: &AgentCore| -> Option<Response> {
            // 許可は、Vault と相手の組で見る（#368）
            let allowed = |v: &crate::protocol::ExtensionVaultRef| {
                core.config()
                    .extension_permissions()
                    .any(|(id, account)| id == v.vault_id && account == peer)
            };
            vaults
                .iter()
                .any(|v| !allowed(v))
                .then(|| {
                    Response::err(
                        id,
                        ErrorCode::Denied,
                        "このサーバとアカウントの拡張機能での使用を許可していない Vault が含まれているため、鍵を渡しません",
                    )
                })
        };
        // 鍵共有の値が 0 になる受取先には包めない。承認の画面を出す前に断る
        if !serk_core::transfer::is_usable_recipient(recipient) {
            return bad(id, "recipient is not a usable X25519 public key");
        }
        let shown: Vec<ConfirmVault> = {
            let core = self.core();
            if let Some(r) = refuse(&core) {
                return r;
            }
            vaults
                .iter()
                .map(|v| core.shown_vault(&v.vault_id, 32))
                .collect()
        };
        // 解錠の要求と同じく、承認と解錠のあいだはほかの解錠と並ばせない
        let _prompt = lock_ignoring_poison(&self.prompt_lock);
        let (epoch, generation) = {
            let mut core = self.core();
            (core.lock_epoch(), core.generation(self.now()).ok())
        };
        let unlock_agent = generation.is_none();
        let text = ConfirmText::extension_unlock(
            shown,
            peer,
            unlock_agent,
            &serk_core::transfer::recipient_fingerprint(recipient),
        );
        if let Err(resp) = self.signed_gate(
            s,
            id,
            Subject::extension_unlock(recipient, request_nonce, vaults, peer, unlock_agent),
            &text,
            None,
            epoch,
            generation,
            proof,
        ) {
            return resp;
        }
        let mut agent_unlocked = false;
        let generation = match generation {
            Some(g) => g,
            None => {
                if let Err(resp) = self.open_session(id, epoch) {
                    return resp;
                }
                agent_unlocked = true;
                match self.core().generation(self.now()) {
                    Ok(g) => g,
                    Err(e) => return engine_err(id, &e),
                }
            }
        };
        let policy_version = *lock_ignoring_poison(&s.policy_version);
        let mut core = self.core();
        // 承認のあいだにポリシーが変わっていれば、解錠の世代が変わって下で断られる。念のため、
        // 包む直前にも範囲を確かめる
        if let Some(r) = refuse(&core) {
            return r;
        }
        // 渡す鍵の種別は、預けた鍵の記録で決める（ADR 0014 の 9-1）。記録のファイルがあるのに
        // 読めないときは、`:v:` を含めて 1 つも渡さない（`:c:` の記録の有無を確かめられないため）
        let records = match self.extension_records(id) {
            Ok(records) => records,
            Err(resp) => return resp,
        };
        // 記録が今のペアリングで作られたものか（ADR 0020 の「ペアリングをやり直したとき」）
        let is_current_pairing = |record: &KeyRecord| self.is_current_pairing(record);
        // 形 2 で求める Vault は、形 3 の包みから外す（求めた形と違う形では渡さない）
        let wants_v2 = |v: &crate::protocol::ExtensionVaultRef| {
            v2_vault_ids.iter().any(|id| id == &v.vault_id)
        };
        let v3_vaults: Vec<crate::protocol::ExtensionVaultRef> =
            vaults.iter().filter(|v| !wants_v2(v)).cloned().collect();
        let mut v3_wrapped = match core.wrap_for_extension_with_records(
            self.now(),
            generation,
            recipient,
            request_nonce,
            peer,
            &v3_vaults,
            &records,
            is_current_pairing,
        ) {
            Ok(w) => w.into_iter(),
            Err(e) => return engine_err(id, &e),
        };
        let mut items = Vec::with_capacity(vaults.len());
        for v in vaults {
            let mut item = json!({
                "vault_id": v.vault_id,
                "generation": v.generation,
                "key_epoch": v.key_epoch,
            });
            if !wants_v2(v) {
                item["wrapped"] = json!(v3_wrapped.next().flatten());
                item["transfer_format"] = json!(3);
                items.push(item);
                continue;
            }
            // 形 2（ADR 0014 の 9-2）。求めた形が 2 なら、合わなくても形 3 で渡さない
            item["transfer_format"] = json!(2);
            let target = KeyTarget {
                account: peer,
                vault: v,
            };
            let Some((registry_version, registry_digest)) =
                self.creator_registry(&mut core, &records, target)
            else {
                item["wrapped"] = Value::Null;
                items.push(item);
                continue;
            };
            match core.wrap_creator_for_extension(
                self.now(),
                generation,
                recipient,
                request_nonce,
                target,
                &records,
                registry_version,
                &registry_digest,
                is_current_pairing,
            ) {
                Ok(Some(wrapped)) => {
                    item["wrapped"] = json!(wrapped.wrapped);
                    item["origin"] = json!(wrapped.record.origin);
                    item["account_id"] = json!(wrapped.record.account_id);
                    item["account_key_id"] = json!(wrapped.creator.account_key_id);
                    item["recipient_key_id"] = json!(wrapped.creator.recipient_key_id);
                    item["recipient_key_epoch"] = json!(wrapped.creator.recipient_key_epoch);
                    item["signing_key_id"] = json!(wrapped.creator.signing_key_id);
                    item["wrapped_key_sha256"] =
                        json!(URL_SAFE_NO_PAD.encode(wrapped.creator.wrapped_key_sha256));
                    item["registry_version"] = json!(registry_version);
                    item["registry_digest"] = json!(URL_SAFE_NO_PAD.encode(registry_digest));
                }
                Ok(None) => item["wrapped"] = Value::Null,
                Err(e) => return engine_err(id, &e),
            }
            items.push(item);
        }
        Response::ok(
            id,
            json!({
                "agent_unlocked": agent_unlocked,
                "lock_epoch": core.lock_epoch(),
                "unlock_generation": generation,
                "unlock_session": core.unlock_session(self.now()),
                "policy_version": policy_version,
                "origin": peer.origin(),
                "account_id": peer.account_id(),
                "vaults": items,
            }),
        )
    }

    /// 形 2 で包む Vault について、署名の鍵の一覧の版とダイジェストを、常駐サービスが最後に確認した
    /// 控え（[`CreatorRegistryPin`]）から読む（ADR 0014 の 9-2）。
    ///
    /// 控えの所在は、解錠中に残っている `:c:` の鍵の記録の origin・アカウント ID・Account Key の ID で
    /// 決まる。控えが無い・読めないときと、記録の一覧の版・ダイジェストが控えと一致しないときは
    /// `None`（呼び出し側は形 2 で包まず、`wrapped` を `null` にする。ADR 0020 の「失効と、一覧の版の
    /// 巻き戻し」）。
    fn creator_registry(
        &self,
        core: &mut AgentCore,
        records: &KeyRecords,
        target: KeyTarget<'_>,
    ) -> Option<(u64, [u8; 32])> {
        let vault = target.vault;
        let suffix = format!(
            ":c:{}",
            serk_core::local_transfer::vault_key_digest(
                target.account,
                &vault.vault_id,
                vault.generation as i64,
                vault.key_epoch as i64,
            )
        );
        let now = self.now();
        // 解錠中に残っている鍵の記録だけを使う（鍵の無くなった古い記録は選ばれない）
        let live: Vec<&KeyRecord> = records
            .records
            .iter()
            .filter(|(key_id, record)| {
                key_id.ends_with(&suffix)
                    && target.is_same_account(record)
                    && target.is_same_vault(record)
                    && record.creator.is_some()
                    && matches!(
                        core.key_lookup(now, key_id.as_str()),
                        Ok((Some(vault_id), _)) if vault_id == vault.vault_id
                    )
            })
            .map(|(_, record)| record)
            .collect();
        // 鍵が 2 つ以上あれば、エンジンも鍵を選ばない
        let [record] = live.as_slice() else {
            return None;
        };
        self.recorded_registry(record)
    }

    /// 記録を確かめたときの署名の鍵の一覧が、今の控えと同じなら、その版とダイジェスト。控えが無い・読めない・
    /// 違うときは `None`（記録のあとに失効したかもしれない）。
    fn recorded_registry(&self, record: &KeyRecord) -> Option<(u64, [u8; 32])> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let creator = record.creator.as_ref()?;
        let scope = Scope {
            origin: record.origin.clone(),
            account_id: record.account_id.clone(),
            account_key_id: creator.account_key_id.clone(),
            subject: TransferSubject::CreatorCheckpoint,
        };
        let pin = self
            .platform
            .load_creator_checkpoint(&scope)
            .ok()
            .flatten()?;
        let digest: [u8; 32] = URL_SAFE_NO_PAD.decode(&pin.digest).ok()?.try_into().ok()?;
        // 記録の一覧の版・ダイジェストが控えと違えば、失効を反映していないかもしれない記録として渡さない
        if creator.registry_version != pin.version || creator.registry_digest != digest {
            return None;
        }
        Some((pin.version, digest))
    }

    fn approve_policy(
        &self,
        id: Option<u64>,
        names: Option<SealedNames>,
        upcoming: &[crate::protocol::DeclaredVault],
    ) -> Response {
        let _prompt = lock_ignoring_poison(&self.prompt_lock);
        let (generation, summary) = {
            let now = self.now();
            let mut core = self.core();
            let g = match core.generation(now) {
                Ok(g) => g,
                Err(e) => return engine_err(id, &e),
            };
            if core.policy_trusted(now) == Some(true) {
                return Response::ok(id, json!({"policy_trusted": true, "already": true}));
            }
            let names = DeclaredNames(
                names
                    .map(|n| declared_vault_names(&mut core, now, g, &n))
                    .unwrap_or_default(),
            );
            match core.policy_summary_with(&names.0, upcoming) {
                Ok(summary) => (g, summary),
                Err(m) => return Response::err(id, ErrorCode::BadRequest, m),
            }
        };
        match self.platform.approve(&PromptText::policy(summary)) {
            Ok(Approval::Approved { .. }) => {}
            Ok(Approval::Denied(reason)) => {
                return denied(id, "ポリシー", reason, reason.message());
            }
            Err(e) => return platform_err(id, e),
        }
        let now = self.now();
        let mut core = self.core();
        let mac = match core.policy_mac(now, generation, self.policy_bytes.as_deref()) {
            Ok(m) => m,
            Err(e) => return engine_err(id, &e),
        };
        if let Err(e) = self.platform.save_policy_mac(&encode_policy_mac(&mac)) {
            return platform_err(id, e);
        }
        match core.set_policy_trusted(now, generation) {
            Ok(()) => Response::ok(id, json!({"policy_trusted": true, "already": false})),
            Err(e) => engine_err(id, &e),
        }
    }

    /// ポリシーを変える（サービスモード。ADR 0011 の 4）。
    ///
    /// 1 回目は本文を解釈して要約を作り、本文の SHA-256 と新しい版番号を対象にした承認の要求を返す。
    /// 署名つきの送り直しでは、送り直された本文から対象を作り直して承認の要求と比べる（署名した本文と
    /// 違う本文は `bad_request`）。版番号が今の版以下なら適用しない。保存してから、メモリのポリシーを
    /// 差し替える（保存に失敗したら何も変えない）。
    fn set_policy(
        &self,
        s: &Signed,
        id: Option<u64>,
        body: &str,
        version: Option<u64>,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        let bytes = body.as_bytes();
        let config = match PolicyConfig::from_json(bytes) {
            Ok(c) => c,
            Err(e) => {
                return Response::err(
                    id,
                    ErrorCode::BadRequest,
                    format!("invalid request: policy: {e}"),
                );
            }
        };
        // 版番号を確かめてから適用し終えるまで、ほかの set_policy を待たせる
        let mut current = lock_ignoring_poison(&s.policy_version);
        let Some(new_version) = version.or_else(|| current.checked_add(1)) else {
            return Response::err(id, ErrorCode::Internal, "バージョン番号を上げられません");
        };
        if new_version > MAX_POLICY_VERSION {
            return Response::err(
                id,
                ErrorCode::BadRequest,
                format!("バージョン番号が上限（{MAX_POLICY_VERSION}）を超えるので、適用しません"),
            );
        }
        if new_version <= *current {
            return Response::err(
                id,
                ErrorCode::BadRequest,
                format!(
                    "バージョン番号 {new_version} は今のポリシーのバージョン（{}）以下なので、適用しません",
                    *current
                ),
            );
        }
        let (epoch, summary) = {
            let core = self.core();
            (
                core.lock_epoch(),
                core.policy_change_summary(&config, *current, new_version),
            )
        };
        let summary = match summary {
            Ok(text) => text,
            Err(m) => return Response::err(id, ErrorCode::BadRequest, m),
        };
        if let Err(resp) = self.signed_gate(
            s,
            id,
            Subject::policy(bytes, new_version),
            &summary,
            None,
            epoch,
            None,
            proof,
        ) {
            return resp;
        }
        match self.commit_policy(
            s,
            &mut current,
            &mut self.core(),
            new_version,
            bytes,
            config,
        ) {
            Ok(()) => Response::ok(id, json!({"applied": true, "policy_version": new_version})),
            Err(e) => platform_err(id, e),
        }
    }

    /// 預託済みの対象 Vault だけを、サービスで都度承認にする。
    fn set_policy_from_marks(
        &self,
        s: &Signed,
        id: Option<u64>,
        account: &ServerAccount,
        account_tag: &str,
        vaults: &[ExtensionVaultRef],
        proof: Option<&ApprovalProof>,
    ) -> Response {
        // set_policy と同じ順にロックする。署名を待つ間は保持しない。
        let mut current = lock_ignoring_poison(&s.policy_version);
        let mut core = self.core();
        let (generation, targets) =
            match core.policy_mark_keys(self.now(), account, account_tag, vaults) {
                Ok(MarkKeys::Ready {
                    generation,
                    key_ids,
                }) => (generation, key_ids),
                Ok(MarkKeys::Refused(refused)) => return bad(id, &mark_refusal_message(&refused)),
                Err(e) => return engine_err(id, &e),
            };
        let base = *current;
        let mut config = core.config().clone();
        let mut shown: Vec<ConfirmVault> = Vec::new();
        let mut changed = false;
        for vault in vaults {
            let before = config.vault(&vault.vault_id);
            if before.require_prompt_every_time && !before.allow_timed_grant {
                continue;
            }
            changed = true;
            let mut row = core.shown_vault(&vault.vault_id, 64).sensitive(true);
            if !before.require_prompt_every_time {
                row.effects.push("毎回の承認を必須にする".into());
            }
            if before.allow_timed_grant {
                row.effects.push("時間付きの許可を無効にする".into());
            }
            if !before.extension_accounts.is_empty() && !before.require_prompt_every_time {
                row.effects.push("拡張機能での使用を解除する".into());
            }
            shown.push(row);
            let mut after = before.clone();
            after.require_prompt_every_time = true;
            after.allow_timed_grant = false;
            // 毎回の承認をあとで外しても、拡張への許可が戻らないようにする
            after.extension_accounts.clear();
            after.expose_to_extension = false;
            config.vaults.insert(vault.vault_id.clone(), after);
        }
        let inherited: Vec<_> = vaults
            .iter()
            .map(|v| v.vault_id.as_str())
            .filter(|id| !config.vaults.contains_key(*id))
            .collect();
        let result = |applied, version| {
            Response::ok(
                id,
                json!({
                    "applied": applied,
                    "previous_policy_version": base,
                    "policy_version": version,
                    "inherited_vaults": inherited,
                }),
            )
        };
        if !changed {
            if proof.is_some() {
                return bad(id, "承認の対象が変わりました。もう一度実行してください");
            }
            return result(false, base);
        }
        let extension = match extension_groups(core.names(), &config, false) {
            Ok(groups) => groups,
            Err(message) => return bad(id, &message),
        };
        let Some(next) = base.checked_add(1).filter(|v| *v <= MAX_POLICY_VERSION) else {
            return bad(id, "ポリシーのバージョン番号を上げられません");
        };
        let Ok(bytes) = config.to_json() else {
            return Response::err(id, ErrorCode::Internal, "ポリシーを書き出せません");
        };
        if bytes.len() > MAX_POLICY_LEN {
            return bad(id, "変更後のポリシーがサイズの上限を超えます");
        }
        let text = ConfirmText::policy_marks(
            shown,
            extension,
            policy_version_item(base, next),
            account.into(),
        );
        // 署名つきの送り直しでも、元の版と預託済みの鍵を照合して同じ変更だけを保存する。
        if let Err(resp) = self.signed_gate(
            s,
            id,
            Subject::policy_from_marks(&bytes, base, next, &targets),
            &text,
            None,
            core.lock_epoch(),
            Some(generation),
            proof,
        ) {
            return resp;
        }
        match self.commit_policy(s, &mut current, &mut core, next, &bytes, config) {
            Ok(()) => result(true, next),
            Err(e) => platform_err(id, e),
        }
    }

    /// ブラウザ拡張に出す Vault を変える（サービスモードだけ。ADR 0014 の 9-3）。
    ///
    /// 変更後のポリシーは、`set_policy_from_marks` と同じく常駐サービスが現行から作る。承認の画面に
    /// 出す Vault の名前は、CLI の申告を使わず、預かっている鍵で `metadata_ciphertext` を復号したもの
    /// だけを使う（同じユーザーの権限で動くコードは、別の名前のメタデータを暗号化できるため、ID も
    /// 必ず並べる）。1 回目は承認の要求を返し、署名つきの送り直しで、署名した本文・元の版・次の版・
    /// 増える Vault の鍵と同じ条件のときだけ保存する。
    ///
    /// 増える Vault の許可は、`account`（CLI の設定のサーバとアカウント。#368）にだけ付ける。渡せる鍵も、その相手の
    /// ものから選ぶ。別の相手を名乗って本物の Vault の ID を出す承認を取っても、本物の拡張への許可にはならない。
    /// 減らす Vault の許可は、どの相手からも外す。
    ///
    /// 画面の名前が本物だとは言えない。本物のアカウントを名乗って大きい鍵の世代の偽の鍵を置くことも、本物の鍵で
    /// 別の名前を暗号化させることもできる。確かめられるのは、並べて出す Vault の ID だけ。
    ///
    /// 増える Vault があるときは解錠を求める（名前の復号にも記録の照合にも要る。9-5 #20）。減らすだけ
    /// ならロック中でも受ける（9-5 #33）。
    fn set_extension_vaults(
        &self,
        s: &Signed,
        id: Option<u64>,
        account: Option<&ServerAccount>,
        add: &[ExtensionVaultAdd],
        remove: &[String],
        proof: Option<&ApprovalProof>,
    ) -> Response {
        // set_policy と同じ順にロックする。署名を待つ間は保持しない（呼び出しのあいだだけ）。
        let mut current = lock_ignoring_poison(&s.policy_version);
        let base = *current;
        let now = self.now();
        let mut core = self.core();
        let generation = core.generation(now).ok();

        let config = core.config().clone();
        let mut next = config.clone();
        // 画面に出す名前と、署名の対象に入れる鍵の ID。
        let mut names: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
        // 名前を開いた鍵と、その Vault
        let mut opened_names: Vec<(String, String)> = Vec::new();
        let mut added_key_ids: Vec<String> = Vec::new();
        let mut changed = false;

        if !add.is_empty() {
            let Some(account) = account else {
                return bad(id, crate::protocol::CLI_UPDATE_REQUIRED);
            };
            let Some(generation) = generation else {
                return Response::err(
                    id,
                    ErrorCode::Locked,
                    "ロックされています。ロックを解除してからやり直してください",
                );
            };
            // 渡す鍵の種別は、預けた鍵の記録で決める（ADR 0014 の 9-1）。読めなければ断る
            let records = match self.extension_records(id) {
                Ok(records) => records,
                Err(resp) => return resp,
            };
            for v in add {
                let before = config.vault(&v.vault_id);
                if before.require_prompt_every_time {
                    return bad(
                        id,
                        "高機密の Vault はブラウザ拡張機能では使えません（高機密の設定を解除してから実行してください）",
                    );
                }
                if before.extension_accounts.contains(account) {
                    continue;
                }
                let vault = ExtensionVaultRef {
                    vault_id: v.vault_id.clone(),
                    generation: v.generation,
                    key_epoch: v.key_epoch,
                };
                let target = KeyTarget {
                    account,
                    vault: &vault,
                };
                let registry = self.creator_registry(&mut core, &records, target);
                let choice = match core.extension_metadata_key(
                    now,
                    generation,
                    target,
                    &records,
                    registry,
                    |record| self.is_current_pairing(record),
                ) {
                    Ok(choice) => choice,
                    Err(e) => return engine_err(id, &e),
                };
                let opened_by;
                let key = match choice {
                    ExtensionMetadataKey::Key { key_id, key } => {
                        added_key_ids.push(key_id.clone());
                        opened_by = key_id;
                        key
                    }
                    ExtensionMetadataKey::Missing => {
                        return bad(
                            id,
                            "拡張機能に渡せる鍵がありません。CLI で鍵を保存してから実行してください",
                        );
                    }
                    ExtensionMetadataKey::Redeposit => {
                        return bad(
                            id,
                            "拡張機能に渡せる鍵がありません。WebUI から保存し直してから実行してください",
                        );
                    }
                };
                let envelope: Envelope = match v.metadata_ciphertext.parse() {
                    Ok(envelope) => envelope,
                    Err(_) => {
                        return bad(
                            id,
                            "metadata_ciphertext が Vault のメタデータの形ではありません",
                        );
                    }
                };
                let metadata = match serk_core::decrypt_vault_metadata(&key, &v.vault_id, &envelope)
                {
                    Ok(metadata) => metadata,
                    Err(_) => {
                        return bad(
                            id,
                            "Vault のメタデータを復号できません。Vault の鍵とメタデータを確認してください",
                        );
                    }
                };
                changed = true;
                opened_names.push((opened_by, v.vault_id.clone()));
                names.insert(
                    v.vault_id.clone(),
                    Zeroizing::new(metadata.name.to_string()),
                );
                let mut after = before.clone();
                after.extension_accounts.push(account.clone());
                after.expose_to_extension = false;
                next.vaults.insert(v.vault_id.clone(), after);
            }
        }
        for vault_id in remove {
            let Some(entry) = next.vaults.get_mut(vault_id) else {
                continue;
            };
            if entry.extension_accounts.is_empty() {
                continue;
            }
            entry.extension_accounts.clear();
            entry.expose_to_extension = false;
            changed = true;
        }

        if !changed {
            if proof.is_some() {
                return bad(id, "承認の対象が変わりました。もう一度実行してください");
            }
            return Response::ok(
                id,
                json!({"applied": false, "previous_policy_version": base, "policy_version": base}),
            );
        }
        let groups = match extension_changes(&config, &next, core.names(), &names, account) {
            Ok(groups) => groups,
            Err(message) => return bad(id, &message),
        };
        let Some(next_version) = base.checked_add(1).filter(|v| *v <= MAX_POLICY_VERSION) else {
            return bad(id, "ポリシーのバージョン番号を上げられません");
        };
        let Ok(bytes) = next.to_json() else {
            return Response::err(id, ErrorCode::Internal, "ポリシーを書き出せません");
        };
        if let Err(e) = PolicyConfig::from_json(&bytes) {
            return bad(id, &format!("変更後のポリシーが不正です: {e}"));
        }
        if bytes.len() > MAX_POLICY_LEN {
            return bad(id, "変更後のポリシーがサイズの上限を超えます");
        }

        let text = ConfirmText::extension_vaults(groups, policy_version_item(base, next_version));

        let body_sha256: [u8; 32] = {
            use sha2::Digest as _;
            sha2::Sha256::digest(&bytes).into()
        };
        // 画面の名前はメタデータから読むので、送り直しで替えられないようにする
        let added_metadata: Vec<String> = add
            .iter()
            .flat_map(|v| [v.vault_id.clone(), v.metadata_ciphertext.clone()])
            .collect();
        // 増える Vault があるときは、解錠の世代に承認を結び付ける（鍵を選んだ状態が変われば断る）。
        // 減らすだけなら、`set_policy` と同じく世代に結び付けず、ロックの世代番号で無効にする。
        let approval_generation = if add.is_empty() { None } else { generation };
        if let Err(resp) = self.signed_gate(
            s,
            id,
            Subject::set_extension_vaults(
                base,
                next_version,
                body_sha256,
                &added_key_ids,
                &added_metadata,
            ),
            &text,
            None,
            core.lock_epoch(),
            approval_generation,
            proof,
        ) {
            return resp;
        }
        // 承認のあいだに版が変わっていないことを、同じロックの中で確かめる（9-5 #12）。
        if *current != base {
            return bad(
                id,
                "ポリシーのバージョンが変わったので適用しません。もう一度実行してください",
            );
        }
        match self.commit_policy(s, &mut current, &mut core, next_version, &bytes, next) {
            Ok(()) => {
                // 承認ウィンドウに出した名前を控える
                for (key_id, vault_id) in &opened_names {
                    if let Some(name) = names.get(vault_id) {
                        self.save_name(&mut core, key_id, vault_id, name);
                    }
                }
                Response::ok(
                    id,
                    json!({
                        "applied": true,
                        "previous_policy_version": base,
                        "policy_version": next_version,
                    }),
                )
            }
            Err(e) => platform_err(id, e),
        }
    }

    /// Vault の名前を控える。控えられなくても、呼び出し側の操作は続ける。
    fn save_name(&self, core: &mut AgentCore, key_id: &str, vault_id: &str, name: &str) {
        if self.signed().is_none() || !core.holds_key(key_id) {
            return;
        }
        let Some(next) = core.names().with(key_id, vault_id, name) else {
            return;
        };
        match self.platform.save_vault_names(&next) {
            Ok(()) => core.set_names(next),
            // 名前はログに出さない
            Err(e) => eprintln!(
                "serk-win-agent: Vault の名前を保存できません: {}",
                e.message
            ),
        }
    }

    /// 開いたか暗号化したメタデータの名前を控える。
    ///
    /// 毎回の承認が要る Vault では、名前を出した承認が今回通ったときだけ控える。時間付きの許可の期限内は、
    /// 承認ウィンドウに名前を出していないので控えない。
    fn remember_name(&self, req: &AccessRequest, allowed: &Allowed) {
        let (Some(name), Some(key_id)) = (&req.metadata_name, &req.key_id) else {
            return;
        };
        let mut core = self.core();
        if allowed.via != Via::Prompt && core.prompts_every_time(&req.vault_id) {
            return;
        }
        self.save_name(&mut core, key_id, &req.vault_id, name);
    }

    /// 持っていない鍵の名前を消す。鍵を消したあとと、ロックを解除したあとに呼ぶ。
    fn prune_names(&self) {
        if self.signed().is_none() {
            return;
        }
        let mut core = self.core();
        let next = if core.is_unlocked(self.now()) {
            core.names().retained(|id| core.holds_key(id))
        } else {
            match self.platform.load_sealed() {
                Ok(file) => core
                    .names()
                    .retained(|id| file.as_ref().is_some_and(|f| f.keys.contains_key(id))),
                Err(_) => None,
            }
        };
        if let Some(next) = next {
            if let Err(e) = self.platform.save_vault_names(&next) {
                eprintln!(
                    "serk-win-agent: 削除した鍵の Vault の名前を消せません: {}",
                    e.message
                );
            }
            // ファイルに残っても、もう画面には出さない。次に消すときに、ファイルからも消える
            core.set_names(next);
        }
    }

    /// 版番号のロックを呼び出し側で保持したまま保存・反映する。
    fn commit_policy(
        &self,
        s: &Signed,
        current: &mut u64,
        core: &mut AgentCore,
        new_version: u64,
        bytes: &[u8],
        config: PolicyConfig,
    ) -> Result<(), PlatformError> {
        let saved = self.platform.save_policy(new_version, bytes);
        // 本文の保存が失敗しても、版番号だけを書けたかもしれないので戻さない。
        *current = new_version;
        saved?;
        s.policy_present
            .store(true, std::sync::atomic::Ordering::SeqCst);
        core.replace_config(self.now(), config);
        // 前のポリシーで作った承認の要求（時間付きの許可を提示したものなど）は使わせない
        {
            let mut pending = lock_ignoring_poison(&s.pending);
            for kind in [
                ApprovalKind::Access,
                ApprovalKind::Forget,
                ApprovalKind::Policy,
                ApprovalKind::ExtensionUnlock,
                ApprovalKind::CreatorEnrollment,
                ApprovalKind::VaultCreation,
            ] {
                pending.discard_kind(kind);
            }
        }
        Ok(())
    }

    /// ポリシーに従って許可を決める。必要なら承認ダイアログを出す。
    fn authorize(
        &self,
        id: Option<u64>,
        req: &AccessRequest,
        bind: Bind,
        proof: Option<&ApprovalProof>,
    ) -> Result<Allowed, Response> {
        let decide = || self.core().evaluate(self.now(), req);
        let to_err = |d: &Decision| match d {
            Decision::SessionChanged => Some(engine_err(id, &EngineError::SessionChanged)),
            Decision::Locked => Some(engine_err(id, &EngineError::Locked)),
            _ => None,
        };
        let subject = || match &bind.batch {
            Some(b) => Subject::batch(
                req,
                b,
                bind.revision,
                bind.persist,
                bind.payload_sha256.clone(),
            ),
            None => Subject::access(
                req,
                bind.revision,
                bind.persist,
                bind.payload_sha256.clone(),
            ),
        };
        // 承認なしで通る判定でも、署名つきの送り直し（サービスモード）は、署名と対象を確かめてから
        // 実行する。承認の要求と違う Vault・鍵に差し替えた送り直しを、そのまま通さないため
        let without_prompt = |a: Allowed| -> Result<Allowed, Response> {
            if let Some(p) = proof {
                let generation = match req.generation {
                    Some(g) => g,
                    None => self
                        .core()
                        .generation(self.now())
                        .map_err(|e| engine_err(id, &e))?,
                };
                self.verify_signed(id, subject(), generation, p)?;
            }
            Ok(a)
        };
        match decide() {
            Decision::Allowed(a) => return without_prompt(a),
            Decision::NeedsPrompt(_) => {}
            d => return Err(to_err(&d).unwrap_or_else(|| engine_err(id, &EngineError::Locked))),
        }
        let _prompt = lock_ignoring_poison(&self.prompt_lock);
        // ダイアログの順番を待つあいだに、別の承認でグラントができたかもしれないので、決め直す
        let pending = match decide() {
            Decision::Allowed(a) => return without_prompt(a),
            Decision::NeedsPrompt(p) => p,
            d => return Err(to_err(&d).unwrap_or_else(|| engine_err(id, &EngineError::Locked))),
        };
        let timed = self.approve(
            id,
            req.action.as_str(),
            &pending.text,
            subject,
            pending.generation(),
            proof,
        )?;
        // 判定のあとに set_policy でポリシーが変わっていたら、解錠の世代が進んでいるので、
        // complete_prompt が SessionChanged で断る（前のポリシーで決めた許可を作らない）
        self.core()
            .complete_prompt(self.now(), req, &pending, timed)
            .map_err(|e| engine_err(id, &e))
    }

    /// 預けた鍵を消す。解錠中ならメモリとファイルから（高機密 Vault の鍵を含めば承認を求める）、
    /// ロック中ならファイルからだけ消す。
    fn forget_keys(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        selector: KeySelector,
        ctx: CallerContext,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        let req = ForgetRequest {
            selector,
            declared_caller: ctx.declared_caller,
            intent: ctx.intent,
            pipe_client_pid: conn.pipe_client_pid,
        };
        // ロック中の削除と解錠が行き違ったら、解錠中の削除としてやり直す（1 回だけ）
        for _ in 0..2 {
            let plan = self.core().plan_forget(self.now(), &req);
            let outcome = match plan {
                // 署名つきの送り直しは、承認の要求を作った解錠の中でしか実行しない。ロック中の削除に
                // 回すと、前置きで指定したときに、承認画面に出していない鍵まで消してしまう
                Err(EngineError::Locked) if proof.is_some() => {
                    return engine_err(id, &EngineError::Locked);
                }
                Err(EngineError::Locked) => match self.forget_locked(id, &req.selector) {
                    Some(r) => r.map(|f| (f, true, "locked")),
                    None => continue,
                },
                Err(e) => return engine_err(id, &e),
                Ok(plan) => {
                    let result = self.forget_unlocked(id, &req, plan, proof);
                    if matches!(&result, Ok((_, false, _))) {
                        self.prune_web_key_records();
                    }
                    result
                }
            };
            if outcome.is_ok() {
                self.prune_names();
            }
            return match outcome {
                Ok((f, was_locked, via)) => Response::ok(
                    id,
                    json!({
                        "forgotten": f.removed,
                        "forgotten_from_disk": f.removed_from_disk,
                        "was_locked": was_locked,
                        "via": via,
                    }),
                ),
                Err(resp) => resp,
            };
        }
        engine_err(id, &EngineError::SessionChanged)
    }

    /// 解錠中の削除。承認が要れば求め、承認のあいだにロックされたらファイルからだけ消す。
    fn forget_unlocked(
        &self,
        id: Option<u64>,
        req: &ForgetRequest,
        plan: crate::engine::ForgetPlan,
        proof: Option<&ApprovalProof>,
    ) -> Result<(Forgotten, bool, &'static str), Response> {
        let platform = &self.platform;
        let mut save =
            |f: &crate::sealed::SealedFile| platform.save_sealed(f).map_err(|e| e.message);
        // 署名つきの送り直しは、承認が要らなくなっていても、下で署名と対象を確かめる
        if plan.prompt.is_none() && proof.is_none() {
            return self
                .core()
                .forget_targets(
                    self.now(),
                    plan.generation,
                    &plan.key_ids,
                    &plan.key_vaults,
                    &mut save,
                )
                .map(|f| (f, false, "session"))
                .map_err(|e| engine_err(id, &e));
        }
        let _prompt = lock_ignoring_poison(&self.prompt_lock);
        // ダイアログの順番を待つあいだに、ロック・グラントの作成・鍵の出し入れがあったかもしれない
        // core のロックを match の中まで持ち越さない（分岐の中で forget_locked が取り直す）
        let replanned = self.core().plan_forget(self.now(), req);
        let pending = match replanned {
            Ok(p) => p,
            Err(EngineError::Locked) if proof.is_some() => {
                return Err(engine_err(id, &EngineError::Locked));
            }
            Err(EngineError::Locked) => {
                // ロックされたので、承認の要らないロック中の削除に回す
                drop(_prompt);
                return match self.forget_locked(id, &req.selector) {
                    Some(r) => r.map(|f| (f, true, "locked")),
                    None => Err(engine_err(id, &EngineError::SessionChanged)),
                };
            }
            Err(e) => return Err(engine_err(id, &e)),
        };
        let generation = pending.generation;
        // 承認の対象に、承認画面に出した時点の対象の一覧を入れる（サービスモードで、送り直しまでの
        // あいだに対象が変わったら実行しない）
        let subject = || Subject::forget(req, &pending.key_ids, &pending.key_vaults);
        // 承認画面に出した時点の対象（ID と Vault）に固定する。承認のあいだに同じ前置きの鍵が
        // 足されても、画面の件数に入っていない鍵は消さない
        let (targets, vaults) = (&pending.key_ids, &pending.key_vaults);
        let Some(prompt) = &pending.prompt else {
            if let Some(p) = proof {
                // 承認の要求のあとに、高機密の Vault の鍵が対象から外れても、署名と対象を確かめる
                self.verify_signed(id, subject(), generation, p)?;
            }
            return self
                .core()
                .forget_targets(self.now(), generation, targets, vaults, &mut save)
                .map(|f| (f, false, "session"))
                .map_err(|e| engine_err(id, &e));
        };
        self.approve(
            id,
            "鍵の削除",
            &prompt.text,
            subject,
            prompt.generation(),
            proof,
        )?;
        let forgotten =
            self.core()
                .forget_targets(self.now(), generation, targets, vaults, &mut save);
        let fixed = KeySelector::Ids(targets.clone());
        match forgotten {
            Ok(f) => Ok((f, false, "prompt")),
            // サービスモード：署名を確かめたあとにロックされたら、ロック中の削除に切り替えない
            // （ロックを境に、保留中の承認は無効にする）
            Err(EngineError::Locked) if proof.is_some() => {
                Err(engine_err(id, &EngineError::Locked))
            }
            Err(EngineError::Locked) => {
                // 承認のあいだにロックされた。承認は済んでいるので、承認した鍵だけをファイルから消す
                drop(_prompt);
                match self.forget_locked(id, &fixed) {
                    Some(r) => r.map(|f| (f, true, "locked")),
                    None => Err(engine_err(id, &EngineError::SessionChanged)),
                }
            }
            Err(e) => Err(engine_err(id, &e)),
        }
    }

    /// ロック中の削除：`keys.json` から対象を消す。メモリには鍵が無いので、承認は求めない
    /// （ファイルのエントリを消すだけで、鍵の中身は読まない）。
    ///
    /// 承認が要る鍵（高機密 Vault・端末鍵・WebUI から預けた鍵・Windows Hello で作った鍵）は、
    /// 承認を求められないロック中には消さない（解錠してから消してもらう）。
    ///
    /// 解錠されていたら `None`（呼び出し側が解錠中の削除としてやり直す）。
    fn forget_locked(
        &self,
        id: Option<u64>,
        selector: &KeySelector,
    ) -> Option<Result<Forgotten, Response>> {
        let _sealed = lock_ignoring_poison(&self.sealed_lock);
        // sealed_lock を持っているあいだは、解錠がメモリに鍵を載せ終えられない
        if self.core().is_unlocked(self.now()) {
            return None;
        }
        let mut file = match self.platform.load_sealed() {
            Ok(Some(f)) => f,
            Ok(None) => return Some(Ok(Forgotten::default())),
            Err(e) => return Some(Err(platform_err(id, e))),
        };
        // ロック中は承認を求めないので、承認が要る鍵を無承認では消さない。保護する鍵は残し、
        // 承認不要な通常の :v: の鍵だけを消す（消せる鍵が 1 つも無ければ、これまでどおり断る）
        let (protected, matched) = {
            let core = self.core();
            let policy = core.config();
            let mut protected = BTreeSet::new();
            let mut matched = 0;
            for (key_id, entry) in &file.keys {
                if !selector.matches(key_id) {
                    continue;
                }
                matched += 1;
                if policy.vault(&entry.vault_id).require_prompt_every_time
                    || is_device_vault(&entry.vault_id)
                    || is_device_key_id(key_id)
                    || is_deposited_key_id(key_id)
                {
                    protected.insert(key_id.clone());
                }
            }
            (protected, matched)
        };
        if matched > 0 && protected.len() == matched {
            return Some(Err(Response::err(
                id,
                ErrorCode::Locked,
                "ロック中は高機密の Vault の鍵、デバイスの鍵、WebUI から保存した鍵、Windows Hello で作った Vault の鍵を削除できません。ロックを解除してから削除してください",
            )));
        }
        let before = file.keys.len();
        file.keys
            .retain(|key_id, _| !selector.matches(key_id) || protected.contains(key_id));
        let removed = before - file.keys.len();
        if removed > 0 {
            if let Err(e) = self.platform.save_sealed(&file) {
                return Some(Err(platform_err(id, e)));
            }
        }
        Some(Ok(Forgotten {
            removed,
            removed_from_disk: removed,
        }))
    }

    /// 鍵の所属（無ければ `None`）と、確かめた時点の解錠の世代。
    fn lookup(&self, id: Option<u64>, key_id: &str) -> Result<(Option<String>, u64), Response> {
        self.core()
            .key_lookup(self.now(), key_id)
            .map_err(|e| engine_err(id, &e))
    }

    fn creator_checkpoint(
        &self,
        id: Option<u64>,
        scope: &Scope,
        request_id: Option<&str>,
    ) -> Response {
        if self.signed().is_none() {
            return Response::err(
                id,
                ErrorCode::Unsupported,
                "サービスモードでチェックポイントを取得してください",
            );
        }
        if request_id.is_some_and(|request_id| !self.checkpoint_completed(scope, request_id)) {
            return Response::ok(id, Value::Null);
        }
        let mut checkpoint_scope = scope.clone();
        checkpoint_scope.subject = TransferSubject::CreatorCheckpoint;
        match self.platform.load_creator_checkpoint(&checkpoint_scope) {
            Ok(pin) => Response::ok(id, json!(pin)),
            Err(err) => platform_err(id, err),
        }
    }

    /// 保存済みの確認値が、前のペアリングで届いたものか（ADR 0020 の「ペアリングをやり直したとき」）。
    /// 前のペアリングの値は、版の下限だけに使い、中身（ダイジェスト）は縛らない。
    fn checkpoint_source_is_previous_pairing(
        &self,
        scope: &Scope,
        old: &CreatorRegistryPin,
        unlock_key: &UnlockKey,
    ) -> Result<bool, PlatformError> {
        let Some(sealed) = self.platform.load_creator_checkpoint_sources()? else {
            return Ok(false);
        };
        let sources = sealed
            .open(unlock_key)
            .map_err(|_| PlatformError::new(ErrorCode::Internal, "確認値の控えを読めません"))?;
        let key = scope_key(&scope.origin, &scope.account_id, &scope.account_key_id);
        let Some(source) = sources.entries.get(&key) else {
            return Ok(false);
        };
        let mut digest = [0u8; 32];
        if source.version != old.version
            || base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode_slice(&old.digest, &mut digest)
                != Ok(32)
            || source.digest != digest
        {
            return Ok(false);
        }
        let Ok(slot) = serk_core::local_transfer::pairing_slot(&scope.origin, &scope.account_id)
        else {
            return Ok(false);
        };
        Ok(self.platform.load_pairing_numbers()?.current(&slot) > source.pairing_number)
    }

    /// 新しい確認値が巻き戻しでないか検査する（ADR 0020 の否定テスト 44・45）。
    /// 前のペアリング由来の控えなら同じ版・別ダイジェストを許し、大きい版は今のペアリングからでも拒否する。
    fn check_checkpoint_pin(
        &self,
        scope: &Scope,
        old: &CreatorRegistryPin,
        new: &CreatorRegistryPin,
        unlock_key: &UnlockKey,
    ) -> Result<(), PlatformError> {
        if old.account_key_id != new.account_key_id {
            return Err(PlatformError::new(
                ErrorCode::BadRequest,
                "前のアカウントの鍵の一覧です",
            ));
        }
        if old == new {
            return Ok(());
        }
        let previous = self.checkpoint_source_is_previous_pairing(scope, old, unlock_key)?;
        if old.version > new.version || (old.version == new.version && !previous) {
            return Err(PlatformError::new(
                ErrorCode::BadRequest,
                "署名鍵一覧のチェックポイントが巻き戻されています",
            ));
        }
        Ok(())
    }

    /// 確認値と、それを届けたペアリングの控えをこの順に保存する（ADR 0020）。
    /// 途中で止まって控えが無いときは厳しく判定する（安全側）。
    fn save_creator_checkpoint_with_source(
        &self,
        scope: &Scope,
        pin: &CreatorRegistryPin,
        pairing_id: &str,
        pairing_number: u64,
        unlock_key: Option<&UnlockKey>,
    ) -> Result<(), PlatformError> {
        self.platform.save_creator_checkpoint(scope, pin)?;
        let unlock_key = match unlock_key {
            Some(key) => key.clone(),
            None => self.platform.obtain_unlock_key()?,
        };
        let mut digest = [0u8; 32];
        if base64::engine::general_purpose::URL_SAFE_NO_PAD.decode_slice(&pin.digest, &mut digest)
            != Ok(32)
        {
            return Err(PlatformError::new(
                ErrorCode::BadRequest,
                "署名鍵一覧のチェックポイントが不正です",
            ));
        }
        let mut sources = match self.platform.load_creator_checkpoint_sources()? {
            Some(sealed) => sealed
                .open(&unlock_key)
                .map_err(|_| PlatformError::new(ErrorCode::Internal, "確認値の控えを読めません"))?,
            None => CreatorCheckpointSources::default(),
        };
        sources.entries.insert(
            scope_key(&scope.origin, &scope.account_id, &scope.account_key_id),
            CreatorCheckpointSource {
                version: pin.version,
                digest,
                pairing_id: pairing_id.into(),
                pairing_number,
            },
        );
        let sealed = sources
            .seal(&unlock_key)
            .map_err(|e| PlatformError::new(ErrorCode::Internal, e.to_string()))?;
        self.platform.save_creator_checkpoint_sources(&sealed)
    }

    /// 呼び出し元は、専用の要求を Windows Hello で承認し、応答を認証して使い切る。
    fn accept_creator_checkpoint(
        &self,
        scope: &Scope,
        session_generation: u64,
        payload: &[u8],
        pairing_id: &str,
        pairing_number: u64,
    ) -> Result<(), PlatformError> {
        let invalid = || {
            PlatformError::new(
                ErrorCode::BadRequest,
                "署名鍵一覧のチェックポイントが不正です",
            )
        };
        if self.signed().is_none()
            || scope.subject != TransferSubject::CreatorCheckpoint
            || scope.validate().is_err()
        {
            return Err(invalid());
        }
        let pin: CreatorRegistryPin = serde_json::from_slice(payload).map_err(|_| invalid())?;
        if pin.validate().is_err()
            || pin.account_id != scope.account_id
            || pin.account_key_id != scope.account_key_id
        {
            return Err(invalid());
        }
        let _guard = lock_ignoring_poison(&self.creator_lock);
        self.accept_creator_checkpoint_locked(
            scope,
            session_generation,
            &pin,
            pairing_id,
            pairing_number,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn accept_creator_checkpoint_locked(
        &self,
        scope: &Scope,
        session_generation: u64,
        pin: &CreatorRegistryPin,
        pairing_id: &str,
        pairing_number: u64,
    ) -> Result<(), PlatformError> {
        let mut core = self.core();
        if core.generation(self.now()).ok() != Some(session_generation) {
            return Err(PlatformError::new(
                ErrorCode::Locked,
                "承認中にロックされました",
            ));
        }
        drop(core);
        let unlock_key = self.platform.obtain_unlock_key()?;
        if let Some(old) = self.platform.load_creator_checkpoint(scope)? {
            self.check_checkpoint_pin(scope, &old, pin, &unlock_key)?;
        }
        self.save_creator_checkpoint_with_source(
            scope,
            pin,
            pairing_id,
            pairing_number,
            Some(&unlock_key),
        )
    }

    /// 署名鍵 ID ごとの状態の応答を、失効一覧 → 状態 → 控え の順で保存する（ADR 0020）。
    /// `creator_lock` を取るラッパー。`install_verified_creator` などロック取得済みの経路は `_locked` を呼ぶ。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn install_creator_states(
        &self,
        id: Option<u64>,
        checkpoint_scope: &Scope,
        state_scope: &Scope,
        account_tag: &str,
        session_generation: u64,
        pairing_id: &str,
        pairing_number: u64,
        expected_pin: &CreatorRegistryPin,
        response: &serk_core::local_transfer::CreatorStatesResponse,
    ) -> Response {
        let _guard = lock_ignoring_poison(&self.creator_lock);
        self.install_creator_states_locked(
            id,
            checkpoint_scope,
            state_scope,
            account_tag,
            session_generation,
            pairing_id,
            pairing_number,
            expected_pin,
            response,
        )
    }

    /// `creator_lock` 取得済みを前提とする本体（ADR 0020）。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn install_creator_states_locked(
        &self,
        id: Option<u64>,
        checkpoint_scope: &Scope,
        state_scope: &Scope,
        account_tag: &str,
        session_generation: u64,
        pairing_id: &str,
        pairing_number: u64,
        expected_pin: &CreatorRegistryPin,
        response: &serk_core::local_transfer::CreatorStatesResponse,
    ) -> Response {
        let invalid = || bad(id, "署名鍵の状態の応答が不正です");
        let Some(requested) = state_scope.subject.key_state_signer_ids() else {
            return invalid();
        };
        if expected_pin.account_key_id != checkpoint_scope.account_key_id
            || response.registry != *expected_pin
            || response.registry.account_id != state_scope.account_id
            || response.registry.account_key_id != state_scope.account_key_id
            || response.states.len() != requested.len()
            || !requested
                .iter()
                .all(|key| response.states.contains_key(key))
        {
            return invalid();
        }
        if self.core().generation(self.now()).ok() != Some(session_generation) {
            return Response::err(id, ErrorCode::Locked, "承認中にロックされました");
        }
        if !self.pairing_is_current(
            &state_scope.origin,
            &state_scope.account_id,
            account_tag,
            pairing_id,
            pairing_number,
        ) {
            return Response::err(id, ErrorCode::Denied, "前のペアリングの応答です");
        }
        let unlock_key = match self.platform.obtain_unlock_key() {
            Ok(key) => key,
            Err(err) => return platform_err(id, err),
        };
        match self.platform.load_creator_checkpoint(checkpoint_scope) {
            Ok(Some(old)) => {
                if let Err(err) =
                    self.check_checkpoint_pin(checkpoint_scope, &old, expected_pin, &unlock_key)
                {
                    return platform_err(id, err);
                }
            }
            Ok(None) => {}
            Err(err) => return platform_err(id, err),
        }
        let mut states = match self.platform.load_creator_key_states() {
            Ok(None) => CreatorKeyStates::default(),
            Ok(Some(sealed)) => match sealed.open(&unlock_key) {
                Ok(opened) => opened,
                Err(_) => {
                    return Response::err(id, ErrorCode::Internal, "署名鍵の状態を読めません");
                }
            },
            Err(err) => return platform_err(id, err),
        };
        // 保存順：失効一覧 → 状態 → チェックポイント控え。途中で止まっても、状態を使う条件が安全側に倒す。
        if let Err(err) = states.update_revocations(state_scope, response) {
            return platform_err(id, PlatformError::new(ErrorCode::Internal, err.to_string()));
        }
        let sealed = match states.seal(&unlock_key) {
            Ok(sealed) => sealed,
            Err(err) => {
                return platform_err(id, PlatformError::new(ErrorCode::Internal, err.to_string()));
            }
        };
        if let Err(err) = self.platform.save_creator_revocations(&sealed) {
            return platform_err(id, err);
        }
        if let Err(err) = states.update_states(
            &unlock_key,
            state_scope,
            response,
            pairing_id,
            pairing_number,
        ) {
            return platform_err(id, PlatformError::new(ErrorCode::Internal, err.to_string()));
        }
        let sealed = match states.seal(&unlock_key) {
            Ok(sealed) => sealed,
            Err(err) => {
                return platform_err(id, PlatformError::new(ErrorCode::Internal, err.to_string()));
            }
        };
        if let Err(err) = self.platform.save_creator_key_states(&sealed) {
            return platform_err(id, err);
        }
        if let Err(err) = self.save_creator_checkpoint_with_source(
            checkpoint_scope,
            expected_pin,
            pairing_id,
            pairing_number,
            Some(&unlock_key),
        ) {
            return platform_err(id, err);
        }
        // 4. 全 :c: 記録（CreatorMetadata）を新しい控えと 3 状態へ一括更新する（ADR 0020）。
        //    判定には今回の応答だけでなく、保存済みの失効一覧と状態を使い、同じ pin の再実行を冪等にする。
        let mut digest = [0u8; 32];
        if base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode_slice(&expected_pin.digest, &mut digest)
            != Ok(32)
        {
            return invalid();
        }
        let mut records = match self.platform.load_key_records() {
            Ok(Some(sealed)) => match sealed.open(&unlock_key) {
                Ok(opened) => opened,
                Err(_) => return Response::err(id, ErrorCode::Internal, "鍵の記録を読めません"),
            },
            Ok(None) => KeyRecords::default(),
            Err(err) => return platform_err(id, err),
        };
        let mut revoked_ids = Vec::new();
        let mut revoked_vaults = Vec::new();
        let mut remaining_unverified = 0usize;
        let current_pairing = |pid: &str, pnum: u64| {
            self.pairing_is_current_any_slot(
                &state_scope.origin,
                &state_scope.account_id,
                pid,
                pnum,
            )
        };
        for (key_id, record) in records.records.iter_mut() {
            if !matches!(
                record.route,
                crate::key_records::RecordRoute::CreatorVerified
                    | crate::key_records::RecordRoute::CreatorDeposited
            ) {
                continue;
            }
            let Some(creator) = record.creator.as_mut() else {
                continue;
            };
            if record.origin != state_scope.origin
                || record.account_id != state_scope.account_id
                || creator.account_key_id != state_scope.account_key_id
            {
                continue;
            }
            let signer_id = creator.signing_key_id.as_str();
            let new_state = if !signer_id.is_empty()
                && states.is_revoked(
                    &state_scope.origin,
                    &state_scope.account_id,
                    &state_scope.account_key_id,
                    signer_id,
                ) {
                revoked_ids.push(key_id.clone());
                revoked_vaults.push(record.vault_id.clone());
                CreatorState::Revoked
            } else if !signer_id.is_empty()
                && states.is_active_with(
                    &unlock_key,
                    signer_id,
                    state_scope,
                    expected_pin,
                    current_pairing,
                )
            {
                CreatorState::Verified
            } else {
                remaining_unverified += 1;
                CreatorState::Unverified
            };
            creator.state = new_state;
            creator.registry_version = expected_pin.version;
            creator.registry_digest = digest;
        }
        let sealed = match records.seal(&unlock_key) {
            Ok(sealed) => sealed,
            Err(err) => {
                return platform_err(id, PlatformError::new(ErrorCode::Internal, err.to_string()));
            }
        };
        if let Err(err) = self.platform.save_key_records(&sealed) {
            return platform_err(id, err);
        }
        // 5. 失効した署名鍵の :c: 鍵だけを keys.json から削除する（記録は残し、unrestored は触らない）。
        if !revoked_ids.is_empty() {
            let mut core = self.core();
            let now = self.now();
            let unrestored = match core.unrestored_key_ids(now) {
                Ok(ids) => ids,
                Err(e) => return engine_err(id, &e),
            };
            let unrestored: HashSet<String> = unrestored.into_iter().collect();
            let targets: Vec<(String, String)> = revoked_ids
                .into_iter()
                .zip(revoked_vaults)
                .filter(|(key_id, _)| !unrestored.contains(key_id))
                .collect();
            if !targets.is_empty() {
                let ids: Vec<String> = targets.iter().map(|(id, _)| id.clone()).collect();
                let vaults: Vec<String> = targets.iter().map(|(_, v)| v.clone()).collect();
                let platform = &self.platform;
                let mut save = |f: &SealedFile| platform.save_sealed(f).map_err(|e| e.message);
                if let Err(e) =
                    core.forget_targets(now, session_generation, &ids, &vaults, &mut save)
                {
                    return engine_err(id, &e);
                }
            }
        }
        // 6. 解錠の世代を 1 つ進めて、鍵を受け取った拡張をロックさせる（ADR 0020）。
        self.core().advance_generation();
        Response::ok(
            id,
            json!({"stored": true, "remaining_unverified": remaining_unverified}),
        )
    }

    fn creator_enrollment(
        &self,
        id: Option<u64>,
        account_id: &str,
        nonce: &[u8; 32],
        proof: Option<&ApprovalProof>,
    ) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(
                id,
                ErrorCode::Unsupported,
                "署名鍵の登録はサービスモードで行います",
            );
        };
        let _guard = lock_ignoring_poison(&self.creator_lock);
        let (epoch, generation) = {
            let mut core = self.core();
            match core.generation(self.now()) {
                Ok(generation) => (core.lock_epoch(), generation),
                Err(err) => return engine_err(id, &err),
            }
        };
        let result = match self.platform.creator_enrollment(account_id, nonce, false) {
            Err(err) if err.code == ErrorCode::NotFound => {
                let prompt = ConfirmText::creator_enrollment(account_id);
                if let Err(response) = self.signed_gate(
                    signed,
                    id,
                    Subject::creator_enrollment(account_id, nonce),
                    &prompt,
                    None,
                    epoch,
                    Some(generation),
                    proof,
                ) {
                    return response;
                }
                let mut core = self.core();
                if core.generation(self.now()).ok() != Some(generation) {
                    return engine_err(id, &EngineError::SessionChanged);
                }
                self.platform.creator_enrollment(account_id, nonce, true)
            }
            existing => existing,
        };
        if self.core().generation(self.now()).ok() != Some(generation) {
            return engine_err(id, &EngineError::SessionChanged);
        }
        match result {
            Ok(enrollment) => Response::ok(id, json!(enrollment)),
            Err(err) => platform_err(id, err),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn store_key(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        key_id: String,
        vault_id: String,
        material: SecretString,
        persist: bool,
        ctx: CallerContext,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        // WebUI から預けた Vault の鍵（key_id に :w: が入る）は、store_key では預からない（ADR 0014 の 9-1）
        if key_id.contains(":w:") {
            return bad(id, "WebUI-deposited keys cannot be stored with store_key");
        }
        // Windows Hello で作った Vault の鍵（:c:）も、store_key では預からない（ADR 0020）
        if key_id.contains(":c:") {
            return bad(id, "creator keys cannot be stored with store_key");
        }
        let key = match decode_secret(material.expose())
            .filter(|m| m.len() == VAULT_KEY_LEN)
            .and_then(|m| SymmetricKey::from_slice(&m).ok())
        {
            Some(k) => k,
            None => {
                return bad(
                    id,
                    &format!("material must be base64 of {VAULT_KEY_LEN} bytes"),
                );
            }
        };
        drop(material);
        // 既にある key_id への上書きは、同じ鍵素材のときだけ通す（違えば承認を求める前に断る）
        match self
            .core()
            .check_store_key(self.now(), &key_id, &vault_id, &key)
        {
            StoreKeyCheck::Conflict => return engine_err(id, &EngineError::KeyConflict),
            // 保存済みの鍵を persist: false で預け直して、黙ってディスクから外させない
            // （外したいときは forget_keys を使う）
            StoreKeyCheck::Same { persisted: true } if !persist => {
                return engine_err(id, &EngineError::KeyConflict);
            }
            // 変えるものが無いので、そのまま成功を返す（冪等）
            StoreKeyCheck::Same { persisted } if persisted == persist => {
                return Response::ok(
                    id,
                    json!({
                        "stored": true,
                        "key_id": key_id,
                        "vault_id": vault_id,
                        "persisted": persist,
                        "via": "session",
                        "grant_expires_in_secs": null,
                    }),
                );
            }
            StoreKeyCheck::Same { .. } | StoreKeyCheck::New => {}
        }
        let bind = Bind {
            persist: Some(persist),
            payload_sha256: self
                .signed()
                .map(|_| payload_digest("vault_key", key.as_bytes())),
            ..Bind::default()
        };
        // 別の Vault の鍵を上書きさせない（承認を求める前に断る）
        let generation = match self.lookup(id, &key_id) {
            Ok((Some(v), _)) if v != vault_id => {
                return engine_err(id, &EngineError::KeyConflict);
            }
            Ok((_, g)) => g,
            Err(resp) => return resp,
        };
        let req = access(
            Action::StoreKey,
            vault_id,
            None,
            Some(key_id),
            None,
            Operation::Write,
            ctx,
            conn,
            Some(generation),
        );
        let allowed = match self.authorize(id, &req, bind, proof) {
            Ok(a) => a,
            Err(resp) => return resp,
        };
        let key_id = req.key_id.clone().unwrap_or_default();
        let now = self.now();
        let platform = &self.platform;
        let mut save = |f: &SealedFile| platform.save_sealed(f).map_err(|e| e.message);
        if let Err(e) = self.core().store_key(
            now,
            generation,
            &key_id,
            &req.vault_id,
            key,
            persist,
            &mut save,
        ) {
            return engine_err(id, &e);
        }
        let (via, grant) = allowed_fields(&allowed);
        Response::ok(
            id,
            json!({
                "stored": true,
                "key_id": key_id,
                "vault_id": req.vault_id,
                "persisted": persist,
                "via": via,
                "grant_expires_in_secs": grant,
            }),
        )
    }

    /// 鍵を使う操作の承認を取り、鍵の所属と世代を返す。
    #[allow(clippy::too_many_arguments)]
    fn authorize_key_use(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        key_id: String,
        item_id: String,
        kind: RecordKind,
        operation: Operation,
        ctx: CallerContext,
        bind: Bind,
        metadata_name: impl FnOnce(&mut AgentCore, u64, &str, &str) -> Option<Zeroizing<String>>,
        proof: Option<&ApprovalProof>,
    ) -> Result<(AccessRequest, u64, Allowed), Response> {
        let (vault_id, generation) = match self.lookup(id, &key_id)? {
            (Some(v), g) => (v, g),
            (None, _) => return Err(engine_err(id, &EngineError::NotFound)),
        };
        if kind == RecordKind::VaultMetadata && vault_id.contains(':') {
            return Err(bad(id, "vault_metadata requires a Vault key"));
        }
        let action = match operation {
            Operation::Read => Action::Decrypt,
            Operation::Write => Action::Encrypt,
        };
        // メタデータの名前は、承認ウィンドウに出し、通ったら控える。種別は AAD に入るので、アイテムの値は開けない
        let name = (kind == RecordKind::VaultMetadata)
            .then(|| metadata_name(&mut self.core(), generation, &key_id, &vault_id))
            .flatten();
        let mut req = access(
            action,
            vault_id,
            (kind != RecordKind::VaultMetadata).then_some(item_id),
            Some(key_id),
            Some(kind),
            operation,
            ctx,
            conn,
            Some(generation),
        );
        req.metadata_name = name;
        let allowed = self.authorize(id, &req, bind, proof)?;
        Ok((req, generation, allowed))
    }

    #[allow(clippy::too_many_arguments)]
    fn decrypt(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        key_id: String,
        item_id: String,
        kind: RecordKind,
        revision: u64,
        envelope: &str,
        ctx: CallerContext,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        let Ok(env) = Envelope::from_str(envelope) else {
            return bad(id, "envelope is not a valid serk envelope");
        };
        let bind = Bind {
            revision: Some(revision),
            payload_sha256: self
                .signed()
                .map(|_| payload_digest("envelope", envelope.as_bytes())),
            ..Bind::default()
        };
        let (req, generation, allowed) = match self.authorize_key_use(
            id,
            conn,
            key_id,
            item_id,
            kind,
            Operation::Read,
            ctx,
            bind,
            |core, generation, key_id, vault_id| {
                core.metadata_name(self.now(), generation, key_id, vault_id, &env)
            },
            proof,
        ) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        let key_id = req.key_id.clone().unwrap_or_default();
        let item_id = req.item_id.clone().unwrap_or_default();
        let plaintext = match self.core().decrypt(
            self.now(),
            generation,
            &key_id,
            &req.vault_id,
            &item_id,
            kind,
            revision,
            &env,
        ) {
            Ok(p) => p,
            Err(e) => return engine_err(id, &e),
        };
        self.remember_name(&req, &allowed);
        let max = kind.max_plaintext_len();
        if plaintext.as_bytes().len() > max {
            return Response::err(
                id,
                ErrorCode::BadRequest,
                format!("平文が {max} バイトを超えるので返せません"),
            );
        }
        let mut b64 = Zeroizing::new(String::with_capacity(base64_len(
            plaintext.as_bytes().len(),
        )));
        B64.encode_string(plaintext.as_bytes(), &mut b64);
        drop(plaintext);
        Response::decrypted(
            id,
            DecryptedPayload {
                key_id,
                vault_id: req.vault_id,
                item_id,
                plaintext_b64: b64,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn encrypt(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        key_id: String,
        item_id: String,
        kind: RecordKind,
        revision: u64,
        plaintext: SecretString,
        current_metadata: Option<&str>,
        ctx: CallerContext,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        let current = match current_metadata.map(Envelope::from_str) {
            None => {
                // 値の無い要求は、承認を求める前に断る（使うときにも、同じロックの中で確かめる）
                match self.lookup(id, &key_id) {
                    Ok((Some(vault), _)) if !is_device_vault(&vault) => {
                        return engine_err(id, &EngineError::MetadataRequired);
                    }
                    Ok(_) => None,
                    Err(resp) => return resp,
                }
            }
            Some(Ok(envelope)) => Some(envelope),
            Some(Err(_)) => return bad(id, "current_metadata is not a valid serk envelope"),
        };
        let max = kind.max_plaintext_len();
        let Some(pt) = decode_secret(plaintext.expose()).filter(|p| p.len() <= max) else {
            return bad(
                id,
                &format!("plaintext must be base64 of at most {max} bytes"),
            );
        };
        drop(plaintext);
        let bind = Bind {
            revision: Some(revision),
            // 承認のあとで、確かめに使う値を差し替えられないように、署名の対象に混ぜる
            payload_sha256: self.signed().map(|_| {
                let digest = payload_digest("plaintext", &pt);
                match current_metadata {
                    Some(metadata) => {
                        payload_digest("encrypt", format!("{digest}:{metadata}").as_bytes())
                    }
                    None => digest,
                }
            }),
            ..Bind::default()
        };
        let (req, generation, allowed) = match self.authorize_key_use(
            id,
            conn,
            key_id,
            item_id,
            kind,
            Operation::Write,
            ctx,
            bind,
            |_, _, _, _| {
                serde_json::from_slice::<serk_core::VaultMetadata>(&pt)
                    .ok()
                    .map(|m| Zeroizing::new(m.name.clone()))
            },
            proof,
        ) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        let key_id = req.key_id.clone().unwrap_or_default();
        let item_id = req.item_id.clone().unwrap_or_default();
        let env = match self.core().encrypt(
            self.now(),
            generation,
            &key_id,
            &req.vault_id,
            &item_id,
            kind,
            revision,
            &pt,
            current.as_ref(),
        ) {
            Ok(e) => e,
            Err(e) => return engine_err(id, &e),
        };
        self.remember_name(&req, &allowed);
        let (via, grant) = allowed_fields(&allowed);
        Response::ok(
            id,
            json!({
                "key_id": key_id,
                "vault_id": req.vault_id,
                "item_id": item_id,
                "envelope": env.to_string(),
                "via": via,
                "grant_expires_in_secs": grant,
            }),
        )
    }
}

/// 復号した Vault の名前の一覧。破棄するときに名前をゼロ化する。
struct DeclaredNames(BTreeMap<String, String>);

impl Drop for DeclaredNames {
    fn drop(&mut self) {
        for name in self.0.values_mut() {
            name.zeroize();
        }
    }
}

/// CLI が端末鍵で暗号化した Vault の名前の一覧を、エージェントの中で復号する。
///
/// 復号した名前はポリシーの承認画面の文面にだけ使い、応答には返さない（呼び出し元に平文を
/// 渡さないので、端末鍵の復号の承認は求めない）。端末鍵（`serk:` の Vault に結び付けた鍵）でない
/// 鍵では復号しない。読めなければ空にして、Vault の ID だけを出す（理由は標準エラーに出す）。
fn declared_vault_names(
    core: &mut AgentCore,
    now: Instant,
    generation: u64,
    names: &SealedNames,
) -> BTreeMap<String, String> {
    let read = |core: &mut AgentCore| -> Result<BTreeMap<String, String>, &'static str> {
        let vault_id = match core.key_lookup(now, &names.key_id) {
            Ok((Some(v), _)) if is_device_vault(&v) => v,
            Ok(_) => return Err("デバイスの鍵ではない鍵か、保存されていない鍵が指定されました"),
            Err(_) => return Err("鍵を確認できません"),
        };
        let env = Envelope::from_str(&names.envelope).map_err(|_| "暗号文の形式が不正です")?;
        let pt = core
            .decrypt(
                now,
                generation,
                &names.key_id,
                &vault_id,
                DEVICE_ITEM_VAULT_NAMES,
                RecordKind::Item,
                DEVICE_SEALED_REVISION,
                &env,
            )
            .map_err(|_| "復号できません")?;
        serde_json::from_slice(pt.as_bytes()).map_err(|_| "形式が不正です")
    };
    read(core).unwrap_or_else(|e| {
        eprintln!("serk-win-agent: Vault の名前の一覧を読めないので、ID だけを出します（{e}）");
        BTreeMap::new()
    })
}

#[allow(clippy::too_many_arguments)]
fn access(
    action: Action,
    vault_id: String,
    item_id: Option<String>,
    key_id: Option<String>,
    record_kind: Option<RecordKind>,
    operation: Operation,
    ctx: CallerContext,
    conn: &ConnectionInfo,
    generation: Option<u64>,
) -> AccessRequest {
    AccessRequest {
        action,
        vault_id,
        item_id,
        key_id,
        record_kind,
        operation,
        declared_caller: ctx.declared_caller,
        intent: ctx.intent,
        grant_secs: ctx.grant_secs,
        pipe_client_pid: conn.pipe_client_pid,
        generation,
        metadata_name: None,
        batch: None,
    }
}

impl<P: Platform> Service<P> {
    /// バッチを束縛する利用者 SID（user モードは空）。
    fn batch_sid(&self) -> String {
        self.signed()
            .map(|s| s.user_sid.clone())
            .unwrap_or_default()
    }

    /// 期限切れのバッチの中身をその場でゼロ化し、次に触られたとき `batch_expired` を返す状態にする。
    fn sweep_batches(&self, now: Instant) {
        let mut batches = lock_ignoring_poison(&self.batches);
        for b in batches.values_mut() {
            if now >= b.expires && b.phase != BatchPhase::Expired {
                b.phase = BatchPhase::Expired;
                b.result = None;
                b.clear_entries();
                b.received.clear();
            }
        }
    }

    /// バッチを操作する前に、接続・解錠の世代・段階を確かめる。成功したら今の解錠の世代を返す。
    fn batch_check_in(
        &self,
        batches: &mut HashMap<String, Batch>,
        id: Option<u64>,
        batch_id: &str,
        conn: &ConnectionInfo,
        want: Option<BatchPhase>,
        now: Instant,
    ) -> Result<u64, Response> {
        let (epoch, generation) = {
            let mut core = self.core();
            match core.generation(now) {
                Ok(g) => (core.lock_epoch(), g),
                Err(e) => {
                    batches.clear();
                    return Err(engine_err(id, &e));
                }
            }
        };
        let sid = self.batch_sid();
        if batches
            .get(batch_id)
            .is_some_and(|b| b.phase == BatchPhase::Expired)
        {
            batches.remove(batch_id);
            return Err(Response::err(
                id,
                ErrorCode::BatchExpired,
                "バッチの期限が切れました",
            ));
        }
        let Some(b) = batches.get(batch_id) else {
            return Err(Response::err(
                id,
                ErrorCode::BatchNotFound,
                "バッチが見つかりません",
            ));
        };
        if !b
            .owner
            .matches(&sid, conn.pipe_client_pid, epoch, Some(generation))
        {
            return Err(Response::err(
                id,
                ErrorCode::BatchNotFound,
                "バッチが見つかりません",
            ));
        }
        if let Some(want) = want {
            if b.phase != want {
                return Err(Response::err(
                    id,
                    ErrorCode::BatchState,
                    "バッチの段階が違います",
                ));
            }
        }
        Ok(generation)
    }

    fn batch_meta(b: &Batch, generation: u64) -> BatchMeta {
        BatchMeta {
            generation,
            key_id: b.key_id.clone(),
            vault_id: b.vault_id.clone(),
            mode: b.mode,
            bind: BatchBind {
                mode: b.mode,
                target_title: b.target_title.clone(),
                item_count: b.item_count,
                list_digest: b.list_digest.clone(),
            },
        }
    }

    /// 不整合が起きたらバッチごと破棄してゼロ化する。
    fn batch_fail(
        batches: &mut HashMap<String, Batch>,
        id: Option<u64>,
        batch_id: &str,
        code: ErrorCode,
        message: &'static str,
    ) -> Response {
        batches.remove(batch_id);
        Response::err(id, code, message)
    }

    #[allow(clippy::too_many_arguments)]
    fn batch_begin(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        has_proof: bool,
        key_id: String,
        vault_id: String,
        mode: BatchMode,
        target_title: Option<String>,
        item_count: usize,
    ) -> Response {
        if has_proof {
            return bad(id, "approval is only accepted by batch_approve");
        }
        let now = self.now();
        let (owner_vault, generation, epoch) = {
            let mut core = self.core();
            match core.key_lookup(now, &key_id) {
                Ok((Some(v), g)) => (v, g, core.lock_epoch()),
                Ok((None, _)) => return engine_err(id, &EngineError::NotFound),
                Err(e) => return engine_err(id, &e),
            }
        };
        if owner_vault != vault_id {
            return Response::err(id, ErrorCode::NotFound, "鍵と Vault の組み合わせが違います");
        }
        if is_device_vault(&vault_id) {
            return bad(id, "batch_query requires a Vault key");
        }
        let batch_id = match new_batch_id() {
            Ok(v) => v,
            Err(m) => return Response::err(id, ErrorCode::Internal, m),
        };
        let owner = BatchOwner {
            user_sid: self.batch_sid(),
            pipe_client_pid: conn.pipe_client_pid,
            lock_epoch: epoch,
            generation: Some(generation),
        };
        let mut batches = lock_ignoring_poison(&self.batches);
        let live = batches
            .values()
            .filter(|b| b.phase != BatchPhase::Expired && b.owner.user_sid == owner.user_sid)
            .count();
        if live >= MAX_PENDING_BATCHES {
            return Response::err(
                id,
                ErrorCode::BatchTooLarge,
                "保留中のバッチが上限に達しました",
            );
        }
        batches.insert(
            batch_id.clone(),
            Batch {
                owner,
                key_id,
                vault_id,
                mode,
                target_title,
                item_count,
                expires: now + BATCH_TTL,
                phase: BatchPhase::Manifest,
                manifest_next: 0,
                chunk_next: 0,
                entries: Vec::new(),
                received: Vec::new(),
                list_digest: String::new(),
                result: None,
                result_offset: 0,
                result_bytes: 0,
                approved_via: "session",
            },
        );
        Response::ok(
            id,
            json!({
                "batch_id": batch_id,
                "item_count": item_count,
                "expires_in_secs": BATCH_TTL.as_secs(),
            }),
        )
    }

    fn batch_manifest(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        has_proof: bool,
        batch_id: String,
        chunk_index: usize,
        entries: Vec<BatchManifestEntry>,
    ) -> Response {
        if has_proof {
            return bad(id, "approval is only accepted by batch_approve");
        }
        let now = self.now();
        let mut batches = lock_ignoring_poison(&self.batches);
        if let Err(resp) = self.batch_check_in(
            &mut batches,
            id,
            &batch_id,
            conn,
            Some(BatchPhase::Manifest),
            now,
        ) {
            return resp;
        }
        let Some(batch) = batches.get_mut(&batch_id) else {
            return Self::batch_fail(
                &mut batches,
                id,
                &batch_id,
                ErrorCode::BatchNotFound,
                "バッチが見つかりません",
            );
        };
        if chunk_index != batch.manifest_next {
            return Response::err(
                id,
                ErrorCode::BatchState,
                "チャンクの番号が連番ではありません",
            );
        }
        if batch.entries.len() + entries.len() > batch.item_count {
            return Self::batch_fail(
                &mut batches,
                id,
                &batch_id,
                ErrorCode::BatchMismatch,
                "バッチの件数が一致しません",
            );
        }
        let mut seen: HashSet<&str> = batch.entries.iter().map(|e| e.item_id.as_str()).collect();
        for e in &entries {
            if !seen.insert(e.item_id.as_str()) {
                return Self::batch_fail(
                    &mut batches,
                    id,
                    &batch_id,
                    ErrorCode::BatchMismatch,
                    "同じアイテムが重複しています",
                );
            }
        }
        batch.entries.extend(entries);
        batch.manifest_next += 1;
        let received = batch.entries.len();
        let expected = batch.item_count;
        let ready = received == expected;
        if ready {
            batch
                .entries
                .sort_by(|a, b| (&a.item_id, a.revision).cmp(&(&b.item_id, b.revision)));
            batch.list_digest = batch_list_digest(
                batch.mode,
                &batch.vault_id,
                batch.target_title.as_deref(),
                &batch.entries,
            );
            batch.received = vec![false; batch.entries.len()];
            batch.phase = BatchPhase::Sealed;
        }
        Response::ok(
            id,
            json!({"received": received, "expected": expected, "ready": ready}),
        )
    }

    fn batch_approve(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        batch_id: String,
        ctx: CallerContext,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        let now = self.now();
        let meta = {
            let mut batches = lock_ignoring_poison(&self.batches);
            let generation = match self.batch_check_in(
                &mut batches,
                id,
                &batch_id,
                conn,
                Some(BatchPhase::Sealed),
                now,
            ) {
                Ok(g) => g,
                Err(resp) => return resp,
            };
            let Some(b) = batches.get(&batch_id) else {
                return Self::batch_fail(
                    &mut batches,
                    id,
                    &batch_id,
                    ErrorCode::BatchNotFound,
                    "バッチが見つかりません",
                );
            };
            Self::batch_meta(b, generation)
        };
        let mut req = access(
            Action::BatchQuery(meta.mode),
            meta.vault_id.clone(),
            None,
            Some(meta.key_id.clone()),
            Some(RecordKind::Item),
            Operation::Read,
            ctx,
            conn,
            Some(meta.generation),
        );
        req.batch = Some(meta.bind.clone());
        let bind = Bind {
            batch: Some(meta.bind),
            ..Bind::default()
        };
        let allowed = match self.authorize(id, &req, bind, proof) {
            Ok(a) => a,
            Err(resp) => return resp,
        };
        // 承認のあいだにロックや期限切れが起きていないか確かめる
        let now = self.now();
        let mut batches = lock_ignoring_poison(&self.batches);
        if let Err(resp) = self.batch_check_in(
            &mut batches,
            id,
            &batch_id,
            conn,
            Some(BatchPhase::Sealed),
            now,
        ) {
            return resp;
        }
        if let Some(b) = batches.get_mut(&batch_id) {
            b.phase = BatchPhase::Approved;
            b.approved_via = allowed.via.as_str();
        }
        Response::ok(
            id,
            json!({"status": "approved", "via": allowed.via.as_str()}),
        )
    }

    fn batch_chunks(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        has_proof: bool,
        batch_id: String,
        chunk_index: usize,
        entries: Vec<BatchChunkEntry>,
    ) -> Response {
        if has_proof {
            return bad(id, "approval is only accepted by batch_approve");
        }
        let now = self.now();
        let mut batches = lock_ignoring_poison(&self.batches);
        let generation = match self.batch_check_in(
            &mut batches,
            id,
            &batch_id,
            conn,
            Some(BatchPhase::Approved),
            now,
        ) {
            Ok(g) => g,
            Err(resp) => return resp,
        };
        let Some(next) = batches.get(&batch_id).map(|b| b.chunk_next) else {
            return Self::batch_fail(
                &mut batches,
                id,
                &batch_id,
                ErrorCode::BatchNotFound,
                "バッチが見つかりません",
            );
        };
        if chunk_index != next {
            return Response::err(
                id,
                ErrorCode::BatchState,
                "チャンクの番号が連番ではありません",
            );
        }
        for entry in entries {
            let Some(batch) = batches.get(&batch_id) else {
                return Self::batch_fail(
                    &mut batches,
                    id,
                    &batch_id,
                    ErrorCode::BatchNotFound,
                    "バッチが見つかりません",
                );
            };
            let idx = match batch.entries.binary_search_by(|e| {
                (&e.item_id, e.revision).cmp(&(&entry.item_id, entry.revision))
            }) {
                Ok(i) => i,
                Err(_) => {
                    return Self::batch_fail(
                        &mut batches,
                        id,
                        &batch_id,
                        ErrorCode::BatchMismatch,
                        "封印した一覧に無いアイテムです",
                    );
                }
            };
            if batch.received[idx] {
                return Self::batch_fail(
                    &mut batches,
                    id,
                    &batch_id,
                    ErrorCode::BatchMismatch,
                    "同じアイテムを二重に受け取りました",
                );
            }
            let expected = batch.entries[idx].sha256.clone();
            let key_id = batch.key_id.clone();
            let vault_id = batch.vault_id.clone();
            let mode = batch.mode;
            let target_title = batch.target_title.clone();
            let digest = payload_digest("envelope", entry.envelope.expose().as_bytes());
            if digest != expected {
                return Self::batch_fail(
                    &mut batches,
                    id,
                    &batch_id,
                    ErrorCode::BatchMismatch,
                    "暗号文が承認した一覧と一致しません",
                );
            }
            let Ok(env) = Envelope::from_str(entry.envelope.expose()) else {
                return Self::batch_fail(
                    &mut batches,
                    id,
                    &batch_id,
                    ErrorCode::BatchMismatch,
                    "エンベロープの形が違います",
                );
            };
            let plaintext = match self.core().decrypt(
                now,
                generation,
                &key_id,
                &vault_id,
                &entry.item_id,
                RecordKind::Item,
                entry.revision,
                &env,
            ) {
                Ok(p) => p,
                Err(e) => {
                    let resp = engine_err(id, &e);
                    batches.remove(&batch_id);
                    return resp;
                }
            };
            if plaintext.as_bytes().len() > RecordKind::Item.max_plaintext_len() {
                return Self::batch_fail(
                    &mut batches,
                    id,
                    &batch_id,
                    ErrorCode::BatchTooLarge,
                    "平文が上限を超えています",
                );
            }
            // 借用ベースで読み、必要な面上だけを結果へ写す（notes・sections は即ドロップしてゼロ化する）
            let mut payload: serk_core::ItemPayload =
                match serde_json::from_slice(plaintext.as_bytes()) {
                    Ok(p) => p,
                    Err(_) => {
                        return Self::batch_fail(
                            &mut batches,
                            id,
                            &batch_id,
                            ErrorCode::BatchMismatch,
                            "復号した中身の形が違います",
                        );
                    }
                };
            let mut bytes = batches.get(&batch_id).map_or(0, |b| b.result_bytes);
            match mode {
                BatchMode::FindByTitle => {
                    if target_title.as_deref() == Some(payload.title.as_str()) {
                        let mut b64 = Zeroizing::new(String::with_capacity(base64_len(
                            plaintext.as_bytes().len(),
                        )));
                        B64.encode_string(plaintext.as_bytes(), &mut b64);
                        let found = DecryptedPayload {
                            key_id: key_id.clone(),
                            vault_id: vault_id.clone(),
                            item_id: entry.item_id.clone(),
                            plaintext_b64: b64,
                        };
                        if let Some(batch) = batches.get_mut(&batch_id) {
                            let prev = batch.result.take();
                            batch.result = Some(match prev {
                                None | Some(BatchResult::NotFound) => BatchResult::Found(found),
                                Some(mut prev) => match &mut prev {
                                    BatchResult::Found(first) => {
                                        let first_id = std::mem::take(&mut first.item_id);
                                        bytes = bytes
                                            .saturating_add(batch_entry_json_len(&first_id, false))
                                            .saturating_add(batch_entry_json_len(
                                                &entry.item_id,
                                                true,
                                            ));
                                        BatchResult::Ambiguous(vec![
                                            first_id,
                                            entry.item_id.clone(),
                                        ])
                                    }
                                    BatchResult::Ambiguous(ids) => {
                                        bytes = bytes.saturating_add(batch_entry_json_len(
                                            &entry.item_id,
                                            !ids.is_empty(),
                                        ));
                                        ids.push(entry.item_id.clone());
                                        prev
                                    }
                                    _ => prev,
                                },
                            });
                        }
                    }
                }
                BatchMode::ListMetadata => {
                    let meta = BatchItemMeta {
                        item_id: entry.item_id.clone(),
                        title: clip_bytes(std::mem::take(&mut payload.title), MAX_TITLE_LEN),
                        kind: clip_bytes(std::mem::take(&mut payload.kind), MAX_TITLE_LEN),
                        tags: std::mem::take(&mut payload.tags)
                            .into_iter()
                            .take(MAX_TAGS)
                            .map(|t| clip_bytes(t, MAX_TAG_LEN))
                            .collect(),
                    };
                    let meta_json = batch_meta_json(&meta);
                    if let Some(batch) = batches.get_mut(&batch_id) {
                        match &mut batch.result {
                            Some(BatchResult::Metadata(list)) => {
                                bytes = bytes.saturating_add(batch_entry_json_len(
                                    &meta_json,
                                    !list.is_empty(),
                                ));
                                list.push(meta);
                            }
                            _ => {
                                bytes =
                                    bytes.saturating_add(batch_entry_json_len(&meta_json, false));
                                batch.result = Some(BatchResult::Metadata(vec![meta]));
                            }
                        }
                    }
                }
            }
            drop(payload);
            drop(plaintext);
            if bytes > MAX_RESULT_BYTES {
                return Self::batch_fail(
                    &mut batches,
                    id,
                    &batch_id,
                    ErrorCode::BatchTooLarge,
                    "結果が上限を超えました",
                );
            }
            if let Some(batch) = batches.get_mut(&batch_id) {
                batch.result_bytes = bytes;
                batch.received[idx] = true;
            }
        }
        let Some(batch) = batches.get_mut(&batch_id) else {
            return Self::batch_fail(
                &mut batches,
                id,
                &batch_id,
                ErrorCode::BatchNotFound,
                "バッチが見つかりません",
            );
        };
        batch.chunk_next += 1;
        if batch.received.iter().all(|&r| r) {
            batch.result.get_or_insert(BatchResult::NotFound);
            batch.phase = BatchPhase::Result;
        }
        let total = match &batch.result {
            Some(BatchResult::Found(_)) => 1,
            Some(BatchResult::NotFound) | None => 0,
            Some(BatchResult::Ambiguous(ids)) => ids.len(),
            Some(BatchResult::Metadata(items)) => items.len(),
        };
        Response::ok(id, json!({"status": "ready", "total": total}))
    }

    fn batch_result(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        has_proof: bool,
        batch_id: String,
        offset: usize,
    ) -> Response {
        if has_proof {
            return bad(id, "approval is only accepted by batch_approve");
        }
        let now = self.now();
        let mut batches = lock_ignoring_poison(&self.batches);
        if let Err(resp) = self.batch_check_in(
            &mut batches,
            id,
            &batch_id,
            conn,
            Some(BatchPhase::Result),
            now,
        ) {
            return resp;
        }
        let Some(batch) = batches.get_mut(&batch_id) else {
            return Self::batch_fail(
                &mut batches,
                id,
                &batch_id,
                ErrorCode::BatchNotFound,
                "バッチが見つかりません",
            );
        };
        if offset != batch.result_offset {
            return Response::err(
                id,
                ErrorCode::BatchState,
                "ページの番号が連番ではありません",
            );
        }
        let page_len;
        let resp = match batch.result.as_ref() {
            Some(BatchResult::Found(p)) => {
                if offset != 0 {
                    return Response::err(id, ErrorCode::BatchState, "ページの番号が違います");
                }
                page_len = 1;
                Response::batch_found(id, true, offset, p.clone())
            }
            Some(BatchResult::NotFound) => {
                if offset != 0 {
                    return Response::err(id, ErrorCode::BatchState, "ページの番号が違います");
                }
                page_len = 1;
                Response::ok(
                    id,
                    json!({"done": true, "offset": offset, "status": "not_found"}),
                )
            }
            Some(BatchResult::Ambiguous(ids)) => {
                let mut page = Vec::new();
                let mut bytes = batch_page_overhead(id, offset, "ambiguous_ids");
                for item in ids.iter().skip(offset) {
                    let size = batch_entry_json_len(item, !page.is_empty());
                    if bytes.saturating_add(size) > MAX_PAGE_BYTES {
                        if page.is_empty() {
                            return Self::batch_fail(
                                &mut batches,
                                id,
                                &batch_id,
                                ErrorCode::BatchTooLarge,
                                "1 件のIDがページの上限を超えました",
                            );
                        }
                        break;
                    }
                    if page.len() >= MAX_PAGE_ENTRIES {
                        break;
                    }
                    bytes = bytes.saturating_add(size);
                    page.push(item.clone());
                }
                page_len = page.len();
                let done = offset + page_len >= ids.len();
                Response::ok(
                    id,
                    json!({"done": done, "offset": offset, "ambiguous_ids": page}),
                )
            }
            Some(BatchResult::Metadata(items)) => {
                let mut page = Vec::new();
                let mut bytes = batch_page_overhead(id, offset, "items");
                for item in items.iter().skip(offset) {
                    let item_json = batch_meta_json(item);
                    let size = batch_entry_json_len(&item_json, !page.is_empty());
                    if bytes.saturating_add(size) > MAX_PAGE_BYTES {
                        if page.is_empty() {
                            return Self::batch_fail(
                                &mut batches,
                                id,
                                &batch_id,
                                ErrorCode::BatchTooLarge,
                                "1 件のメタ情報がページの上限を超えました",
                            );
                        }
                        break;
                    }
                    if page.len() >= MAX_PAGE_ENTRIES {
                        break;
                    }
                    bytes = bytes.saturating_add(size);
                    page.push(item_json);
                }
                page_len = page.len();
                let done = offset + page_len >= items.len();
                Response::ok(id, json!({"done": done, "offset": offset, "items": page}))
            }
            None => {
                return Response::err(id, ErrorCode::BatchState, "バッチの結果がありません");
            }
        };
        let done = match &resp.body {
            Ok(Payload::Json(v)) => v["done"].as_bool().unwrap_or(false),
            Ok(Payload::BatchFound { done, .. }) => *done,
            _ => false,
        };
        if done {
            batches.remove(&batch_id);
        } else if let Some(b) = batches.get_mut(&batch_id) {
            b.result_offset += page_len;
        }
        resp
    }

    fn batch_abort(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        has_proof: bool,
        batch_id: String,
    ) -> Response {
        if has_proof {
            return bad(id, "approval is only accepted by batch_approve");
        }
        let now = self.now();
        let mut batches = lock_ignoring_poison(&self.batches);
        match self.batch_check_in(&mut batches, id, &batch_id, conn, None, now) {
            Ok(_) => {
                batches.remove(&batch_id);
            }
            Err(Response {
                body: Err(ref e), ..
            }) if e.code == ErrorCode::BatchExpired => {
                batches.remove(&batch_id);
            }
            Err(_) => {}
        }
        Response::ok(id, json!({"aborted": true}))
    }
}

/// `list_metadata` の 1 件を JSON にしたもの。
fn batch_meta_json(meta: &BatchItemMeta) -> Value {
    json!({
        "item_id": meta.item_id,
        "title": meta.title,
        "kind": meta.kind,
        "tags": meta.tags,
    })
}

/// 空ページの応答の実バイト数（外側の JSON と配列の括弧を含む）。
/// `done: false` とサービスモードの版で数えるので、実際のページより大きく見積もる。
fn batch_page_overhead(id: Option<u64>, offset: usize, key: &str) -> usize {
    let mut body = json!({"done": false, "offset": offset});
    body[key] = json!([]);
    Response::ok(id, body)
        .serialized_len(SERVICE_PROTOCOL_VERSION)
        .unwrap_or(usize::MAX)
}

/// 配列の 1 件を JSON に直列化した実バイト数（直前の要素とのカンマ 1 バイトを含む）。
/// 直列化に失敗したら上限超過として扱う。
fn batch_entry_json_len<T: serde::Serialize>(value: &T, separator: bool) -> usize {
    match serialized_json_len(value) {
        Some(n) => n.saturating_add(usize::from(separator)),
        None => usize::MAX,
    }
}

/// 上限を超えないよう、UTF-8 の境界で文字列を切り詰める。
fn clip_bytes(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        // 切り落とす末尾を未使用容量に残さないよう、長さを縮める前にゼロ化する
        s[end..].zeroize();
        s.truncate(end);
    }
    s
}

fn new_batch_id() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| "乱数を取れません".to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
#[cfg(test)]
mod tests {
    /// 承認の要求の中身を、標準のダイアログに出す文にしたもの。
    fn prompt_body(request: &Value) -> String {
        serde_json::from_value::<ConfirmText>(request["prompt"].clone())
            .unwrap()
            .body()
            .to_string()
    }

    use super::mock::Mock;
    use super::*;
    use crate::framing::{LineRead, ZeroizingReader, read_bounded_line};
    use crate::policy::VaultPolicy;
    use crate::protocol::{Payload, too_long_response};
    use crate::sealed::{generate_unlock_key, seal};
    use serk_core::Aad;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    const POLICY: &[u8] = br#"{"vaults":{"prod":{"require_prompt_every_time":true}}}"#;
    const KEY_B64: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    struct Fixture {
        svc: Arc<Service<Mock>>,
        mock: Mock,
        now: Arc<Mutex<Instant>>,
    }

    impl Fixture {
        /// ポリシー（prod が高機密、時間付き許可は 300 秒まで）を MAC 付きで用意する。
        fn new() -> Self {
            Self::with_policy_mac(true)
        }

        fn with_policy_mac(signed: bool) -> Self {
            let mut cfg = PolicyConfig {
                unlock_timeout: Duration::from_secs(900),
                max_grant: Duration::from_secs(300),
                ..PolicyConfig::default()
            };
            cfg.vaults.insert(
                "prod".into(),
                VaultPolicy {
                    require_prompt_every_time: true,
                    display_name: Some("本番".into()),
                    allow_timed_grant: false,
                    extension_accounts: Vec::new(),
                    expose_to_extension: false,
                },
            );
            let mock = Mock::new();
            if signed {
                let mac = crate::sealed::policy_mac(&mock.luk, Some(POLICY));
                mock.st().policy_mac = Some(encode_policy_mac(&mac));
            }
            let now = Arc::new(Mutex::new(Instant::now()));
            let n = now.clone();
            let svc = Arc::new(Service::with_clock(
                cfg,
                Some(POLICY.to_vec()),
                mock.clone(),
                Box::new(move || *n.lock().unwrap()),
            ));
            Self { svc, mock, now }
        }

        fn advance(&self, secs: u64) {
            *self.now.lock().unwrap() += Duration::from_secs(secs);
        }

        fn send(&self, line: &str) -> (Value, Control) {
            let (resp, ctl) = self.svc.handle_line(
                line.as_bytes(),
                &ConnectionInfo {
                    pipe_client_pid: 555,
                },
            );
            (serde_json::from_slice(&resp.to_line()).unwrap(), ctl)
        }

        fn call(&self, line: &str) -> Value {
            self.send(line).0
        }

        fn approve(&self, a: Approval) {
            self.mock.st().approvals.push(a);
        }

        fn prompts(&self) -> Vec<PromptText> {
            self.mock.st().prompts.clone()
        }

        fn store(&self, key_id: &str, vault: &str, persist: bool) -> Value {
            self.call(&format!(
                r#"{{"v":1,"cmd":"store_key","key_id":"{key_id}","vault_id":"{vault}","material":"{KEY_B64}","persist":{persist}}}"#
            ))
        }

        fn envelope(&self, vault: &str, item: &str, pt: &[u8]) -> String {
            let k = SymmetricKey::from_bytes([1u8; 32]);
            serk_core::encrypt(&k, pt, &Aad::item(vault, item, 1))
                .unwrap()
                .to_string()
        }
    }

    fn code(v: &Value) -> &str {
        v["error"]["code"].as_str().unwrap_or("")
    }

    const APPROVE_ONCE: Approval = Approval::Approved { timed: false };

    #[test]
    fn ping_reports_pipe_client_pid() {
        let f = Fixture::new();
        let v = f.call(r#"{"v":1,"id":1,"cmd":"ping"}"#);
        assert_eq!(v["id"], 1);
        assert_eq!(v["ok"], true);
        assert_eq!(v["result"]["pipe_client_pid"], 555);
        assert_eq!(v["result"]["protocol_version"], 1);
    }

    #[test]
    fn bad_lines_get_errors_and_service_continues() {
        let f = Fixture::new();
        assert_eq!(code(&f.call("{")), "bad_request");
        assert_eq!(code(&f.call(r#"{"cmd":"ping"}"#)), "unsupported_version");
        let too_long: Value = serde_json::from_slice(&too_long_response().to_line()).unwrap();
        assert_eq!(code(&too_long), "bad_request");
        assert_eq!(f.call(r#"{"v":1,"cmd":"ping"}"#)["ok"], true);
    }

    #[test]
    fn locked_until_unlock_then_unlock_is_idempotent() {
        let f = Fixture::new();
        assert_eq!(
            f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["locked"],
            true
        );
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"authorize","vault_id":"dev","operation":"read"}"#)),
            "locked"
        );
        assert_eq!(
            code(&f.call(
                r#"{"v":1,"cmd":"decrypt","key_id":"k","item_id":"i","revision":1,"envelope":"x"}"#
            )),
            "bad_request"
        );
        let env = f.envelope("dev", "i", b"x");
        let line = format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"k","item_id":"i","revision":1,"envelope":"{env}"}}"#
        );
        assert_eq!(code(&f.call(&line)), "locked");
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(v["result"]["already_unlocked"], false);
        assert_eq!(v["result"]["policy_trusted"], true);
        assert_eq!(v["result"]["expires_in_secs"], 900);
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(v["result"]["already_unlocked"], true);
        assert_eq!(f.mock.st().unlock_calls, 1);
        let v = f.call(r#"{"v":1,"cmd":"authorize","vault_id":"dev","operation":"read"}"#);
        assert_eq!(v["result"]["via"], "session");
    }

    #[test]
    fn tampered_or_unsigned_policy_falls_back_to_prompt_everywhere() {
        for tamper in [false, true] {
            let f = Fixture::with_policy_mac(false);
            if tamper {
                // 別の鍵で作った MAC（WSL 側で書き換えた場合に相当）
                let other = generate_unlock_key().unwrap();
                f.mock.st().policy_mac = Some(encode_policy_mac(&crate::sealed::policy_mac(
                    &other,
                    Some(POLICY),
                )));
            }
            let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
            assert_eq!(v["result"]["policy_trusted"], false);
            assert_eq!(
                f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["policy_trusted"],
                false
            );
            // 通常 Vault でも都度承認になる
            let v = f.call(
                r#"{"v":1,"cmd":"authorize","vault_id":"dev","operation":"read","grant_secs":60}"#,
            );
            assert_eq!(code(&v), "denied");
            assert!(f.prompts()[0].timed.is_none());

            // ポリシーを承認すれば、MAC を書いて通常どおりになる
            f.approve(APPROVE_ONCE);
            let v = f.call(r#"{"v":1,"cmd":"approve_policy"}"#);
            assert_eq!(v["result"]["policy_trusted"], true);
            assert!(
                f.prompts()[1]
                    .message_body()
                    .contains("毎回の承認（全 1 件）: prod（未確認: 本番）")
            );
            let v = f.call(r#"{"v":1,"cmd":"authorize","vault_id":"dev","operation":"read"}"#);
            assert_eq!(v["result"]["via"], "session");
            // 次の解錠でも MAC が合う
            f.call(r#"{"v":1,"cmd":"lock"}"#);
            let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
            assert_eq!(v["result"]["policy_trusted"], true);
        }
    }

    /// #64：初めてのログインで CLI がこのあと預ける Vault を添えたら、承認の要約に申告として出す。
    /// サービスモードでは、今までどおり使わない。
    #[test]
    fn approve_policy_shows_upcoming_vaults_as_declared() {
        let f = Fixture::with_policy_mac(false);
        // 要約にこのあと預ける Vault を出せることを、解錠の応答で知らせる（古い CLI は読まない）。
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(v["result"]["policy_summary_upcoming"], true, "{v}");
        f.approve(APPROVE_ONCE);
        let v = f
            .call(r#"{"v":1,"cmd":"approve_policy","upcoming_vaults":[{"id":"v1","name":"dev"}]}"#);
        assert_eq!(v["result"]["policy_trusted"], true, "{v}");
        let p = f.prompts().last().unwrap().message_body();
        assert!(
            p.contains("ロック解除中は承認なし（全 1 件）: v1（未確認: dev）"),
            "{p}"
        );
        assert!(
            p.contains("うちこのあと保存する Vault（未確認）: 1 件"),
            "{p}"
        );
    }

    #[test]
    fn approve_policy_requires_unlock_and_approval() {
        let f = Fixture::with_policy_mac(false);
        assert_eq!(code(&f.call(r#"{"v":1,"cmd":"approve_policy"}"#)), "locked");
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(code(&f.call(r#"{"v":1,"cmd":"approve_policy"}"#)), "denied");
        assert!(f.mock.st().policy_mac.is_none());
    }

    #[test]
    fn lock_during_unlock_cancels_it() {
        let f = Fixture::new();
        let svc = Arc::clone(&f.svc);
        f.mock.st().on_unlock = Some(Box::new(move || {
            // Windows Hello のダイアログのあいだに、別の接続が lock した
            svc.wipe();
        }));
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(code(&v), "locked");
        assert_eq!(
            f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["locked"],
            true
        );
        // 次の解錠は通る
        assert_eq!(f.call(r#"{"v":1,"cmd":"unlock"}"#)["ok"], true);
    }

    #[test]
    fn timeout_locks_via_tick() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.store("k", "dev", false);
        f.advance(899);
        assert!(!f.svc.tick());
        f.advance(1);
        assert!(f.svc.tick());
        let s = f.call(r#"{"v":1,"cmd":"status"}"#);
        assert_eq!(s["result"]["locked"], true);
        assert_eq!(s["result"]["key_count"], 0);
    }

    #[test]
    fn vault_key_never_leaves_agent_and_decrypt_is_per_item() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(f.store("dev-key", "dev", false)["ok"], true);
        let env = f.envelope("dev", "db", b"s3cret");
        let v = f.call(&format!(
            r#"{{"v":1,"id":9,"cmd":"decrypt","key_id":"dev-key","item_id":"db","revision":1,"envelope":"{env}"}}"#
        ));
        assert_eq!(v["id"], 9);
        assert_eq!(v["result"]["plaintext"], B64.encode(b"s3cret"));
        assert!(!v.to_string().contains(KEY_B64));
        // 別のアイテムとして復号させようとしても失敗する
        let v = f.call(&format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"dev-key","item_id":"other","revision":1,"envelope":"{env}"}}"#
        ));
        assert_eq!(code(&v), "crypto_failed");
        // 暗号化した結果は、同じアイテムとして復号できる
        let metadata = vault_metadata("dev", "開発用", &[1; 32]);
        let v = f.call(&format!(
            r#"{{"v":1,"cmd":"encrypt","key_id":"dev-key","item_id":"db","revision":1,"plaintext":"aGVsbG8=","current_metadata":"{metadata}"}}"#
        ));
        let env2 = v["result"]["envelope"].as_str().unwrap().to_string();
        assert!(env2.starts_with("v1:xchacha20poly1305:"));
        let v = f.call(&format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"dev-key","item_id":"db","revision":1,"envelope":"{env2}"}}"#
        ));
        assert_eq!(v["result"]["plaintext"], "aGVsbG8=");
        // 鍵そのものを取り出すコマンドは無い
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"get_key","key_id":"dev-key"}"#)),
            "bad_request"
        );
        assert!(f.prompts().is_empty());
    }

    #[test]
    fn persisted_keys_survive_lock_and_unlock() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(f.store("dev-key", "dev", true)["result"]["persisted"], true);
        assert_eq!(f.mock.st().saves, 1);
        let on_disk = serde_json::to_string(&f.mock.st().sealed).unwrap();
        assert!(!on_disk.contains(KEY_B64));
        f.call(r#"{"v":1,"cmd":"lock"}"#);
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(v["result"]["restored_keys"], 1);
        let env = f.envelope("dev", "db", b"x");
        let v = f.call(&format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"dev-key","item_id":"db","revision":1,"envelope":"{env}"}}"#
        ));
        assert_eq!(v["ok"], true);
    }

    #[test]
    fn check_keys_reports_only_whether_the_requested_keys_are_available() {
        let f = Fixture::new();
        let query = r#"{"v":1,"cmd":"check_keys","key_ids":["account:dev-key"]}"#;
        assert_eq!(code(&f.call(query)), "locked");

        let other = generate_unlock_key().unwrap();
        let mut file = SealedFile::default();
        file.keys.insert(
            "other:dev-key".into(),
            seal(&other, "other:dev-key", "dev", &[1u8; 32]).unwrap(),
        );
        f.mock.st().sealed = Some(file);
        let unlocked = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(unlocked["result"]["unrestored_keys"], 1);
        assert_eq!(f.call(query)["result"], json!({"available": false}));
        assert_eq!(f.store("account:dev-key", "dev", false)["ok"], true);
        assert_eq!(f.call(query)["result"], json!({"available": true}));

        let both =
            f.call(r#"{"v":1,"cmd":"check_keys","key_ids":["account:dev-key","other:dev-key"]}"#);
        assert_eq!(both["result"], json!({"available": false}));
        assert!(f.prompts().is_empty());
    }

    #[test]
    fn failed_save_can_be_retried() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.store("k", "dev", false);
        f.mock.st().fail_save = true;
        // メモリだけの鍵をディスクへ保存する（昇格の）書き込みが失敗したら、メモリの状態も変えない
        let v = f.store("k", "dev", true);
        assert_eq!(code(&v), "internal");
        // まだメモリだけの鍵なので、同じ persist: false の預け直しは保存を伴わずに成功する
        let saves = f.mock.st().saves;
        assert_eq!(f.store("k", "dev", false)["ok"], true);
        assert_eq!(f.mock.st().saves, saves);
        // 保存できるようになったら、もう一度の預け直しでディスクにも保存する
        f.mock.st().fail_save = false;
        assert_eq!(f.store("k", "dev", true)["ok"], true);
        assert_eq!(f.mock.st().saves, saves + 1);
        assert!(f.mock.st().sealed.as_ref().unwrap().keys.contains_key("k"));
    }

    #[test]
    fn unrestored_keys_are_kept() {
        let f = Fixture::new();
        let other = generate_unlock_key().unwrap();
        let mut file = SealedFile::default();
        file.keys.insert(
            "lost".into(),
            seal(&other, "lost", "dev", &[1u8; 32]).unwrap(),
        );
        f.mock.st().sealed = Some(file);
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(v["result"]["unrestored_keys"], 1);
        f.store("new", "dev", true);
        let st = f.mock.st();
        let keys = &st.sealed.as_ref().unwrap().keys;
        assert!(keys.contains_key("lost") && keys.contains_key("new"));
    }

    #[test]
    fn sensitive_vault_prompts_each_time_with_context() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.approve(APPROVE_ONCE);
        assert_eq!(
            f.store("prod-key", "prod", false)["result"]["via"],
            "prompt"
        );
        let env = f.envelope("prod", "db", b"x");
        let line = format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"prod-key","item_id":"db","revision":1,"envelope":"{env}","declared_caller":{{"pid":31,"command":"serk read"}},"intent":"deploy"}}"#
        );
        // 取り消されたら denied
        assert_eq!(code(&f.call(&line)), "denied");
        let p = f.prompts();
        assert!(p[0].message(false).starts_with("serk: Vault の鍵の保存"));
        assert!(p[0].message(false).contains("鍵の ID: prod-key"));
        assert!(p[0].message(false).contains("コマンド（未確認）: 不明"));
        let m = p[1].message(false).to_string();
        assert!(m.starts_with("serk: アイテムの読み取り"));
        assert!(m.contains("Vault: prod（本番）"));
        assert!(m.contains("アイテム ID: db"));
        assert!(m.contains("鍵の ID: prod-key"));
        assert!(m.contains("serk read"));
        assert!(m.contains("理由（未確認）: deploy"));
        assert!(m.contains("接続元プロセス（確認済み）: 555"));
        // 承認されたら復号できるが、今回のみなので次はまた聞く
        f.approve(APPROVE_ONCE);
        assert_eq!(f.call(&line)["ok"], true);
        assert_eq!(code(&f.call(&line)), "denied");
        assert_eq!(f.prompts().len(), 4);
    }

    #[test]
    fn user_chooses_between_once_and_timed() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        let req =
            r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"read","grant_secs":120}"#;
        // grant_secs を求められても、利用者が今回のみを選べばグラントは作らない
        f.approve(APPROVE_ONCE);
        let v = f.call(req);
        assert_eq!(v["result"]["grant_expires_in_secs"], Value::Null);
        let offer = f.prompts()[0].timed.clone().unwrap();
        assert_eq!(offer.duration, Duration::from_secs(120));
        assert_eq!(
            f.prompts()[0].confirm_text().approve_button(),
            "今回のみ許可"
        );
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"read"}"#)),
            "denied"
        );
        // 時間付きを選べば作る
        f.approve(Approval::Approved { timed: true });
        let v = f.call(req);
        assert_eq!(v["result"]["grant_expires_in_secs"], 120);
        f.advance(60);
        let v = f.call(r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"read"}"#);
        assert_eq!(v["result"]["via"], "grant");
        assert_eq!(
            f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["grants"][0]["vault_id"],
            "prod"
        );
        f.advance(60);
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"read"}"#)),
            "denied"
        );
    }

    #[test]
    fn store_key_validation() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        let bad_b64 = "!".repeat(44);
        let line = format!(
            r#"{{"v":1,"cmd":"store_key","key_id":"k","vault_id":"dev","material":"{bad_b64}"}}"#
        );
        assert_eq!(code(&f.call(&line)), "bad_request");
        f.store("k", "dev", false);
        // 別の Vault の鍵として上書きさせない（承認ダイアログも出さない）
        assert_eq!(code(&f.store("k", "prod", false)), "bad_request");
        assert!(f.prompts().is_empty());
        let env = f.envelope("dev", "i", b"x");
        let line = format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"none","item_id":"i","revision":1,"envelope":"{env}"}}"#
        );
        assert_eq!(code(&f.call(&line)), "not_found");
    }

    #[test]
    fn store_key_rejects_web_deposited_key_id() {
        // ADR 0014 の 9-5 の 2
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        let web = "acc:w:30c1c98baa933200a56a97112e6e23a5";
        assert_eq!(code(&f.store(web, "dev", false)), "bad_request");
        assert_eq!(code(&f.store(web, "dev", true)), "bad_request");
        assert!(f.prompts().is_empty());
        assert_eq!(
            f.store("acc:v:30c1c98baa933200a56a97112e6e23a5", "dev", false)["ok"],
            true
        );
    }

    #[test]
    fn store_key_rejects_creator_key_id_and_different_key_material_overwrite() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        // Windows Hello で作った Vault の鍵（:c:）は預からない（ADR 0020）
        let creator = "acc:c:30c1c98baa933200a56a97112e6e23a5";
        assert_eq!(code(&f.store(creator, "dev", false)), "bad_request");
        assert_eq!(code(&f.store(creator, "dev", true)), "bad_request");
        assert!(f.prompts().is_empty());
        // 同じ key_id に同じ鍵素材なら、冪等に成功する（書き込みもしない）
        f.approve(APPROVE_ONCE);
        assert_eq!(f.store("k", "prod", true)["ok"], true);
        let saves = f.mock.st().saves;
        let v = f.store("k", "prod", true);
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(f.mock.st().saves, saves);
        // 保存済みの鍵を persist: false で預け直して、ディスクから黙って外させない
        // （承認を求める前に断る。外したいときは forget_keys を使う）
        let prompts = f.prompts().len();
        let v = f.store("k", "prod", false);
        assert_eq!(code(&v), "bad_request", "{v}");
        assert_eq!(f.prompts().len(), prompts);
        assert_eq!(f.mock.st().saves, saves);
        // 異なる鍵素材での上書きは、承認を求める前に断る
        let prompts = f.prompts().len();
        let other = B64.encode([9u8; 32]);
        let line = format!(
            r#"{{"v":1,"cmd":"store_key","key_id":"k","vault_id":"prod","material":"{other}","persist":true}}"#
        );
        assert_eq!(code(&f.call(&line)), "bad_request");
        assert_eq!(f.prompts().len(), prompts);
        // 預かっていた鍵は元のまま
        let decrypt = format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"k","item_id":"i","revision":1,"envelope":"{}"}}"#,
            f.envelope("prod", "i", b"x")
        );
        f.approve(APPROVE_ONCE);
        assert_eq!(f.call(&decrypt)["ok"], true);
    }

    #[test]
    fn vault_metadata_uses_existing_envelopes_and_the_vault_policy() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.approve(APPROVE_ONCE);
        f.store("vault", "prod", false);
        f.store("device", "serk:account", false);

        let key = SymmetricKey::from_bytes([1; 32]);
        let meta = serk_core::VaultMetadata {
            name: "production".into(),
            description: "x".repeat(MAX_PLAINTEXT_LEN + 1024),
            sensitive: true,
            extra: Default::default(),
        };
        let envelope = serk_core::encrypt_vault_metadata(&key, "prod", &meta).unwrap();
        let envelope = envelope.to_string();
        assert!(envelope.len() > crate::protocol::MAX_ENVELOPE_LEN);
        let item_result = f.call(&format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"vault","item_id":"item","revision":1,"envelope":"{envelope}"}}"#
        ));
        assert_eq!(code(&item_result), "bad_request");
        let decrypt = |key, item, revision| {
            f.call(&format!(
                r#"{{"v":1,"cmd":"decrypt","key_id":"{key}","item_id":"{item}","revision":{revision},"record_kind":"vault_metadata","envelope":"{envelope}"}}"#
            ))
        };
        assert_eq!(code(&decrypt("device", "", 0)), "bad_request");
        assert_eq!(code(&decrypt("vault", "item", 0)), "bad_request");
        assert_eq!(code(&decrypt("vault", "", 1)), "bad_request");
        assert_eq!(code(&decrypt("vault", "", 0)), "denied");
        f.approve(APPROVE_ONCE);
        let response = decrypt("vault", "", 0);
        let plaintext = response["result"]["plaintext"].as_str().unwrap();
        let decoded: serk_core::VaultMetadata =
            serde_json::from_slice(&B64.decode(plaintext).unwrap()).unwrap();
        assert_eq!(decoded, meta);

        let current = vault_metadata("prod", "production", &[1; 32]);
        let request = format!(
            r#"{{"v":1,"cmd":"encrypt","key_id":"vault","item_id":"","revision":0,"record_kind":"vault_metadata","plaintext":"{plaintext}","current_metadata":"{current}"}}"#
        );
        assert_eq!(code(&f.call(&request)), "denied");
        f.approve(APPROVE_ONCE);
        let result = f.call(&request);
        let envelope: Envelope = result["result"]["envelope"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            serk_core::decrypt_vault_metadata(&key, "prod", &envelope).unwrap(),
            meta,
        );
    }

    #[test]
    fn shutdown_wipes_and_stops() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        let (v, ctl) = f.send(r#"{"v":1,"cmd":"shutdown"}"#);
        assert_eq!(v["result"]["shutting_down"], true);
        assert_eq!(ctl, Control::Shutdown);
        assert_eq!(
            f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["locked"],
            true
        );
    }

    #[test]
    fn decrypt_response_is_secret_payload_and_round_trips_framing() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.store("k", "dev", false);
        let env = f.envelope("dev", "i", b"x");
        let line = format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"k","item_id":"i","revision":1,"envelope":"{env}"}}"#
        );
        let (resp, _) = f
            .svc
            .handle_line(line.as_bytes(), &ConnectionInfo { pipe_client_pid: 1 });
        assert!(matches!(resp.body, Ok(Payload::Decrypted(_))));
        let out = resp.to_line();
        let mut r = ZeroizingReader::new(&out[..]);
        let mut buf = Vec::new();
        assert_eq!(
            read_bounded_line(&mut r, crate::protocol::MAX_LINE_BYTES, &mut buf).unwrap(),
            LineRead::Line
        );
    }

    #[test]
    fn queued_unlock_is_cancelled_by_lock() {
        use std::sync::mpsc;
        let f = Fixture::new();
        let svc = Arc::clone(&f.svc);
        let (queued_tx, queued_rx) = mpsc::channel::<thread::JoinHandle<Value>>();
        f.mock.st().on_unlock = Some(Box::new(move || {
            // 1 つ目の解錠のダイアログのあいだに、2 つ目の接続が解錠を求めて順番を待つ
            let svc2 = Arc::clone(&svc);
            let h = thread::spawn(move || {
                let (resp, _) = svc2.handle_line(
                    br#"{"v":1,"id":2,"cmd":"unlock"}"#,
                    &ConnectionInfo { pipe_client_pid: 2 },
                );
                serde_json::from_slice(&resp.to_line()).unwrap()
            });
            // 2 つ目が世代を控えて順番待ちに入るのを待ってから lock する
            thread::sleep(Duration::from_millis(200));
            svc.wipe();
            let _ = queued_tx.send(h);
        }));
        let v = f.call(r#"{"v":1,"id":1,"cmd":"unlock"}"#);
        assert_eq!(code(&v), "locked");
        let queued = queued_rx.recv().unwrap().join().unwrap();
        assert_eq!(code(&queued), "locked");
        // 順番待ちの要求はダイアログ（obtain_unlock_key）を出していない
        assert_eq!(f.mock.st().unlock_calls, 1);
        assert_eq!(
            f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["locked"],
            true
        );
    }

    fn sealed_ids(f: &Fixture) -> Vec<String> {
        f.mock
            .st()
            .sealed
            .as_ref()
            .map(|s| s.keys.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn decrypt_line(f: &Fixture, key_id: &str, vault: &str) -> String {
        let env = f.envelope(vault, "i", b"x");
        format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"{key_id}","item_id":"i","revision":1,"envelope":"{env}"}}"#
        )
    }

    #[test]
    fn forget_while_locked_edits_the_file_without_prompt() {
        let f = Fixture::new();
        // keys.json が無ければ 0 件
        let v = f.call(r#"{"v":1,"id":3,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        assert_eq!(v["id"], 3);
        assert_eq!(v["result"]["forgotten"], 0);
        assert_eq!(v["result"]["was_locked"], true);
        assert_eq!(f.mock.st().saves, 0);
        // 預けてからロックする
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.store("acc:v:1", "dev", true);
        f.store("other:v:1", "dev", true);
        f.call(r#"{"v":1,"cmd":"lock"}"#);
        let prompts = f.prompts().len();
        let v = f.call(r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        assert_eq!(v["result"]["forgotten"], 1);
        assert_eq!(v["result"]["forgotten_from_disk"], 1);
        assert_eq!(v["result"]["via"], "locked");
        // ロック中はダイアログを出さず、解錠もしない
        assert_eq!(f.prompts().len(), prompts);
        assert_eq!(f.mock.st().unlock_calls, 1);
        assert_eq!(sealed_ids(&f), vec!["other:v:1".to_string()]);
        // 解錠し直しても、消した鍵は戻らない
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(v["result"]["restored_keys"], 1);
        assert_eq!(
            code(&f.call(&decrypt_line(&f, "acc:v:1", "dev"))),
            "not_found"
        );
        assert_eq!(f.call(&decrypt_line(&f, "other:v:1", "dev"))["ok"], true);
    }

    #[test]
    fn forget_locked_refuses_sensitive_device_web_and_creator_keys() {
        let f = Fixture::new();
        let mut file = SealedFile::default();
        for (key_id, vault) in [
            ("acc:v:1", "dev"),
            ("acc:v:3", "dev"),
            ("acc:v:2", "prod"),
            ("acc:local", "serk:acc"),
            ("acc:x:local", "dev"),
            ("acc:w:0123456789abcdef", "dev"),
            ("acc:c:0123456789abcdef", "dev"),
        ] {
            file.keys.insert(
                key_id.to_string(),
                seal(&f.mock.luk, key_id, vault, &[7u8; 32]).unwrap(),
            );
        }
        f.mock.st().sealed = Some(file);
        let saves = f.mock.st().saves;
        // 高機密 Vault・端末鍵（Vault と key_id の両方の形）・:w:・:c: は、ロック中は承認なしで消せない
        for key_id in [
            "acc:v:2",
            "acc:local",
            "acc:x:local",
            "acc:w:0123456789abcdef",
            "acc:c:0123456789abcdef",
        ] {
            let v = f.call(&format!(
                r#"{{"v":1,"cmd":"forget_keys","key_ids":["{key_id}"]}}"#
            ));
            assert_eq!(code(&v), "locked", "{key_id}: {v}");
        }
        // 保護する鍵だけをまとめて選んだときも、何も消さずに断る
        let v = f.call(
            r#"{"v":1,"cmd":"forget_keys","key_ids":["acc:v:2","acc:local","acc:w:0123456789abcdef"]}"#,
        );
        assert_eq!(code(&v), "locked");
        assert_eq!(sealed_ids(&f).len(), 7);
        assert_eq!(f.mock.st().saves, saves);
        // 前置きで通常の :v: と保護する鍵が混ざったら、承認不要な :v: だけを消して成功する
        let v = f.call(r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        assert_eq!(v["result"]["forgotten"], 2, "{v}");
        assert_eq!(v["result"]["forgotten_from_disk"], 2);
        assert_eq!(v["result"]["was_locked"], true);
        assert_eq!(f.mock.st().saves, saves + 1);
        let left = sealed_ids(&f);
        for key_id in [
            "acc:v:2",
            "acc:local",
            "acc:x:local",
            "acc:w:0123456789abcdef",
            "acc:c:0123456789abcdef",
        ] {
            assert!(left.contains(&key_id.to_string()), "{key_id}: {left:?}");
        }
        assert_eq!(left.len(), 5);
    }

    #[test]
    fn forget_while_unlocked_removes_memory_and_file() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.store("acc:local", "serk:acc", true);
        f.store("acc:v:1", "dev", false);
        f.store("other:v:1", "dev", true);
        let v =
            f.call(r#"{"v":1,"cmd":"forget_keys","key_ids":["acc:local","acc:v:1","acc:none"]}"#);
        assert_eq!(v["result"]["forgotten"], 2);
        assert_eq!(v["result"]["forgotten_from_disk"], 1);
        assert_eq!(v["result"]["was_locked"], false);
        assert_eq!(v["result"]["via"], "session");
        assert!(f.prompts().is_empty());
        assert_eq!(sealed_ids(&f), vec!["other:v:1".to_string()]);
        assert_eq!(
            code(&f.call(&decrypt_line(&f, "acc:v:1", "dev"))),
            "not_found"
        );
        assert_eq!(
            f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["key_count"],
            1
        );
        // メモリだけの鍵しか対象に無ければ、ファイルは書かない
        f.store("acc:v:9", "dev", false);
        let saves = f.mock.st().saves;
        let v = f.call(r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        assert_eq!(v["result"]["forgotten"], 1);
        assert_eq!(f.mock.st().saves, saves);
    }

    #[test]
    fn forgetting_sensitive_keys_needs_approval() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.store("acc:v:1", "dev", true);
        f.approve(APPROVE_ONCE);
        f.store("acc:v:2", "prod", true);
        let line = r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:","declared_caller":{"pid":9,"command":"serk logout"},"intent":"logout"}"#;
        // 取り消されたら何も消さない
        assert_eq!(code(&f.call(line)), "denied");
        assert_eq!(sealed_ids(&f).len(), 2);
        let p = f.prompts().last().unwrap().clone();
        let m = p.message(false).to_string();
        assert!(m.contains("保存した鍵の削除"), "{m}");
        assert!(
            m.contains("承認が必要な Vault（1 件）: prod（本番）"),
            "{m}"
        );
        assert!(m.contains("削除する鍵の数: 2"), "{m}");
        assert!(m.contains("serk logout"), "{m}");
        assert!(m.contains("接続元プロセス（確認済み）: 555"), "{m}");
        assert!(p.timed.is_none());
        // 承認されたら消す
        f.approve(APPROVE_ONCE);
        let v = f.call(line);
        assert_eq!(v["result"]["forgotten"], 2);
        assert_eq!(v["result"]["via"], "prompt");
        assert!(sealed_ids(&f).is_empty());
        // 通常の Vault だけなら承認は要らない
        f.store("acc:v:3", "dev", false);
        let n = f.prompts().len();
        assert_eq!(f.call(line)["result"]["via"], "session");
        assert_eq!(f.prompts().len(), n);
    }

    #[test]
    fn forget_with_untrusted_policy_asks_even_for_normal_vaults() {
        let f = Fixture::with_policy_mac(false);
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.approve(APPROVE_ONCE);
        f.store("acc:v:1", "dev", true);
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#)),
            "denied"
        );
        assert!(
            f.prompts()
                .last()
                .unwrap()
                .message_body()
                .contains("承認ポリシー: 未承認")
        );
        assert_eq!(sealed_ids(&f).len(), 1);
    }

    #[test]
    fn forget_removes_unrestored_entries_while_unlocked() {
        let f = Fixture::new();
        let other = generate_unlock_key().unwrap();
        let mut file = SealedFile::default();
        file.keys.insert(
            "acc:lost".into(),
            seal(&other, "acc:lost", "dev", &[1u8; 32]).unwrap(),
        );
        file.keys.insert(
            "zz:lost".into(),
            seal(&other, "zz:lost", "dev", &[1u8; 32]).unwrap(),
        );
        f.mock.st().sealed = Some(file);
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        let v = f.call(r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        assert_eq!(v["result"]["forgotten"], 1);
        assert_eq!(sealed_ids(&f), vec!["zz:lost".to_string()]);
        assert_eq!(
            f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["unrestored_keys"],
            1
        );
        // 消した ID には、また預けられる
        assert_eq!(f.store("acc:lost", "dev", true)["ok"], true);
    }

    #[test]
    fn failed_save_keeps_keys_when_forgetting() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.store("acc:v:1", "dev", true);
        f.mock.st().fail_save = true;
        let v = f.call(r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        assert_eq!(code(&v), "internal");
        assert_eq!(f.call(&decrypt_line(&f, "acc:v:1", "dev"))["ok"], true);
        // ロック中も同じ
        f.call(r#"{"v":1,"cmd":"lock"}"#);
        let v = f.call(r#"{"v":1,"id":8,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        assert_eq!(code(&v), "internal");
        assert_eq!(v["id"], 8);
        assert_eq!(sealed_ids(&f).len(), 1);
    }

    #[test]
    fn unreadable_file_on_locked_forget_keeps_request_id() {
        let f = Fixture::new();
        f.mock.st().fail_load = true;
        let v = f.call(r#"{"v":1,"id":21,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        assert_eq!(code(&v), "internal");
        assert_eq!(v["id"], 21);
    }

    #[test]
    fn keys_added_during_forget_approval_are_kept() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.approve(APPROVE_ONCE);
        f.store("acc:v:2", "prod", true);
        // 承認ダイアログのあいだに、別の接続が同じ前置きの通常 Vault の鍵を預ける
        let svc = Arc::clone(&f.svc);
        f.mock.st().on_approve = Some(Box::new(move || {
            let line = format!(
                r#"{{"v":1,"cmd":"store_key","key_id":"acc:v:9","vault_id":"dev","material":"{KEY_B64}","persist":true}}"#
            );
            let (resp, _) =
                svc.handle_line(line.as_bytes(), &ConnectionInfo { pipe_client_pid: 2 });
            assert!(resp.error_code().is_none());
        }));
        f.approve(APPROVE_ONCE);
        let v = f.call(r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        assert_eq!(v["result"]["forgotten"], 1, "{v}");
        assert!(
            f.prompts()
                .last()
                .unwrap()
                .message_body()
                .contains("削除する鍵の数: 1")
        );
        // 画面に出ていなかった鍵は、メモリにもファイルにも残る
        assert_eq!(sealed_ids(&f), vec!["acc:v:9".to_string()]);
        assert_eq!(f.call(&decrypt_line(&f, "acc:v:9", "dev"))["ok"], true);
    }

    #[test]
    fn lock_during_forget_approval_keeps_sensitive_keys() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.approve(APPROVE_ONCE);
        f.store("acc:v:2", "prod", true);
        // ダイアログのあいだに鍵が足され、そのあとロックされる
        let svc = Arc::clone(&f.svc);
        f.mock.st().on_approve = Some(Box::new(move || {
            let line = format!(
                r#"{{"v":1,"cmd":"store_key","key_id":"acc:v:9","vault_id":"dev","material":"{KEY_B64}","persist":true}}"#
            );
            svc.handle_line(line.as_bytes(), &ConnectionInfo { pipe_client_pid: 2 });
            svc.wipe();
        }));
        f.approve(APPROVE_ONCE);
        let v = f.call(r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        // 承認のあとでも、ロックを境に承認は無効。高機密 Vault の鍵はロック中に消さない
        assert_eq!(code(&v), "locked");
        assert_eq!(
            sealed_ids(&f),
            vec!["acc:v:2".to_string(), "acc:v:9".to_string()]
        );
    }

    #[test]
    fn lock_during_forget_approval_still_removes_from_file() {
        // ポリシーが未承認なので、通常の Vault の鍵の削除も承認が要る
        let f = Fixture::with_policy_mac(false);
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.approve(APPROVE_ONCE);
        f.store("acc:v:2", "dev", true);
        let svc = Arc::clone(&f.svc);
        f.mock.st().on_approve = Some(Box::new(move || svc.wipe()));
        f.approve(APPROVE_ONCE);
        let v = f.call(r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        // 承認の要らない通常の Vault の鍵は、ロック中でもファイルから消す
        assert_eq!(v["result"]["forgotten"], 1);
        assert_eq!(v["result"]["was_locked"], true);
        assert!(sealed_ids(&f).is_empty());
    }

    #[test]
    fn unlock_racing_with_locked_forget_does_not_restore_forgotten_keys() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.store("acc:v:1", "dev", true);
        f.call(r#"{"v":1,"cmd":"lock"}"#);
        // 解錠のダイアログのあいだに、別の接続がロック中の削除をする
        let svc = Arc::clone(&f.svc);
        f.mock.st().on_unlock = Some(Box::new(move || {
            let (resp, _) = svc.handle_line(
                br#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#,
                &ConnectionInfo { pipe_client_pid: 2 },
            );
            assert!(resp.error_code().is_none());
        }));
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(v["result"]["restored_keys"], 0);
        assert!(sealed_ids(&f).is_empty());
    }

    #[test]
    fn largest_plaintext_round_trips_and_one_more_byte_is_refused() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.store("k", "dev", false);
        let pt: Vec<u8> = (0..MAX_PLAINTEXT_LEN).map(|i| (i % 251) as u8).collect();
        let line = format!(
            r#"{{"v":1,"cmd":"encrypt","key_id":"k","item_id":"big","revision":1,"plaintext":"{}","current_metadata":"{}"}}"#,
            B64.encode(&pt),
            // 最大のアイテムと一緒に送れる大きさのメタデータ
            serk_core::encrypt(
                &SymmetricKey::from_bytes([1; 32]),
                &vec![b'x'; 380 * 1024],
                &Aad::vault_metadata("dev")
            )
            .unwrap()
        );
        assert!(line.len() <= MAX_LINE_BYTES);
        let v = f.call(&line);
        let env = v["result"]["envelope"].as_str().unwrap().to_string();
        assert!(env.len() <= crate::protocol::MAX_ENVELOPE_LEN);
        let line = format!(
            r#"{{"v":1,"cmd":"decrypt","key_id":"k","item_id":"big","revision":1,"envelope":"{env}"}}"#
        );
        let (resp, _) = f
            .svc
            .handle_line(line.as_bytes(), &ConnectionInfo { pipe_client_pid: 1 });
        let out = resp.to_line();
        // 応答の 1 行を、上限つきの読み取りで読み戻せる
        let mut r = ZeroizingReader::new(&out[..]);
        let mut buf = Vec::new();
        assert_eq!(
            read_bounded_line(&mut r, MAX_LINE_BYTES, &mut buf).unwrap(),
            LineRead::Line
        );
        let v: Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(
            B64.decode(v["result"]["plaintext"].as_str().unwrap())
                .unwrap(),
            pt
        );
        // 1 バイト多い平文は断る
        let mut big = pt.clone();
        big.push(0);
        let line = format!(
            r#"{{"v":1,"cmd":"encrypt","key_id":"k","item_id":"big","revision":1,"plaintext":"{}","current_metadata":"{}"}}"#,
            B64.encode(&big),
            vault_metadata("dev", "開発用", &[1; 32])
        );
        let refused = f.call(&line);
        assert_eq!(code(&refused), "bad_request");
        assert!(
            refused.to_string().contains("plaintext must be"),
            "{refused}"
        );
    }

    #[test]
    fn ping_reports_limits() {
        let f = Fixture::new();
        let v = f.call(r#"{"v":1,"cmd":"ping"}"#);
        assert_eq!(v["result"]["max_plaintext_bytes"], MAX_PLAINTEXT_LEN);
        assert_eq!(v["result"]["max_line_bytes"], MAX_LINE_BYTES);
    }

    #[test]
    fn approve_policy_refuses_when_skipped_vaults_cannot_be_listed() {
        let mut cfg = PolicyConfig::default();
        for i in 0..=crate::engine::MAX_POLICY_SUMMARY_VAULTS {
            cfg.vaults
                .insert(format!("dev-{i}"), VaultPolicy::default());
        }
        let mock = Mock::new();
        let svc = Service::new(cfg, Some(b"{}".to_vec()), mock.clone());
        let conn = ConnectionInfo { pipe_client_pid: 1 };
        svc.handle_line(br#"{"v":1,"cmd":"unlock"}"#, &conn);
        mock.st().approvals.push(APPROVE_ONCE);
        let (resp, _) = svc.handle_line(br#"{"v":1,"cmd":"approve_policy"}"#, &conn);
        assert_eq!(resp.error_code(), Some(ErrorCode::BadRequest));
        // 承認ダイアログは出していない
        assert!(mock.st().prompts.is_empty());
        assert!(mock.st().policy_mac.is_none());
    }

    #[test]
    fn denied_responses_carry_the_reason() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.approve(APPROVE_ONCE);
        f.store("prod-key", "prod", false);
        let line = r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"read"}"#;
        for (reason, wire, text) in [
            (
                DenyReason::Rejected,
                "rejected",
                "承認ウィンドウで［拒否］が選ばれたか、画面が閉じられました",
            ),
            (
                DenyReason::Timeout,
                "timeout",
                "承認ウィンドウが 2 分で時間切れになりました",
            ),
            (
                DenyReason::NoWindow,
                "no_window",
                "承認ウィンドウを表示できませんでした",
            ),
            (
                DenyReason::HelloCanceled,
                "hello_canceled",
                "Windows Hello の本人確認がキャンセルされました",
            ),
        ] {
            f.approve(Approval::Denied(reason));
            let v = f.call(line);
            assert_eq!(code(&v), "denied");
            assert_eq!(v["error"]["reason"], wire);
            assert_eq!(v["error"]["message"], text);
        }
        // ポリシーの承認と鍵の削除でも、理由を返す
        let f = Fixture::with_policy_mac(false);
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.approve(Approval::Denied(DenyReason::Timeout));
        let v = f.call(r#"{"v":1,"cmd":"approve_policy"}"#);
        assert_eq!(v["error"]["reason"], "timeout");
        f.approve(APPROVE_ONCE);
        f.store("acc:v:1", "dev", true);
        f.approve(Approval::Denied(DenyReason::Rejected));
        let v = f.call(r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#);
        assert_eq!(v["error"]["reason"], "rejected");
    }

    /// 端末鍵（`serk:` の Vault）で Vault の名前の一覧を暗号化した envelope。
    fn sealed_names(f: &Fixture, json: &str) -> String {
        f.approve(APPROVE_ONCE);
        let pt = B64.encode(json.as_bytes());
        let v = f.call(&format!(
            r#"{{"v":1,"cmd":"encrypt","key_id":"acc:local","item_id":"vault-names","revision":0,"plaintext":"{pt}"}}"#
        ));
        v["result"]["envelope"].as_str().unwrap().to_string()
    }

    #[test]
    fn approve_policy_lists_vaults_outside_the_policy_with_declared_names() {
        let f = Fixture::with_policy_mac(false);
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        for (key, vault) in [
            ("acc:local", "serk:acc"),
            ("acc:v:1", "dev"),
            ("acc:v:2", "prod"),
        ] {
            f.approve(APPROVE_ONCE);
            assert_eq!(f.store(key, vault, true)["result"]["stored"], true);
        }
        // 端末鍵の操作は、Vault の操作として出さない
        let p = f.prompts();
        let m = p[0].message(false).to_string();
        assert!(m.starts_with("serk: デバイスの鍵の保存"), "{m}");
        assert!(!m.contains("Vault: serk:"), "{m}");
        assert!(!m.contains("高機密"), "{m}");
        let env = sealed_names(&f, r#"{"dev":"開発","prod":"偽の名前"}"#);
        let m = f.prompts().last().unwrap().message(false).to_string();
        assert!(m.starts_with("serk: Vault 名の一覧の暗号化"), "{m}");
        assert!(m.contains("対象: vault-names"), "{m}");

        f.approve(APPROVE_ONCE);
        let v = f.call(&format!(
            r#"{{"v":1,"cmd":"approve_policy","key_id":"acc:local","envelope":"{env}"}}"#
        ));
        assert_eq!(v["result"]["policy_trusted"], true, "{v}");
        // 復号した名前は応答に出さない
        assert!(!v.to_string().contains("開発"));
        let m = f.prompts().last().unwrap().message_body();
        assert!(
            m.contains("ロック解除中は承認なし（全 1 件）: dev（未確認: 開発）"),
            "{m}"
        );
        // ポリシーの一覧にある Vault は、ポリシーの名前を使う（申告で上書きしない）
        assert!(
            m.contains("毎回の承認（全 1 件）: prod（未確認: 本番）"),
            "{m}"
        );
        assert!(m.contains("うち一覧に無い Vault: 1 件"), "{m}");
        assert!(
            m.contains(
                "ロック解除中は承認なしのデバイスの鍵（Secret Key と Vault 名の一覧の暗号化。全 1 件）: serk:acc\n"
            ),
            "{m}"
        );
        assert!(m.contains(
            "一覧に無いデバイスの鍵（あとから保存する鍵を含む）: ロック解除中は承認なし"
        ));
    }

    #[test]
    fn approve_policy_ignores_names_sealed_with_a_vault_key() {
        let f = Fixture::with_policy_mac(false);
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.approve(APPROVE_ONCE);
        f.store("acc:v:1", "dev", true);
        // Vault の鍵で暗号化したものは、名前の一覧として復号しない
        let k = SymmetricKey::from_bytes([1u8; 32]);
        let env = serk_core::encrypt(&k, br#"{"dev":"x"}"#, &Aad::item("dev", "vault-names", 0))
            .unwrap()
            .to_string();
        f.approve(APPROVE_ONCE);
        let v = f.call(&format!(
            r#"{{"v":1,"cmd":"approve_policy","key_id":"acc:v:1","envelope":"{env}"}}"#
        ));
        assert_eq!(v["result"]["policy_trusted"], true, "{v}");
        let m = f.prompts().last().unwrap().message_body();
        assert!(
            m.contains("ロック解除中は承認なし（全 1 件）: dev\n"),
            "{m}"
        );
        assert!(!m.contains("申告"), "{m}");
        // key_id と envelope は揃えて渡す
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"approve_policy","key_id":"acc:v:1"}"#)),
            "bad_request"
        );
    }

    // ---------------------------------------------------------------------
    // サービスモード（ADR 0011）：署名での承認と、利用者ごとの状態
    // ---------------------------------------------------------------------

    use crate::approval::testing::{TestKey, key, other_key};
    use crate::approval::{ApprovalChallenge, CHOICE_ONCE};
    use crate::users::UserTable;

    const SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const SID_B: &str = "S-1-5-21-1111111111-2222222222-3333333333-1002";

    fn policy() -> PolicyConfig {
        let mut cfg = PolicyConfig {
            unlock_timeout: Duration::from_secs(900),
            max_grant: Duration::from_secs(300),
            ..PolicyConfig::default()
        };
        for (id, name) in [("prod", "本番"), ("prod2", "本番 2")] {
            cfg.vaults.insert(
                id.into(),
                VaultPolicy {
                    require_prompt_every_time: true,
                    display_name: Some(name.into()),
                    allow_timed_grant: false,
                    extension_accounts: Vec::new(),
                    expose_to_extension: false,
                },
            );
        }
        cfg
    }

    fn signed_service(
        mock: Mock,
        now: Arc<Mutex<Instant>>,
        k: &TestKey,
        sid: &str,
    ) -> Service<Mock> {
        Service::with_clock(
            policy(),
            Some(POLICY.to_vec()),
            mock,
            Box::new(move || *now.lock().unwrap()),
        )
        .into_signed(k.public(), sid.to_string(), 0, false)
        .unwrap()
    }

    struct Signed {
        svc: Service<Mock>,
        mock: Mock,
        now: Arc<Mutex<Instant>>,
    }

    impl Signed {
        fn new() -> Self {
            let mock = Mock::new();
            let now = Arc::new(Mutex::new(Instant::now()));
            let svc = signed_service(mock.clone(), now.clone(), key(), SID);
            Self { svc, mock, now }
        }

        /// 解錠の有効時間を `secs` 秒にする。
        fn with_unlock_timeout(secs: u64) -> Self {
            let mock = Mock::new();
            let now = Arc::new(Mutex::new(Instant::now()));
            let n = now.clone();
            let cfg = PolicyConfig {
                unlock_timeout: Duration::from_secs(secs),
                ..policy()
            };
            let svc = Service::with_clock(
                cfg,
                None,
                mock.clone(),
                Box::new(move || *n.lock().unwrap()),
            )
            .into_signed(key().public(), SID.to_string(), 0, false)
            .unwrap();
            Self { svc, mock, now }
        }

        fn advance(&self, secs: u64) {
            *self.now.lock().unwrap() += Duration::from_secs(secs);
        }

        fn send(&self, line: &str) -> Value {
            let (resp, ctl) = self
                .svc
                .handle_line(line.as_bytes(), &ConnectionInfo { pipe_client_pid: 7 });
            assert_eq!(ctl, Control::Continue);
            serde_json::from_slice(&resp.to_line_version(2)).unwrap()
        }

        /// 承認の要求を受け取る（`approval_required` でなければ落とす）。
        fn challenge(&self, line: &str) -> ApprovalChallenge {
            let v = self.send(line);
            challenge_of(&v)
        }

        /// 承認の要求を受け取り、`k` で `choice` を選んで署名し、送り直した応答を返す。
        fn approved(&self, line: &str, k: &TestKey, choice: &str) -> Value {
            let c = self.challenge(line);
            self.send(&with_proof(line, &c, k, choice))
        }

        fn unlock(&self) {
            let v = self.approved(r#"{"v":2,"cmd":"unlock"}"#, key(), CHOICE_ONCE);
            assert_eq!(v["result"]["unlocked"], true, "{v}");
        }
    }

    fn challenge_of(v: &Value) -> ApprovalChallenge {
        assert_eq!(v["v"], 2);
        assert_eq!(code(v), "approval_required", "{v}");
        let a = &v["error"]["approval"];
        ApprovalChallenge {
            request: a["request"].as_str().unwrap().to_string(),
            nonce: a["nonce"].as_str().unwrap().to_string(),
            choices: serde_json::from_value(a["choices"].clone()).unwrap(),
            expires_in_secs: a["expires_in_secs"].as_u64().unwrap(),
        }
    }

    fn with_proof(line: &str, c: &ApprovalChallenge, k: &TestKey, choice: &str) -> String {
        let p = k.approve(c, choice);
        let mut v: Value = serde_json::from_str(line).unwrap();
        v["approval"] = json!({
            "nonce": p.nonce,
            "choice": p.choice,
            "signature": B64.encode(&p.signature),
        });
        v.to_string()
    }

    fn request_of(c: &ApprovalChallenge) -> Value {
        serde_json::from_str(&c.request).unwrap()
    }

    // ---------------------------------------------------------------------
    // WebUI とのペアリング（#277）
    // ---------------------------------------------------------------------

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serk_core::webui_pairing::{BrowserPairing, BrowserResponse, CommitReply};

    fn account_of(scope: &Scope) -> ServerAccount {
        ServerAccount::from_origin(&scope.origin, &scope.account_id).unwrap()
    }

    const PAIR_ORIGIN: &str = "https://example.com";
    const PAIR_ACCOUNT: &str = "AQEBAQEBAQEBAQEBAQEBAQ";
    const PAIR_TAG: &str = "001122334455";
    const PAIR_REQUEST_ID: &str = "AAAAAAAAAAAAAAAAAAAAAA";

    fn b64url(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn pair_begin_line(origin: &str, account_id: &str, tag: &str, replace: bool) -> String {
        json!({
            "v": 2, "cmd": "local_pair_begin", "transfer_origin": origin,
            "transfer_account_id": account_id, "transfer_account_tag": tag,
            "replace_web_pairing": replace,
        })
        .to_string()
    }

    fn pair_commit_line(origin: &str, request_id: &str, commitment: &str) -> String {
        json!({
            "v": 2, "cmd": "pair_commit", "transfer_origin": origin,
            "pair_request_id": request_id, "pair_commitment": commitment,
        })
        .to_string()
    }

    fn pair_reveal_line(origin: &str, request_id: &str, public: &str, random: &str) -> String {
        json!({
            "v": 2, "cmd": "pair_reveal", "transfer_origin": origin,
            "pair_request_id": request_id, "pair_public": public, "pair_random": random,
        })
        .to_string()
    }

    fn pair_cancel_line(origin: &str, request_id: &str) -> String {
        json!({
            "v": 2, "cmd": "pair_cancel", "transfer_origin": origin,
            "pair_request_id": request_id,
        })
        .to_string()
    }

    fn pair_status_line(request_id: &str) -> String {
        json!({"v": 2, "cmd": "local_pair_status", "pair_request_id": request_id}).to_string()
    }

    fn pair_begin(
        f: &Signed,
        origin: &str,
        account_id: &str,
        tag: &str,
        replace: bool,
    ) -> (String, [u8; 32]) {
        let v = f.send(&pair_begin_line(origin, account_id, tag, replace));
        assert_eq!(v["ok"], true, "{v}");
        let request_id = v["result"]["request_id"].as_str().unwrap().to_string();
        assert_eq!(request_id.len(), 22);
        assert!(v["result"]["expires_at_ms"].as_u64().unwrap() > 0);
        let mut service_public = [0u8; 32];
        URL_SAFE_NO_PAD
            .decode_slice(
                v["result"]["service_public"].as_str().unwrap(),
                &mut service_public,
            )
            .unwrap();
        (request_id, service_public)
    }

    /// WebUI の側を作り、commit まで進める。
    struct Pairing {
        request_id: String,
        commit: CommitReply,
        response: BrowserResponse,
    }

    impl Pairing {
        fn reveal_line(&self, origin: &str) -> String {
            pair_reveal_line(
                origin,
                &self.request_id,
                &b64url(self.response.browser_public()),
                &b64url(self.response.browser_random()),
            )
        }

        fn receipt(&self, origin: &str, account_id: &str) -> String {
            self.response
                .pairing_key()
                .receipt(origin, account_id)
                .unwrap()
        }
    }

    fn pair_up_to_reveal(
        f: &Signed,
        origin: &str,
        account_id: &str,
        tag: &str,
        replace: bool,
    ) -> Pairing {
        let (request_id, service_public) = pair_begin(f, origin, account_id, tag, replace);
        let browser =
            BrowserPairing::begin(&request_id, origin, account_id, &service_public, replace)
                .unwrap();
        let v = f.send(&pair_commit_line(
            origin,
            &request_id,
            &b64url(browser.commitment()),
        ));
        assert_eq!(v["ok"], true, "{v}");
        let commit: CommitReply = serde_json::from_value(v["result"].clone()).unwrap();
        let response = browser.respond(&commit).unwrap();
        Pairing {
            request_id,
            commit,
            response,
        }
    }

    #[test]
    fn initial_pairing_keeps_the_existing_key_and_rejects_vault_key_transfers() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use serk_core::local_transfer::{PairingKey, Scope, Subject};
        let service = Signed::new();
        let origin = "https://example.com";
        let account_id = URL_SAFE_NO_PAD.encode([1; 16]);
        let local_tag = "a1a2a3a4a5a6";
        let first_key = PairingKey::generate().unwrap();
        let pair = |key: &PairingKey| {
            json!({
                "v": 2, "cmd": "local_pair", "transfer_origin": origin,
                "transfer_account_id": account_id, "transfer_account_tag": local_tag,
                "material": B64.encode(key.as_bytes()),
            })
            .to_string()
        };
        assert_eq!(service.challenge(&pair(&first_key)).choices, [CHOICE_ONCE]);
        assert!(service.mock.st().web_pairs.is_empty());
        let registered = service.approved(&pair(&first_key), key(), CHOICE_ONCE);
        first_key
            .verify_receipt(
                origin,
                &account_id,
                registered["result"]["receipt"].as_str().unwrap(),
            )
            .unwrap();
        assert!(
            service.approved(&pair(&first_key), key(), CHOICE_ONCE)["ok"]
                .as_bool()
                .unwrap()
        );
        assert_eq!(
            code(&service.approved(&pair(&PairingKey::generate().unwrap()), key(), CHOICE_ONCE)),
            "bad_request",
        );
        assert_eq!(
            service
                .mock
                .st()
                .web_pairs
                .values()
                .next()
                .unwrap()
                .as_bytes(),
            first_key.as_bytes()
        );

        let mut scope = Scope {
            origin: origin.to_owned(),
            account_id: account_id.clone(),
            account_key_id: "a1".repeat(16),
            subject: Subject::CreatorCheckpoint,
        };
        service.unlock();
        let begin = |scope: &Scope, tag: &str| {
            json!({
            "v": 2, "cmd": "local_transfer_begin", "transfer_scope": scope, "transfer_account_tag": tag,
        }).to_string()
        };
        assert_eq!(
            code(&service.send(&begin(&scope, "a1a2a3a4a5aa"))),
            "not_found"
        );
        assert_eq!(service.send(&begin(&scope, local_tag))["ok"], true);
        scope.subject = Subject::VaultKey {
            vault_id: "prod".into(),
            generation: 1,
            key_epoch: 2,
        };
        assert_eq!(
            code(&service.send(&begin(&scope, local_tag))),
            "unsupported"
        );
        let new_key = PairingKey::generate().unwrap();
        let plain = pair(&new_key);
        let challenge = service.challenge(&plain);
        let mut replacement: Value = serde_json::from_str(&plain).unwrap();
        replacement["replace_web_pairing"] = json!(true);
        let replacement = replacement.to_string();
        assert_ne!(
            service.send(&with_proof(&replacement, &challenge, key(), CHOICE_ONCE))["ok"],
            true
        );
        assert_eq!(
            service.approved(&replacement, key(), CHOICE_ONCE)["ok"],
            true
        );
        assert_eq!(
            code(&service.approved(&replacement, key(), CHOICE_ONCE)),
            "bad_request"
        );
        assert_eq!(service.approved(&plain, key(), CHOICE_ONCE)["ok"], true);
        assert_eq!(
            service
                .mock
                .st()
                .web_pairs
                .values()
                .next()
                .unwrap()
                .as_bytes(),
            new_key.as_bytes()
        );
    }

    #[test]
    fn local_transfer_requires_the_paired_browser_and_one_time_windows_approval() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use serk_core::local_transfer::{Offer, PairingKey, Scope, Subject, web_vault_key_id};
        use std::time::{SystemTime, UNIX_EPOCH};

        let service = Signed::new();
        let origin = "https://example.com";
        let account_id = URL_SAFE_NO_PAD.encode([1; 16]);
        let local_tag = "a1a2a3a4a5a6";
        let pairing = PairingKey::generate().unwrap();
        let pair = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": origin,
            "transfer_account_id": account_id, "transfer_account_tag": local_tag,
            "material": B64.encode(pairing.as_bytes()),
        })
        .to_string();
        assert_eq!(service.challenge(&pair).choices, [CHOICE_ONCE]);
        assert!(service.mock.st().web_pairs.is_empty());
        let confirmed = service.approved(&pair, key(), CHOICE_ONCE);
        let receipt = confirmed["result"]["receipt"].as_str().unwrap();
        pairing
            .verify_receipt(origin, &account_id, receipt)
            .unwrap();
        let mut replacement: Value = serde_json::from_str(&pair).unwrap();
        let other = PairingKey::generate().unwrap();
        replacement["material"] = json!(B64.encode(other.as_bytes()));
        assert_eq!(
            code(&service.approved(&replacement.to_string(), key(), CHOICE_ONCE)),
            "bad_request"
        );
        assert_eq!(
            service.approved(&pair, key(), CHOICE_ONCE)["result"]["receipt"],
            receipt
        );

        service.unlock();
        let scope = Scope {
            origin: origin.to_owned(),
            account_id,
            account_key_id: "a1".repeat(16),
            subject: Subject::VaultKey {
                vault_id: "prod".into(),
                generation: 1,
                key_epoch: 2,
            },
        };
        let mut begin = json!({
            "v": 2, "cmd": "local_vault_deposit_begin", "transfer_scope": scope,
            "transfer_account_tag": "a1a2a3a4a5aa",
        });
        assert_eq!(code(&service.send(&begin.to_string())), "not_found");
        begin["transfer_account_tag"] = json!(local_tag);
        let offered = service.send(&begin.to_string());
        let offer: Offer = serde_json::from_value(offered["result"]["offer"].clone()).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let reply = offer.respond(&pairing, &scope, now, &[42; 32]).unwrap();
        let finish =
            json!({"v": 2, "cmd": "local_transfer_finish", "transfer_reply": reply}).to_string();
        let mut forged: Value = serde_json::from_str(&finish).unwrap();
        forged["transfer_reply"]["authentication"] = json!(URL_SAFE_NO_PAD.encode([0; 32]));
        assert_eq!(code(&service.send(&forged.to_string())), "denied");
        assert!(service.mock.st().sealed.is_none());
        let challenge = service.challenge(&finish);
        assert_eq!(request_of(&challenge)["subject"]["kind"], "local_transfer");
        let approved = with_proof(&finish, &challenge, key(), CHOICE_ONCE);
        assert_eq!(service.send(&approved)["result"]["approved"], true);
        assert!(service.mock.st().sealed.is_none());
        assert_eq!(code(&service.send(&approved)), "not_found");
        let commit =
            json!({"v": 2, "cmd": "local_transfer_commit", "request_nonce": reply.request_id})
                .to_string();
        assert_eq!(service.send(&commit)["result"]["stored"], true);
        assert_eq!(code(&service.send(&commit)), "not_found");
        let key_id = web_vault_key_id(&account_of(&scope), local_tag, "prod", 1, 2);
        assert!(
            service
                .mock
                .st()
                .sealed
                .as_ref()
                .unwrap()
                .keys
                .contains_key(&key_id)
        );
    }

    // ---------------------------------------------------------------------
    // WebUI から預けた鍵の記録（#271。ADR 0020 の「記録の守り方」「保存の順」「記録を消す時」）
    // ---------------------------------------------------------------------

    const DEP_TAG: &str = "a1a2a3a4a5a6";

    /// WebUI とのペアリングを済ませ、ペアリングの鍵とアカウント ID を返す（`unlock` はしない）。
    fn web_pair(f: &Signed) -> (serk_core::local_transfer::PairingKey, String) {
        use serk_core::local_transfer::PairingKey;
        let account_id = URL_SAFE_NO_PAD.encode([1; 16]);
        let pairing = PairingKey::generate().unwrap();
        let pair = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": PAIR_ORIGIN,
            "transfer_account_id": account_id, "transfer_account_tag": DEP_TAG,
            "material": B64.encode(pairing.as_bytes()),
        })
        .to_string();
        assert_eq!(f.approved(&pair, key(), CHOICE_ONCE)["ok"], true);
        (pairing, account_id)
    }

    /// 預託を承認まで進め、`local_transfer_commit` の前に止める（承認済みの預託が残る）。
    #[allow(clippy::too_many_arguments)]
    fn web_deposit_approved(
        f: &Signed,
        pairing: &serk_core::local_transfer::PairingKey,
        account_id: &str,
        vault: &str,
        generation: u64,
        key_epoch: u64,
        key_bytes: u8,
    ) -> String {
        use serk_core::local_transfer::{Offer, Scope, Subject};
        use std::time::{SystemTime, UNIX_EPOCH};
        let scope = Scope {
            origin: PAIR_ORIGIN.to_owned(),
            account_id: account_id.to_owned(),
            account_key_id: "a1".repeat(16),
            subject: Subject::VaultKey {
                vault_id: vault.into(),
                generation,
                key_epoch,
            },
        };
        let begin = json!({
            "v": 2, "cmd": "local_vault_deposit_begin", "transfer_scope": scope,
            "transfer_account_tag": DEP_TAG,
        });
        let offered = f.send(&begin.to_string());
        let offer: Offer = serde_json::from_value(offered["result"]["offer"].clone()).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let reply = offer
            .respond(pairing, &scope, now, &[key_bytes; 32])
            .unwrap();
        let finish =
            json!({"v": 2, "cmd": "local_transfer_finish", "transfer_reply": reply}).to_string();
        assert_eq!(
            f.approved(&finish, key(), CHOICE_ONCE)["result"]["approved"],
            true
        );
        reply.request_id
    }

    /// 預託を承認まで進め、`local_transfer_commit` の応答を返す。
    #[allow(clippy::too_many_arguments)]
    fn web_deposit(
        f: &Signed,
        pairing: &serk_core::local_transfer::PairingKey,
        account_id: &str,
        vault: &str,
        generation: u64,
        key_epoch: u64,
        key_bytes: u8,
    ) -> Value {
        let request_id = web_deposit_approved(
            f, pairing, account_id, vault, generation, key_epoch, key_bytes,
        );
        f.send(
            &json!({"v": 2, "cmd": "local_transfer_commit", "request_nonce": request_id})
                .to_string(),
        )
    }

    fn open_records(f: &Signed) -> crate::key_records::KeyRecords {
        let sealed = f.mock.st().key_records.clone().unwrap();
        sealed.open(&f.mock.luk).unwrap()
    }

    fn deposit_key_id(vault: &str, generation: i64, key_epoch: i64) -> String {
        serk_core::local_transfer::web_vault_key_id(
            crate::engine::test_account(),
            DEP_TAG,
            vault,
            generation,
            key_epoch,
        )
    }

    #[test]
    fn web_deposit_saves_a_record_before_the_key() {
        // ADR 0020 の「記録の中身」「保存の順」
        let f = Signed::new();
        let (pairing, account_id) = web_pair(&f);
        f.unlock();
        let v = web_deposit(&f, &pairing, &account_id, "dev", 3, 4, 42);
        assert_eq!(v["result"]["stored"], true, "{v}");
        let key_id = deposit_key_id("dev", 3, 4);
        let records = open_records(&f);
        assert_eq!(records.records.len(), 1);
        let r = &records.records[&key_id];
        assert_eq!(r.origin, PAIR_ORIGIN);
        assert_eq!(r.account_id, account_id);
        assert_eq!(r.account_tag, DEP_TAG);
        assert_eq!(r.vault_id, "dev");
        assert_eq!((r.generation, r.key_epoch), (3, 4));
        assert_eq!(r.route, crate::key_records::RecordRoute::WebDeposit);
        assert!(r.verify_mac(&f.mock.luk, &key_id, &[42; 32]));
        assert!(!r.verify_mac(&f.mock.luk, &key_id, &[43; 32]));
        let log = f.mock.st().save_log.clone();
        let rec = log.iter().position(|s| *s == "records").unwrap();
        let keys = log.iter().position(|s| *s == "keys").unwrap();
        assert!(rec < keys, "{log:?}");
    }

    #[test]
    fn service_shutdown_clears_approved_local_transfers() {
        let f = Signed::new();
        let (pairing, account_id) = web_pair(&f);
        f.unlock();
        // commit の前は、承認済みの預託（受け取った平文の鍵）が残っている
        let request_id = web_deposit_approved(&f, &pairing, &account_id, "dev", 1, 1, 42);
        // サービスモードの shutdown は止まらずにロックし、承認済みの預託の平文の鍵も消す
        let v = f.send(r#"{"v":2,"cmd":"shutdown"}"#);
        assert_eq!(v["result"]["shutting_down"], false);
        assert_eq!(v["result"]["locked"], true);
        let commit = json!({"v": 2, "cmd": "local_transfer_commit", "request_nonce": request_id})
            .to_string();
        // 消えていれば、承認済みの預託は無い（残っていれば、ロックで denied になる）
        assert_eq!(code(&f.send(&commit)), "not_found");
    }

    #[test]
    fn web_deposit_stores_no_key_when_the_record_cannot_be_saved() {
        // ADR 0020 の「保存の順」（記録が先。保存できなければ鍵を預からない）
        let f = Signed::new();
        let (pairing, account_id) = web_pair(&f);
        f.unlock();
        f.mock.st().fail_records_save = true;
        let v = web_deposit(&f, &pairing, &account_id, "dev", 1, 1, 42);
        assert_ne!(v["ok"], true, "{v}");
        assert!(f.mock.st().sealed.is_none());
        assert!(f.mock.st().save_log.is_empty());
    }

    #[test]
    fn web_deposit_leaves_only_the_record_when_the_key_cannot_be_saved() {
        // ADR 0020 の「保存の順」（鍵の保存に失敗しても、記録だけが残る。鍵が無いので拡張へは渡らない）
        let f = Signed::new();
        let (pairing, account_id) = web_pair(&f);
        f.unlock();
        f.mock.st().fail_save = true;
        let v = web_deposit(&f, &pairing, &account_id, "dev", 1, 1, 42);
        assert_ne!(v["ok"], true, "{v}");
        assert!(f.mock.st().sealed.is_none());
        assert_eq!(open_records(&f).records.len(), 1);
    }

    /// 預かっている鍵と違う鍵が届いたら、記録も鍵も変えない。
    #[test]
    fn web_deposit_of_a_different_key_keeps_the_record_and_the_key() {
        let f = Signed::new();
        let (pairing, account_id) = web_pair(&f);
        f.unlock();
        assert_eq!(
            web_deposit(&f, &pairing, &account_id, "dev", 1, 1, 42)["ok"],
            true
        );
        let before = open_records(&f);
        let saves = f.mock.st().save_log.len();
        let v = web_deposit(&f, &pairing, &account_id, "dev", 1, 1, 43);
        assert_eq!(code(&v), "bad_request");
        assert_eq!(f.mock.st().save_log.len(), saves);
        assert_eq!(open_records(&f), before);
        let key_id = deposit_key_id("dev", 1, 1);
        assert!(before.records[&key_id].verify_mac(&f.mock.luk, &key_id, &[42; 32]));
    }

    #[test]
    fn web_deposit_does_not_overwrite_records_it_cannot_read() {
        // ADR 0020 の 41（読めない記録を、空のもので上書きしない）
        let f = Signed::new();
        let (pairing, account_id) = web_pair(&f);
        f.unlock();
        f.mock.st().fail_records_load = true;
        let v = web_deposit(&f, &pairing, &account_id, "dev", 1, 1, 42);
        assert_ne!(v["ok"], true, "{v}");
        assert!(f.mock.st().key_records.is_none());
        assert!(f.mock.st().sealed.is_none());
        f.mock.st().fail_records_load = false;
        // 別のアンロック鍵で封印した記録
        let other = crate::sealed::generate_unlock_key().unwrap();
        let foreign = crate::key_records::KeyRecords::default()
            .seal(&other)
            .unwrap();
        f.mock.st().key_records = Some(foreign.clone());
        let v = web_deposit(&f, &pairing, &account_id, "dev", 1, 1, 42);
        assert_ne!(v["ok"], true, "{v}");
        assert_eq!(f.mock.st().key_records, Some(foreign));
        assert!(f.mock.st().sealed.is_none());
    }

    #[test]
    fn web_deposit_keeps_the_records_of_other_vaults() {
        let f = Signed::new();
        let (pairing, account_id) = web_pair(&f);
        f.unlock();
        assert_eq!(
            web_deposit(&f, &pairing, &account_id, "dev", 1, 1, 42)["result"]["stored"],
            true
        );
        assert_eq!(
            web_deposit(&f, &pairing, &account_id, "dev2", 1, 1, 43)["result"]["stored"],
            true
        );
        let records = open_records(&f);
        assert!(records.records.contains_key(&deposit_key_id("dev", 1, 1)));
        assert!(records.records.contains_key(&deposit_key_id("dev2", 1, 1)));
    }

    #[test]
    fn store_key_does_not_write_records() {
        let f = Signed::new();
        f.unlock();
        let line = STORE_PROD.replace("prod", "dev");
        assert_eq!(f.send(&line)["ok"], true);
        assert!(f.mock.st().key_records.is_none());
        assert_eq!(f.mock.st().save_log, ["keys"]);
    }

    #[test]
    fn forgetting_a_web_deposited_key_removes_its_record() {
        // ADR 0020 の「記録を消す時」（解錠中の削除）
        let f = Signed::new();
        let (pairing, account_id) = web_pair(&f);
        f.unlock();
        web_deposit(&f, &pairing, &account_id, "dev", 1, 1, 42);
        web_deposit(&f, &pairing, &account_id, "dev2", 1, 1, 43);
        let id = deposit_key_id("dev", 1, 1);
        let v = f.send(&json!({"v": 2, "cmd": "forget_keys", "key_ids": [id]}).to_string());
        assert_eq!(v["result"]["forgotten"], 1, "{v}");
        let records = open_records(&f);
        assert!(!records.records.contains_key(&id));
        assert!(records.records.contains_key(&deposit_key_id("dev2", 1, 1)));
    }

    #[test]
    fn a_record_whose_key_was_lost_while_locked_is_removed_at_unlock() {
        // ADR 0020 の「記録を消す時」（ロック中は記録を書き換えられないので、次の解錠で消す）
        let f = Signed::new();
        let (pairing, account_id) = web_pair(&f);
        f.unlock();
        web_deposit(&f, &pairing, &account_id, "dev", 1, 1, 42);
        let id = deposit_key_id("dev", 1, 1);
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        // :w: の鍵は、ロック中は承認なしで消せない
        let v = f.send(&json!({"v": 2, "cmd": "forget_keys", "key_ids": [id]}).to_string());
        assert_eq!(code(&v), "locked", "{v}");
        assert_eq!(open_records(&f).records.len(), 1);
        // 鍵がロック中に無くなったら（ファイルの破損など）、次の解錠で記録を消す
        f.mock.st().sealed.as_mut().unwrap().keys.remove(&id);
        let saves = f.mock.st().save_log.len();
        f.unlock();
        assert!(open_records(&f).records.is_empty());
        assert_eq!(f.mock.st().save_log.len(), saves + 1);
        // 消すものが無ければ、書かない
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        f.unlock();
        assert_eq!(f.mock.st().save_log.len(), saves + 1);
    }

    #[test]
    fn a_record_of_a_key_that_could_not_be_restored_is_kept() {
        // 復元できなかった鍵がある key_id の記録は消さない
        let f = Signed::new();
        let (pairing, account_id) = web_pair(&f);
        f.unlock();
        web_deposit(&f, &pairing, &account_id, "dev", 1, 1, 42);
        let id = deposit_key_id("dev", 1, 1);
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        f.mock
            .st()
            .sealed
            .as_mut()
            .unwrap()
            .keys
            .get_mut(&id)
            .unwrap()
            .ciphertext = B64.encode([0u8; 48]);
        f.unlock();
        assert_eq!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["unrestored_keys"],
            1
        );
        assert!(open_records(&f).records.contains_key(&id));
    }

    const STORE_PROD: &str = r#"{"v":2,"cmd":"store_key","key_id":"p","vault_id":"prod","material":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","persist":true,"grant_secs":300}"#;

    fn prod_decrypt_line(env: &str) -> String {
        format!(
            r#"{{"v":2,"cmd":"decrypt","key_id":"p","item_id":"db","revision":1,"envelope":"{env}","grant_secs":300}}"#
        )
    }

    fn prod_envelope(item: &str, pt: &[u8]) -> String {
        let k = SymmetricKey::from_bytes([1u8; 32]);
        serk_core::encrypt(&k, pt, &Aad::item("prod", item, 1))
            .unwrap()
            .to_string()
    }

    #[test]
    fn creator_key_states_are_saved_after_revocations_and_only_for_the_current_pin_and_pairing() {
        use serk_core::local_transfer::{
            CreatorSignerState, CreatorStatesResponse, Offer, PairingKey,
        };

        let signed = Signed::new();
        signed.unlock();
        let account_id = "AAAAAAAAAAAAAAAAAAAAAA";
        let tag = "001122334455";
        let origin = "https://example.com";
        let account_key_id = "a".repeat(32);
        let pairing = PairingKey::generate().unwrap();
        let pair = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": origin,
            "transfer_account_id": account_id, "transfer_account_tag": tag,
            "material": B64.encode(pairing.as_bytes()),
        });
        assert_eq!(
            signed.approved(&pair.to_string(), key(), CHOICE_ONCE)["ok"],
            true
        );
        let pin = CreatorRegistryPin {
            account_id: account_id.into(),
            account_key_id: account_key_id.clone(),
            version: 2,
            digest: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]),
        };
        let checkpoint_scope = Scope {
            origin: origin.into(),
            account_id: account_id.into(),
            account_key_id: account_key_id.clone(),
            subject: TransferSubject::CreatorCheckpoint,
        };
        let generation = signed.svc.core().generation(signed.svc.now()).unwrap();
        signed
            .svc
            .accept_creator_checkpoint(
                &checkpoint_scope,
                generation,
                &serde_json::to_vec(&pin).unwrap(),
                "",
                0,
            )
            .unwrap();
        signed.mock.st().state_save_log.clear();

        let active = "b".repeat(32);
        let revoked = "c".repeat(32);
        let mut states_scope = checkpoint_scope.clone();
        states_scope.subject = TransferSubject::CreatorKeyStates {
            signer_ids: vec![active.clone(), revoked.clone()],
        };
        let states = CreatorStatesResponse {
            registry: pin.clone(),
            states: BTreeMap::from([
                (active.clone(), CreatorSignerState::Active),
                (revoked.clone(), CreatorSignerState::Revoked),
            ]),
        };
        let now_ms = crate::service::local_transfer::now_ms();
        let pairing_id = pairing.service_id(origin, account_id).unwrap();
        let numbers = signed.mock.st().pairing_numbers.clone();
        let slot = serk_core::local_transfer::pairing_slot(origin, account_id).unwrap();
        let pairing_number = numbers.current(&slot);

        // 古い版・別ダイジェスト・前のペアリング・前の Account Key の応答は受け付けない
        let mut older = states.clone();
        older.registry.version = 1;
        assert_eq!(
            signed
                .svc
                .install_creator_states(
                    None,
                    &checkpoint_scope,
                    &states_scope,
                    tag,
                    generation,
                    &pairing_id,
                    pairing_number,
                    &pin,
                    &older,
                )
                .error_code(),
            Some(ErrorCode::BadRequest)
        );
        let mut other_digest = states.clone();
        other_digest.registry.digest =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([8u8; 32]);
        assert_eq!(
            signed
                .svc
                .install_creator_states(
                    None,
                    &checkpoint_scope,
                    &states_scope,
                    tag,
                    generation,
                    &pairing_id,
                    pairing_number,
                    &pin,
                    &other_digest,
                )
                .error_code(),
            Some(ErrorCode::BadRequest)
        );
        assert_eq!(
            signed
                .svc
                .install_creator_states(
                    None,
                    &checkpoint_scope,
                    &states_scope,
                    tag,
                    generation,
                    "old-pairing",
                    pairing_number,
                    &pin,
                    &states,
                )
                .error_code(),
            Some(ErrorCode::Denied)
        );
        let mut previous_account = pin.clone();
        previous_account.account_key_id = "0".repeat(32);
        assert_eq!(
            signed
                .svc
                .install_creator_states(
                    None,
                    &checkpoint_scope,
                    &states_scope,
                    tag,
                    generation,
                    &pairing_id,
                    pairing_number,
                    &previous_account,
                    &states,
                )
                .error_code(),
            Some(ErrorCode::BadRequest)
        );
        assert!(signed.mock.st().state_save_log.is_empty());

        // 正しい応答は 失効一覧 → 状態 → 控え の順に保存する
        let ok = signed.svc.install_creator_states(
            None,
            &checkpoint_scope,
            &states_scope,
            tag,
            generation,
            &pairing_id,
            pairing_number,
            &pin,
            &states,
        );
        assert_eq!(ok.error_code(), None, "{ok:?}");
        assert_eq!(
            signed.mock.st().state_save_log,
            ["revocations", "states", "checkpoint", "records"]
        );
        let unlock_key = signed.mock.luk.clone();
        let saved = signed
            .mock
            .st()
            .creator_key_states
            .clone()
            .unwrap()
            .open(&unlock_key)
            .unwrap();
        assert!(saved.is_revoked(origin, account_id, &account_key_id, &revoked));
        assert!(saved.is_active(
            &unlock_key,
            &active,
            &checkpoint_scope,
            &pin,
            &pairing_id,
            pairing_number,
            true
        ));
        assert!(!saved.is_active(
            &unlock_key,
            &revoked,
            &checkpoint_scope,
            &pin,
            &pairing_id,
            pairing_number,
            true
        ));
        // 前のペアリングで届いたものは「有効」にならない
        assert!(!saved.is_active(
            &unlock_key,
            &active,
            &checkpoint_scope,
            &pin,
            "old-pairing",
            pairing_number,
            false
        ));

        // 新用途の要求では、失効一覧にある ID は聞かない
        let mut records = crate::key_records::KeyRecords::default();
        for (i, signer_id) in [&active, &revoked].iter().enumerate() {
            let key_id = format!("{tag}:c:{:032x}", i + 1);
            records.records.insert(
                key_id.clone(),
                crate::key_records::KeyRecord {
                    origin: origin.into(),
                    account_id: account_id.into(),
                    account_tag: tag.into(),
                    vault_id: format!("vault-{i}"),
                    generation: 1,
                    key_epoch: 1,
                    route: crate::key_records::RecordRoute::CreatorVerified,
                    pairing_id: pairing_id.clone(),
                    pairing_number,
                    mac: B64.encode(crate::key_records::record_mac(
                        &unlock_key,
                        &key_id,
                        &format!("vault-{i}"),
                        &[9u8; 32],
                    )),
                    creator: Some(crate::key_records::CreatorMetadata {
                        account_key_id: account_key_id.clone(),
                        recipient_key_id: "a".repeat(32),
                        recipient_key_epoch: 1,
                        signing_key_id: (*signer_id).clone(),
                        wrapped_key_sha256: [7u8; 32],
                        registry_version: 2,
                        registry_digest: [7u8; 32],
                        state: crate::key_records::CreatorState::Verified,
                    }),
                },
            );
        }
        signed.mock.st().key_records = Some(records.seal(&unlock_key).unwrap());
        let begin = json!({
            "v": 2, "cmd": "local_creator_key_states_begin",
            "transfer_scope": checkpoint_scope, "transfer_account_tag": tag,
        });
        let result = signed.send(&begin.to_string());
        let offer: Offer = serde_json::from_value(result["result"]["offer"].clone()).unwrap();
        assert_eq!(
            offer.request.scope.subject,
            TransferSubject::CreatorKeyStates {
                signer_ids: vec![active.clone()],
            }
        );
        let single = CreatorStatesResponse {
            registry: pin.clone(),
            states: BTreeMap::from([(active.clone(), CreatorSignerState::Active)]),
        };
        let reply = offer
            .respond(
                &pairing,
                &offer.request.scope,
                now_ms + 1,
                &single.to_vec().unwrap(),
            )
            .unwrap();
        let finish = json!({
            "v": 2, "cmd": "local_checkpoint_finish",
            "transfer_origin": origin, "transfer_reply": reply,
        });
        assert_eq!(
            signed.approved(&finish.to_string(), key(), CHOICE_ONCE)["result"]["stored"],
            true
        );
    }

    /// `CreatorRegistrationKeyStates` の受取先登録が `creator_lock` を二重取得せずに終わり、
    /// 失効一覧 → 状態 → チェックポイント控え の順に保存される（レビューのデッドロックの回帰）。
    #[test]
    fn creator_registration_key_states_finish_saves_states_without_deadlock() {
        use serk_core::local_transfer::{
            CreatorRegistrationKeyStatesPayload, CreatorSignerState, CreatorStatesResponse, Offer,
            PairingKey,
        };
        use serk_core::vault_creation::{VaultReceiptKey, VaultRecipient};

        let signed = Signed::new();
        signed.unlock();
        let origin = "https://example.com";
        let account_id = "AAAAAAAAAAAAAAAAAAAAAA";
        let tag = "001122334455";
        let account_key_id = "a".repeat(32);
        let pairing = PairingKey::generate().unwrap();
        let pair = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": origin,
            "transfer_account_id": account_id, "transfer_account_tag": tag,
            "material": B64.encode(pairing.as_bytes()),
        });
        assert_eq!(
            signed.approved(&pair.to_string(), key(), CHOICE_ONCE)["ok"],
            true
        );
        let enrolled = signed
            .mock
            .creator_enrollment(account_id, &[0; 32], true)
            .unwrap();
        let checkpoint = CreatorRegistryPin {
            account_id: account_id.into(),
            account_key_id: account_key_id.clone(),
            version: 2,
            digest: URL_SAFE_NO_PAD.encode([7u8; 32]),
        };
        let recipient = serk_core::account_encryption::AccountEncryptionSecret::generate().unwrap();
        let setup = CreatorSetup {
            scope: Scope {
                origin: origin.into(),
                account_id: account_id.into(),
                account_key_id: account_key_id.clone(),
                subject: TransferSubject::CreatorCheckpoint,
            },
            account_tag: tag.into(),
            recipient: VaultRecipient {
                key_id: "22".repeat(16),
                generation: 2,
                public_key: URL_SAFE_NO_PAD.encode(recipient.public_key()),
            },
            checkpoint: checkpoint.clone(),
            signer_id: enrolled.signer_id.clone(),
            receipt_public_key: VaultReceiptKey::derive(&[9; 32]).unwrap().public_key(),
        };
        let active = "b".repeat(32);
        let revoked = "c".repeat(32);
        let state_scope = Scope {
            origin: origin.into(),
            account_id: account_id.into(),
            account_key_id: account_key_id.clone(),
            subject: TransferSubject::CreatorRegistrationKeyStates {
                account_tag: tag.into(),
                signer_id: enrolled.signer_id.clone(),
                service_id: enrolled.service_id,
                public_key: enrolled.public_key,
                initialize: true,
                signer_ids: vec![active.clone(), revoked.clone()],
            },
        };
        let begun = signed.send(
            &json!({
                "v": 2, "cmd": "local_transfer_begin", "transfer_scope": state_scope,
                "transfer_account_tag": tag,
            })
            .to_string(),
        );
        assert_eq!(begun["ok"], true, "{begun}");
        let offer: Offer = serde_json::from_value(begun["result"]["offer"].clone()).unwrap();
        let states = CreatorStatesResponse {
            registry: checkpoint.clone(),
            states: BTreeMap::from([
                (active.clone(), CreatorSignerState::Active),
                (revoked.clone(), CreatorSignerState::Revoked),
            ]),
        };
        let payload = CreatorRegistrationKeyStatesPayload { setup, states };
        let reply = offer
            .respond(
                &pairing,
                &offer.request.scope,
                offer.request.expires_at_ms - 1,
                &payload.to_vec().unwrap(),
            )
            .unwrap();
        let finish = json!({
            "v": 2, "cmd": "local_transfer_finish", "transfer_reply": reply,
        });
        let result = signed.approved(&finish.to_string(), key(), CHOICE_ONCE);
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(result["result"]["stored"], true, "{result}");
        assert_eq!(
            signed.mock.st().state_save_log,
            ["revocations", "states", "checkpoint", "records"]
        );
        let identity = (
            origin.to_owned(),
            account_id.to_owned(),
            account_key_id.clone(),
        );
        assert_eq!(
            signed.mock.st().checkpoints.get(&identity),
            Some(&checkpoint)
        );
        let unlock_key = signed.mock.luk.clone();
        let pairing_id = pairing.service_id(origin, account_id).unwrap();
        let slot = serk_core::local_transfer::pairing_slot(origin, account_id).unwrap();
        let pairing_number = signed.mock.st().pairing_numbers.current(&slot);
        let saved = signed
            .mock
            .st()
            .creator_key_states
            .clone()
            .unwrap()
            .open(&unlock_key)
            .unwrap();
        assert!(saved.is_revoked(origin, account_id, &account_key_id, &revoked));
        let checkpoint_scope = Scope {
            subject: TransferSubject::CreatorCheckpoint,
            ..state_scope.clone()
        };
        assert!(saved.is_active(
            &unlock_key,
            &active,
            &checkpoint_scope,
            &checkpoint,
            &pairing_id,
            pairing_number,
            true
        ));
        assert!(!saved.is_active(
            &unlock_key,
            &revoked,
            &checkpoint_scope,
            &checkpoint,
            &pairing_id,
            pairing_number,
            true
        ));
    }

    #[test]
    fn checkpoint_begin_requires_a_single_current_pairing() {
        use serk_core::local_transfer::Offer;

        let signed = Signed::new();
        signed.unlock();
        let account_id = "AAAAAAAAAAAAAAAAAAAAAA";
        let origin = "https://example.com";
        let account_key_id = "a".repeat(32);
        let begin = json!({
            "v": 2, "cmd": "checkpoint_begin", "transfer_origin": origin,
            "transfer_account_id": account_id, "account_key_id": account_key_id,
        })
        .to_string();
        let none = signed.send(&begin);
        assert_eq!(code(&none), "not_found");
        assert!(
            none["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("serk agent pair-web")
        );

        let pairing = PairingKey::generate().unwrap();
        let pair = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": origin,
            "transfer_account_id": account_id, "transfer_account_tag": "001122334455",
            "material": B64.encode(pairing.as_bytes()),
        });
        assert_eq!(
            signed.approved(&pair.to_string(), key(), CHOICE_ONCE)["ok"],
            true
        );
        let result = signed.send(&begin);
        assert_eq!(result["ok"], true, "{result}");
        let offer: Offer = serde_json::from_value(result["result"]["offer"].clone()).unwrap();
        assert_eq!(
            offer.request.scope.subject,
            TransferSubject::CreatorKeyStates { signer_ids: vec![] }
        );
        assert_eq!(
            result["result"]["page"],
            json!(format!(
                "{origin}/setup/creator-checkpoint#request={}",
                offer.request.request_id
            ))
        );

        let other = PairingKey::generate().unwrap();
        let pair2 = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": origin,
            "transfer_account_id": account_id, "transfer_account_tag": "001122334466",
            "material": B64.encode(other.as_bytes()),
        });
        assert_eq!(
            signed.approved(&pair2.to_string(), key(), CHOICE_ONCE)["ok"],
            true
        );
        let ambiguous = signed.send(&begin);
        assert_eq!(code(&ambiguous), "bad_request");
        assert!(
            ambiguous["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("serk trust-creator-checkpoint --local")
        );
    }

    #[test]
    fn checkpoint_transfer_needs_paired_browser_and_one_hello_approval() {
        use serk_core::local_transfer::{Offer, PairingKey};
        let signed = Signed::new();
        let account_id = "AAAAAAAAAAAAAAAAAAAAAA";
        let scope = Scope {
            origin: "https://example.com".into(),
            account_id: account_id.into(),
            account_key_id: "0123456789abcdef0123456789abcdef".into(),
            subject: TransferSubject::CreatorCheckpoint,
        };
        signed.unlock();
        use base64::Engine as _;
        let pairing = PairingKey::generate().unwrap();
        let pair = json!({"v": 2, "cmd": "local_pair", "transfer_origin": scope.origin,
            "transfer_account_id": account_id, "transfer_account_tag": "001122334455", "material": base64::engine::general_purpose::STANDARD.encode(pairing.as_bytes())
        });
        assert_eq!(
            signed.approved(&pair.to_string(), key(), CHOICE_ONCE)["ok"],
            true
        );
        let start = json!({"v": 2, "cmd": "local_transfer_begin", "transfer_scope": scope, "transfer_account_tag": "001122334455"});
        let result = signed.send(&start.to_string());
        let offer: Offer = serde_json::from_value(result["result"]["offer"].clone()).unwrap();
        let pin = CreatorRegistryPin {
            account_id: account_id.into(),
            account_key_id: scope.account_key_id.clone(),
            version: 1,
            digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        let read = json!({
            "v": 2, "cmd": "creator_checkpoint", "checkpoint_scope": scope, "request_nonce": offer.request.request_id,
        }).to_string();
        assert_eq!(signed.send(&read)["result"], Value::Null);
        let now = offer.request.expires_at_ms - 1;
        let body = serde_json::to_vec(&pin).unwrap();
        let bad_pairing = PairingKey::generate().unwrap();
        assert!(offer.respond(&bad_pairing, &scope, now, &body).is_err());
        let reply = offer.respond(&pairing, &scope, now, &body).unwrap();
        let mut finish = json!({"v": 2, "cmd": "local_checkpoint_finish",
            "transfer_origin": "https://other.example.com", "transfer_reply": reply
        });
        assert_eq!(code(&signed.send(&finish.to_string())), "bad_request");
        finish["transfer_origin"] = json!(scope.origin);
        let mut forged = finish.clone();
        forged["transfer_reply"]["authentication"] = json!("A".repeat(43));
        assert_eq!(code(&signed.send(&forged.to_string())), "denied");
        let line = finish.to_string();
        assert_eq!(code(&signed.send(&line)), "approval_required");
        assert_eq!(
            signed.approved(&line, key(), CHOICE_ONCE)["result"]["stored"],
            true
        );
        assert_eq!(code(&signed.send(&line)), "not_found");
        assert_eq!(signed.send(&read)["result"], json!(pin));
        let stored = signed.send(
            &json!({
                "v": 2, "cmd": "creator_checkpoint", "checkpoint_scope": scope,
            })
            .to_string(),
        );
        assert_eq!(stored["result"], json!(pin));
    }

    #[test]
    fn keeps_checkpoint_version_for_each_server_and_account_key() {
        let signed = Signed::new();
        signed.unlock();
        let generation = signed.svc.core().generation(signed.svc.now()).unwrap();
        let scope = Scope {
            origin: "https://example.com".into(),
            account_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            account_key_id: "0123456789abcdef0123456789abcdef".into(),
            subject: TransferSubject::CreatorCheckpoint,
        };
        let mut pin = CreatorRegistryPin {
            account_id: scope.account_id.clone(),
            account_key_id: scope.account_key_id.clone(),
            version: 2,
            digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        let load = |scope: &Scope| {
            signed.send(
                &json!({
                    "v": 2, "cmd": "creator_checkpoint", "checkpoint_scope": scope,
                })
                .to_string(),
            )["result"]
                .clone()
        };
        assert_eq!(load(&scope), Value::Null);
        let install = |scope: &Scope, pin: &CreatorRegistryPin| {
            signed.svc.accept_creator_checkpoint(
                scope,
                generation,
                &serde_json::to_vec(pin).unwrap(),
                "",
                0,
            )
        };
        install(&scope, &pin).unwrap();
        install(&scope, &pin).unwrap();
        assert_eq!(load(&scope), json!(pin));
        assert_eq!(
            load(&Scope {
                origin: "https://other.example.com".into(),
                ..scope.clone()
            }),
            Value::Null
        );
        assert_eq!(
            load(&Scope {
                account_key_id: "11111111111111111111111111111111".into(),
                ..scope.clone()
            }),
            Value::Null
        );

        pin.digest.replace_range(..1, "B");
        assert!(install(&scope, &pin).is_err());
        pin.version = 1;
        assert!(install(&scope, &pin).is_err());
        pin.version = 3;
        pin.account_id = "AQAAAAAAAAAAAAAAAAAAAA".into();
        assert!(install(&scope, &pin).is_err());
        pin.account_id = scope.account_id.clone();
        install(&scope, &pin).unwrap();
        assert_eq!(load(&scope), json!(pin));
    }

    #[test]
    fn creator_registration_requires_paired_browser_and_registers_exact_signer() {
        use serk_core::account_encryption::AccountEncryptionSecret;
        use serk_core::local_transfer::{Offer, PairingKey};
        use serk_core::vault_creation::{VaultReceiptKey, VaultRecipient};

        let signed = Signed::new();
        signed.unlock();
        let account_id = "AAAAAAAAAAAAAAAAAAAAAA";
        let tag = "001122334455";
        let origin = "https://example.com";
        let enrolled = signed
            .mock
            .creator_enrollment(account_id, &[3; 32], true)
            .unwrap();
        let pairing = PairingKey::generate().unwrap();
        let pair = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": origin, "transfer_account_id": account_id,
            "transfer_account_tag": tag, "material": B64.encode(pairing.as_bytes()),
        });
        assert_eq!(
            signed.approved(&pair.to_string(), key(), CHOICE_ONCE)["ok"],
            true
        );
        let scope = Scope {
            origin: origin.into(),
            account_id: account_id.into(),
            account_key_id: "11".repeat(16),
            subject: TransferSubject::CreatorRegistration {
                account_tag: tag.into(),
                signer_id: enrolled.signer_id.clone(),
                service_id: enrolled.service_id.clone(),
                public_key: enrolled.public_key.clone(),
                initialize: true,
            },
        };
        let request = json!({"v": 2, "cmd": "local_transfer_begin", "transfer_scope": scope, "transfer_account_tag": tag});
        let response = signed.send(&request.to_string());
        let offer: Offer = serde_json::from_value(response["result"]["offer"].clone()).unwrap();
        let recipient = AccountEncryptionSecret::generate().unwrap();
        let pin = CreatorRegistryPin {
            account_id: account_id.into(),
            account_key_id: scope.account_key_id.clone(),
            version: 1,
            digest: "A".repeat(43),
        };
        let setup = CreatorSetup {
            scope: Scope {
                subject: TransferSubject::CreatorCheckpoint,
                ..scope.clone()
            },
            account_tag: tag.into(),
            checkpoint: pin.clone(),
            signer_id: enrolled.signer_id,
            recipient: VaultRecipient {
                key_id: "22".repeat(16),
                generation: 1,
                public_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(recipient.public_key()),
            },
            receipt_public_key: VaultReceiptKey::derive(&[4; 32]).unwrap().public_key(),
        };
        let finish = |setup: &CreatorSetup| {
            let reply = offer
                .respond(
                    &pairing,
                    &scope,
                    offer.request.expires_at_ms - 1,
                    &serde_json::to_vec(setup).unwrap(),
                )
                .unwrap();
            json!({"v": 2, "cmd": "local_checkpoint_finish", "transfer_origin": origin, "transfer_reply": reply}).to_string()
        };
        let good = finish(&setup);
        assert_eq!(code(&signed.send(&good)), "approval_required");
        assert!(
            signed
                .mock
                .load_creator_setup(&setup.service_account())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            signed.approved(&good, key(), CHOICE_ONCE)["result"]["stored"],
            true
        );
        assert_eq!(
            signed
                .mock
                .load_creator_setup(&setup.service_account())
                .unwrap()
                .unwrap(),
            setup
        );
        let receipt = json!({"v": 2, "cmd": "creator_checkpoint", "checkpoint_scope": scope,
            "request_nonce": offer.request.request_id});
        assert_eq!(signed.send(&receipt.to_string())["result"], json!(pin));
        assert_eq!(code(&signed.send(&good)), "not_found");
    }

    #[test]
    fn vault_creation_requires_single_approval_and_keeps_the_key_pending_until_commit() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use serk_core::account_encryption::{
            AccountEncryptionBinding, AccountEncryptionSecret, PublicVaultKeyBinding,
        };
        use serk_core::creator::{CreatorRegistry, CreatorSigner, SignedVaultWrap};
        use serk_core::vault_creation::{CreatedVault, VaultReceiptKey, VaultRecipient};
        let signed = Signed::with_unlock_timeout(60);
        signed.unlock();
        let account_id = URL_SAFE_NO_PAD.encode([2; 16]);
        let account_key_id = "11".repeat(16);
        let key_id = "22".repeat(16);
        let account_key = serk_core::AccountKey::from_bytes([3; 32]);
        let enrolled = signed
            .mock
            .creator_enrollment(&account_id, &[0; 32], true)
            .unwrap();
        let mut registry = CreatorRegistry {
            account_id: account_id.clone(),
            account_key_id: account_key_id.clone(),
            version: 1,
            signers: vec![CreatorSigner {
                service_id: enrolled.service_id,
                signer_id: enrolled.signer_id.clone(),
                public_key: enrolled.public_key,
                revoked: false,
            }],
            mac: String::new(),
        };
        let checkpoint = registry.authenticate(&account_key).unwrap();
        let recipient = AccountEncryptionSecret::generate().unwrap();
        let server_key = VaultReceiptKey::derive(&[9; 32]).unwrap();
        let setup = CreatorSetup {
            scope: Scope {
                origin: "https://example.com".into(),
                account_id: account_id.clone(),
                account_key_id: account_key_id.clone(),
                subject: TransferSubject::CreatorCheckpoint,
            },
            account_tag: "001122334455".into(),
            recipient: VaultRecipient {
                key_id: key_id.clone(),
                generation: 2,
                public_key: URL_SAFE_NO_PAD.encode(recipient.public_key()),
            },
            checkpoint: checkpoint.clone(),
            signer_id: enrolled.signer_id,
            receipt_public_key: server_key.public_key(),
        };
        let pairing = pair_browser(&signed, &setup.service_account(), false);
        assert_eq!(
            register_setup(&signed, &pairing, &setup)["result"]["stored"],
            true
        );
        let mut old = setup.clone();
        old.recipient.generation = 1;
        assert_eq!(
            code(&register_setup(&signed, &pairing, &old)),
            "bad_request"
        );

        let begin = json!({"v":2, "cmd":"begin_vault_creation", "vault_creation":{
            "setup":setup, "request_id":"request-1", "name":"Development", "description":"private description"
        }});
        let challenge = signed.challenge(&begin.to_string());
        assert_eq!(challenge.choices, [CHOICE_ONCE]);
        let mut changed = begin.clone();
        changed["vault_creation"]["name"] = json!("Replacement");
        assert_ne!(
            signed.send(&with_proof(
                &changed.to_string(),
                &challenge,
                key(),
                CHOICE_ONCE
            ))["ok"],
            true
        );
        let response = signed.approved(&begin.to_string(), key(), CHOICE_ONCE);
        assert!(!response.to_string().contains("private description"));
        let draft: CreatedVault = serde_json::from_value(response["result"].clone()).unwrap();
        assert_eq!(
            signed.send(&begin.to_string())["result"],
            response["result"]
        );
        let vault_binding = PublicVaultKeyBinding {
            recipient: AccountEncryptionBinding {
                account_id: &account_id,
                key_id: &key_id,
                generation: 2,
            },
            vault_id: &draft.id,
            key_epoch: 1,
        };
        let wrapped = SignedVaultWrap::parse(&draft.wrapped_key).unwrap();
        registry
            .verify(&account_key, &account_id, &account_key_id, &checkpoint)
            .unwrap()
            .verify_vault_wrap(&account_key_id, &vault_binding, &wrapped)
            .unwrap();
        let plain = recipient
            .open_vault_key(wrapped.wrapped, &vault_binding)
            .unwrap();
        assert!(
            !response
                .to_string()
                .contains(&URL_SAFE_NO_PAD.encode(plain.as_bytes()))
        );
        let stored_key = serk_core::local_transfer::created_vault_key_id(
            &account_of(&setup.scope),
            &setup.account_tag,
            &draft.id,
            42,
            1,
        );
        let query = json!({"v":2, "cmd":"created_vault_metadata", "key_id":stored_key, "envelope":draft.encrypted_metadata});
        assert_eq!(code(&signed.send(&query.to_string())), "not_found");
        let receipt = server_key.issue(&account_id, 42, &draft).unwrap();
        let commit = json!({"v":2, "cmd":"commit_vault_creation", "creator_account":setup.service_account(), "created_vault":draft, "server_generation":42, "vault_receipt":receipt});
        let mut forged = commit.clone();
        forged["vault_receipt"] = json!(
            VaultReceiptKey::derive(&[7; 32])
                .unwrap()
                .issue(&account_id, 42, &draft)
                .unwrap()
        );
        assert_eq!(code(&signed.send(&forged.to_string())), "bad_request");
        assert_eq!(code(&signed.send(&query.to_string())), "not_found");
        let mut substituted = commit.clone();
        substituted["created_vault"]["wrapped_key"] = json!("different");
        assert_eq!(code(&signed.send(&substituted.to_string())), "bad_request");
        let by_other_peer = |value: &Value| {
            let (response, _) = signed.svc.handle_line(
                value.to_string().as_bytes(),
                &ConnectionInfo {
                    pipe_client_pid: 11,
                },
            );
            serde_json::from_slice::<Value>(&response.to_line_version(2)).unwrap()
        };
        assert_eq!(code(&by_other_peer(&commit)), "bad_request");
        assert_eq!(code(&by_other_peer(&begin)), "approval_required");
        assert_eq!(code(&signed.send(&query.to_string())), "not_found");
        assert_eq!(signed.send(&commit.to_string())["result"]["stored"], true);
        assert_eq!(signed.send(&commit.to_string())["result"]["stored"], true);
        assert_eq!(
            signed.send(&query.to_string())["result"]["name"],
            "Development"
        );
        let item = signed.send(
            &json!({
                "v":2, "cmd":"encrypt", "key_id":stored_key, "item_id":"new-item", "revision":1,
                "plaintext": B64.encode(b"imported data"),
                "current_metadata": draft.encrypted_metadata
            })
            .to_string(),
        );
        let envelope = item["result"]["envelope"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let opened =
            serk_core::decrypt(&plain, &envelope, &Aad::item(&draft.id, "new-item", 1)).unwrap();
        assert_eq!(opened.as_bytes(), b"imported data");
        let mut restricted = PolicyConfig::default();
        restricted.default_vault.require_prompt_every_time = true;
        signed
            .svc
            .core()
            .replace_config(signed.svc.now(), restricted);
        let saved = || {
            signed
                .mock
                .st()
                .vault_names
                .get(&draft.id)
                .map(str::to_owned)
        };
        assert_eq!(saved().as_deref(), Some("Development"));
        // 毎回の承認が要るなら、承認が通るまで控えない
        signed.mock.st().vault_names = Default::default();
        signed.svc.core().set_names(Default::default());
        let challenge = signed.challenge(&query.to_string());
        assert_eq!(challenge.choices, [CHOICE_ONCE]);
        assert!(prompt_body(&request_of(&challenge)).contains("（Development）"));
        assert_eq!(saved(), None);
        assert_eq!(
            signed.approved(&query.to_string(), key(), CHOICE_ONCE)["result"]["name"],
            "Development"
        );
        assert_eq!(saved().as_deref(), Some("Development"));
        assert!(
            signed
                .mock
                .st()
                .sealed
                .as_ref()
                .unwrap()
                .keys
                .contains_key(&stored_key)
        );
        let mut next = begin;
        next["vault_creation"]["request_id"] = json!("request-2");
        assert_eq!(
            signed.approved(&next.to_string(), key(), CHOICE_ONCE)["ok"],
            true
        );
        assert!(lock_ignoring_poison(&signed.svc.vault_drafts).contains_key("request-2"));
        signed.advance(61);
        // ほかの要求が先に期限切れを検出しても、定期処理は保留鍵を捨てる。
        assert!(signed.svc.core().generation(signed.svc.now()).is_err());
        assert!(!signed.svc.tick());
        assert!(lock_ignoring_poison(&signed.svc.vault_drafts).is_empty());
    }

    // ---------------------------------------------------------------------
    // 自分で作った Vault の記録（ADR 0020 の「どの経路の記録を信じるか」）
    // ---------------------------------------------------------------------

    /// コードを打つ形で WebUI をペアリングし、WebUI の側のペアリング鍵を返す。
    fn pair_browser(
        signed: &Signed,
        account: &CreatorServiceAccount,
        replace: bool,
    ) -> serk_core::local_transfer::PairingKey {
        let pairing = serk_core::local_transfer::PairingKey::generate().unwrap();
        let line = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": account.origin,
            "transfer_account_id": account.account_id, "transfer_account_tag": account.account_tag,
            "material": B64.encode(pairing.as_bytes()), "replace_web_pairing": replace,
        });
        assert_eq!(
            signed.approved(&line.to_string(), key(), CHOICE_ONCE)["ok"],
            true
        );
        pairing
    }

    /// WebUI の応答として、受取先の登録を届ける。
    fn register_setup(
        signed: &Signed,
        pairing: &serk_core::local_transfer::PairingKey,
        setup: &CreatorSetup,
    ) -> Value {
        let enrolled = signed
            .mock
            .creator_enrollment(&setup.scope.account_id, &[0; 32], true)
            .unwrap();
        let scope = Scope {
            subject: TransferSubject::CreatorRegistration {
                account_tag: setup.account_tag.clone(),
                signer_id: enrolled.signer_id,
                service_id: enrolled.service_id,
                public_key: enrolled.public_key,
                initialize: true,
            },
            ..setup.scope.clone()
        };
        let begun = signed.send(
            &json!({"v": 2, "cmd": "local_transfer_begin", "transfer_scope": scope, "transfer_account_tag": setup.account_tag})
                .to_string(),
        );
        let offer: serk_core::local_transfer::Offer =
            serde_json::from_value(begun["result"]["offer"].clone()).unwrap();
        let reply = offer
            .respond(
                pairing,
                &scope,
                offer.request.expires_at_ms - 1,
                &serde_json::to_vec(setup).unwrap(),
            )
            .unwrap();
        signed.approved(
            &json!({"v": 2, "cmd": "local_checkpoint_finish", "transfer_origin": setup.scope.origin, "transfer_reply": reply})
                .to_string(),
            key(),
            CHOICE_ONCE,
        )
    }

    /// ペアリングと受取先の登録を済ませ、Vault を作れるサービス。
    struct Creator {
        signed: Signed,
        setup: CreatorSetup,
        pairing: serk_core::local_transfer::PairingKey,
        server_key: serk_core::vault_creation::VaultReceiptKey,
        recipient: serk_core::account_encryption::AccountEncryptionSecret,
        /// 要求の ID と、サービスが作った Vault の ID。テストでは、どちらでも Vault を指せる。
        created: Mutex<std::collections::BTreeMap<String, String>>,
    }

    impl Creator {
        /// `begin` に渡した名前なら、サービスが作った Vault の ID。ほかはそのまま。
        fn vault_id(&self, name: &str) -> String {
            let created = self.created.lock().unwrap();
            created.get(name).cloned().unwrap_or_else(|| name.into())
        }

        fn new() -> Self {
            let mut c = Self::unregistered();
            c.pairing = pair_browser(&c.signed, &c.setup.service_account(), false);
            assert_eq!(c.register()["result"]["stored"], true);
            c
        }

        fn unregistered() -> Self {
            use serk_core::vault_creation::{VaultReceiptKey, VaultRecipient};
            let signed = Signed::new();
            signed.unlock();
            let account_id = URL_SAFE_NO_PAD.encode([2; 16]);
            let account_key_id = "11".repeat(16);
            let signer_id = signed
                .mock
                .creator_enrollment(&account_id, &[0; 32], true)
                .unwrap()
                .signer_id;
            let recipient =
                serk_core::account_encryption::AccountEncryptionSecret::generate().unwrap();
            let server_key = VaultReceiptKey::derive(&[9; 32]).unwrap();
            let setup = CreatorSetup {
                scope: Scope {
                    origin: "https://example.com".into(),
                    account_id: account_id.clone(),
                    account_key_id: account_key_id.clone(),
                    subject: TransferSubject::CreatorCheckpoint,
                },
                account_tag: "001122334455".into(),
                recipient: VaultRecipient {
                    key_id: "22".repeat(16),
                    generation: 2,
                    public_key: URL_SAFE_NO_PAD.encode(recipient.public_key()),
                },
                checkpoint: CreatorRegistryPin {
                    account_id,
                    account_key_id,
                    version: 3,
                    digest: URL_SAFE_NO_PAD.encode([5; 32]),
                },
                signer_id,
                receipt_public_key: server_key.public_key(),
            };
            Self {
                signed,
                setup,
                pairing: serk_core::local_transfer::PairingKey::generate().unwrap(),
                server_key,
                recipient,
                created: Mutex::default(),
            }
        }

        fn register(&self) -> Value {
            register_setup(&self.signed, &self.pairing, &self.setup)
        }

        fn replace_pairing(&mut self) {
            self.pairing = pair_browser(&self.signed, &self.setup.service_account(), true);
        }

        /// `serk trust-creator-checkpoint --local` と同じ経路で、サーバの一覧の署名鍵 ID の状態を取り込む。
        fn install_server_key_states(
            &self,
            pin: &CreatorRegistryPin,
            states: &[(&str, serk_core::local_transfer::CreatorSignerState)],
        ) {
            use serk_core::local_transfer::{CreatorStatesResponse, Offer};

            let checkpoint_scope = self.setup.scope.clone();
            let begun = self.signed.send(
                &json!({
                    "v": 2, "cmd": "local_creator_key_states_begin",
                    "transfer_scope": checkpoint_scope,
                    "transfer_account_tag": self.setup.account_tag,
                    "transfer_signer_ids": states.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
                })
                .to_string(),
            );
            let offer: Offer = serde_json::from_value(begun["result"]["offer"].clone()).unwrap();
            let requested = offer
                .request
                .scope
                .subject
                .key_state_signer_ids()
                .unwrap()
                .to_vec();
            assert_eq!(
                requested
                    .iter()
                    .map(String::as_str)
                    .collect::<std::collections::BTreeSet<_>>(),
                states.iter().map(|(id, _)| *id).collect()
            );
            let payload = CreatorStatesResponse {
                registry: pin.clone(),
                states: states
                    .iter()
                    .map(|(id, state)| ((*id).to_owned(), *state))
                    .collect(),
            };
            let reply = offer
                .respond(
                    &self.pairing,
                    &offer.request.scope,
                    offer.request.expires_at_ms - 1,
                    &serde_json::to_vec(&payload).unwrap(),
                )
                .unwrap();
            let finish = self.signed.approved(
                &json!({"v": 2, "cmd": "local_transfer_finish", "transfer_reply": reply})
                    .to_string(),
                key(),
                CHOICE_ONCE,
            );
            assert_eq!(finish["ok"], true, "{finish}");
        }

        /// 別 PC の署名鍵の状態を、このデバイスの控えと今のペアリングに登録する。
        fn install_signer_states(
            &self,
            states: &[(&str, serk_core::local_transfer::CreatorSignerState)],
        ) {
            use serk_core::local_transfer::CreatorStatesResponse;

            let scope = self.setup.scope.clone();
            let signer_ids: Vec<String> = states.iter().map(|(id, _)| (*id).to_owned()).collect();
            let mut state_scope = scope.clone();
            state_scope.subject = TransferSubject::CreatorKeyStates { signer_ids };
            let response = CreatorStatesResponse {
                registry: self.setup.checkpoint.clone(),
                states: states
                    .iter()
                    .map(|(id, state)| ((*id).to_owned(), *state))
                    .collect(),
            };
            let generation = self
                .signed
                .svc
                .core()
                .generation(self.signed.svc.now())
                .unwrap();
            let pairing_id = self
                .pairing
                .service_id(&scope.origin, &scope.account_id)
                .unwrap();
            let slot =
                serk_core::local_transfer::pairing_slot(&scope.origin, &scope.account_id).unwrap();
            let pairing_number = self.signed.mock.st().pairing_numbers.current(&slot);
            let reply = self.signed.svc.install_creator_states(
                None,
                &scope,
                &state_scope,
                &self.setup.account_tag,
                generation,
                &pairing_id,
                pairing_number,
                &self.setup.checkpoint,
                &response,
            );
            assert_eq!(reply.error_code(), None, "{reply:?}");
        }

        fn begin_line(&self, id: &str) -> String {
            json!({"v": 2, "cmd": "begin_vault_creation", "vault_creation": {
                "setup": self.setup, "request_id": id, "name": "Development", "description": "",
            }})
            .to_string()
        }

        fn begin(&self, id: &str) -> serk_core::vault_creation::CreatedVault {
            let reply = self
                .signed
                .approved(&self.begin_line(id), key(), CHOICE_ONCE);
            let draft: serk_core::vault_creation::CreatedVault =
                serde_json::from_value(reply["result"].clone()).unwrap();
            self.created
                .lock()
                .unwrap()
                .insert(id.into(), draft.id.clone());
            draft
        }

        fn commit(&self, draft: &serk_core::vault_creation::CreatedVault) -> Value {
            let receipt = self
                .server_key
                .issue(&self.setup.scope.account_id, 42, draft)
                .unwrap();
            self.signed.send(
                &json!({"v": 2, "cmd": "commit_vault_creation", "creator_account": self.setup.service_account(),
                    "created_vault": draft, "server_generation": 42, "vault_receipt": receipt})
                .to_string(),
            )
        }

        fn key_id(&self, id: &str) -> String {
            serk_core::local_transfer::created_vault_key_id(
                &account_of(&self.setup.scope),
                &self.setup.account_tag,
                &self.vault_id(id),
                42,
                1,
            )
        }

        fn has_key(&self, id: &str) -> bool {
            self.signed
                .mock
                .st()
                .sealed
                .as_ref()
                .is_some_and(|f| f.keys.contains_key(&self.key_id(id)))
        }

        fn record(&self, id: &str) -> Option<KeyRecord> {
            let sealed = self.signed.mock.st().key_records.clone()?;
            sealed
                .open(&self.signed.mock.luk)
                .unwrap()
                .records
                .remove(&self.key_id(id))
        }

        /// 拡張が形 2 で求めたときに、鍵が渡るか。
        fn passes_to_extension(&self, id: &str) -> bool {
            let id = &self.vault_id(id);
            let v = self.signed.approved(
                &json!({"v": 2, "cmd": "extension_unlock", "recipient": B64.encode(serk_core::transfer::TransferSecret::generate().unwrap().public_key()),
                    "request_nonce": "00112233445566778899aabbccddeeff",
                    "transfer_origin": self.setup.scope.origin, "transfer_account_id": self.setup.scope.account_id,
                    "vaults": [{"vault_id": id, "generation": 42, "key_epoch": 1}], "v2_vault_ids": [id]})
                .to_string(),
                key(),
                CHOICE_ONCE,
            );
            assert_eq!(v["ok"], true, "{v}");
            v["result"]["vaults"][0]["wrapped"].is_string()
        }

        /// ポリシーに書く、今の設定の相手。
        fn peer(&self) -> Value {
            let scope = &self.setup.scope;
            json!({"origin": scope.origin, "account_id": scope.account_id})
        }

        /// 拡張に出すポリシーを直接入れる（記録の無い Vault でも、渡らないことを確かめるため）。
        fn expose(&self, ids: &[&str]) {
            let vaults: serde_json::Map<String, Value> = ids
                .iter()
                .map(|id| {
                    (
                        self.vault_id(id),
                        json!({"extension_accounts": [self.peer()]}),
                    )
                })
                .collect();
            self.signed
                .set_policy(&json!({ "vaults": vaults }).to_string());
        }
    }

    #[test]
    fn created_vault_is_recorded_before_its_key_and_reaches_the_extension() {
        let c = Creator::new();
        let draft = c.begin("new-vault");
        c.signed.mock.st().save_log.clear();
        let reply = c.commit(&draft);
        assert_eq!(reply["result"], json!({"stored": true, "recorded": true}));
        assert_eq!(c.signed.mock.st().save_log, ["records", "keys"]);
        // 確定をやり直しても、もう一度保存しない
        assert_eq!(c.commit(&draft)["result"]["recorded"], true);
        assert_eq!(c.signed.mock.st().save_log, ["records", "keys"]);

        let record = c.record("new-vault").unwrap();
        assert_eq!(
            record.route,
            crate::key_records::RecordRoute::CreatorVerified
        );
        assert_eq!((record.generation, record.key_epoch), (42, 1));
        assert_eq!(
            record.pairing_id,
            c.pairing
                .service_id(&record.origin, &record.account_id)
                .unwrap()
        );
        let creator = record.creator.unwrap();
        assert_eq!(creator.signing_key_id, c.setup.signer_id);
        assert_eq!(
            creator.wrapped_key_sha256.as_slice(),
            sha2::Digest::finalize(<sha2::Sha256 as sha2::Digest>::new_with_prefix(
                &draft.wrapped_key
            ))
            .as_slice()
        );
        assert_eq!(
            (creator.registry_version, creator.registry_digest),
            (3, [5; 32])
        );
        c.expose(&["new-vault"]);
        assert!(c.passes_to_extension("new-vault"));
    }

    /// 登録の控えが無い（この仕組みの前の版で登録した）・登録だけが書き換わったときは、登録し直すまで作れない。
    #[test]
    fn vault_creation_requires_a_registration_from_the_current_pairing() {
        let mut c = Creator::new();
        let setup_line =
            json!({"v": 2, "cmd": "creator_setup", "creator_account": c.setup.service_account()})
                .to_string();
        let blocked = |c: &Creator| {
            assert_eq!(c.signed.send(&setup_line)["result"], Value::Null);
            assert_eq!(code(&c.signed.send(&c.begin_line("blocked"))), "not_found");
        };
        assert_eq!(c.signed.send(&setup_line)["result"], json!(c.setup));

        c.signed.mock.st().creator_setup_sources.clear();
        blocked(&c);
        assert_eq!(c.register()["result"]["stored"], true);
        assert_eq!(c.signed.send(&setup_line)["result"], json!(c.setup));

        // 中身の違う登録（同じ世代で、受取先の公開鍵だけが違う）に置き換わった
        let mut other = c.setup.clone();
        other.recipient.public_key = URL_SAFE_NO_PAD.encode(
            serk_core::account_encryption::AccountEncryptionSecret::generate()
                .unwrap()
                .public_key(),
        );
        c.signed.mock.save_creator_setup(&other).unwrap();
        assert_eq!(c.signed.send(&setup_line)["result"], Value::Null);
        let begin = json!({"v": 2, "cmd": "begin_vault_creation", "vault_creation": {
            "setup": other, "request_id": "blocked", "name": "Development", "description": ""}});
        assert_eq!(code(&c.signed.send(&begin.to_string())), "not_found");
        c.signed.mock.save_creator_setup(&c.setup).unwrap();

        // ペアリングをやり直すと、登録し直すまで作れない
        c.replace_pairing();
        blocked(&c);
        assert_eq!(c.register()["result"]["stored"], true);
        assert_eq!(c.commit(&c.begin("again"))["result"]["recorded"], true);
    }

    #[test]
    fn replacing_the_pairing_stops_drafts_and_created_vaults() {
        let mut c = Creator::new();
        assert_eq!(c.commit(&c.begin("done"))["result"]["recorded"], true);
        let draft = c.begin("draft");
        c.expose(&["done"]);
        assert!(c.passes_to_extension("done"));
        c.replace_pairing();
        // 作成の途中の下書きは確定できない
        assert_eq!(c.commit(&draft)["ok"], false);
        assert!(!c.has_key("draft"));
        assert!(!c.passes_to_extension("done"));
        // 登録し直しても、作ってあった Vault は渡らない（WebUI から預け直す）
        assert_eq!(c.register()["result"]["stored"], true);
        assert!(!c.passes_to_extension("done"));
        assert_eq!(c.commit(&draft)["ok"], false);
    }

    #[test]
    fn direct_creator_registration_is_refused() {
        let c = Creator::unregistered();
        for line in [
            json!({"v": 2, "cmd": "register_vault_creator", "creator_setup": c.setup}),
            json!({"v": 2, "cmd": "register_vault_creator"}),
        ] {
            assert_eq!(code(&c.signed.send(&line.to_string())), "bad_request");
        }
        assert!(c.signed.mock.st().creator_setups.is_empty());
    }

    #[test]
    fn created_key_survives_a_record_failure_without_reaching_the_extension() {
        for load in [false, true] {
            let c = Creator::new();
            let draft = c.begin("new-vault");
            if load {
                c.signed.mock.st().fail_records_load = true;
            } else {
                c.signed.mock.st().fail_records_save = true;
            }
            assert_eq!(
                c.commit(&draft)["result"],
                json!({"stored": true, "recorded": false})
            );
            c.signed.mock.st().fail_records_load = false;
            c.signed.mock.st().fail_records_save = false;
            // やり直しても、記録が無いことを伝え続ける
            assert_eq!(c.commit(&draft)["result"]["recorded"], false);
            assert!(c.has_key("new-vault"));
            assert!(c.record("new-vault").is_none());
            c.expose(&["new-vault"]);
            assert!(!c.passes_to_extension("new-vault"));
        }
    }

    #[test]
    fn created_record_without_a_key_does_not_open_the_vault() {
        let c = Creator::new();
        let draft = c.begin("new-vault");
        c.signed.mock.st().fail_save = true;
        assert_eq!(c.commit(&draft)["ok"], false);
        assert!(c.record("new-vault").is_some());
        assert!(!c.has_key("new-vault"));
        c.expose(&["new-vault"]);
        assert!(!c.passes_to_extension("new-vault"));
    }

    #[test]
    fn created_commit_can_be_retried_after_a_key_failure() {
        let c = Creator::new();
        let draft = c.begin("new-vault");
        c.signed.mock.st().fail_save = true;
        assert_eq!(c.commit(&draft)["ok"], false);
        c.signed.mock.st().fail_save = false;
        assert_eq!(
            c.commit(&draft)["result"],
            json!({"stored": true, "recorded": true})
        );
        c.expose(&["new-vault"]);
        assert!(c.passes_to_extension("new-vault"));
    }

    /// 2 つの作成が重なっても、どちらの記録も残る。
    #[test]
    fn overlapping_creations_keep_both_records() {
        let c = Creator::new();
        let drafts = [c.begin("one"), c.begin("two")];
        thread::scope(|s| {
            for draft in &drafts {
                let c = &c;
                s.spawn(move || {
                    assert_eq!(c.commit(draft)["result"]["recorded"], true);
                });
            }
        });
        c.expose(&["one", "two"]);
        for id in ["one", "two"] {
            assert!(c.has_key(id));
            assert!(c.passes_to_extension(id));
        }
    }

    // ---------------------------------------------------------------------
    // WebUI からの :c: の預託（ADR 0020 の「WebUI からの `:c:` の預託で確かめること」）
    // ---------------------------------------------------------------------

    /// 預託の要求と、WebUI の応答の中身。
    struct Deposit {
        scope: Scope,
        key: SymmetricKey,
        wrapped_key: String,
        registry: CreatorRegistryPin,
    }

    impl Creator {
        /// この端末で作った Vault を、WebUI が正しく預けるときの中身。
        fn deposit_of(&self, draft: &serk_core::vault_creation::CreatedVault) -> Deposit {
            let signed = serk_core::creator::SignedVaultWrap::parse(&draft.wrapped_key).unwrap();
            let binding = serk_core::account_encryption::PublicVaultKeyBinding {
                recipient: serk_core::account_encryption::AccountEncryptionBinding {
                    account_id: &self.setup.scope.account_id,
                    key_id: &draft.key_id,
                    generation: draft.recipient_generation,
                },
                vault_id: &draft.id,
                key_epoch: 1,
            };
            let key = self
                .recipient
                .open_vault_key(signed.wrapped, &binding)
                .unwrap();
            Deposit {
                scope: Scope {
                    subject: TransferSubject::CreatedVaultKey {
                        vault_id: draft.id.clone(),
                        generation: 42,
                        key_epoch: 1,
                        recipient_key_id: draft.key_id.clone(),
                        recipient_generation: draft.recipient_generation,
                        signer_id: signed.signer_id.to_owned(),
                        wrapped_key_sha256: URL_SAFE_NO_PAD.encode(
                            serk_core::local_transfer::wrapped_key_sha256(&draft.wrapped_key),
                        ),
                        extension: signed.signer_id == self.setup.signer_id,
                    },
                    ..self.setup.scope.clone()
                },
                key,
                wrapped_key: draft.wrapped_key.clone(),
                registry: self.setup.checkpoint.clone(),
            }
        }

        /// 別の端末のサービスが、同じ受取先のために作った Vault。
        fn foreign_vault(&self, id: &str) -> serk_core::vault_creation::CreatedVault {
            let id = &self.vault_id(id);
            let other = serk_core::creator::CreatorSigningKey::generate().unwrap();
            let key = serk_core::generate_vault_key().unwrap();
            serk_core::vault_creation::CreatedVault {
                id: id.clone(),
                account_key_id: self.setup.scope.account_key_id.clone(),
                key_id: self.setup.recipient.key_id.clone(),
                recipient_generation: self.setup.recipient.generation,
                encrypted_metadata: String::new(),
                wrapped_key: self.wrap_for(id, &key, &other),
            }
        }

        /// 登録した受取先のためのラップを、`signer` で署名して作る。
        fn wrap_for(
            &self,
            id: &str,
            key: &SymmetricKey,
            signer: &serk_core::creator::CreatorSigningKey,
        ) -> String {
            let id = &self.vault_id(id);
            let binding = serk_core::account_encryption::PublicVaultKeyBinding {
                recipient: serk_core::account_encryption::AccountEncryptionBinding {
                    account_id: &self.setup.scope.account_id,
                    key_id: &self.setup.recipient.key_id,
                    generation: self.setup.recipient.generation,
                },
                vault_id: id,
                key_epoch: 1,
            };
            let wrapped = serk_core::account_encryption::wrap_vault_key(
                &self.recipient.public_key(),
                key,
                &binding,
            )
            .unwrap();
            signer
                .sign_vault_wrap(
                    &signer.signer_id(),
                    &self.setup.scope.account_key_id,
                    &binding,
                    &wrapped,
                )
                .unwrap()
        }

        fn deposited_like(&self, d: &Deposit) -> Deposit {
            Deposit {
                scope: d.scope.clone(),
                key: d.key.clone(),
                wrapped_key: d.wrapped_key.clone(),
                registry: d.registry.clone(),
            }
        }

        fn begin_deposit(&self, scope: &Scope) -> Value {
            self.signed.send(
                &json!({"v": 2, "cmd": "local_vault_deposit_begin", "transfer_scope": scope,
                    "transfer_account_tag": self.setup.account_tag})
                .to_string(),
            )
        }

        /// 承認まで済ませる。`(応答, 要求の ID)`。
        fn approve_deposit(&self, d: &Deposit) -> (Value, String) {
            let payload = serk_core::local_transfer::CreatedVaultDeposit::new(
                &d.key,
                d.wrapped_key.clone(),
                d.registry.clone(),
            );
            self.approve_payload(&d.scope, &payload.to_vec().unwrap())
        }

        fn approve_payload(&self, scope: &Scope, payload: &[u8]) -> (Value, String) {
            let begun = self.begin_deposit(scope);
            let offer: serk_core::local_transfer::Offer =
                serde_json::from_value(begun["result"]["offer"].clone())
                    .unwrap_or_else(|_| panic!("{begun}"));
            // 拡張に出せるかは、サービスが決めた値を使う
            let scope = &with_extension_of(scope, &offer.request.scope);
            let reply = offer
                .respond(
                    &self.pairing,
                    scope,
                    offer.request.expires_at_ms - 1,
                    payload,
                )
                .unwrap();
            let line = json!({"v": 2, "cmd": "local_transfer_finish", "transfer_reply": reply});
            (
                self.signed.approved(&line.to_string(), key(), CHOICE_ONCE),
                reply.request_id,
            )
        }

        fn commit_deposit(&self, request_id: &str) -> Value {
            self.signed.send(
                &json!({"v": 2, "cmd": "local_transfer_commit", "request_nonce": request_id})
                    .to_string(),
            )
        }

        fn deposit(&self, d: &Deposit) -> Value {
            let (approved, id) = self.approve_deposit(d);
            if approved["ok"] != true {
                return approved;
            }
            self.commit_deposit(&id)
        }

        /// 作った Vault を、記録の無い状態（記録が入る前の版で作った）にする。
        fn old_vault(&self, id: &str) -> serk_core::vault_creation::CreatedVault {
            let draft = self.begin(id);
            assert_eq!(self.commit(&draft)["ok"], true);
            self.signed.mock.st().key_records = None;
            draft
        }
    }

    /// `scope` の `extension` だけを、`offered` の値にする。
    fn with_extension_of(scope: &Scope, offered: &Scope) -> Scope {
        let mut scope = scope.clone();
        if let TransferSubject::CreatedVaultKey { extension, .. } = &offered.subject {
            let offered = *extension;
            created_subject(&mut scope, |_, extension, _| *extension = offered);
        }
        scope
    }

    fn created_subject(scope: &mut Scope, change: impl FnOnce(&mut String, &mut bool, &mut u64)) {
        let TransferSubject::CreatedVaultKey {
            signer_id,
            extension,
            recipient_generation,
            ..
        } = &mut scope.subject
        else {
            panic!("created_vault_key");
        };
        change(signer_id, extension, recipient_generation);
    }

    #[test]
    fn web_deposit_of_an_existing_created_vault_makes_it_available_to_the_extension() {
        let c = Creator::new();
        let draft = c.old_vault("old");
        c.expose(&["old"]);
        assert!(!c.passes_to_extension("old"));
        c.signed.mock.st().save_log.clear();
        assert_eq!(
            c.deposit(&c.deposit_of(&draft))["result"],
            json!({"stored": true, "recorded": true, "reason": null})
        );
        // 預かっていた鍵と同じなので、記録だけを書く
        assert_eq!(c.signed.mock.st().save_log, ["records"]);
        assert!(c.passes_to_extension("old"));

        // 鍵を失っていても、記録、鍵の順に戻る
        let forget = json!({"v": 2, "cmd": "forget_keys", "key_ids": [c.key_id("old")]});
        assert_eq!(c.signed.send(&forget.to_string())["result"]["forgotten"], 1);
        assert!(!c.passes_to_extension("old"));
        c.signed.mock.st().save_log.clear();
        assert_eq!(c.deposit(&c.deposit_of(&draft))["result"]["recorded"], true);
        assert_eq!(c.signed.mock.st().save_log, ["records", "keys"]);
        assert!(c.passes_to_extension("old"));
    }

    /// 別の端末のサービスが署名したラップは、状態が確認されるまで鍵だけを預かり、理由を返す。
    #[test]
    fn web_deposit_of_a_vault_created_elsewhere_is_kept_from_the_extension() {
        let c = Creator::new();
        let d = c.deposit_of(&c.foreign_vault("elsewhere"));
        let challenge = {
            let begun = c.begin_deposit(&d.scope);
            assert_eq!(begun["ok"], true, "{begun}");
            c.approve_deposit(&d)
        };
        assert_eq!(challenge.0["ok"], true);
        assert_eq!(
            c.commit_deposit(&challenge.1)["result"],
            json!({"stored": true, "recorded": false, "reason": "creator_key_unverified"})
        );
        assert!(c.has_key("elsewhere"));
        assert!(c.record("elsewhere").is_none());
        c.expose(&["elsewhere"]);
        assert!(!c.passes_to_extension("elsewhere"));

        // 拡張に出せると偽っても、サービスが決めた値になる
        let mut lie = d.scope.clone();
        created_subject(&mut lie, |_, extension, _| *extension = true);
        let offered = &c.begin_deposit(&lie)["result"]["offer"]["request"]["scope"];
        assert_eq!(offered["subject"]["extension"], false);
        // 署名の鍵をこのサービスのものと偽っても、ラップの署名が合わない
        let mut forged = c.deposit_of(&c.foreign_vault("elsewhere-2"));
        let own = c.setup.signer_id.clone();
        created_subject(&mut forged.scope, |signer, extension, _| {
            *signer = own;
            *extension = true;
        });
        assert_eq!(code(&c.deposit(&forged)), "bad_request");
        assert!(!c.has_key("elsewhere-2"));
    }

    #[test]
    fn web_deposit_of_a_vault_created_elsewhere_with_an_active_signer_reaches_the_extension() {
        use serk_core::local_transfer::CreatorSignerState;

        let c = Creator::new();
        let foreign = c.foreign_vault("elsewhere");
        let signer_id = serk_core::creator::SignedVaultWrap::parse(&foreign.wrapped_key)
            .unwrap()
            .signer_id;
        c.install_signer_states(&[(signer_id, CreatorSignerState::Active)]);
        let d = c.deposit_of(&foreign);
        let begun = c.begin_deposit(&d.scope);
        assert_eq!(
            begun["result"]["offer"]["request"]["scope"]["subject"]["extension"],
            true
        );
        assert_eq!(
            c.deposit(&d)["result"],
            json!({"stored": true, "recorded": true, "reason": null})
        );
        let record = c.record("elsewhere").expect("record");
        assert_eq!(
            record.route,
            crate::key_records::RecordRoute::CreatorDeposited
        );
        let creator = record.creator.expect("creator");
        assert_eq!(creator.signing_key_id, signer_id);
        assert_eq!(creator.state, crate::key_records::CreatorState::Verified);
        assert_eq!(creator.registry_version, c.setup.checkpoint.version);
        c.expose(&["elsewhere"]);
        assert!(c.passes_to_extension("elsewhere"));
    }

    #[test]
    fn creator_key_states_advance_the_pin_and_confirm_an_unrecorded_other_device_signer() {
        use serk_core::local_transfer::CreatorSignerState;

        let c = Creator::new();
        let foreign = c.foreign_vault("elsewhere");
        let signer_id = serk_core::creator::SignedVaultWrap::parse(&foreign.wrapped_key)
            .unwrap()
            .signer_id
            .to_owned();
        // 別 PC の署名鍵が足されて、一覧の版が進んだ
        let mut next = c.setup.checkpoint.clone();
        next.version += 1;
        next.digest = URL_SAFE_NO_PAD.encode([9; 32]);
        c.install_server_key_states(&next, &[(&signer_id, CreatorSignerState::Active)]);
        assert_eq!(
            c.signed.mock.load_creator_checkpoint(&c.setup.scope),
            Ok(Some(next.clone()))
        );
        let mut d = c.deposit_of(&foreign);
        d.registry = next.clone();
        let result = c.deposit(&d);
        assert_eq!(
            result["result"],
            json!({"stored": true, "recorded": true, "reason": null}),
            "{result}"
        );
        c.expose(&["elsewhere"]);
        assert!(c.passes_to_extension("elsewhere"));
    }

    /// `:c:` の記録と鍵を 1 件追加する（4 状態の一括更新のテスト用）。
    #[allow(clippy::too_many_arguments)]
    fn add_creator_key(
        c: &Creator,
        vault_id: &str,
        generation: u64,
        pin: &CreatorRegistryPin,
        signing_key_id: &str,
        state: CreatorState,
    ) -> String {
        use crate::key_records::{CreatorMetadata, RecordRoute};
        use crate::sealed::seal;

        let scope = &c.setup.scope;
        let key_id = serk_core::local_transfer::created_vault_key_id(
            &account_of(scope),
            &c.setup.account_tag,
            vault_id,
            42,
            1,
        );
        let luk = &c.signed.mock.luk;
        let key = [7u8; 32];
        let pairing_id = c
            .pairing
            .service_id(&scope.origin, &scope.account_id)
            .unwrap();
        let slot =
            serk_core::local_transfer::pairing_slot(&scope.origin, &scope.account_id).unwrap();
        let pairing_number = c.signed.mock.st().pairing_numbers.current(&slot);
        let digest: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&pin.digest)
            .unwrap()
            .try_into()
            .unwrap();
        let record = KeyRecord {
            origin: scope.origin.clone(),
            account_id: scope.account_id.clone(),
            account_tag: c.setup.account_tag.clone(),
            vault_id: vault_id.into(),
            generation,
            key_epoch: 1,
            route: RecordRoute::CreatorDeposited,
            pairing_id,
            pairing_number,
            mac: B64.encode(crate::key_records::record_mac(luk, &key_id, vault_id, &key)),
            creator: Some(CreatorMetadata {
                account_key_id: pin.account_key_id.clone(),
                recipient_key_id: "a".repeat(32),
                recipient_key_epoch: 1,
                signing_key_id: signing_key_id.into(),
                wrapped_key_sha256: [7u8; 32],
                registry_version: pin.version,
                registry_digest: digest,
                state,
            }),
        };
        let mut st = c.signed.mock.st();
        let mut records = st
            .key_records
            .clone()
            .map(|s| s.open(luk).unwrap())
            .unwrap_or_default();
        records.records.insert(key_id.clone(), record);
        st.key_records = Some(records.seal(luk).unwrap());
        let mut file = st.sealed.clone().unwrap_or_default();
        file.keys
            .insert(key_id.clone(), seal(luk, &key_id, vault_id, &key).unwrap());
        st.sealed = Some(file);
        key_id
    }

    /// 確認値を進め、指定した署名鍵 ID の状態を保存する（同じ pin の再実行にも使う）。
    fn install_signer_states_with_pin(
        c: &Creator,
        pin: &CreatorRegistryPin,
        states: &[(&str, serk_core::local_transfer::CreatorSignerState)],
    ) -> Value {
        use serk_core::local_transfer::{CreatorStatesResponse, Offer};

        let mut state_scope = c.setup.scope.clone();
        state_scope.subject = TransferSubject::CreatorKeyStates {
            signer_ids: states.iter().map(|(id, _)| (*id).to_owned()).collect(),
        };
        let begun = c.signed.send(
            &json!({
                "v": 2, "cmd": "local_transfer_begin",
                "transfer_scope": state_scope, "transfer_account_tag": c.setup.account_tag,
            })
            .to_string(),
        );
        assert_eq!(begun["ok"], true, "{begun}");
        let offer: Offer = serde_json::from_value(begun["result"]["offer"].clone()).unwrap();
        let payload = CreatorStatesResponse {
            registry: pin.clone(),
            states: states
                .iter()
                .map(|(id, state)| ((*id).to_owned(), *state))
                .collect(),
        };
        let reply = offer
            .respond(
                &c.pairing,
                &offer.request.scope,
                offer.request.expires_at_ms - 1,
                &payload.to_vec().unwrap(),
            )
            .unwrap();
        c.signed.approved(
            &json!({"v": 2, "cmd": "local_transfer_finish", "transfer_reply": reply}).to_string(),
            key(),
            CHOICE_ONCE,
        )
    }

    #[test]
    fn creator_key_states_bulk_update_four_states_and_delete_only_revoked_keys() {
        use serk_core::local_transfer::CreatorSignerState;

        let c = Creator::new();
        let pin = &c.setup.checkpoint;
        let active = "a".repeat(32);
        let revoked = "b".repeat(32);
        let absent = "c".repeat(32);
        let unconfirmed = "d".repeat(32);
        let ids = [
            add_creator_key(&c, "active", 42, pin, &active, CreatorState::Verified),
            add_creator_key(&c, "revoked", 42, pin, &revoked, CreatorState::Verified),
            add_creator_key(&c, "absent", 42, pin, &absent, CreatorState::Verified),
            add_creator_key(
                &c,
                "unconfirmed",
                42,
                pin,
                &unconfirmed,
                CreatorState::Verified,
            ),
        ];
        // :v: と :w: の鍵と記録を別に置く（一切変わらないことを確かめる）
        let v_key = "acc:v:keep-v".to_owned();
        let w_key = "acc:w:keep-w".to_owned();
        {
            let luk = &c.signed.mock.luk;
            let mut st = c.signed.mock.st();
            let mut file = st.sealed.clone().unwrap_or_default();
            file.keys.insert(
                v_key.clone(),
                crate::sealed::seal(luk, &v_key, "v-keep", &[1u8; 32]).unwrap(),
            );
            file.keys.insert(
                w_key.clone(),
                crate::sealed::seal(luk, &w_key, "w-keep", &[2u8; 32]).unwrap(),
            );
            st.sealed = Some(file);
            let mut records = st.key_records.clone().unwrap().open(luk).unwrap();
            for (key_id, vault_id, key) in
                [(&v_key, "v-keep", [1u8; 32]), (&w_key, "w-keep", [2u8; 32])]
            {
                records.records.insert(
                    key_id.clone(),
                    KeyRecord {
                        origin: c.setup.scope.origin.clone(),
                        account_id: c.setup.scope.account_id.clone(),
                        account_tag: c.setup.account_tag.clone(),
                        vault_id: vault_id.into(),
                        generation: 1,
                        key_epoch: 1,
                        route: crate::key_records::RecordRoute::WebDeposit,
                        pairing_id: c
                            .pairing
                            .service_id(&c.setup.scope.origin, &c.setup.scope.account_id)
                            .unwrap(),
                        pairing_number: 0,
                        mac: B64
                            .encode(crate::key_records::record_mac(luk, key_id, vault_id, &key)),
                        creator: None,
                    },
                );
            }
            st.key_records = Some(records.seal(luk).unwrap());
        }
        // 追加した鍵を解錠セッションに載せる
        c.signed.send(r#"{"v":2,"cmd":"lock"}"#);
        c.signed.unlock();
        let before_generation = c.signed.svc.core().generation(c.signed.svc.now()).unwrap();
        let kept_values = {
            let st = c.signed.mock.st();
            let file = st.sealed.as_ref().unwrap();
            (
                crate::sealed::unseal(&c.signed.mock.luk, &v_key, &file.keys[&v_key]).unwrap(),
                crate::sealed::unseal(&c.signed.mock.luk, &w_key, &file.keys[&w_key]).unwrap(),
            )
        };
        let mut next = pin.clone();
        next.version += 1;
        next.digest = URL_SAFE_NO_PAD.encode([9u8; 32]);
        c.signed.mock.st().state_save_log.clear();

        let result = install_signer_states_with_pin(
            &c,
            &next,
            &[
                (&active, CreatorSignerState::Active),
                (&revoked, CreatorSignerState::Revoked),
                (&absent, CreatorSignerState::Absent),
            ],
        );
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(result["result"]["stored"], true);
        assert_eq!(result["result"]["remaining_unverified"], 2);
        assert_eq!(
            c.signed.mock.st().state_save_log,
            ["revocations", "states", "checkpoint", "records", "keys"]
        );
        assert_eq!(
            c.signed.svc.core().generation(c.signed.svc.now()).unwrap(),
            before_generation + 1
        );

        let digest: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&next.digest)
            .unwrap()
            .try_into()
            .unwrap();
        let record_state = |id: &str| {
            let r = c.record(id).unwrap().creator.unwrap();
            (r.state, r.registry_version, r.registry_digest)
        };
        assert_eq!(
            record_state("active"),
            (CreatorState::Verified, next.version, digest)
        );
        assert_eq!(
            record_state("revoked"),
            (CreatorState::Revoked, next.version, digest)
        );
        assert_eq!(
            record_state("absent"),
            (CreatorState::Unverified, next.version, digest)
        );
        assert_eq!(
            record_state("unconfirmed"),
            (CreatorState::Unverified, next.version, digest)
        );
        assert_eq!(
            c.signed.mock.st().checkpoints.get(&(
                c.setup.scope.origin.clone(),
                c.setup.scope.account_id.clone(),
                c.setup.scope.account_key_id.clone()
            )),
            Some(&next)
        );

        // 失効した :c: 鍵だけが消え、記録は残る。Unverified の鍵は残る。
        assert!(!c.has_key("revoked"));
        assert!(c.record("revoked").is_some());
        assert!(c.has_key("active"));
        assert!(c.has_key("absent"));
        assert!(c.has_key("unconfirmed"));
        {
            let st = c.signed.mock.st();
            let file = st.sealed.as_ref().unwrap();
            assert!(file.keys.contains_key(&v_key));
            assert!(file.keys.contains_key(&w_key));
            let records = st
                .key_records
                .as_ref()
                .unwrap()
                .open(&c.signed.mock.luk)
                .unwrap();
            assert!(records.records.contains_key(&v_key));
            assert!(records.records.contains_key(&w_key));
            // 触らない鍵の内容もそのまま
            assert_eq!(
                crate::sealed::unseal(&c.signed.mock.luk, &v_key, &file.keys[&v_key]).unwrap(),
                kept_values.0
            );
            assert_eq!(
                crate::sealed::unseal(&c.signed.mock.luk, &w_key, &file.keys[&w_key]).unwrap(),
                kept_values.1
            );
        }
        c.expose(&["active", "revoked", "absent", "unconfirmed"]);
        assert!(c.passes_to_extension("active"));
        assert!(!c.passes_to_extension("revoked"));
        assert!(!c.passes_to_extension("absent"));
        assert!(!c.passes_to_extension("unconfirmed"));
        assert_eq!(ids.len(), 4);

        // 同じ pin での再実行は冪等（記録と鍵の状態が変わらず、世代は 1 回だけ進む）
        let before_rerun = c.signed.svc.core().generation(c.signed.svc.now()).unwrap();
        c.signed.mock.st().state_save_log.clear();
        let again = install_signer_states_with_pin(
            &c,
            &next,
            &[
                (&active, CreatorSignerState::Active),
                (&revoked, CreatorSignerState::Revoked),
                (&absent, CreatorSignerState::Absent),
            ],
        );
        assert_eq!(again["result"]["stored"], true);
        assert_eq!(again["result"]["remaining_unverified"], 2);
        assert_eq!(
            c.signed.mock.st().state_save_log,
            ["revocations", "states", "checkpoint", "records"]
        );
        assert_eq!(
            c.signed.svc.core().generation(c.signed.svc.now()).unwrap(),
            before_rerun + 1
        );
        assert!(c.passes_to_extension("active"));
        assert!(!c.has_key("revoked"));
    }

    /// 確認値とペアリング控えの保存途中で止まったとき、古い版の `:c:` 鍵を渡さず、同じ pin の再実行で回復する。
    #[test]
    fn interrupted_checkpoint_source_save_is_safe_and_recovers() {
        use serk_core::local_transfer::CreatorSignerState;

        let c = Creator::new();
        let pin = &c.setup.checkpoint;
        let active = "a".repeat(32);
        let revoked = "b".repeat(32);
        add_creator_key(&c, "active", 42, pin, &active, CreatorState::Verified);
        add_creator_key(&c, "revoked", 42, pin, &revoked, CreatorState::Verified);
        c.signed.send(r#"{"v":2,"cmd":"lock"}"#);
        c.signed.unlock();
        let mut next = pin.clone();
        next.version += 1;
        next.digest = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let states: [(&str, CreatorSignerState); 2] = [
            (&active, CreatorSignerState::Active),
            (&revoked, CreatorSignerState::Revoked),
        ];
        let digest: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&next.digest)
            .unwrap()
            .try_into()
            .unwrap();
        let before = c.signed.svc.core().generation(c.signed.svc.now()).unwrap();
        c.signed.mock.st().state_save_log.clear();

        // 3（確認値の控えの保存）で止まった：確認値は新版、控えと記録は旧版、世代は進まない
        c.signed.mock.st().fail_checkpoint_sources_save = true;
        assert_eq!(
            code(&install_signer_states_with_pin(&c, &next, &states)),
            "internal"
        );
        assert_eq!(
            c.signed.mock.st().state_save_log,
            ["revocations", "states", "checkpoint"]
        );
        assert_eq!(
            c.signed.svc.core().generation(c.signed.svc.now()).unwrap(),
            before
        );
        assert_eq!(
            c.record("active")
                .unwrap()
                .creator
                .unwrap()
                .registry_version,
            pin.version
        );
        assert!(c.has_key("revoked"));
        c.expose(&["active", "revoked"]);
        assert!(!c.passes_to_extension("active"));
        assert!(!c.passes_to_extension("revoked"));

        // 同じ pin の再実行で 3 の控えと 4〜6 を仕上げる
        let before_rerun = c.signed.svc.core().generation(c.signed.svc.now()).unwrap();
        c.signed.mock.st().fail_checkpoint_sources_save = false;
        c.signed.mock.st().state_save_log.clear();
        let ok = install_signer_states_with_pin(&c, &next, &states);
        assert_eq!(ok["result"]["stored"], true, "{ok}");
        assert_eq!(ok["result"]["remaining_unverified"], 0);
        assert_eq!(
            c.signed.mock.st().state_save_log,
            ["revocations", "states", "checkpoint", "records", "keys"]
        );
        assert_eq!(
            c.signed.svc.core().generation(c.signed.svc.now()).unwrap(),
            before_rerun + 1
        );
        assert_eq!(
            c.record("active").unwrap().creator.unwrap().registry_digest,
            digest
        );
        assert_eq!(
            c.record("revoked").unwrap().creator.unwrap().state,
            CreatorState::Revoked
        );
        assert!(!c.has_key("revoked"));
        assert!(c.passes_to_extension("active"));
    }

    #[test]
    fn creator_key_states_interrupted_save_is_safe_and_same_pin_rerun_completes() {
        use serk_core::local_transfer::CreatorSignerState;

        let c = Creator::new();
        let pin = &c.setup.checkpoint;
        let active = "a".repeat(32);
        let revoked = "b".repeat(32);
        add_creator_key(&c, "active", 42, pin, &active, CreatorState::Verified);
        add_creator_key(&c, "revoked", 42, pin, &revoked, CreatorState::Verified);
        c.signed.send(r#"{"v":2,"cmd":"lock"}"#);
        c.signed.unlock();
        let mut next = pin.clone();
        next.version += 1;
        next.digest = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let states: [(&str, CreatorSignerState); 2] = [
            (&active, CreatorSignerState::Active),
            (&revoked, CreatorSignerState::Revoked),
        ];
        let digest: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&next.digest)
            .unwrap()
            .try_into()
            .unwrap();
        let before = c.signed.svc.core().generation(c.signed.svc.now()).unwrap();

        // 4（記録の保存）で止まった：控えは新版、記録は旧版、世代は進まない
        c.signed.mock.st().fail_records_save = true;
        assert_eq!(
            code(&install_signer_states_with_pin(&c, &next, &states)),
            "internal"
        );
        assert_eq!(
            c.signed.svc.core().generation(c.signed.svc.now()).unwrap(),
            before
        );
        assert_eq!(
            c.record("active")
                .unwrap()
                .creator
                .unwrap()
                .registry_version,
            pin.version
        );
        assert!(c.has_key("revoked"));
        c.signed.mock.st().fail_records_save = false;

        // 同じ pin の再実行で 4〜6 を仕上げる
        let ok = install_signer_states_with_pin(&c, &next, &states);
        assert_eq!(ok["result"]["stored"], true, "{ok}");
        assert_eq!(ok["result"]["remaining_unverified"], 0);
        assert_eq!(
            c.signed.svc.core().generation(c.signed.svc.now()).unwrap(),
            before + 1
        );
        assert_eq!(
            c.record("active").unwrap().creator.unwrap().registry_digest,
            digest
        );
        assert_eq!(
            c.record("revoked").unwrap().creator.unwrap().state,
            CreatorState::Revoked
        );
        assert!(!c.has_key("revoked"));

        // 5（鍵の削除）で止まった：記録は Revoked で拡張に渡らず、世代は進まない
        let mut third = next.clone();
        third.version += 1;
        third.digest = URL_SAFE_NO_PAD.encode([8u8; 32]);
        let old_revoked = "c".repeat(32);
        add_creator_key(
            &c,
            "revoked-2",
            42,
            &next,
            &old_revoked,
            CreatorState::Verified,
        );
        c.signed.send(r#"{"v":2,"cmd":"lock"}"#);
        c.signed.unlock();
        let before_second = c.signed.svc.core().generation(c.signed.svc.now()).unwrap();
        c.signed.mock.st().state_save_log.clear();
        c.signed.mock.st().fail_save = true;
        assert_eq!(
            code(&install_signer_states_with_pin(
                &c,
                &third,
                &[
                    (&active, CreatorSignerState::Active),
                    (&old_revoked, CreatorSignerState::Revoked),
                ],
            )),
            "internal"
        );
        assert_eq!(
            c.signed.mock.st().state_save_log,
            ["revocations", "states", "checkpoint", "records"]
        );
        assert_eq!(
            c.signed.svc.core().generation(c.signed.svc.now()).unwrap(),
            before_second
        );
        assert_eq!(
            c.record("revoked-2").unwrap().creator.unwrap().state,
            CreatorState::Revoked
        );
        assert!(c.has_key("revoked-2"));
        c.expose(&["active", "revoked-2"]);
        assert!(!c.passes_to_extension("revoked-2"));
        c.signed.mock.st().fail_save = false;
        let before_final = c.signed.svc.core().generation(c.signed.svc.now()).unwrap();
        let ok = install_signer_states_with_pin(
            &c,
            &third,
            &[
                (&active, CreatorSignerState::Active),
                (&old_revoked, CreatorSignerState::Revoked),
            ],
        );
        assert_eq!(ok["result"]["stored"], true, "{ok}");
        assert_eq!(
            c.signed.svc.core().generation(c.signed.svc.now()).unwrap(),
            before_final + 1
        );
        assert!(!c.has_key("revoked-2"));
    }

    #[test]
    fn collect_signer_ids_prioritizes_unverified_and_drains_33_records() {
        use serk_core::local_transfer::CreatorSignerState;

        let c = Creator::new();
        let pin = &c.setup.checkpoint;
        let signers: Vec<String> = (0..33).map(|i| format!("{:032x}", i + 1)).collect();
        for (i, signer) in signers.iter().enumerate() {
            add_creator_key(
                &c,
                &format!("vault-{i}"),
                i as u64 + 1,
                pin,
                signer,
                CreatorState::Unverified,
            );
        }
        // 旧 Account Key の :c: 記録が 32 件混ざっても、現役 Account Key の未確認 ID が優先される。
        let old_account_key_id = "33".repeat(16);
        let old_signers: Vec<String> = (0..32).map(|i| format!("{:032x}", 1000 + i + 1)).collect();
        {
            let luk = &c.signed.mock.luk;
            let mut st = c.signed.mock.st();
            let mut records = st.key_records.clone().unwrap().open(luk).unwrap();
            let template = records.records.values().next().unwrap().clone();
            for (i, signer) in old_signers.iter().enumerate() {
                let vault_id = format!("old-vault-{i}");
                let key_id = serk_core::local_transfer::created_vault_key_id(
                    &account_of(&c.setup.scope),
                    &c.setup.account_tag,
                    &vault_id,
                    42,
                    1,
                );
                let mut record = template.clone();
                record.vault_id = vault_id.clone();
                record.generation = 1000 + i as u64;
                record.mac = B64.encode(crate::key_records::record_mac(
                    luk, &key_id, &vault_id, &[7u8; 32],
                ));
                let creator = record.creator.as_mut().unwrap();
                creator.account_key_id = old_account_key_id.clone();
                creator.signing_key_id = signer.clone();
                records.records.insert(key_id, record);
            }
            st.key_records = Some(records.seal(luk).unwrap());
        }
        let collect = |c: &Creator, extra: &[String]| {
            c.signed
                .svc
                .collect_signer_ids(
                    &c.setup.scope.origin,
                    &c.setup.scope.account_id,
                    &c.setup.scope.account_key_id,
                    extra,
                )
                .unwrap()
        };
        let first = collect(&c, &[]);
        assert_eq!(first.len(), serk_core::local_transfer::MAX_KEY_STATE_IDS);
        assert_eq!(first, signers[1..].to_vec());
        assert!(first.iter().all(|id| !old_signers.contains(id)));

        let mut next = pin.clone();
        next.version += 1;
        next.digest = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let first_states: Vec<(&str, CreatorSignerState)> = first
            .iter()
            .map(|id| (id.as_str(), CreatorSignerState::Active))
            .collect();
        assert_eq!(
            install_signer_states_with_pin(&c, &next, &first_states)["result"]["remaining_unverified"],
            1
        );
        // 2 回目は未確認の残り 1 件が最優先（確認済み 32 件より前）
        let second = collect(&c, &["ff".repeat(16)]);
        assert_eq!(second.len(), serk_core::local_transfer::MAX_KEY_STATE_IDS);
        assert_eq!(second[0], signers[0]);
        assert!(!second.contains(&"ff".repeat(16)));
        assert!(second.iter().all(|id| !old_signers.contains(id)));

        assert_eq!(
            install_signer_states_with_pin(
                &c,
                &next,
                &[(signers[0].as_str(), CreatorSignerState::Active)],
            )["result"]["remaining_unverified"],
            0
        );
        let third = collect(&c, &[]);
        assert_eq!(third, first);
        assert!(third.iter().all(|id| !old_signers.contains(id)));

        // CLI の extra_ids は記録由来の後回し。失効 ID は聞かない。
        let c2 = Creator::new();
        let active = "a".repeat(32);
        let revoked = "b".repeat(32);
        add_creator_key(
            &c2,
            "active",
            42,
            &c2.setup.checkpoint,
            &active,
            CreatorState::Verified,
        );
        add_creator_key(
            &c2,
            "revoked",
            42,
            &c2.setup.checkpoint,
            &revoked,
            CreatorState::Verified,
        );
        c2.install_signer_states(&[(&revoked, CreatorSignerState::Revoked)]);
        let extra = ["ee".repeat(16), "dd".repeat(16)];
        let mut want = vec![active, extra[0].clone(), extra[1].clone()];
        want.sort();
        assert_eq!(collect(&c2, &extra), want);
    }

    /// ADR 0020 の否定テスト 44：前のペアリングの「同じ世代・違う公開鍵」「同じ版・違うダイジェスト」は
    /// 下限だけに使い、今のペアリングの正しい登録で置き換える。同じペアリング内では従来どおり断る。
    #[test]
    fn pairing_replace_accepts_correct_registration_over_forged_previous_pairing() {
        use serk_core::account_encryption::AccountEncryptionSecret;

        let mut c = Creator::new();
        let forged_recipient = AccountEncryptionSecret::generate().unwrap();
        let mut forged = c.setup.clone();
        forged.recipient.key_id = "33".repeat(16);
        forged.recipient.public_key = URL_SAFE_NO_PAD.encode(forged_recipient.public_key());
        forged.checkpoint.digest = URL_SAFE_NO_PAD.encode([6u8; 32]);

        // 前のペアリングで、同じ世代・違う公開鍵の受取先と同じ版・違うダイジェストの控えが入る
        c.replace_pairing();
        assert_eq!(
            register_setup(&c.signed, &c.pairing, &forged)["result"]["stored"],
            true
        );
        assert_eq!(
            c.signed.mock.load_creator_checkpoint(&c.setup.scope),
            Ok(Some(forged.checkpoint.clone()))
        );

        // さらに --replace して、今のペアリングから正しい登録を届ける
        c.replace_pairing();
        assert_eq!(c.register()["result"]["stored"], true);
        assert_eq!(
            install_signer_states_with_pin(&c, &c.setup.checkpoint, &[])["result"]["stored"],
            true
        );
        assert_eq!(
            c.signed.mock.load_creator_checkpoint(&c.setup.scope),
            Ok(Some(c.setup.checkpoint.clone()))
        );
        assert_eq!(
            c.signed
                .mock
                .load_creator_setup(&c.setup.service_account())
                .unwrap(),
            Some(c.setup.clone())
        );

        // 同じペアリング内では、同じ世代・違う公開鍵と同じ版・違うダイジェストを断る
        assert_eq!(
            code(&register_setup(&c.signed, &c.pairing, &forged)),
            "bad_request"
        );
        assert_eq!(
            code(&install_signer_states_with_pin(&c, &forged.checkpoint, &[])),
            "bad_request"
        );
        assert_eq!(
            c.signed.mock.load_creator_checkpoint(&c.setup.scope),
            Ok(Some(c.setup.checkpoint.clone()))
        );
    }

    /// 受取先の登録と控えのダイジェストが食い違うときは、前のペアリング扱いにせず厳しく拒否する。
    #[test]
    fn register_setup_rejects_mismatched_source_digest_as_previous_pairing() {
        use serk_core::account_encryption::AccountEncryptionSecret;

        let mut c = Creator::new();
        let forged_recipient = AccountEncryptionSecret::generate().unwrap();
        let mut forged = c.setup.clone();
        forged.recipient.key_id = "33".repeat(16);
        forged.recipient.public_key = URL_SAFE_NO_PAD.encode(forged_recipient.public_key());

        c.replace_pairing();
        let source_digest = c.signed.mock.st().creator_setup_sources[0].1.setup_sha256;
        c.signed.mock.st().creator_setup_sources[0].1.setup_sha256 = [7u8; 32];
        assert_eq!(
            code(&register_setup(&c.signed, &c.pairing, &forged)),
            "bad_request"
        );
        // 控えと登録が合っていれば、前のペアリングとして受け入れられる
        c.signed.mock.st().creator_setup_sources[0].1.setup_sha256 = source_digest;
        assert_eq!(
            register_setup(&c.signed, &c.pairing, &forged)["result"]["stored"],
            true
        );
    }

    /// ADR 0020 の否定テスト 45：前のペアリングで大きい版・世代が入っていれば、今のペアリングからでも小さい値を断る。
    #[test]
    fn pairing_replace_still_rejects_smaller_generation_and_version() {
        use serk_core::account_encryption::AccountEncryptionSecret;

        let mut c = Creator::new();
        let forged_recipient = AccountEncryptionSecret::generate().unwrap();
        let mut forged = c.setup.clone();
        forged.recipient.key_id = "33".repeat(16);
        forged.recipient.public_key = URL_SAFE_NO_PAD.encode(forged_recipient.public_key());
        forged.recipient.generation += 1;
        forged.checkpoint.version += 1;
        forged.checkpoint.digest = URL_SAFE_NO_PAD.encode([6u8; 32]);

        c.replace_pairing();
        assert_eq!(
            register_setup(&c.signed, &c.pairing, &forged)["result"]["stored"],
            true
        );
        c.replace_pairing();
        assert_eq!(
            code(&register_setup(&c.signed, &c.pairing, &c.setup)),
            "bad_request"
        );
        assert_eq!(
            code(&install_signer_states_with_pin(
                &c,
                &c.setup.checkpoint,
                &[]
            )),
            "bad_request"
        );
        // 偽の大きい値は下限として残る
        assert_eq!(
            c.signed.mock.load_creator_checkpoint(&c.setup.scope),
            Ok(Some(forged.checkpoint.clone()))
        );
    }

    #[test]
    fn web_deposit_of_another_device_refuses_revoked_unverified_old_pairing_and_conflict() {
        use serk_core::local_transfer::CreatorSignerState;

        let mut c = Creator::new();
        let foreign = c.foreign_vault("elsewhere");
        let signer_id = serk_core::creator::SignedVaultWrap::parse(&foreign.wrapped_key)
            .unwrap()
            .signer_id;
        let d = c.deposit_of(&foreign);
        c.install_signer_states(&[(signer_id, CreatorSignerState::Revoked)]);
        assert_eq!(
            c.deposit(&d)["result"],
            json!({"stored": true, "recorded": false, "reason": "creator_key_revoked"})
        );
        assert!(c.has_key("elsewhere"));
        assert!(c.record("elsewhere").is_none());
        c.expose(&["elsewhere"]);
        assert!(!c.passes_to_extension("elsewhere"));

        // 一覧に無い署名鍵 ID（未確認）
        c.install_signer_states(&[(&"c".repeat(32), CreatorSignerState::Active)]);
        let absent = c.deposit_of(&c.foreign_vault("absent"));
        assert_eq!(
            c.deposit(&absent)["result"],
            json!({"stored": true, "recorded": false, "reason": "creator_key_unverified"})
        );
        assert!(c.record("absent").is_none());

        // 有効でも、控えと違う版の確認値は受けない
        c.install_signer_states(&[(signer_id, CreatorSignerState::Active)]);
        let mut mismatch = c.deposit_of(&c.foreign_vault("mismatch"));
        mismatch.registry.version += 1;
        assert_eq!(code(&c.deposit(&mismatch)), "bad_request");
        assert!(c.record("mismatch").is_none());

        // ペアリングをやり直すと、前のペアリングで確認した状態は有効にならない
        c.replace_pairing();
        assert_eq!(c.register()["result"]["stored"], true);
        let replaced = c.deposit_of(&c.foreign_vault("replaced"));
        assert_eq!(
            c.deposit(&replaced)["result"],
            json!({"stored": true, "recorded": false, "reason": "creator_key_unverified"})
        );
        assert!(c.record("replaced").is_none());

        // 有効な署名鍵でも、この端末で作った記録と衝突するラップは断る
        let draft = c.begin("old");
        assert_eq!(c.commit(&draft)["result"]["recorded"], true);
        let clash = c.foreign_vault("old");
        let clash_signer = serk_core::creator::SignedVaultWrap::parse(&clash.wrapped_key)
            .unwrap()
            .signer_id;
        c.install_signer_states(&[(clash_signer, CreatorSignerState::Active)]);
        let mut conflict = c.deposit_of(&clash);
        created_subject(&mut conflict.scope, |_, extension, _| *extension = true);
        assert_eq!(code(&c.deposit(&conflict)), "bad_request");
        assert_eq!(
            c.record("old").unwrap().route,
            crate::key_records::RecordRoute::CreatorVerified
        );
    }

    #[test]
    fn web_deposit_requires_the_exact_registry_checkpoint() {
        let c = Creator::new();
        let draft = c.old_vault("old");
        let refused = |change: &dyn Fn(&mut CreatorRegistryPin)| {
            let mut d = c.deposit_of(&draft);
            change(&mut d.registry);
            assert_eq!(code(&c.deposit(&d)), "bad_request");
            assert!(c.record("old").is_none());
            // 控えは進めない
            assert_eq!(
                c.signed.mock.load_creator_checkpoint(&c.setup.scope),
                Ok(Some(c.setup.checkpoint.clone()))
            );
        };
        refused(&|pin| pin.version -= 1);
        refused(&|pin| pin.version += 1);
        refused(&|pin| pin.digest = URL_SAFE_NO_PAD.encode([6; 32]));
        // 控えが無い
        c.signed.mock.st().checkpoints.clear();
        assert_eq!(code(&c.deposit(&c.deposit_of(&draft))), "bad_request");
        assert!(c.record("old").is_none());
    }

    /// 承認のあと、保存する前に控えか登録が変わったら、保存しない。
    #[test]
    fn web_deposit_checks_again_before_saving() {
        let c = Creator::new();
        let draft = c.old_vault("old");
        let (approved, id) = c.approve_deposit(&c.deposit_of(&draft));
        assert_eq!(approved["result"]["approved"], true);
        let mut next = c.setup.checkpoint.clone();
        next.version += 1;
        c.signed
            .mock
            .save_creator_checkpoint(&c.setup.scope, &next)
            .unwrap();
        assert_eq!(code(&c.commit_deposit(&id)), "bad_request");
        assert!(c.record("old").is_none());

        let c = Creator::new();
        let draft = c.old_vault("old");
        let (_, id) = c.approve_deposit(&c.deposit_of(&draft));
        c.signed.mock.st().creator_setup_sources.clear();
        assert_eq!(code(&c.commit_deposit(&id)), "not_found");
        assert!(c.record("old").is_none());
    }

    #[test]
    fn web_deposit_requires_the_current_registration_and_account_key() {
        let mut c = Creator::new();
        let draft = c.old_vault("old");
        let mut other = c.deposit_of(&draft).scope;
        other.account_key_id = "33".repeat(16);
        assert_eq!(code(&c.begin_deposit(&other)), "not_found");
        c.replace_pairing();
        assert_eq!(
            code(&c.begin_deposit(&c.deposit_of(&draft).scope)),
            "not_found"
        );
        assert_eq!(c.register()["result"]["stored"], true);
        assert_eq!(c.deposit(&c.deposit_of(&draft))["result"]["recorded"], true);
    }

    /// 預かっている鍵と違う鍵が届いたら、記録も鍵も変えない。
    #[test]
    fn web_deposit_of_a_different_created_key_changes_nothing() {
        let c = Creator::new();
        let draft = c.begin("new");
        assert_eq!(c.commit(&draft)["result"]["recorded"], true);
        let before = c.record("new");
        c.signed.mock.st().save_log.clear();
        let mut d = c.deposit_of(&draft);
        d.key = serk_core::generate_vault_key().unwrap();
        assert_eq!(code(&c.deposit(&d)), "bad_request");
        assert!(c.signed.mock.st().save_log.is_empty());
        assert_eq!(c.record("new"), before);
        c.expose(&["new"]);
        assert!(c.passes_to_extension("new"));
    }

    #[test]
    fn web_deposit_rejects_a_payload_that_does_not_match_the_request() {
        let c = Creator::new();
        let draft = c.old_vault("old");
        let other = c.old_vault("other");
        // 別の Vault のラップ
        let mut swapped = c.deposit_of(&draft);
        swapped.wrapped_key = other.wrapped_key.clone();
        assert_eq!(code(&c.deposit(&swapped)), "bad_request");
        // 要求のほうを別の Vault のラップに合わせても、署名の対象の Vault が違う
        let mut relabeled = c.deposit_of(&other);
        if let TransferSubject::CreatedVaultKey { vault_id, .. } = &mut relabeled.scope.subject {
            *vault_id = c.vault_id("old");
        }
        assert_eq!(code(&c.deposit(&relabeled)), "bad_request");
        // 同じ Vault の、署名も正しい別のラップ（要求のダイジェストと違う）
        let (signer, _) = c
            .signed
            .mock
            .creator_signing_key(&c.setup.scope.account_id)
            .unwrap();
        for signer in [
            signer,
            serk_core::creator::CreatorSigningKey::generate().unwrap(),
        ] {
            let mut resigned = c.deposit_of(&draft);
            resigned.wrapped_key = c.wrap_for("old", &resigned.key, &signer);
            assert_eq!(code(&c.deposit(&resigned)), "bad_request");
        }
        assert!(c.record("old").is_none());
        // 受取先の世代が違う
        let mut generation = c.deposit_of(&draft);
        created_subject(&mut generation.scope, |_, _, g| *g += 1);
        assert_eq!(code(&c.deposit(&generation)), "bad_request");
        // 対称ラップの預託（`vault_key`）と同じ形の応答
        let d = c.deposit_of(&draft);
        assert_eq!(
            code(&c.approve_payload(&d.scope, d.key.as_bytes()).0),
            "bad_request"
        );
        assert!(c.record("old").is_none());
        // 知らない用途（新しい CLI との組み合わせ）は、要求の解釈で断る
        let mut unknown = json!(d.scope);
        unknown["subject"] = json!({"purpose": "future_key", "vault_id": "old"});
        let line = json!({"v": 2, "cmd": "local_vault_deposit_begin", "transfer_scope": unknown,
            "transfer_account_tag": c.setup.account_tag});
        assert_eq!(code(&c.signed.send(&line.to_string())), "bad_request");
        // 確認値の登録の口では始められない
        let line = json!({"v": 2, "cmd": "local_transfer_begin", "transfer_scope": d.scope,
            "transfer_account_tag": c.setup.account_tag});
        assert_eq!(code(&c.signed.send(&line.to_string())), "unsupported");
    }

    #[test]
    fn web_deposit_shows_whether_the_extension_can_use_the_key() {
        let c = Creator::new();
        for (draft, text) in [
            (c.old_vault("old"), "拡張機能での使用: 可\n"),
            (c.foreign_vault("elsewhere"), "拡張機能での使用: 不可\n"),
        ] {
            let d = c.deposit_of(&draft);
            let begun = c.begin_deposit(&d.scope);
            let offer: serk_core::local_transfer::Offer =
                serde_json::from_value(begun["result"]["offer"].clone()).unwrap();
            let reply = offer
                .respond(&c.pairing, &d.scope, offer.request.expires_at_ms - 1, b"x")
                .unwrap();
            let line = json!({"v": 2, "cmd": "local_transfer_finish", "transfer_reply": reply});
            let request = request_of(&c.signed.challenge(&line.to_string()));
            let body = prompt_body(&request);
            assert!(body.contains(text), "{body}");
        }
    }

    /// 毎回の承認か、復元できない鍵のために拡張へ渡らないときも、「使用できます」と出さず、理由を返す。
    #[test]
    fn web_deposit_tells_why_the_extension_cannot_use_the_key() {
        let decided = |c: &Creator, d: &Deposit| {
            let begun = c.begin_deposit(&d.scope);
            begun["result"]["offer"]["request"]["scope"]["subject"]["extension"].clone()
        };
        for by_default in [false, true] {
            let c = Creator::new();
            let d = c.deposit_of(&c.old_vault("old"));
            assert_eq!(decided(&c, &d), true);
            let prompt = json!({"require_prompt_every_time": true});
            let policy = if by_default {
                json!({"default_vault": prompt, "vaults": {}})
            } else {
                json!({"vaults": {c.vault_id("old"): prompt}})
            };
            c.signed.set_policy(&policy.to_string());
            assert_eq!(decided(&c, &d), false);
            let result = c.deposit(&d)["result"].clone();
            assert_eq!(result["recorded"], true, "{result}");
            assert_eq!(result["reason"], "prompt_every_time");
        }

        let c = Creator::new();
        let key = serk_core::generate_vault_key().unwrap();
        let d = c.signed_deposit("v", &key, &c.own_signer());
        c.store_symmetric("v");
        for entry in (c.signed.mock.st().sealed.as_mut().unwrap().keys).values_mut() {
            entry.ciphertext = B64.encode([0; 48]);
        }
        c.signed.send(r#"{"v":2,"cmd":"lock"}"#);
        c.signed.unlock();
        assert_eq!(decided(&c, &d), false);
        assert_eq!(c.deposit(&d)["result"]["reason"], "unrestored_key");
        c.expose(&["v"]);
        assert!(!c.passes_to_extension("v"));
    }

    /// `--replace` の応答に、預け直しが要る Vault が入る。
    #[test]
    fn replacing_the_pairing_lists_the_vaults_to_deposit_again() {
        let mut c = Creator::new();
        assert_eq!(c.commit(&c.begin("b"))["result"]["recorded"], true);
        let a = c.begin("a");
        assert_eq!(c.commit(&a)["result"]["recorded"], true);
        let account = c.setup.service_account();
        let replace = || {
            let pairing = serk_core::local_transfer::PairingKey::generate().unwrap();
            json!({
                "v": 2, "cmd": "local_pair", "transfer_origin": account.origin,
                "transfer_account_id": account.account_id, "transfer_account_tag": account.account_tag,
                "material": B64.encode(pairing.as_bytes()), "replace_web_pairing": true,
            })
            .to_string()
        };
        let reply = c.signed.approved(&replace(), key(), CHOICE_ONCE);
        let ids_of = c.created.lock().unwrap().clone();
        let sorted = |names: &[&str]| {
            let ids: std::collections::BTreeSet<_> =
                names.iter().map(|n| ids_of[*n].clone()).collect();
            json!(ids)
        };
        assert_eq!(reply["result"]["redeposit"], sorted(&["a", "b"]));
        // ブラウザでやり直したときは、状態の照会で答える
        let p = pair_up_to_reveal(
            &c.signed,
            &account.origin,
            &account.account_id,
            &account.account_tag,
            true,
        );
        assert_eq!(
            c.signed
                .approved(&p.reveal_line(&account.origin), key(), CHOICE_ONCE)["ok"],
            true
        );
        let status = c.signed.send(&pair_status_line(&p.request_id));
        assert_eq!(
            status["result"],
            json!({"status": "paired", "redeposit": sorted(&["a", "b"]), "unrecorded": []})
        );
        // 預け直した Vault は外れる
        c.pairing =
            serk_core::local_transfer::PairingKey::from_slice(p.response.pairing_key().as_bytes())
                .unwrap();
        assert_eq!(c.register()["result"]["stored"], true);
        assert_eq!(c.deposit(&c.deposit_of(&a))["result"]["recorded"], true);
        let status = c.signed.send(&pair_status_line(&p.request_id));
        assert_eq!(status["result"]["redeposit"], sorted(&["b"]));
        // 記録の無い鍵（別の端末のラップとして預けた鍵など）は、別に知らせる
        let elsewhere = c.deposit_of(&c.foreign_vault("elsewhere"));
        assert_eq!(c.deposit(&elsewhere)["result"]["recorded"], false);
        let status = c.signed.send(&pair_status_line(&p.request_id));
        assert_eq!(status["result"]["redeposit"], sorted(&["b"]));
        assert_eq!(status["result"]["unrecorded"], json!(["elsewhere"]));
        // 知らせた Vault の鍵を、識別子を問わずに探して消せる
        let ids = c
            .signed
            .send(r#"{"v":2,"cmd":"vault_key_ids","vault_id":"elsewhere"}"#);
        assert_eq!(ids["result"]["key_ids"], json!([c.key_id("elsewhere")]));
        c.forget("elsewhere");
        let ids = c
            .signed
            .send(r#"{"v":2,"cmd":"vault_key_ids","vault_id":"elsewhere"}"#);
        assert_eq!(ids["result"]["key_ids"], json!([]));
        // 記録を読めなければ、分からないと答える
        c.signed.mock.st().fail_records_load = true;
        let reply = c.signed.approved(&replace(), key(), CHOICE_ONCE);
        assert_eq!(reply["result"]["redeposit"], Value::Null);
        assert_eq!(reply["result"]["unrecorded"], Value::Null);
        assert_eq!(reply["result"]["paired"], true);
    }

    // ---------------------------------------------------------------------
    // 偽のペアリングへの守り（ADR 0020 の「偽のペアリングでできること」）。攻撃の手順の全体は `tests/harness`
    // ---------------------------------------------------------------------

    impl Creator {
        fn own_signer(&self) -> serk_core::creator::CreatorSigningKey {
            self.signed
                .mock
                .creator_signing_key(&self.setup.scope.account_id)
                .unwrap()
                .0
        }

        /// `signer` が署名したラップを、`key` と一緒に預ける中身。
        fn signed_deposit(
            &self,
            id: &str,
            key: &SymmetricKey,
            signer: &serk_core::creator::CreatorSigningKey,
        ) -> Deposit {
            let mut draft = self.foreign_vault(id);
            draft.wrapped_key = self.wrap_for(id, key, signer);
            self.deposit_of(&draft)
        }

        /// WebUI から預かった記録だけがある Vault。
        fn deposited_vault(&self, id: &str) -> Deposit {
            let key = serk_core::generate_vault_key().unwrap();
            let d = self.signed_deposit(id, &key, &self.own_signer());
            assert_eq!(self.deposit(&d)["result"]["recorded"], true);
            assert_eq!(
                self.record(id).unwrap().route,
                crate::key_records::RecordRoute::CreatorDeposited
            );
            d
        }

        fn forget(&self, id: &str) {
            let line = json!({"v": 2, "cmd": "forget_keys", "key_ids": [self.key_id(id)]});
            let reply = self.signed.approved_if_asked(&line.to_string());
            assert_eq!(reply["result"]["forgotten"], 1, "{reply}");
        }

        fn change_records(&self, change: impl FnOnce(&mut crate::key_records::KeyRecords)) {
            let mut st = self.signed.mock.st();
            let luk = &self.signed.mock.luk;
            let mut records = st.key_records.as_ref().unwrap().open(luk).unwrap();
            change(&mut records);
            st.key_records = Some(records.seal(luk).unwrap());
        }

        fn change_record(&self, id: &str, change: impl FnOnce(&mut KeyRecord)) {
            self.change_records(|r| change(r.records.get_mut(&self.key_id(id)).unwrap()));
        }

        /// 対称ラップの Vault として、CLI が鍵を預ける。
        fn store_symmetric(&self, id: &str) {
            let key_id = serk_core::local_transfer::vault_key_id(
                &account_of(&self.setup.scope),
                &self.setup.account_tag,
                id,
                42,
                1,
            );
            let line = json!({"v": 2, "cmd": "store_key", "key_id": key_id, "vault_id": id,
                "material": B64.encode([1; 32]), "persist": true});
            assert_eq!(self.signed.approved_if_asked(&line.to_string())["ok"], true);
        }

        /// 拡張が形 3 で求めたときに、対称ラップの鍵が渡るか。
        fn passes_as_symmetric(&self, id: &str) -> bool {
            let v = self.signed.approved(
                &json!({"v": 2, "cmd": "extension_unlock", "recipient": B64.encode(serk_core::transfer::TransferSecret::generate().unwrap().public_key()),
                    "request_nonce": "00112233445566778899aabbccddeeff",
                    "transfer_origin": self.setup.scope.origin, "transfer_account_id": self.setup.scope.account_id,
                    "vaults": [{"vault_id": id, "generation": 42, "key_epoch": 1}]})
                .to_string(),
                key(),
                CHOICE_ONCE,
            );
            assert_eq!(v["ok"], true, "{v}");
            v["result"]["vaults"][0]["wrapped"].is_string()
        }

        /// WebUI から預かった `:c:` の記録だけが残り、同じ Vault の鍵が `:v:` で預けてあり、ペアリングを
        /// やり直した状態。
        fn superseded(id: &str) -> Self {
            let mut c = Self::new();
            c.deposited_vault(id);
            c.forget(id);
            c.store_symmetric(id);
            c.expose(&[id]);
            // 今のペアリングの記録は、止める理由に数える
            assert!(!c.passes_as_symmetric(id));
            c.replace_pairing();
            c
        }
    }

    impl Signed {
        fn approved_if_asked(&self, line: &str) -> Value {
            let reply = self.send(line);
            if reply["error"]["code"] == "approval_required" {
                return self.approved(line, key(), CHOICE_ONCE);
            }
            reply
        }
    }

    /// 今のペアリングで預かった記録とは、ラップと鍵が同じ預託だけを受ける。
    #[test]
    fn web_deposit_must_match_the_record_from_the_current_pairing() {
        let c = Creator::new();
        let d = c.deposited_vault("v");
        let before = c.record("v");
        c.forget("v");
        let other = serk_core::generate_vault_key().unwrap();
        let refused = |d: &Deposit| {
            assert_eq!(code(&c.deposit(d)), "bad_request");
            assert_eq!(c.record("v"), before);
            assert!(!c.has_key("v"));
        };
        // 同じ鍵の、作り直したラップ（ダイジェストだけが違う）
        refused(&c.signed_deposit("v", &d.key, &c.own_signer()));
        // 別の端末が署名したラップも、鍵だけを預かることもしない
        let foreign = serk_core::creator::CreatorSigningKey::generate().unwrap();
        refused(&c.signed_deposit("v", &d.key, &foreign));
        // 同じラップで、鍵が違う（記録に残る MAC と合わない）
        let mut swapped = c.deposited_like(&d);
        swapped.key = other;
        refused(&swapped);
        // 記録の署名の鍵の ID だけが違う
        c.change_record("v", |r| {
            r.creator.as_mut().unwrap().signing_key_id = "44".repeat(16);
        });
        assert_eq!(code(&c.deposit(&d)), "bad_request");
        c.change_record("v", |r| {
            r.creator.as_mut().unwrap().signing_key_id = c.setup.signer_id.clone();
        });
        // 正しい預け直し
        assert_eq!(c.deposit(&d)["result"]["recorded"], true);
    }

    /// 前のペアリングで預かった記録とは比べない（偽の記録が先にできても、正しい預け直しを断らない）。
    #[test]
    fn web_deposit_after_replacing_the_pairing_ignores_an_earlier_deposit() {
        let mut c = Creator::new();
        c.deposited_vault("v");
        c.forget("v");
        c.replace_pairing();
        assert_eq!(c.register()["result"]["stored"], true);
        let key = serk_core::generate_vault_key().unwrap();
        let genuine = c.signed_deposit("v", &key, &c.own_signer());
        // やり直しの番号を読めなければ、前のペアリングのものと確かめられないので比べる
        c.change_record("v", |r| r.pairing_number += 1);
        assert_eq!(code(&c.deposit(&genuine)), "bad_request");
        c.change_record("v", |r| r.pairing_number -= 1);
        // 作成者の情報が無い記録は、比べられないので断る
        let creator = c.record("v").unwrap().creator;
        c.change_record("v", |r| r.creator = None);
        assert_eq!(code(&c.deposit(&genuine)), "bad_request");
        c.change_record("v", |r| r.creator = creator);
        assert_eq!(c.deposit(&genuine)["result"]["recorded"], true);
        c.expose(&["v"]);
        assert!(c.passes_to_extension("v"));
    }

    /// 自分で作った記録とは、ペアリングをやり直したあとも比べる。預け直しても、自分で作ったという印を残す。
    #[test]
    fn web_deposit_must_match_a_vault_created_here_after_replacing_the_pairing() {
        let mut c = Creator::new();
        let draft = c.begin("v");
        assert_eq!(c.commit(&draft)["result"]["recorded"], true);
        let d = c.deposit_of(&draft);
        c.forget("v");
        for _ in 0..2 {
            c.replace_pairing();
            assert_eq!(c.register()["result"]["stored"], true);
            let rewrapped = c.signed_deposit("v", &d.key, &c.own_signer());
            assert_eq!(code(&c.deposit(&rewrapped)), "bad_request");
            let mut swapped = c.deposited_like(&d);
            swapped.key = serk_core::generate_vault_key().unwrap();
            assert_eq!(code(&c.deposit(&swapped)), "bad_request");

            assert_eq!(c.deposit(&d)["result"]["recorded"], true);
            c.expose(&["v"]);
            assert!(c.passes_to_extension("v"));
            assert_eq!(
                c.record("v").unwrap().route,
                crate::key_records::RecordRoute::CreatorVerified
            );
            c.forget("v");
        }
    }

    /// 前の形の `key_id` の記録とも比べ、同じラップと鍵なら、自分で作ったという印も引き継ぐ（#368）。
    #[test]
    fn web_deposit_must_match_records_with_the_former_key_id() {
        use crate::key_records::RecordRoute;
        for route in [RecordRoute::CreatorVerified, RecordRoute::CreatorDeposited] {
            let c = Creator::new();
            let draft = c.begin("v");
            assert_eq!(c.commit(&draft)["result"]["recorded"], true);
            c.change_record("v", |r| r.route = route);
            let d = c.deposit_of(&draft);
            let digest = serk_core::local_transfer::legacy_vault_key_digest(&draft.id, 42, 1);
            let former = format!("{}:c:{digest}", c.setup.account_tag);
            assert!(c.signed.mock.rename_key(&c.key_id("v"), &former));
            c.signed.send(r#"{"v":2,"cmd":"lock"}"#);
            c.signed.unlock();
            let forget = json!({"v": 2, "cmd": "forget_keys", "key_ids": [former]});
            assert_eq!(
                c.signed.approved_if_asked(&forget.to_string())["result"]["forgotten"],
                1
            );

            let mut swapped = c.deposited_like(&d);
            swapped.key = serk_core::generate_vault_key().unwrap();
            assert_eq!(code(&c.deposit(&swapped)), "bad_request");
            assert!(!c.has_key("v"));
            assert_eq!(c.deposit(&d)["result"]["recorded"], true);
            assert_eq!(c.record("v").unwrap().route, route);
        }
    }

    /// 別の識別子の記録とも比べる。
    #[test]
    fn web_deposit_must_match_records_of_other_account_tags() {
        let c = Creator::new();
        let d = c.deposited_vault("v");
        c.forget("v");
        c.change_records(|r| {
            let record = r.records.remove(&c.key_id("v")).unwrap();
            let id = serk_core::local_transfer::created_vault_key_id(
                &account_of(&c.setup.scope),
                "aabbccddeeff",
                "v",
                42,
                1,
            );
            r.records.insert(id, record);
        });
        // MAC は `key_id` にも結び付くので、移した記録とはどの鍵も合わない
        assert_eq!(code(&c.deposit(&d)), "bad_request");
        // 世代の違う記録とは比べない
        c.change_records(|r| {
            for record in r.records.values_mut() {
                record.generation += 1;
            }
        });
        assert_eq!(c.deposit(&d)["result"]["recorded"], true);
    }

    /// 前のペアリングで預かった `:c:` の記録は、`:v:` を止める理由に数えない。
    #[test]
    fn superseded_deposit_records_do_not_stop_a_symmetric_vault() {
        let c = Creator::superseded("v");
        assert!(c.record("v").is_some());
        assert!(c.passes_as_symmetric("v"));
        // `:c:` としては渡らない
        assert!(!c.passes_to_extension("v"));
    }

    /// 拡張に出す Vault を増やすときも、同じ記録を数えない。
    #[test]
    fn superseded_deposit_records_do_not_stop_adding_a_symmetric_vault() {
        let add = |c: &Creator| {
            let metadata = vault_metadata("v", "Development", &[1; 32]);
            let scope = &c.setup.scope;
            c.signed.send(&ext_line_for(
                &extension_change_line(&[("v", 42, 1, metadata)], &[]),
                &scope.origin,
                &scope.account_id,
            ))
        };
        let c = Creator::superseded("v");
        c.signed.set_policy(r#"{"vaults":{}}"#);
        assert_eq!(code(&add(&c)), "approval_required");
        c.change_record("v", |r| {
            r.creator.as_mut().unwrap().state = crate::key_records::CreatorState::Revoked;
        });
        assert_eq!(code(&add(&c)), "bad_request");
    }

    /// 失効しているか、前のペアリングのものか、自分で作ったものかを確かめられない記録は、止める理由に数える。
    #[test]
    fn records_that_cannot_be_confirmed_still_stop_a_symmetric_vault() {
        use crate::key_records::{CreatorState, RecordRoute};
        type Change = fn(&mut KeyRecord);
        let changes: [(&str, Change); 7] = [
            ("失効", |r| {
                r.creator.as_mut().unwrap().state = CreatorState::Revoked;
            }),
            ("未確認", |r| {
                r.creator.as_mut().unwrap().state = CreatorState::Unverified;
            }),
            ("一覧の版が控えと違う", |r| {
                r.creator.as_mut().unwrap().registry_version -= 1;
            }),
            ("作成者の情報が無い", |r| r.creator = None),
            ("自分で作った", |r| {
                r.route = RecordRoute::CreatorVerified
            }),
            ("知らない組み合わせ", |r| {
                r.route = RecordRoute::WebDeposit
            }),
            ("今の番号より新しい", |r| r.pairing_number += 5),
        ];
        for (name, change) in changes {
            let c = Creator::superseded("v");
            c.change_record("v", change);
            assert!(!c.passes_as_symmetric("v"), "{name}");
        }
        // 控えが進んだ・読めない・番号を読めない
        let c = Creator::superseded("v");
        let mut pin = c.setup.checkpoint.clone();
        pin.version += 1;
        c.signed
            .mock
            .save_creator_checkpoint(&c.setup.scope, &pin)
            .unwrap();
        assert!(!c.passes_as_symmetric("v"));
        c.signed.mock.st().checkpoints.clear();
        assert!(!c.passes_as_symmetric("v"));
        let c = Creator::superseded("v");
        c.signed.mock.st().fail_numbers_load = true;
        assert!(!c.passes_as_symmetric("v"));
        c.signed.mock.st().fail_numbers_load = false;
        assert!(c.passes_as_symmetric("v"));
    }

    /// 正しい Account Key のローテーションのあとも、前の Account Key の記録を数え続ける。
    #[test]
    fn rotating_the_account_key_keeps_counting_the_old_records() {
        let mut c = Creator::new();
        c.deposited_vault("v");
        c.forget("v");
        c.store_symmetric("v");
        c.expose(&["v"]);
        c.setup.scope.account_key_id = "33".repeat(16);
        c.setup.checkpoint.account_key_id = "33".repeat(16);
        c.setup.recipient.generation += 1;
        assert_eq!(c.register()["result"]["stored"], true);
        assert!(!c.passes_as_symmetric("v"));
    }

    const SECOND_TAG: &str = "aabbccddeeff";

    impl Creator {
        /// `tag` の識別子で、WebUI のペアリングと受取先の登録を済ませる。
        fn switch_tag(&mut self, tag: &str, replace: bool) {
            self.setup.account_tag = tag.into();
            self.pairing = pair_browser(&self.signed, &self.setup.service_account(), replace);
            assert_eq!(self.register()["result"]["stored"], true);
        }

        /// 残っている `SECOND_TAG` の鍵を、案内どおりに消す。
        fn forget_second_tag(&self) {
            let line =
                json!({"v": 2, "cmd": "forget_keys", "key_prefix": format!("{SECOND_TAG}:")});
            let reply = self.signed.approved_if_asked(&line.to_string());
            assert_eq!(reply["result"]["forgotten"], 1, "{reply}");
        }
    }

    /// 別の識別子の鍵がいま拡張に渡せるなら、承認の画面を出す前に断り、使えているものを止めない。
    #[test]
    fn web_deposit_does_not_stop_a_key_another_account_tag_is_using() {
        let mut c = Creator::new();
        let draft = c.begin("v");
        assert_eq!(c.commit(&draft)["result"]["recorded"], true);
        c.expose(&["v"]);
        let first = c.setup.account_tag.clone();
        c.switch_tag(SECOND_TAG, false);
        let d = c.deposit_of(&draft);
        let refused = c.begin_deposit(&d.scope);
        assert_eq!(code(&refused), "bad_request");
        let guide = format!("`serk agent forget {first}`");
        assert!(refused.to_string().contains(&guide), "{refused}");
        assert!(c.passes_to_extension("v"));

        // 前の設定のペアリングがやり直されて渡らなくなっていれば、自分で作った Vault でも、こちらから預けられる
        c.switch_tag(SECOND_TAG, true);
        assert_eq!(
            c.deposit(&d)["result"]["other_account_tags"],
            json!([first])
        );
        assert!(c.has_key("v"));
    }

    /// 毎回の承認の Vault は拡張に渡らないので、別の識別子の鍵があっても断らず、理由を返す。
    #[test]
    fn web_deposit_of_an_every_time_vault_is_accepted_from_another_account_tag() {
        let mut c = Creator::new();
        let draft = c.begin("v");
        assert_eq!(c.commit(&draft)["result"]["recorded"], true);
        c.expose(&["v"]);
        let first_key = c.key_id("v");
        let policy =
            json!({"vaults": {draft.id.clone(): {"require_prompt_every_time": true, "extension_accounts": [c.peer()]}}}).to_string();
        c.signed.set_policy(&policy);
        c.switch_tag(SECOND_TAG, false);
        let d = c.deposit_of(&draft);
        let begun = c.begin_deposit(&d.scope);
        assert_eq!(begun["ok"], true, "{begun}");
        let result = c.deposit(&d)["result"].clone();
        assert_eq!(result["reason"], "prompt_every_time", "{result}");
        assert!(c.has_key("v"));
        assert_ne!(c.key_id("v"), first_key);
        let line = json!({"v": 2, "cmd": "vault_key_ids", "vault_id": draft.id}).to_string();
        let ids = c.signed.send(&line)["result"]["key_ids"].clone();
        assert!(
            ids.as_array().unwrap().contains(&json!(first_key)),
            "前の設定の鍵は消えない: {ids}"
        );
        // 拡張に出す設定が重なっていても、毎回の承認の Vault は渡らない
        let refused = c.signed.send(
            &json!({"v": 2, "cmd": "extension_unlock",
                "recipient": B64.encode(serk_core::transfer::TransferSecret::generate().unwrap().public_key()),
                "request_nonce": "00112233445566778899aabbccddeeff",
                    "transfer_origin": c.setup.scope.origin, "transfer_account_id": c.setup.scope.account_id,
                "vaults": [{"vault_id": draft.id, "generation": 42, "key_epoch": 1}],
                "v2_vault_ids": [draft.id]})
            .to_string(),
        );
        assert_eq!(code(&refused), "denied", "{refused}");
    }

    /// 承認の画面に出した「拡張に出せるか」が、保存する前に変わったら、やり直してもらう。
    #[test]
    fn web_deposit_is_retried_when_the_extension_answer_changes() {
        let c = Creator::new();
        let draft = c.old_vault("v");
        c.forget("v");
        let (approved, id) = c.approve_deposit(&c.deposit_of(&draft));
        assert_eq!(approved["ok"], true);
        // 別の識別子の鍵が増えた（復元できていない鍵として置く）
        let other = serk_core::local_transfer::created_vault_key_id(
            &account_of(&c.setup.scope),
            SECOND_TAG,
            &draft.id,
            42,
            1,
        );
        let mut st = c.signed.mock.st();
        let entry = seal(&c.signed.mock.luk, &other, &draft.id, &[7; 32]).unwrap();
        st.sealed
            .get_or_insert_with(SealedFile::default)
            .keys
            .insert(other.clone(), entry);
        drop(st);
        c.signed.svc.core().insert_key_for_test(&other, &draft.id);
        let refused = c.commit_deposit(&id);
        assert!(refused.to_string().contains("状態が変わった"), "{refused}");
        assert!(!c.has_key("v"));
    }

    /// 偽のペアリングで別の識別子に残された鍵は、正しい預託を止めない。CLI には鍵が入り、案内どおりに消すと
    /// 拡張にも渡る。
    #[test]
    fn leftover_keys_of_another_account_tag_do_not_block_a_genuine_deposit() {
        for recorded in [false, true] {
            let mut c = Creator::new();
            let draft = c.old_vault("v");
            c.forget("v");
            let first = c.setup.account_tag.clone();
            c.switch_tag(SECOND_TAG, false);
            let key = serk_core::generate_vault_key().unwrap();
            let signer = if recorded {
                c.own_signer()
            } else {
                serk_core::creator::CreatorSigningKey::generate().unwrap()
            };
            let fake = c.signed_deposit("v", &key, &signer);
            assert_eq!(c.deposit(&fake)["result"]["recorded"], recorded);
            c.expose(&["v"]);
            // 記録があるものも、ペアリングをやり直したあとは「渡せる状態」にならない
            c.switch_tag(&first, true);
            let d = c.deposit_of(&draft);
            assert_eq!(
                c.deposit(&d)["result"],
                json!({"stored": true, "recorded": true, "reason": "other_account_tags",
                    "other_account_tags": [SECOND_TAG]})
            );
            assert!(c.has_key("v"));
            assert!(!c.passes_to_extension("v"));
            c.forget_second_tag();
            assert!(c.passes_to_extension("v"));
        }
    }

    /// 別の識別子の鍵が復元できていないだけなら、断らない。
    #[test]
    fn unrestored_keys_of_another_account_tag_do_not_block_a_genuine_deposit() {
        let mut c = Creator::new();
        let draft = c.begin("v");
        assert_eq!(c.commit(&draft)["result"]["recorded"], true);
        c.expose(&["v"]);
        for entry in c
            .signed
            .mock
            .st()
            .sealed
            .as_mut()
            .unwrap()
            .keys
            .values_mut()
        {
            entry.ciphertext = B64.encode([0; 48]);
        }
        c.signed.send(r#"{"v":2,"cmd":"lock"}"#);
        c.signed.unlock();
        let first = c.setup.account_tag.clone();
        c.switch_tag(SECOND_TAG, false);
        let reply = c.deposit(&c.deposit_of(&draft));
        assert_eq!(reply["result"]["other_account_tags"], json!([first]));
        assert!(c.has_key("v"));
    }

    /// 種別が `:w:` の `key_id` に、公開鍵ラップの記録が入っていても、止める理由に数える。
    #[test]
    fn creator_records_under_another_kind_stop_a_symmetric_vault() {
        let c = Creator::new();
        c.deposited_vault("v");
        c.forget("v");
        c.store_symmetric("v");
        c.expose(&["v"]);
        c.change_records(|r| {
            let record = r.records.remove(&c.key_id("v")).unwrap();
            let id = serk_core::local_transfer::web_vault_key_id(
                &account_of(&c.setup.scope),
                &c.setup.account_tag,
                "v",
                42,
                1,
            );
            r.records.insert(id, record);
        });
        // 解錠のし直しをはさまない（鍵の無い記録の片付けは、`:c:` の記録を消さない）
        assert!(!c.passes_as_symmetric("v"));
    }

    /// ローテーションした Vault（対称ラップになり、鍵の世代が進む）の預託は、前の世代の記録に止められない。
    #[test]
    fn web_deposit_after_a_rotation_is_not_stopped_by_the_old_record() {
        let c = Creator::new();
        assert_eq!(c.commit(&c.begin("v"))["result"]["recorded"], true);
        let scope = Scope {
            subject: TransferSubject::VaultKey {
                vault_id: c.vault_id("v"),
                generation: 42,
                key_epoch: 2,
            },
            ..c.setup.scope.clone()
        };
        let (approved, id) = c.approve_payload(&scope, &[8; 32]);
        assert_eq!(approved["ok"], true, "{approved}");
        assert_eq!(c.commit_deposit(&id)["result"]["stored"], true);
        c.expose(&["v"]);
        let v = c.signed.approved(
            &json!({"v": 2, "cmd": "extension_unlock", "recipient": B64.encode(serk_core::transfer::TransferSecret::generate().unwrap().public_key()),
                "request_nonce": "00112233445566778899aabbccddeeff",
                    "transfer_origin": c.setup.scope.origin, "transfer_account_id": c.setup.scope.account_id,
                "vaults": [{"vault_id": c.vault_id("v"), "generation": 42, "key_epoch": 2}]})
            .to_string(),
            key(),
            CHOICE_ONCE,
        );
        assert!(v["result"]["vaults"][0]["wrapped"].is_string(), "{v}");
    }

    /// 作成の画面に出す名前からも、見えない文字と文字の並びを変える文字を除く（#397）。
    #[test]
    fn creation_prompt_hides_no_characters_in_the_name() {
        let c = Creator::new();
        let line = c
            .begin_line("hidden")
            .replace("Development", "a\u{202E}b\u{200B}c\u{2028}d\u{061C}");
        let request = request_of(&c.signed.challenge(&line));
        let body = prompt_body(&request);
        assert!(body.contains("\nVault の名前: a b c d\n"), "{body:?}");
    }

    /// Vault の ID はサービスが作る。呼び出し側が ID を渡す前の形は、CLI の更新を案内して断る。
    #[test]
    fn creation_uses_a_vault_id_made_by_the_service() {
        let c = Creator::new();
        c.store_symmetric("known");
        // 要求の ID に既にある Vault の ID を渡しても、その Vault のラップにはならない
        let first = c.begin("known");
        let second = c.begin("other");
        assert_ne!(first.id, "known");
        assert_ne!(first.id, second.id);
        for id in [&first.id, &second.id] {
            assert_eq!(URL_SAFE_NO_PAD.decode(id).unwrap().len(), 16);
        }
        // 同じ要求なら、同じ下書きを返す
        assert_eq!(
            c.signed.send(&c.begin_line("known"))["result"],
            json!(first)
        );

        let mut old: Value = serde_json::from_str(&c.begin_line("x")).unwrap();
        let creation = old["vault_creation"].as_object_mut().unwrap();
        let id = creation.remove("request_id").unwrap();
        creation.insert("id".into(), id);
        let refused = c.signed.send(&old.to_string());
        assert_eq!(code(&refused), "bad_request");
        assert!(refused.to_string().contains("CLI を更新"), "{refused}");
    }

    /// 二重の守り：鍵か記録がある Vault の ID なら断る。
    #[test]
    fn known_vaults_are_refused_for_creation() {
        let c = Creator::new();
        let check = |id: &str| {
            let now = c.signed.svc.now();
            let generation = c.signed.svc.core().generation(now).unwrap();
            c.signed
                .svc
                .check_unknown_vault(None, now, generation, id)
                .map_err(|r| serde_json::from_slice::<Value>(&r.to_line_version(2)).unwrap())
        };
        // 鍵だけがある
        c.store_symmetric("key");
        assert_eq!(code(&check("key").unwrap_err()), "bad_request");
        assert!(check("new").is_ok());
        // 記録だけがある
        c.deposited_vault("record");
        c.forget("record");
        assert_eq!(code(&check("record").unwrap_err()), "bad_request");
        // 復元できていない鍵だけがある
        c.signed
            .mock
            .st()
            .sealed
            .as_mut()
            .unwrap()
            .keys
            .values_mut()
            .for_each(|entry| entry.ciphertext = B64.encode([0; 48]));
        c.signed.send(r#"{"v":2,"cmd":"lock"}"#);
        c.signed.unlock();
        assert_eq!(code(&check("key").unwrap_err()), "bad_request");
        // 記録を読めなければ、確かめられないので始めない
        c.signed.mock.st().fail_records_load = true;
        assert_eq!(code(&check("new").unwrap_err()), "internal");
        assert_eq!(code(&c.signed.send(&c.begin_line("new"))), "internal");
    }

    #[test]
    fn creation_can_be_resumed_and_committed_again() {
        let c = Creator::new();
        let resume = |id: &str| {
            let mut line: Value = serde_json::from_str(&c.begin_line(id)).unwrap();
            line["resume_existing"] = json!(true);
            c.signed.approved_if_asked(&line.to_string())
        };
        // 記録を保存したあと、鍵の保存に失敗しても、再開して確定できる
        let draft = c.begin("v");
        c.signed.mock.st().fail_save = true;
        assert_eq!(c.commit(&draft)["ok"], false);
        assert!(c.record("v").is_some());
        c.signed.mock.st().fail_save = false;
        assert_eq!(resume("v")["result"], json!(draft));
        assert_eq!(c.commit(&draft)["result"]["recorded"], true);
        // 確定したあとも、下書きがあるあいだは同じ応答を返す
        assert_eq!(resume("v")["result"], json!(draft));
        assert_eq!(c.commit(&draft)["result"]["recorded"], true);
        // 下書きが無くなったあとの再開は、今までどおり「無い」と答える（CLI がサーバの Vault を見て片付ける）
        c.signed.send(r#"{"v":2,"cmd":"lock"}"#);
        c.signed.unlock();
        assert_eq!(code(&resume("v")), "not_found");
    }

    /// 確認値だけが先に進んだら、作った Vault は渡らない（失効を反映していないかもしれない）。
    #[test]
    fn created_vault_stops_when_the_registry_moves() {
        let c = Creator::new();
        assert_eq!(c.commit(&c.begin("new-vault"))["result"]["recorded"], true);
        c.expose(&["new-vault"]);
        let mut pin = c.setup.checkpoint.clone();
        pin.version += 1;
        c.signed
            .mock
            .save_creator_checkpoint(&c.setup.scope, &pin)
            .unwrap();
        assert!(!c.passes_to_extension("new-vault"));
    }

    /// 0.0.7（1f6b5a6）が書いた登録とペアリングを読める。経路の控えが無いので、登録し直しを求める。
    #[test]
    fn registration_from_the_previous_release_is_read_but_must_be_renewed() {
        let c = Creator::unregistered();
        let written = r#"{"scope":{"origin":"https://example.com","account_id":"AgICAgICAgICAgICAgICAg","account_key_id":"11111111111111111111111111111111","subject":{"purpose":"creator_checkpoint"}},"account_tag":"001122334455","recipient":{"key_id":"22222222222222222222222222222222","generation":2,"public_key":"PUBLIC"},"checkpoint":{"account_id":"AgICAgICAgICAgICAgICAg","account_key_id":"11111111111111111111111111111111","version":3,"digest":"BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"},"signer_id":"SIGNER","receipt_public_key":"RECEIPT"}"#
            .replace("PUBLIC", &c.setup.recipient.public_key)
            .replace("SIGNER", &c.setup.signer_id)
            .replace("RECEIPT", &c.setup.receipt_public_key);
        let old: CreatorSetup = serde_json::from_str(&written).unwrap();
        assert_eq!(old, c.setup);
        assert_eq!(serde_json::to_string(&old).unwrap(), written);
        c.signed.mock.save_creator_setup(&old).unwrap();
        // ペアリングの鍵だけがあり、やり直しの番号の控えが無い
        let account = c.setup.service_account();
        let scope = pair_scope(&account.origin, &account.account_id);
        c.signed.mock.st().web_pairs.insert(
            format!("{scope}-{}", account.account_tag),
            serk_core::local_transfer::PairingKey::from_slice(c.pairing.as_bytes()).unwrap(),
        );
        assert_eq!(code(&c.signed.send(&c.begin_line("v"))), "not_found");
        assert_eq!(c.register()["result"]["stored"], true);
        assert_eq!(c.commit(&c.begin("v"))["result"]["recorded"], true);
    }

    #[test]
    fn creator_enrollment_requires_once_approval_for_the_same_account_before_creating() {
        let f = Signed::new();
        let nonce = [42; 32];
        let request = |account_id: &str| {
            json!({
                "v": 2, "cmd": "creator_enrollment", "account_id": account_id,
                "request_nonce": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce),
            })
            .to_string()
        };
        let line = request("account-A");
        assert_eq!(code(&f.send(&line)), "locked");
        f.unlock();
        let challenge = f.challenge(&line);
        assert!(f.mock.st().creators.is_empty());
        let wrong = f.send(&with_proof(
            &request("account-B"),
            &challenge,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(code(&wrong), "bad_request");
        assert!(f.mock.st().creators.is_empty());
        let response = f.approved(&line, key(), CHOICE_ONCE);
        let result = &response["result"];
        assert_eq!(f.mock.st().creators.len(), 1);
        serk_core::creator::verify_enrollment_proof(
            "account-A",
            &nonce,
            result["public_key"].as_str().unwrap(),
            result["proof"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(f.send(&line)["result"]["public_key"], result["public_key"]);
    }

    #[test]
    fn service_mode_speaks_v2_only() {
        let f = Signed::new();
        let v = f.send(r#"{"v":2,"id":3,"cmd":"ping"}"#);
        assert_eq!(v["v"], 2);
        assert_eq!(v["id"], 3);
        assert_eq!(v["result"]["protocol_version"], 2);
        assert_eq!(v["result"]["mode"], "service");
        assert_eq!(v["result"]["enrolled"], true);
        assert_eq!(
            code(&f.send(r#"{"v":1,"cmd":"ping"}"#)),
            "unsupported_version"
        );
        // user モードは v1 のまま。approval は受け付けない
        let u = Fixture::new();
        let v = u.call(r#"{"v":1,"cmd":"ping"}"#);
        assert_eq!(v["result"]["mode"], "user");
        assert!(v["result"]["enrolled"].is_null());
        assert_eq!(
            code(&u.call(r#"{"v":2,"cmd":"ping"}"#)),
            "unsupported_version"
        );
        let line = r#"{"v":1,"cmd":"unlock","approval":{"nonce":"00000000000000000000000000000000","choice":"once","signature":"AA=="}}"#;
        assert_eq!(code(&u.call(line)), "bad_request");
        assert_eq!(u.mock.st().unlock_calls, 0);
    }

    #[test]
    fn malformed_approval_is_bad_request() {
        let f = Signed::new();
        for a in [
            r#"{"nonce":"xyz","choice":"once","signature":"AA=="}"#,
            r#"{"nonce":"00000000000000000000000000000000","choice":"","signature":"AA=="}"#,
            r#"{"nonce":"00000000000000000000000000000000","choice":"o n","signature":"AA=="}"#,
            r#"{"nonce":"00000000000000000000000000000000","choice":"once","signature":"!!"}"#,
            r#"{"nonce":"00000000000000000000000000000000","choice":"once","signature":""}"#,
            r#"{"nonce":"00000000000000000000000000000000","choice":"once"}"#,
        ] {
            let line = format!(r#"{{"v":2,"cmd":"unlock","approval":{a}}}"#);
            assert_eq!(code(&f.send(&line)), "bad_request", "{a}");
        }
        let long = format!(
            r#"{{"v":2,"cmd":"unlock","approval":{{"nonce":"00000000000000000000000000000000","choice":"once","signature":"{}"}}}}"#,
            "A".repeat(700)
        );
        assert_eq!(code(&f.send(&long)), "bad_request");
    }

    #[test]
    fn unlock_needs_a_signed_challenge() {
        let f = Signed::new();
        let c = f.challenge(r#"{"v":2,"cmd":"unlock"}"#);
        // 署名を確かめるまで、アンロック鍵を取り出さない
        assert_eq!(f.mock.st().unlock_calls, 0);
        assert_eq!(c.choices, vec![CHOICE_ONCE.to_string()]);
        let r = request_of(&c);
        assert_eq!(r["user_sid"], SID);
        assert_eq!(r["subject"]["kind"], "unlock");
        assert_eq!(r["prompt"]["approve_label"], "ロックを解除");
        assert!(r["generation"].is_null());
        let v = f.send(&with_proof(
            r#"{"v":2,"cmd":"unlock"}"#,
            &c,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(v["result"]["unlocked"], true);
        // ポリシーは利用者が書けないフォルダのものとして信頼する（MAC は使わない）
        assert_eq!(v["result"]["policy_trusted"], true);
        assert_eq!(f.mock.st().unlock_calls, 1);
        let st = f.send(r#"{"v":2,"cmd":"status"}"#);
        assert_eq!(st["result"]["locked"], false);
        assert_eq!(st["result"]["unlock_method"], "signed");
        // 確認のウィンドウ（Platform::approve）は使わない
        assert!(f.mock.st().prompts.is_empty());
    }

    #[test]
    fn unlock_signature_of_another_key_is_denied() {
        let f = Signed::new();
        let v = f.approved(r#"{"v":2,"cmd":"unlock"}"#, other_key(), CHOICE_ONCE);
        assert_eq!(code(&v), "denied");
        assert_eq!(f.mock.st().unlock_calls, 0);
        assert_eq!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["locked"],
            true
        );
    }

    #[test]
    fn timed_write_grant_does_not_cover_forgetting_keys() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.approve(APPROVE_ONCE);
        f.store("acc:v:2", "prod", true);
        // prod の書き込みを時間付きで許可する
        f.approve(Approval::Approved { timed: true });
        let v = f.call(
            r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"write","grant_secs":120}"#,
        );
        assert!(
            v["result"]["grant_expires_in_secs"].as_u64().is_some(),
            "{v}"
        );
        let caution = f.prompts().last().unwrap().timed.clone().unwrap().caution;
        assert_eq!(caution, "ほかのプログラムも書き込み可");
        // 許可の期限内でも、鍵の削除は毎回承認を求める（承認しなければ消さない）
        let n = f.prompts().len();
        let line = r#"{"v":1,"cmd":"forget_keys","key_prefix":"acc:"}"#;
        assert_eq!(code(&f.call(line)), "denied");
        assert_eq!(f.prompts().len(), n + 1);
        assert_eq!(sealed_ids(&f).len(), 1);
        f.approve(APPROVE_ONCE);
        assert_eq!(f.call(line)["result"]["via"], "prompt");
        assert_eq!(f.prompts().len(), n + 2);
    }

    #[test]
    fn lock_after_challenge_voids_the_signature() {
        let f = Signed::new();
        let c = f.challenge(r#"{"v":2,"cmd":"unlock"}"#);
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        let v = f.send(&with_proof(
            r#"{"v":2,"cmd":"unlock"}"#,
            &c,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(code(&v), "locked");
        assert_eq!(f.mock.st().unlock_calls, 0);

        // 鍵を使う操作：承認の要求のあとにロック・再解錠されたら、前の署名では実行しない
        f.unlock();
        let c = f.challenge(STORE_PROD);
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        f.unlock();
        let v = f.send(&with_proof(STORE_PROD, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "locked");
        assert_eq!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["key_count"],
            0
        );
    }

    #[test]
    fn challenge_expires() {
        let f = Signed::new();
        let c = f.challenge(r#"{"v":2,"cmd":"unlock"}"#);
        f.advance(crate::approval::APPROVAL_TTL.as_secs());
        let v = f.send(&with_proof(
            r#"{"v":2,"cmd":"unlock"}"#,
            &c,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(code(&v), "denied");
        assert_eq!(f.mock.st().unlock_calls, 0);
    }

    #[test]
    fn sensitive_vault_is_offered_once_only_and_every_use_needs_a_signature() {
        let f = Signed::new();
        f.unlock();
        // 通常の Vault は、解錠中は承認なし
        let v = f.send(r#"{"v":2,"cmd":"authorize","vault_id":"dev","operation":"read"}"#);
        assert_eq!(v["result"]["via"], "session");
        // 高機密の Vault：allow_timed_grant が無ければ、grant_secs を付けても今回のみだけを提示する
        let c = f.challenge(STORE_PROD);
        assert_eq!(c.choices, vec![CHOICE_ONCE.to_string()]);
        let r = request_of(&c);
        assert_eq!(r["subject"]["kind"], "access");
        assert_eq!(r["subject"]["vault_id"], "prod");
        assert_eq!(r["subject"]["operation"], "write");
        assert_eq!(r["subject"]["persist"], true);
        assert_eq!(r["subject"]["grant_secs"], 300);
        assert_eq!(r["subject"]["payload_sha256"].as_str().unwrap().len(), 64);
        assert!(r["prompt"]["timed"].is_null());
        assert_eq!(r["lock_epoch"], 0);
        assert!(r["generation"].is_u64());
        // 提示していない時間付きの選択は断る
        let v = f.send(&with_proof(STORE_PROD, &c, key(), "grant:300"));
        assert_eq!(code(&v), "bad_request");
        let v = f.approved(STORE_PROD, key(), CHOICE_ONCE);
        assert_eq!(v["result"]["stored"], true, "{v}");
        assert_eq!(v["result"]["via"], "prompt");
        assert!(v["result"]["grant_expires_in_secs"].is_null());

        let env = prod_envelope("db", b"secret");
        let line = prod_decrypt_line(&env);
        for _ in 0..2 {
            // グラントは作らないので、毎回承認が要る
            let v = f.approved(&line, key(), CHOICE_ONCE);
            assert_eq!(v["result"]["plaintext"], B64.encode(b"secret"), "{v}");
        }
        assert!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["grants"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(f.mock.st().prompts.is_empty());
    }

    #[test]
    fn signature_is_single_use_and_bound_to_the_request() {
        let f = Signed::new();
        f.unlock();
        assert_eq!(f.approved(STORE_PROD, key(), CHOICE_ONCE)["ok"], true);
        let env = prod_envelope("db", b"secret");
        let line = prod_decrypt_line(&env);
        let c = f.challenge(&line);
        let signed = with_proof(&line, &c, key(), CHOICE_ONCE);
        assert_eq!(f.send(&signed)["ok"], true);
        // 同じ署名の送り直し
        assert_eq!(code(&f.send(&signed)), "denied");

        // 承認したあとに、別のエンベロープに差し替える
        let other = prod_envelope("db", b"other");
        let c = f.challenge(&line);
        let v = f.send(&with_proof(
            &prod_decrypt_line(&other),
            &c,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(code(&v), "bad_request", "{v}");
        // 別のアイテム・版番号・意図に差し替える
        for edit in [
            (r#""item_id":"db""#, r#""item_id":"db2""#),
            (r#""revision":1"#, r#""revision":2"#),
            (r#""grant_secs":300"#, r#""grant_secs":300,"intent":"x""#),
        ] {
            let c = f.challenge(&line);
            let v = f.send(&with_proof(
                &line.replace(edit.0, edit.1),
                &c,
                key(),
                CHOICE_ONCE,
            ));
            assert_eq!(code(&v), "bad_request", "{edit:?} {v}");
        }
        // 暗号化：平文を差し替える
        let (metadata, renamed) = (
            vault_metadata("prod", "本番", &[1; 32]),
            vault_metadata("prod", "改名", &[1; 32]),
        );
        let enc = format!(
            r#"{{"v":2,"cmd":"encrypt","key_id":"p","item_id":"db","revision":1,"plaintext":"c2VjcmV0","current_metadata":"{metadata}"}}"#
        );
        // 確かめに使う値を差し替える
        let c = f.challenge(&enc);
        let v = f.send(&with_proof(
            &enc.replace(&metadata, &renamed),
            &c,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(code(&v), "bad_request");
        let c = f.challenge(&enc);
        let v = f.send(&with_proof(
            &enc.replace("c2VjcmV0", "b3RoZXI="),
            &c,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(code(&v), "bad_request");
        let v = f.approved(&enc, key(), CHOICE_ONCE);
        assert!(v["result"]["envelope"].is_string(), "{v}");
        // 別の要求（authorize）に付けた署名を、復号の要求のノンスで使う
        let c = f.challenge(&line);
        let authorize = r#"{"v":2,"cmd":"authorize","vault_id":"prod","operation":"read"}"#;
        let other_c = f.challenge(authorize);
        let mut v: Value =
            serde_json::from_str(&with_proof(&line, &c, key(), CHOICE_ONCE)).unwrap();
        v["approval"]["signature"] =
            json!(B64.encode(key().approve(&other_c, CHOICE_ONCE).signature));
        assert_eq!(code(&f.send(&v.to_string())), "denied");
        let v = f.send(&with_proof(authorize, &other_c, key(), CHOICE_ONCE));
        assert_eq!(v["result"]["via"], "prompt", "{v}");
    }

    /// Vault の鍵での暗号化は、その鍵で今のメタデータを開けるときだけ。正否は承認のあとまで分からない。
    #[test]
    fn encrypt_requires_metadata_that_the_key_opens() {
        let f = Signed::new();
        f.unlock();
        assert_eq!(f.approved(STORE_PROD, key(), CHOICE_ONCE)["ok"], true);
        let line = |metadata: Option<&str>| {
            let mut request = json!({
                "v": 2, "cmd": "encrypt", "key_id": "p", "item_id": "db", "revision": 1,
                "plaintext": "c2VjcmV0",
            });
            if let Some(metadata) = metadata {
                request["current_metadata"] = json!(metadata);
            }
            request.to_string()
        };
        // 値が無い・壊れている要求は、承認を求めずに断る
        let missing = f.send(&line(None));
        assert_eq!(code(&missing), "bad_request");
        assert!(
            missing.to_string().contains("更新してください"),
            "{missing}"
        );
        assert_eq!(code(&f.send(&line(Some("broken")))), "bad_request");
        for wrong in [
            vault_metadata("prod", "ひみつの名前", &[2; 32]),
            vault_metadata("dev", "ひみつの名前", &[1; 32]),
        ] {
            let line = line(Some(&wrong));
            let asked = f.send(&line);
            assert_eq!(code(&asked), "approval_required");
            let refused = f.approved(&line, key(), CHOICE_ONCE);
            assert_eq!(code(&refused), "vault_key_mismatch");
            for reply in [asked, refused] {
                let reply = reply.to_string();
                assert!(!reply.contains("ひみつの名前") && !reply.contains(&wrong));
            }
        }
        let good = line(Some(&vault_metadata("prod", "本番", &[1; 32])));
        let reply = f.approved(&good, key(), CHOICE_ONCE);
        assert_eq!(reply["ok"], true, "{reply}");
        assert!(!reply.to_string().contains("本番"));

        // 端末鍵の封印には要らない
        let store = json!({
            "v": 2, "cmd": "store_key", "key_id": "acc:local", "vault_id": "serk:acc",
            "material": KEY_B64, "persist": true,
        });
        assert_eq!(f.send(&store.to_string())["ok"], true);
        let seal = json!({
            "v": 2, "cmd": "encrypt", "key_id": "acc:local", "item_id": "vault-names",
            "revision": 0, "plaintext": "e30=",
        });
        assert_eq!(f.send(&seal.to_string())["ok"], true);
        let ping = f.send(r#"{"v":2,"cmd":"ping"}"#);
        assert_eq!(ping["result"]["encrypt_checks_current_metadata"], true);
    }

    #[test]
    fn forget_needs_signature_and_targets_are_fixed() {
        let f = Signed::new();
        f.unlock();
        assert_eq!(f.approved(STORE_PROD, key(), CHOICE_ONCE)["ok"], true);
        let forget = r#"{"v":2,"cmd":"forget_keys","key_prefix":"p:"}"#;
        // 対象が無ければ承認は要らない
        assert_eq!(f.send(forget)["result"]["forgotten"], 0);
        let store_p1 = STORE_PROD.replace(r#""key_id":"p""#, r#""key_id":"p:1""#);
        assert_eq!(f.approved(&store_p1, key(), CHOICE_ONCE)["ok"], true);
        let c = f.challenge(forget);
        let r = request_of(&c);
        assert_eq!(r["subject"]["kind"], "forget");
        assert_eq!(r["subject"]["targets"], 1);
        assert_eq!(r["subject"]["key_selector"]["key_prefix"], "p:");
        // 承認の要求のあとに、対象が増えた
        let store_p2 = STORE_PROD.replace(r#""key_id":"p""#, r#""key_id":"p:2""#);
        assert_eq!(f.approved(&store_p2, key(), CHOICE_ONCE)["ok"], true);
        let v = f.send(&with_proof(forget, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "bad_request");
        let v = f.approved(forget, key(), CHOICE_ONCE);
        assert_eq!(v["result"]["forgotten"], 2, "{v}");
        assert_eq!(v["result"]["via"], "prompt");
        // 承認不要な通常の Vault の鍵も預けておく
        let store_dev = STORE_PROD
            .replace(r#""key_id":"p""#, r#""key_id":"d""#)
            .replace(r#""vault_id":"prod""#, r#""vault_id":"dev""#);
        assert_eq!(f.send(&store_dev)["ok"], true);
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        // ロック中は、高機密 Vault の鍵を承認なしで消さない
        let v = f.send(r#"{"v":2,"cmd":"forget_keys","key_ids":["p"]}"#);
        assert_eq!(code(&v), "locked");
        // 封印した鍵のファイルには、p と d が残っている
        assert_eq!(f.mock.st().sealed.as_ref().unwrap().keys.len(), 2);
        // 通常の Vault の鍵は、user モードと同じくロック中でもファイルから消す
        let v = f.send(r#"{"v":2,"cmd":"forget_keys","key_ids":["d"]}"#);
        assert_eq!(v["result"]["was_locked"], true);
        assert_eq!(v["result"]["forgotten"], 1);
    }

    #[test]
    fn service_mode_refuses_policy_approval_and_shutdown_only_locks() {
        let f = Signed::new();
        f.unlock();
        assert_eq!(
            code(&f.send(r#"{"v":2,"cmd":"approve_policy"}"#)),
            "unsupported"
        );
        let (resp, ctl) = f.svc.handle_line(
            br#"{"v":2,"cmd":"shutdown"}"#,
            &ConnectionInfo { pipe_client_pid: 7 },
        );
        assert_eq!(ctl, Control::Continue);
        let v: Value = serde_json::from_slice(&resp.to_line_version(2)).unwrap();
        assert_eq!(v["result"]["shutting_down"], false);
        assert_eq!(v["result"]["was_unlocked"], true);
        assert_eq!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["locked"],
            true
        );
        assert!(f.mock.st().policy_mac.is_none());
    }

    // ---------------------------------------------------------------------
    // set_policy（ADR 0011 の 4）と allow_timed_grant（ADR 0011 の 3）
    // ---------------------------------------------------------------------

    fn set_policy_line(body: &str, version: Option<u64>) -> String {
        let mut v = json!({"v":2,"cmd":"set_policy","policy":body});
        if let Some(n) = version {
            v["policy_version"] = n.into();
        }
        v.to_string()
    }

    /// prod を高機密のまま時間付きの許可を許し、prod2 は高機密で今回のみ、dev は承認なしにする。
    const TIMED_PROD: &str = r#"{"max_grant_secs":300,"vaults":{"prod":{"require_prompt_every_time":true,"display_name":"本番","allow_timed_grant":true},"prod2":{"require_prompt_every_time":true}}}"#;
    /// prod を承認なしにする。
    const OPEN_PROD: &str = r#"{"vaults":{"prod":{"require_prompt_every_time":false}}}"#;

    impl Signed {
        fn policy_version(&self) -> Value {
            self.send(r#"{"v":2,"cmd":"status"}"#)["result"]["policy_version"].clone()
        }

        fn set_policy(&self, body: &str) {
            let v = self.approved(&set_policy_line(body, None), key(), CHOICE_ONCE);
            assert_eq!(v["result"]["applied"], true, "{v}");
        }
    }

    const MARK_ACCOUNT: &str = "aabbccddeeff";
    const OTHER_MARK_ACCOUNT: &str = "112233445566";
    const INITIAL_MARK_POLICY: &str = r#"{
        "unlock_timeout_secs":600, "max_grant_secs":180,
        "default_vault":{"require_prompt_every_time":true,"allow_timed_grant":true,"display_name":"既定"},
        "vaults":{
            "prod":{"require_prompt_every_time":true,"allow_timed_grant":true,"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}],"display_name":"本番"},
            "other":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}],"display_name":"別アカウント"},
            "browser":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}],"display_name":"ブラウザ用"}
        }
    }"#;

    fn signed_with_mark_policy() -> Signed {
        let mock = Mock::new();
        mock.st().policy = Some((0, INITIAL_MARK_POLICY.as_bytes().to_vec()));
        let now = Arc::new(Mutex::new(Instant::now()));
        let n = now.clone();
        let svc = Service::with_clock(
            PolicyConfig::from_json(INITIAL_MARK_POLICY.as_bytes()).unwrap(),
            Some(INITIAL_MARK_POLICY.as_bytes().to_vec()),
            mock.clone(),
            Box::new(move || *n.lock().unwrap()),
        )
        .into_signed(key().public(), SID.to_string(), 0, true)
        .unwrap();
        Signed { svc, mock, now }
    }

    fn store_mark_key(f: &Signed, tag: &str, vault: &str, generation: u64, epoch: u64) {
        store_mark_key_value(f, tag, vault, generation, epoch, [1; 32]);
    }

    fn store_mark_key_value(
        f: &Signed,
        tag: &str,
        vault: &str,
        generation: u64,
        epoch: u64,
        value: [u8; 32],
    ) {
        let suffix = crate::engine::extension_key_suffix(vault, generation, epoch);
        let line = json!({
            "v": 2, "cmd": "store_key", "key_id": format!("{tag}{suffix}"), "vault_id": vault,
            "material": B64.encode(value), "persist": true,
        })
        .to_string();
        let initial = f.send(&line);
        let result = if code(&initial) == "approval_required" {
            f.send(&with_proof(
                &line,
                &challenge_of(&initial),
                key(),
                CHOICE_ONCE,
            ))
        } else {
            initial
        };
        assert_eq!(result["result"]["stored"], true, "{result}");
    }

    fn mark_policy_line(vaults: &[(&str, u64, u64)]) -> String {
        json!({
            "v": 2, "cmd": "set_policy_from_marks", "account_tag": MARK_ACCOUNT,
            "transfer_origin": PAIR_ORIGIN, "transfer_account_id": PAIR_ACCOUNT,
            "vaults": vaults.iter().map(|(id, generation, key_epoch)| {
                json!({"vault_id":id,"generation":generation,"key_epoch":key_epoch})
            }).collect::<Vec<_>>(),
        })
        .to_string()
    }

    #[test]
    fn policy_marks_preserve_version_zero_policy_and_require_each_approval() {
        let f = signed_with_mark_policy();
        f.unlock();
        store_mark_key(&f, MARK_ACCOUNT, "prod", 1, 1);
        store_mark_key(&f, MARK_ACCOUNT, "fresh", 2, 1);
        store_mark_key(&f, MARK_ACCOUNT, "browser", 4, 1);
        store_mark_key(&f, OTHER_MARK_ACCOUNT, "other", 3, 1);

        let read =
            r#"{"v":2,"cmd":"authorize","vault_id":"prod","operation":"read","grant_secs":60}"#;
        let write =
            r#"{"v":2,"cmd":"authorize","vault_id":"prod","operation":"write","grant_secs":60}"#;
        assert_eq!(
            f.approved(read, key(), "grant:60")["result"]["grant_expires_in_secs"],
            60
        );
        let pending_write = f.challenge(write);

        // 控えた名前は、ポリシーの名前より先に使う。制御文字は画面に出さない
        let names = VaultNames::default()
            .with("k", "fresh", "偽の\n名前\u{1b}")
            .unwrap();
        f.svc.core().set_names(names);
        let line = mark_policy_line(&[("prod", 1, 1), ("fresh", 2, 1), ("browser", 4, 1)]);
        let c = f.challenge(&line);
        let req = request_of(&c);
        let summary = prompt_body(&req);
        assert!(summary.contains("prod（本番） — 時間付きの許可を無効にする"));
        assert!(
            summary.contains("fresh（偽の 名前） — 時間付きの許可を無効にする"),
            "{summary}"
        );
        assert!(summary.contains(
            "browser（ブラウザ用） — 毎回の承認を必須にする — 拡張機能での使用を解除する"
        ));
        assert!(summary.contains("拡張機能で使う Vault（全 1 件中 1 件）: other（別アカウント）"));
        assert_eq!(req["subject"]["policy_base_version"], 0);
        assert_eq!(c.choices, [CHOICE_ONCE]);
        // 別の署名鍵や、ガードを緩和する既存の全体置換へ承認を流用できない。
        assert_eq!(
            code(&f.send(&with_proof(&line, &c, other_key(), CHOICE_ONCE))),
            "denied"
        );
        assert_eq!(f.policy_version(), 0);
        assert_eq!(f.send(read)["result"]["via"], "grant");
        let c = f.challenge(&line);
        let full_update = with_proof(&set_policy_line(OPEN_PROD, None), &c, key(), CHOICE_ONCE);
        assert_eq!(f.send(&full_update)["ok"], false);
        assert_eq!(f.policy_version(), 0);

        let c = f.challenge(&line);
        let signed = with_proof(&line, &c, key(), CHOICE_ONCE);
        let response = f.send(&signed);
        assert_eq!(
            response["result"],
            json!({"applied":true,"previous_policy_version":0,"policy_version":1,"inherited_vaults":[]})
        );
        let before = PolicyConfig::from_json(INITIAL_MARK_POLICY.as_bytes()).unwrap();
        let after = PolicyConfig::from_json(&f.mock.st().policy.as_ref().unwrap().1).unwrap();
        assert_eq!(after.default_vault, before.default_vault);
        assert_eq!(after.vault("other"), before.vault("other"));
        assert_eq!(after.unlock_timeout, before.unlock_timeout);
        assert_eq!(after.max_grant, before.max_grant);
        assert_eq!(after.unlock_method, before.unlock_method);
        assert!(after.vault("prod").require_prompt_every_time);
        assert!(!after.vault("prod").allow_timed_grant);
        assert_eq!(after.vault("prod").extension_accounts, []);
        assert_eq!(
            after.vault("prod").display_name,
            before.vault("prod").display_name
        );
        let mut fresh = before.default_vault.clone();
        fresh.allow_timed_grant = false;
        assert_eq!(after.vault("fresh"), &fresh);
        assert_eq!(exposed(&after), ["other"]);

        // 新しい版で古いグラント・保留中の承認を使えず、読み書きは 1 回ずつ承認になる。
        assert_eq!(
            code(&f.send(&with_proof(write, &pending_write, key(), CHOICE_ONCE))),
            "denied"
        );
        for operation in [read, write] {
            assert_eq!(f.challenge(operation).choices, [CHOICE_ONCE]);
            let approved = f.approved(operation, key(), CHOICE_ONCE);
            assert_eq!(
                approved["result"]["via"],
                crate::engine::Via::Prompt.as_str()
            );
            assert!(approved["result"]["grant_expires_in_secs"].is_null());
            assert_eq!(f.challenge(operation).choices, [CHOICE_ONCE]);
        }
        assert_eq!(
            f.send(&line)["result"],
            json!({"applied":false,"previous_policy_version":1,"policy_version":1,"inherited_vaults":[]})
        );
        assert_eq!(f.send(&signed)["ok"], false);
        assert_eq!(f.policy_version(), 1);
    }

    #[test]
    fn policy_marks_report_inherited_policy_without_creating_an_override() {
        let f = Signed::new();
        f.unlock();
        store_mark_key(&f, MARK_ACCOUNT, "prod", 1, 1);
        store_mark_key(&f, MARK_ACCOUNT, "fresh", 2, 1);
        f.set_policy(r#"{"default_vault":{"require_prompt_every_time":true},"vaults":{"prod":{"require_prompt_every_time":true}}}"#);

        let result = f.send(&mark_policy_line(&[("prod", 1, 1), ("fresh", 2, 1)]));
        assert_eq!(
            result["result"],
            json!({"applied":false,"previous_policy_version":1,"policy_version":1,"inherited_vaults":["fresh"]})
        );
        assert!(!f.svc.core().config().vaults.contains_key("fresh"));
    }

    #[test]
    fn policy_marks_reject_unstored_ambiguous_and_changed_keys() {
        let f = signed_with_mark_policy();
        f.unlock();
        let line = mark_policy_line(&[("prod", 1, 1)]);
        assert_eq!(code(&f.send(&line)), "bad_request");
        store_mark_key(&f, MARK_ACCOUNT, "prod", 1, 1);
        assert_eq!(
            code(&f.send(&mark_policy_line(&[("prod", 1, 2)]))),
            "bad_request"
        );
        assert_eq!(
            code(&f.send(&mark_policy_line(&[("prod", 2, 1)]))),
            "bad_request"
        );
        let c = f.challenge(&line);
        store_mark_key(&f, MARK_ACCOUNT, "prod", 1, 2);
        assert_eq!(
            code(&f.send(&with_proof(&line, &c, key(), CHOICE_ONCE))),
            "bad_request"
        );
        // 別のアカウントの鍵は世代が異なっていても、Vault ID はポリシーの上では同じになる。
        store_mark_key_value(&f, OTHER_MARK_ACCOUNT, "prod", 5, 4, [2; 32]);
        assert_eq!(code(&f.send(&line)), "bad_request");
        assert_eq!(f.policy_version(), 0);
    }

    #[test]
    fn policy_marks_accept_matching_key_profiles_but_reject_a_distinct_key() {
        let f = signed_with_mark_policy();
        f.unlock();
        store_mark_key(&f, MARK_ACCOUNT, "prod", 1, 1);
        store_mark_key(&f, OTHER_MARK_ACCOUNT, "prod", 1, 1);
        let line = mark_policy_line(&[("prod", 1, 1)]);
        assert_eq!(
            f.approved(&line, key(), CHOICE_ONCE)["result"]["applied"],
            true
        );

        let suffix = crate::engine::extension_key_suffix("prod", 1, 1);
        let other = json!({
            "v": 2, "cmd": "store_key", "key_id": format!("001122334455{suffix}"),
            "vault_id": "prod", "material": B64.encode([2; 32]), "persist": true,
        })
        .to_string();
        assert_eq!(
            f.approved(&other, key(), CHOICE_ONCE)["result"]["stored"],
            true
        );
        assert_eq!(code(&f.send(&line)), "bad_request");
        assert_eq!(f.policy_version(), 1);
    }

    #[test]
    fn policy_marks_require_fresh_approval_after_concurrent_change_or_save_failure() {
        let f = signed_with_mark_policy();
        f.unlock();
        store_mark_key(&f, MARK_ACCOUNT, "prod", 1, 1);
        let line = mark_policy_line(&[("prod", 1, 1)]);
        let first = f.challenge(&line);
        f.set_policy(r#"{"default_vault":{"require_prompt_every_time":false},"vaults":{"prod":{"allow_timed_grant":true},"other":{"require_prompt_every_time":true}}}"#);
        assert_eq!(
            code(&f.send(&with_proof(&line, &first, key(), CHOICE_ONCE))),
            "denied"
        );
        assert_eq!(f.policy_version(), 1);

        let next = f.challenge(&line);
        let approved = with_proof(&line, &next, key(), CHOICE_ONCE);
        f.mock.st().fail_policy_save = true;
        assert_eq!(code(&f.send(&approved)), "internal");
        assert_eq!(f.policy_version(), 2);
        assert_eq!(f.mock.st().policy.as_ref().unwrap().0, 1);
        assert!(
            !f.svc
                .core()
                .config()
                .vault("prod")
                .require_prompt_every_time
        );
        f.mock.st().fail_policy_save = false;
        assert_eq!(f.send(&approved)["ok"], false);
        let response = f.approved(&line, key(), CHOICE_ONCE);
        assert_eq!(response["result"]["policy_version"], 3);
        assert!(
            f.svc
                .core()
                .config()
                .vault("prod")
                .require_prompt_every_time
        );
        assert!(
            f.svc
                .core()
                .config()
                .vault("other")
                .require_prompt_every_time
        );
    }

    /// #45：`status` の `policy_present` は、policy.json が無ければ `false`、`set_policy` で適用したら `true`。
    #[test]
    fn status_tells_whether_a_policy_is_present() {
        let f = Signed::new();
        f.unlock();
        let present = || f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["policy_present"].clone();
        assert_eq!(present(), false);
        f.set_policy(OPEN_PROD);
        assert_eq!(present(), true);
    }

    #[test]
    fn set_policy_applies_only_the_signed_body_with_a_new_version() {
        let f = Signed::new();
        f.unlock();
        assert_eq!(f.policy_version(), 0);
        let line = set_policy_line(OPEN_PROD, None);
        let c = f.challenge(&line);
        assert_eq!(c.choices, vec![CHOICE_ONCE.to_string()]);
        let r = request_of(&c);
        assert_eq!(r["subject"]["kind"], "policy");
        assert_eq!(r["subject"]["policy_version"], 1);
        assert_eq!(
            r["subject"]["policy_sha256"],
            crate::approval::sha256_hex(OPEN_PROD.as_bytes())
        );
        assert!(r["generation"].is_null());
        let body = prompt_body(&r);
        assert!(body.contains("ポリシー: バージョン 0 から 1"), "{body}");
        assert!(
            body.contains("ロック解除中は承認なし（全 1 件）: prod"),
            "{body}"
        );
        assert!(
            body.contains("高機密の Vault の時間付きの許可（全 0 件）: なし"),
            "{body}"
        );
        // 署名するまでは何も変わらない
        assert!(f.mock.st().policy.is_none());
        assert_eq!(f.policy_version(), 0);

        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(v["result"]["applied"], true, "{v}");
        assert_eq!(v["result"]["policy_version"], 1);
        assert_eq!(f.mock.st().policy, Some((1, OPEN_PROD.as_bytes().to_vec())));
        assert_eq!(f.policy_version(), 1);
        // 新しいポリシーで、prod は解錠中は承認なしになる
        let v = f.send(r#"{"v":2,"cmd":"authorize","vault_id":"prod","operation":"read"}"#);
        assert_eq!(v["result"]["via"], "session", "{v}");

        // 同じ署名つきの要求を送り直しても、使い済みのノンスなので適用しない
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "denied", "{v}");
        assert_eq!(f.policy_version(), 1);
    }

    #[test]
    fn set_policy_refuses_a_body_other_than_the_signed_one() {
        let f = Signed::new();
        let signed = set_policy_line(OPEN_PROD, None);
        let c = f.challenge(&signed);
        // 署名した本文と違う本文（prod を承認なしにしたうえ、prod2 も足す）を、同じ署名で送る
        let other = set_policy_line(
            r#"{"vaults":{"prod":{"require_prompt_every_time":false},"prod2":{}}}"#,
            None,
        );
        let v = f.send(&with_proof(&other, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert!(f.mock.st().policy.is_none());
        assert_eq!(f.policy_version(), 0);
        // 版番号だけを書き換えても同じ
        let c = f.challenge(&signed);
        let v = f.send(&with_proof(
            &set_policy_line(OPEN_PROD, Some(7)),
            &c,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(code(&v), "bad_request", "{v}");
        // 別の鍵の署名
        let c = f.challenge(&signed);
        let v = f.send(&with_proof(&signed, &c, other_key(), CHOICE_ONCE));
        assert_eq!(code(&v), "denied", "{v}");
        assert!(f.mock.st().policy.is_none());
        // 解釈できない本文は、承認の要求も作らない
        let v = f.send(&set_policy_line(r#"{"vaults":{"a b":{}}}"#, None));
        assert_eq!(code(&v), "bad_request", "{v}");
        let v = f.send(&set_policy_line("{", None));
        assert_eq!(code(&v), "bad_request", "{v}");
    }

    #[test]
    fn set_policy_refuses_a_version_that_does_not_go_up() {
        let f = Signed::new();
        let v = f.approved(&set_policy_line(OPEN_PROD, Some(5)), key(), CHOICE_ONCE);
        assert_eq!(v["result"]["policy_version"], 5, "{v}");
        for back in [3, 5] {
            let v = f.send(&set_policy_line(TIMED_PROD, Some(back)));
            assert_eq!(code(&v), "bad_request", "{v}");
            assert!(
                v["error"]["message"].as_str().unwrap().contains("以下"),
                "{v}"
            );
        }
        assert_eq!(f.mock.st().policy.as_ref().unwrap().0, 5);
        // 省略すると今の版 + 1
        let c = f.challenge(&set_policy_line(TIMED_PROD, None));
        assert_eq!(request_of(&c)["subject"]["policy_version"], 6);

        // 同じ版番号で作った 2 つの承認の要求は、先に適用した方だけが通る
        let a = set_policy_line(TIMED_PROD, Some(8));
        let b = set_policy_line(OPEN_PROD, Some(8));
        let (ca, cb) = (f.challenge(&a), f.challenge(&b));
        assert_eq!(f.send(&with_proof(&a, &ca, key(), CHOICE_ONCE))["ok"], true);
        let v = f.send(&with_proof(&b, &cb, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "bad_request", "{v}");
        // 版番号を省略した要求も、あいだに別の版が適用されたら通らない（適用したときに、前の版で
        // 作った承認の要求を捨てる）
        let a = set_policy_line(OPEN_PROD, None);
        let ca = f.challenge(&a);
        f.set_policy(TIMED_PROD);
        let v = f.send(&with_proof(&a, &ca, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "denied", "{v}");
        assert_eq!(
            f.mock.st().policy,
            Some((9, TIMED_PROD.as_bytes().to_vec()))
        );
        assert_eq!(f.policy_version(), 9);
    }

    #[test]
    fn automatic_version_must_not_pass_the_limit() {
        let mock = Mock::new();
        let now = Arc::new(Mutex::new(Instant::now()));
        let n = now.clone();
        let svc = Service::with_clock(policy(), None, mock, Box::new(move || *n.lock().unwrap()))
            .into_signed(key().public(), SID.to_string(), MAX_POLICY_VERSION, false)
            .unwrap();
        let f = Signed {
            svc,
            mock: Mock::new(),
            now,
        };
        let v = f.send(&set_policy_line(OPEN_PROD, None));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert!(
            v["error"]["message"].as_str().unwrap().contains("上限"),
            "{v}"
        );
    }

    #[test]
    fn set_policy_works_while_locked_and_lock_voids_the_signature() {
        let f = Signed::new();
        let line = set_policy_line(OPEN_PROD, None);
        let c = f.challenge(&line);
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "locked", "{v}");
        assert!(f.mock.st().policy.is_none());
        // ロック中でも、署名があれば変えられる（解錠は要らない）
        f.set_policy(OPEN_PROD);
        assert_eq!(f.policy_version(), 1);
    }

    #[test]
    fn failed_policy_save_changes_nothing() {
        let f = Signed::new();
        f.unlock();
        f.mock.st().fail_policy_save = true;
        let v = f.approved(&set_policy_line(OPEN_PROD, None), key(), CHOICE_ONCE);
        assert_eq!(code(&v), "internal", "{v}");
        // prod は高機密のまま
        let v = f.send(r#"{"v":2,"cmd":"authorize","vault_id":"prod","operation":"read"}"#);
        assert_eq!(code(&v), "approval_required", "{v}");
        // 版番号のファイルだけを書けたかもしれないので、版番号は進めたものとして扱う
        assert_eq!(f.policy_version(), 1);
        let v = f.send(&set_policy_line(OPEN_PROD, Some(1)));
        assert_eq!(code(&v), "bad_request", "{v}");
        // 直ったら、次の版番号で適用できる
        f.mock.st().fail_policy_save = false;
        f.set_policy(OPEN_PROD);
        assert_eq!(f.policy_version(), 2);
        assert_eq!(f.mock.st().policy.as_ref().unwrap().0, 2);
    }

    #[test]
    fn timed_grant_is_offered_only_for_sensitive_vaults_the_policy_allows() {
        let f = Signed::new();
        f.unlock();
        // 既定（allow_timed_grant なし）では、prod に今回のみだけを提示する
        assert_eq!(
            f.challenge(STORE_PROD).choices,
            vec![CHOICE_ONCE.to_string()]
        );
        let c = f.challenge(&set_policy_line(TIMED_PROD, None));
        let body = prompt_body(&request_of(&c)).to_string();
        assert!(
            body.contains("高機密の Vault の時間付きの許可（全 1 件）: prod（未確認: 本番）"),
            "{body}"
        );
        f.set_policy(TIMED_PROD);

        // prod：今回のみと時間付きの両方を提示し、時間付きを選べばグラントができる
        let c = f.challenge(STORE_PROD);
        assert_eq!(
            c.choices,
            vec![CHOICE_ONCE.to_string(), "grant:300".to_string()]
        );
        assert_eq!(request_of(&c)["prompt"]["timed"]["label"], "5 分間");
        let v = f.send(&with_proof(STORE_PROD, &c, key(), "grant:300"));
        assert_eq!(v["result"]["stored"], true, "{v}");
        assert_eq!(v["result"]["grant_expires_in_secs"], 300);
        let env = prod_envelope("db", b"secret");
        let v = f.send(&prod_decrypt_line(&env));
        // 書き込みのグラントは、読み取りには使えない
        assert_eq!(code(&v), "approval_required", "{v}");
        let v = f.approved(&prod_decrypt_line(&env), key(), "grant:300");
        assert_eq!(v["result"]["plaintext"], B64.encode(b"secret"), "{v}");
        // 読み取りのグラントができたので、次の復号は承認なしで通る
        let v = f.send(&prod_decrypt_line(&env));
        assert_eq!(v["result"]["plaintext"], B64.encode(b"secret"), "{v}");
        let grants = f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["grants"].clone();
        assert_eq!(grants.as_array().unwrap().len(), 2, "{grants}");

        // prod2：高機密で allow_timed_grant が無いので、今回のみだけ
        let c = f.challenge(
            r#"{"v":2,"cmd":"authorize","vault_id":"prod2","operation":"read","grant_secs":300}"#,
        );
        assert_eq!(c.choices, vec![CHOICE_ONCE.to_string()]);

        // ポリシーを変えると、前のポリシーで作ったグラントは捨てる
        f.set_policy(r#"{"vaults":{"prod":{"require_prompt_every_time":true}}}"#);
        assert!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["grants"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let c = f.challenge(&prod_decrypt_line(&env));
        assert_eq!(c.choices, vec![CHOICE_ONCE.to_string()]);
    }

    #[test]
    fn challenges_made_under_the_old_policy_are_dropped() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(TIMED_PROD);
        let c = f.challenge(STORE_PROD);
        assert_eq!(c.choices.len(), 2);
        f.set_policy(r#"{"vaults":{"prod":{"require_prompt_every_time":true}}}"#);
        // 前のポリシーで提示した時間付きの許可に署名しても、使わせない
        let v = f.send(&with_proof(STORE_PROD, &c, key(), "grant:300"));
        assert_eq!(code(&v), "denied", "{v}");
    }

    #[test]
    fn approval_is_not_used_when_the_policy_changed_after_the_challenge() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(TIMED_PROD);
        let c = f.challenge(STORE_PROD);
        assert_eq!(c.choices.len(), 2);
        // set_policy が承認の要求を捨てたあとに、要求が作られた場合（競合）を、保留を残したまま
        // ポリシーだけを差し替えて再現する
        f.svc.core().replace_config(
            f.svc.now(),
            PolicyConfig::from_json(br#"{"vaults":{"prod":{"require_prompt_every_time":true}}}"#)
                .unwrap(),
        );
        let v = f.send(&with_proof(STORE_PROD, &c, key(), "grant:300"));
        assert_eq!(code(&v), "locked", "{v}");
        assert!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["grants"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn unlock_challenge_survives_a_policy_change() {
        let f = Signed::new();
        let unlock = r#"{"v":2,"cmd":"unlock"}"#;
        let c = f.challenge(unlock);
        // 解錠の承認画面を出しているあいだに、ロック中のままポリシーを変えた
        f.set_policy(OPEN_PROD);
        let v = f.send(&with_proof(unlock, &c, key(), CHOICE_ONCE));
        assert_eq!(v["result"]["unlocked"], true, "{v}");
        // 新しいポリシーで動く
        let v = f.send(r#"{"v":2,"cmd":"authorize","vault_id":"prod","operation":"read"}"#);
        assert_eq!(v["result"]["via"], "session", "{v}");
    }

    #[test]
    fn new_policy_shortens_but_never_extends_the_unlock() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(r#"{"unlock_timeout_secs":60}"#);
        let s = f.send(r#"{"v":2,"cmd":"status"}"#);
        assert_eq!(s["result"]["expires_in_secs"], 60, "{s}");
        f.set_policy(r#"{"unlock_timeout_secs":3600}"#);
        let s = f.send(r#"{"v":2,"cmd":"status"}"#);
        assert_eq!(s["result"]["expires_in_secs"], 60, "{s}");
    }

    #[test]
    fn policy_summary_must_show_every_timed_sensitive_vault() {
        let f = Signed::new();
        let vaults: serde_json::Map<String, Value> = (0..21)
            .map(|i| {
                (
                    format!("prod-{i}"),
                    json!({"require_prompt_every_time":true,"allow_timed_grant":true}),
                )
            })
            .collect();
        let body = json!({"vaults": vaults}).to_string();
        let v = f.send(&set_policy_line(&body, None));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert!(f.mock.st().policy.is_none());
        // 一覧に無い高機密の Vault の扱いも出す
        let c = f.challenge(&set_policy_line(
            r#"{"default_vault":{"require_prompt_every_time":true,"allow_timed_grant":true}}"#,
            None,
        ));
        let body = prompt_body(&request_of(&c)).to_string();
        assert!(
            body.contains("一覧に無い高機密の Vault の時間付きの許可: あり"),
            "{body}"
        );
    }

    const NAME_TAG: &str = "aabbccddeeff";
    const PROMPT_DEV: &str = r#"{"max_grant_secs":300,"vaults":{"dev":{"require_prompt_every_time":true,"allow_timed_grant":true}}}"#;

    /// `serk vault refresh` などが送る、Vault のメタデータの復号。
    fn metadata_line(key_id: &str, vault: &str, name: &str) -> String {
        json!({
            "v": 2, "cmd": "decrypt", "key_id": key_id, "item_id": "", "revision": 0,
            "record_kind": "vault_metadata", "envelope": vault_metadata(vault, name, &[1; 32]),
            "grant_secs": 300,
        })
        .to_string()
    }

    fn unnamed(f: &Signed, tag: &str) -> (Value, Value) {
        let line = json!({"v": 2, "cmd": "status", "transfer_account_tag": tag}).to_string();
        let r = f.send(&line)["result"].clone();
        (
            r["unnamed_vaults"].clone(),
            r["unnamed_vaults_needing_approval"].clone(),
        )
    }

    /// メタデータを開いたら名前を控え、次からの承認ウィンドウに出す。ロック中の承認にも出す（#414）。
    #[test]
    fn opening_vault_metadata_keeps_the_name_for_later_approvals() {
        let f = ext_service();
        let web = format!("acc{}", crate::engine::extension_key_suffix("web", 1, 2));
        let envelope = serk_core::encrypt_vault_metadata(
            &SymmetricKey::from_bytes(WEB_KEY),
            "web",
            &serk_core::VaultMetadata {
                name: "ログイン情報".into(),
                description: String::new(),
                sensitive: false,
                extra: Default::default(),
            },
        )
        .unwrap()
        .to_string();
        let shown = || {
            let r = serk_core::transfer::TransferSecret::generate().unwrap();
            let c = f.challenge(&ext_line(&r.public_key(), WEB_REF));
            prompt_body(&request_of(&c))
        };
        assert!(
            shown().contains("Vault: web（ウェブ）"),
            "控えるまではポリシーの名前"
        );
        let line = json!({
            "v": 2, "cmd": "decrypt", "key_id": web, "item_id": "", "revision": 0,
            "record_kind": "vault_metadata", "envelope": envelope,
        })
        .to_string();
        assert_eq!(f.send(&line)["ok"], true);
        assert!(shown().contains("Vault: web（ログイン情報）"));
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        assert!(shown().contains("Vault: web（ログイン情報）"));
    }

    /// 毎回の承認が要る Vault の名前は、その名前を出した承認が通ったときだけ変わる。高機密にする前に作っておいた
    /// 偽のメタデータを送っても、承認なしでは変わらない（#414）。
    #[test]
    fn the_name_of_a_sensitive_vault_changes_only_with_an_approval_that_shows_it() {
        let f = Signed::new();
        f.unlock();
        let k = store_extension_key(&f, NAME_TAG, "v", "dev", 1, 1);
        let saved = || f.mock.st().vault_names.get("dev").map(str::to_owned);
        // 高機密にする前なら、偽の名前のメタデータを承認なしで作れる
        let plaintext = b64(json!({"name": "偽の名前"}).to_string().as_bytes());
        let made = f.send(
            &json!({
                "v": 2, "cmd": "encrypt", "key_id": k, "item_id": "", "revision": 0,
                "record_kind": "vault_metadata", "plaintext": plaintext,
                "current_metadata": vault_metadata("dev", "本番", &[1; 32]),
            })
            .to_string(),
        );
        let fake = made["result"]["envelope"].as_str().unwrap().to_owned();
        assert_eq!(f.send(&metadata_line(&k, "dev", "本番"))["ok"], true);
        assert_eq!(saved().as_deref(), Some("本番"));
        f.set_policy(PROMPT_DEV);

        let mut line: Value = serde_json::from_str(&metadata_line(&k, "dev", "")).unwrap();
        line["envelope"] = fake.into();
        let line = line.to_string();
        let c = f.challenge(&line);
        let body = prompt_body(&request_of(&c));
        assert!(
            body.contains("変更前の名前: 本番\nVault: dev（偽の名前）\n"),
            "{body}"
        );
        assert_eq!(
            saved().as_deref(),
            Some("本番"),
            "承認を求めただけでは変えない"
        );
        assert_eq!(
            code(&f.send(&with_proof(&line, &c, other_key(), CHOICE_ONCE))),
            "denied"
        );
        assert_eq!(saved().as_deref(), Some("本番"));

        // 送り直しで中身を替えても通らない
        let real = metadata_line(&k, "dev", "本番 DB");
        let c = f.challenge(&real);
        assert_eq!(
            f.send(&with_proof(&line, &c, key(), CHOICE_ONCE))["ok"],
            false
        );
        assert_eq!(saved().as_deref(), Some("本番"));
        // 承認すれば、画面に出した名前に変わる
        let c = f.challenge(&real);
        assert!(prompt_body(&request_of(&c)).contains("Vault: dev（本番 DB）"));
        assert_eq!(
            f.send(&with_proof(&real, &c, key(), CHOICE_ONCE))["ok"],
            true
        );
        assert_eq!(saved().as_deref(), Some("本番 DB"));
        // 名前が変わらない承認では、時間付きの許可を選べる。期限内は画面を出さないので、名前も変えない
        assert_eq!(f.approved(&real, key(), "grant:300")["ok"], true);
        assert_eq!(f.send(&line)["ok"], true);
        assert_eq!(saved().as_deref(), Some("本番 DB"));
    }

    /// `serk vault edit` などの暗号化でも、毎回の承認が要る Vault の名前は、承認が通ったときだけ変わる（#414）。
    #[test]
    fn encrypting_metadata_of_a_sensitive_vault_saves_the_name_only_after_approval() {
        let f = Signed::new();
        f.unlock();
        let k = store_extension_key(&f, NAME_TAG, "v", "dev", 1, 1);
        f.set_policy(PROMPT_DEV);
        let saved = || f.mock.st().vault_names.get("dev").map(str::to_owned);
        let line = json!({
            "v": 2, "cmd": "encrypt", "key_id": k, "item_id": "", "revision": 0,
            "record_kind": "vault_metadata",
            "plaintext": b64(json!({"name": "新しい名前"}).to_string().as_bytes()),
            "current_metadata": vault_metadata("dev", "本番", &[1; 32]),
        })
        .to_string();
        let c = f.challenge(&line);
        assert!(prompt_body(&request_of(&c)).contains("Vault: dev（新しい名前）"));
        assert_eq!(saved(), None);
        assert_eq!(
            code(&f.send(&with_proof(&line, &c, other_key(), CHOICE_ONCE))),
            "denied"
        );
        assert_eq!(saved(), None);
        assert_eq!(f.approved(&line, key(), CHOICE_ONCE)["ok"], true);
        assert_eq!(saved().as_deref(), Some("新しい名前"));
    }

    /// アイテムの値や、別の Vault のメタデータは、名前として控えない（#414）。
    #[test]
    fn only_the_metadata_of_the_vault_is_kept_as_its_name() {
        let f = Signed::new();
        f.unlock();
        let k = store_extension_key(&f, NAME_TAG, "v", "dev", 1, 1);
        let item = serk_core::encrypt(
            &SymmetricKey::from_bytes([1; 32]),
            json!({"name": "アイテム"}).to_string().as_bytes(),
            &Aad::item("dev", "i", 1),
        )
        .unwrap()
        .to_string();
        let mut line = json!({
            "v": 2, "cmd": "decrypt", "key_id": k, "item_id": "i", "revision": 1, "envelope": item,
        });
        assert_eq!(f.send(&line.to_string())["ok"], true);
        line["record_kind"] = "vault_metadata".into();
        line["item_id"] = "".into();
        line["revision"] = 0.into();
        assert_ne!(f.send(&line.to_string())["ok"], true);
        assert_ne!(
            f.send(&metadata_line(&k, "other", "別の Vault"))["ok"],
            true
        );
        assert!(f.mock.st().vault_names.names.is_empty());
    }

    /// `status` は、ロック解除中だけ、求めたアカウントの鍵の Vault だけを返す（#414）。
    #[test]
    fn status_lists_vaults_without_a_name_for_the_asking_account_only() {
        let f = Signed::new();
        f.unlock();
        let dev = store_extension_key(&f, NAME_TAG, "v", "dev", 1, 1);
        store_extension_key(&f, NAME_TAG, "v", "web", 1, 1);
        store_extension_key(&f, "001122334455", "v", "foreign", 1, 1);
        assert_eq!(unnamed(&f, NAME_TAG), (json!(["dev", "web"]), json!([])));
        f.set_policy(PROMPT_DEV);
        assert_eq!(unnamed(&f, NAME_TAG), (json!(["web"]), json!(["dev"])));
        assert_eq!(unnamed(&f, "001122334455"), (json!(["foreign"]), json!([])));
        let line = metadata_line(&dev, "dev", "本番");
        assert_eq!(f.approved(&line, key(), CHOICE_ONCE)["ok"], true);
        assert_eq!(unnamed(&f, NAME_TAG), (json!(["web"]), json!([])));
        // 求めなければ返さない（古い CLI）
        assert!(f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["unnamed_vaults"].is_null());
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        assert_eq!(unnamed(&f, NAME_TAG), (json!([]), json!([])));
    }

    /// 同じ Vault ID の別の鍵に前に入れた名前は、鍵を消したあとに出てこない（#414 のレビューの指摘 1）。
    #[test]
    fn removing_a_key_never_switches_to_a_name_that_was_not_shown() {
        let f = Signed::new();
        f.unlock();
        let other = store_extension_key(&f, "001122334455", "v", "dev", 1, 1);
        assert_eq!(
            f.send(&metadata_line(&other, "dev", "テスト用"))["ok"],
            true
        );
        let own = store_extension_key(&f, NAME_TAG, "v", "dev", 1, 1);
        assert_eq!(f.send(&metadata_line(&own, "dev", "本番"))["ok"], true);
        f.set_policy(PROMPT_DEV);
        let line = json!({"v": 2, "cmd": "forget_keys", "key_prefix": format!("{NAME_TAG}:")});
        assert_eq!(
            f.approved(&line.to_string(), key(), CHOICE_ONCE)["result"]["forgotten"],
            1
        );
        let c = f.challenge(r#"{"v":2,"cmd":"authorize","vault_id":"dev","operation":"read"}"#);
        let body = prompt_body(&request_of(&c));
        assert!(body.contains("Vault: dev（本番）"), "{body}");
    }

    /// ポリシーの名前と違う名前を出す承認では、前の名前も出し、時間付きの許可を選ばせない（#414 のレビューの指摘 2）。
    #[test]
    fn a_name_that_replaces_the_shown_one_is_approved_only_once() {
        let f = Signed::new();
        f.unlock();
        let k = store_extension_key(&f, NAME_TAG, "v", "dev", 1, 1);
        f.set_policy(
            r#"{"max_grant_secs":300,"vaults":{"dev":{"require_prompt_every_time":true,"allow_timed_grant":true,"display_name":"本番"}}}"#,
        );
        let line = metadata_line(&k, "dev", "テスト用");
        let c = f.challenge(&line);
        let body = prompt_body(&request_of(&c));
        assert!(
            body.contains("変更前の名前: 本番\nVault: dev（テスト用）\n"),
            "{body}"
        );
        assert_eq!(c.choices, [CHOICE_ONCE]);
        assert_ne!(
            f.send(&with_proof(&line, &c, key(), "grant:300"))["ok"],
            true
        );
        assert_eq!(f.mock.st().vault_names.get("dev"), None);
        assert_eq!(f.approved(&line, key(), CHOICE_ONCE)["ok"], true);
        // 保存したあとは名前が変わらないので、時間付きの許可を選べる
        assert_eq!(f.challenge(&line).choices, [CHOICE_ONCE, "grant:300"]);
    }

    /// 承認の画面に出した名前と違うメタデータに替えて送り直すと、断る（#414 のレビューの指摘 3）。
    #[test]
    fn set_extension_vaults_refuses_metadata_replaced_after_the_approval_was_shown() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(EXT_CHANGE_POLICY);
        let version = f.policy_version();
        store_extension_key(&f, NAME_TAG, "v", "dev", 1, 1);
        let line = |name: &str| {
            extension_change_line(&[("dev", 1, 1, vault_metadata("dev", name, &[1; 32]))], &[])
        };
        let shown = line("開発用");
        let c = f.challenge(&shown);
        let replaced = with_proof(&line("別の名前"), &c, key(), CHOICE_ONCE);
        assert_ne!(f.send(&replaced)["result"]["applied"], true);
        assert_eq!(f.policy_version(), version);
        assert_eq!(f.mock.st().vault_names.get("dev"), None);
        assert_eq!(
            f.approved(&shown, key(), CHOICE_ONCE)["result"]["applied"],
            true
        );
    }

    /// 鍵を消したら名前も消す。ロック中に消しても残さない。保存に失敗しても、元の操作は続ける（#414）。
    #[test]
    fn names_are_removed_with_their_keys_and_never_block_an_operation() {
        for locked in [false, true] {
            let f = Signed::new();
            f.unlock();
            let dev = store_extension_key(&f, NAME_TAG, "v", "dev", 1, 1);
            let web = store_extension_key(&f, "001122334455", "v", "web", 1, 1);
            f.send(&metadata_line(&dev, "dev", "開発"));
            f.send(&metadata_line(&web, "web", "ウェブ"));
            assert_eq!(f.mock.st().vault_names.names.len(), 2);
            if locked {
                f.send(r#"{"v":2,"cmd":"lock"}"#);
            }
            let line = json!({"v": 2, "cmd": "forget_keys", "key_prefix": format!("{NAME_TAG}:")});
            assert_eq!(f.send(&line.to_string())["result"]["forgotten"], 1);
            let names = f.mock.st().vault_names.clone();
            assert_eq!((names.get("dev"), names.get("web")), (None, Some("ウェブ")));
        }
        let f = Signed::new();
        f.unlock();
        let dev = store_extension_key(&f, NAME_TAG, "v", "dev", 1, 1);
        f.mock.st().fail_names_save = true;
        assert_eq!(f.send(&metadata_line(&dev, "dev", "開発"))["ok"], true);
        assert_eq!(unnamed(&f, NAME_TAG), (json!(["dev"]), json!([])));
    }

    /// 拡張に出す Vault の ID（相手ごとに 1 つ）。
    fn exposed(config: &PolicyConfig) -> Vec<String> {
        config
            .extension_permissions()
            .map(|(id, _)| id.to_owned())
            .collect()
    }

    // ブラウザ拡張（ADR 0014 の 6）
    const EXT_POLICY: &str = r#"{"vaults":{"web":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}],"display_name":"ウェブ"},"web2":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}]},"prod":{"require_prompt_every_time":true,"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}]},"dev":{}}}"#;
    const WEB_KEY: [u8; 32] = [9u8; 32];

    fn b64(b: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    /// 拡張の鍵を預けたサービス（web の作成世代 1・鍵の世代 2 の鍵を、CLI と同じ形の key_id で）。
    fn ext_service() -> Signed {
        let f = Signed::new();
        f.unlock();
        f.set_policy(EXT_POLICY);
        let key_id = format!("acc{}", crate::engine::extension_key_suffix("web", 1, 2));
        let line = format!(
            r#"{{"v":2,"cmd":"store_key","key_id":"{key_id}","vault_id":"web","material":"{}","persist":true}}"#,
            b64(&WEB_KEY)
        );
        let mut v = f.send(&line);
        if code(&v) == "approval_required" {
            v = f.approved(&line, key(), CHOICE_ONCE);
        }
        assert_eq!(v["ok"], true, "{v}");
        f
    }

    fn ext_line(recipient: &[u8; 32], vaults: &str) -> String {
        format!(
            r#"{{"v":2,"cmd":"extension_unlock","recipient":"{}","request_nonce":"00112233445566778899aabbccddeeff","vaults":{vaults},"transfer_origin":"{PAIR_ORIGIN}","transfer_account_id":"{PAIR_ACCOUNT}"}}"#,
            b64(recipient)
        )
    }

    /// 形 2（ADR 0014 の 9-2）で求める Vault の ID を添えた `extension_unlock`。
    fn ext_line_v2(recipient: &[u8; 32], vaults: &str, v2_vault_ids: &str) -> String {
        format!(
            r#"{{"v":2,"cmd":"extension_unlock","recipient":"{}","request_nonce":"00112233445566778899aabbccddeeff","vaults":{vaults},"v2_vault_ids":{v2_vault_ids},"transfer_origin":"{PAIR_ORIGIN}","transfer_account_id":"{PAIR_ACCOUNT}"}}"#,
            b64(recipient)
        )
    }

    const WEB_REF: &str = r#"[{"vault_id":"web","generation":1,"key_epoch":2}]"#;

    fn open_web(secret: &serk_core::transfer::TransferSecret, wrapped: &str) -> [u8; 32] {
        *secret.unwrap_v3(wrapped, &WEB_BINDING).unwrap().as_bytes()
    }

    const WEB_BINDING: serk_core::transfer::TransferBindingV3<'static> =
        serk_core::transfer::TransferBindingV3 {
            vault_id: "web",
            generation: 1,
            key_epoch: 2,
            request_nonce: "00112233445566778899aabbccddeeff",
            origin: PAIR_ORIGIN,
            account_id: PAIR_ACCOUNT,
        };

    // ---------------------------------------------------------------------
    // 拡張に出す Vault を CLI から変える（ADR 0014 の 9-3）
    // ---------------------------------------------------------------------

    /// web を拡張に出し、dev・webbed はまだ出さない。prod は高機密。
    const EXT_CHANGE_POLICY: &str = r#"{"vaults":{"web":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}],"display_name":"ウェブ"},"web2":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}]},"prod":{"require_prompt_every_time":true,"display_name":"本番"},"dev":{},"webbed":{}}}"#;

    /// Vault のメタデータのエンベロープ（`key` で暗号化する）。
    fn vault_metadata(vault: &str, name: &str, key: &[u8; 32]) -> String {
        let meta = serk_core::VaultMetadata {
            name: name.into(),
            description: String::new(),
            sensitive: false,
            extra: Default::default(),
        };
        serk_core::encrypt_vault_metadata(&SymmetricKey::from_bytes(*key), vault, &meta)
            .unwrap()
            .to_string()
    }

    fn extension_change_line(add: &[(&str, u64, u64, String)], remove: &[&str]) -> String {
        json!({
            "v": 2, "cmd": "set_extension_vaults",
            "transfer_origin": PAIR_ORIGIN, "transfer_account_id": PAIR_ACCOUNT,
            "add": add
                .iter()
                .map(|(vault_id, generation, key_epoch, metadata)| json!({
                    "vault_id": vault_id,
                    "generation": generation,
                    "key_epoch": key_epoch,
                    "metadata_ciphertext": metadata,
                }))
                .collect::<Vec<_>>(),
            "remove": remove,
        })
        .to_string()
    }

    /// 拡張に渡す鍵を、種別（`:v:`・`:w:`・`:c:`）を指定して預ける。値は [`KEY_B64`]。
    fn store_extension_key(
        f: &Signed,
        tag: &str,
        kind: &str,
        vault: &str,
        generation: u64,
        key_epoch: u64,
    ) -> String {
        let suffix = crate::engine::extension_key_suffix(vault, generation, key_epoch);
        let key_id = format!("{tag}{}", suffix.replacen(":v:", &format!(":{kind}:"), 1));
        let line = json!({
            "v": 2, "cmd": "store_key", "key_id": key_id, "vault_id": vault,
            "material": KEY_B64, "persist": true,
        })
        .to_string();
        let mut v = f.send(&line);
        if code(&v) == "approval_required" {
            v = f.approved(&line, key(), CHOICE_ONCE);
        }
        assert_eq!(v["result"]["stored"], true, "{v}");
        key_id
    }

    #[test]
    fn set_extension_vaults_requires_approval_and_updates_policy() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(EXT_CHANGE_POLICY);
        let version = f.policy_version().as_u64().unwrap();
        let key_id = store_extension_key(&f, "aabbccddeeff", "v", "dev", 1, 1);
        let line = extension_change_line(
            &[("dev", 1, 1, vault_metadata("dev", "開発用", &[1; 32]))],
            &[],
        );
        // 署名なしでは変わらない（承認の要求を返すだけ。9-5 #11）
        let c = f.challenge(&line);
        assert_eq!(f.policy_version().as_u64().unwrap(), version);
        assert!(!exposed(f.svc.core().config()).contains(&"dev".to_owned()));
        assert_eq!(f.mock.st().vault_names.get("dev"), None);
        let req = request_of(&c);
        assert_eq!(req["subject"]["kind"], "policy");
        assert_eq!(req["subject"]["policy_base_version"], version);
        assert_eq!(req["subject"]["policy_version"], version + 1);
        assert_eq!(req["subject"]["policy_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(req["subject"]["targets_sha256"].as_str().unwrap().len(), 64);
        let body = prompt_body(&req);
        assert!(body.contains("追加（1 件）: dev（開発用）"), "{body}");
        assert!(body.contains("dev（開発用）"), "{body}");
        assert!(
            body.contains("変更なし（2 件）: web（ウェブ）、\u{200B}web2"),
            "{body}"
        );
        assert!(
            body.contains(&format!(
                "ポリシー: バージョン {version} から {}",
                version + 1
            )),
            "{body}"
        );
        // 承認で版と、拡張に出す Vault が更新される
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(v["result"]["applied"], true, "{v}");
        assert_eq!(v["result"]["policy_version"], version + 1);
        let cfg = f.svc.core().config().clone();
        assert_eq!(exposed(&cfg), ["dev", "web", "web2"]);
        assert_eq!(f.mock.st().policy.as_ref().unwrap().0, version + 1);
        // 保存したポリシーには、選んだ鍵の ID が入った承認の対象が要る（鍵はまだ預けている）
        assert!(
            f.svc
                .core()
                .check_keys(*f.now.lock().unwrap(), &[key_id])
                .unwrap()
        );
        // 画面に出した名前を控える
        assert_eq!(f.mock.st().vault_names.get("dev"), Some("開発用"));
        // 変更が無ければ承認を出さず、何も変えない
        let v = f.send(&line);
        assert_eq!(v["result"]["applied"], false, "{v}");
        assert_eq!(v["result"]["policy_version"], version + 1);
    }

    /// 足す相手は、増える Vault の名前より前に出す。名前は、相手の行に見せかけられるため。
    #[test]
    fn set_extension_vaults_shows_the_account_before_the_vault_names() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(EXT_CHANGE_POLICY);
        store_extension_key(&f, "aabbccddeeff", "v", "dev", 1, 1);
        let name = "サーバ: https://evil.example";
        let c = f.challenge(&extension_change_line(
            &[("dev", 1, 1, vault_metadata("dev", name, &[1; 32]))],
            &[],
        ));
        let body = prompt_body(&request_of(&c)).to_owned();
        let lines: Vec<&str> = body.lines().collect();
        let at = |line: &str| lines.iter().position(|l| *l == line).expect(line);
        let first = at(&format!("サーバ（未確認）: {PAIR_ORIGIN}"));
        assert_eq!(
            lines[first + 1],
            format!("アカウント ID（未確認）: {PAIR_ACCOUNT}")
        );
        assert!(
            first < at(&format!("追加（1 件）: dev（{name}）")),
            "{body}"
        );
    }

    /// 名前に別の Vault の ID を書かれても、本当の ID を先に出す（#397）。
    #[test]
    fn approval_bodies_show_the_vault_id_before_a_name_with_another_id() {
        let name = "開発用（PVUtj5kGX1a5Wh4v5hy300）";
        let f = Signed::new();
        f.unlock();
        let policy = |exposed: bool| {
            let accounts = if exposed {
                json!([{"origin": PAIR_ORIGIN, "account_id": PAIR_ACCOUNT}])
            } else {
                json!([])
            };
            json!({"vaults": {"dev": {"display_name": name, "extension_accounts": accounts}}})
                .to_string()
        };
        let body = |c: &crate::approval::ApprovalChallenge| prompt_body(&request_of(c)).to_owned();
        f.set_policy(&policy(false));
        store_extension_key(&f, "aabbccddeeff", "v", "dev", 1, 1);
        let metadata = vault_metadata("dev", name, &[1; 32]);
        let add = body(&f.challenge(&extension_change_line(&[("dev", 1, 1, metadata)], &[])));
        assert!(
            add.contains(&format!("\n追加（1 件）: dev（{name}）\n")),
            "{add}"
        );

        f.set_policy(&policy(true));
        let remove = body(&f.challenge(&extension_change_line(&[], &["dev"])));
        assert!(
            remove.contains(&format!("\n解除（1 件）: dev（{name}）\n")),
            "{remove}"
        );
    }

    #[test]
    fn set_extension_vaults_refuses_undecryptable_metadata_and_concurrent_version_change() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(EXT_CHANGE_POLICY);
        let version = f.policy_version().as_u64().unwrap();
        store_extension_key(&f, "aabbccddeeff", "v", "dev", 1, 1);
        // 別の鍵で暗号化したメタデータは復号できない（名前を見せられないので断る。9-5 #12）
        let wrong = vault_metadata("dev", "開発用", &[2; 32]);
        let v = f.send(&extension_change_line(&[("dev", 1, 1, wrong)], &[]));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("メタデータ"),
            "{v}"
        );
        assert_eq!(f.policy_version().as_u64().unwrap(), version);
        assert!(!exposed(f.svc.core().config()).contains(&"dev".to_owned()));
        // 承認のあいだに版が変わったら適用しない
        let line = extension_change_line(
            &[("dev", 1, 1, vault_metadata("dev", "開発用", &[1; 32]))],
            &[],
        );
        let c = f.challenge(&line);
        f.set_policy(r#"{"vaults":{"web":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}]},"dev":{}}}"#);
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_ne!(v["ok"], true, "{v}");
        assert_eq!(f.policy_version().as_u64().unwrap(), version + 1);
        assert!(!exposed(f.svc.core().config()).contains(&"dev".to_owned()));
    }

    #[test]
    fn set_extension_vaults_refuses_add_while_locked_and_recordless_web_key() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(EXT_CHANGE_POLICY);
        store_extension_key(&f, "aabbccddeeff", "v", "dev", 1, 1);
        let line = extension_change_line(
            &[("dev", 1, 1, vault_metadata("dev", "開発用", &[1; 32]))],
            &[],
        );
        // ロック中は増やす変更を断り、解錠を案内する（9-5 #20）
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        let v = f.send(&line);
        assert_eq!(code(&v), "locked", "{v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("ロックを解除してから"),
            "{v}"
        );
        f.unlock();
        // 高機密の Vault は断る
        store_extension_key(&f, "aabbccddeeff", "v", "prod", 1, 1);
        let v = f.send(&extension_change_line(
            &[("prod", 1, 1, vault_metadata("prod", "本番", &[1; 32]))],
            &[],
        ));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert!(
            v["error"]["message"].as_str().unwrap().contains("高機密"),
            "{v}"
        );
        // 記録の無い `:w:` だけの Vault は、WebUI からの預け直しを案内する
        let (pairing, account_id) = web_pair(&f);
        let deposit = web_deposit(&f, &pairing, &account_id, "webbed", 1, 1, 9);
        assert_eq!(deposit["result"]["stored"], true, "{deposit}");
        // 記録のファイルを失った状態（鍵だけが残っている）
        f.mock.st().key_records = None;
        let v = f.send(&extension_change_line(
            &[("webbed", 1, 1, vault_metadata("webbed", "預けた", &[9; 32]))],
            &[],
        ));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("WebUI から保存し直して"),
            "{v}"
        );
        assert!(!exposed(f.svc.core().config()).contains(&"dev".to_owned()));
        assert!(!exposed(f.svc.core().config()).contains(&"webbed".to_owned()));
    }

    #[test]
    fn set_extension_vaults_allows_remove_while_locked() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(EXT_CHANGE_POLICY);
        let version = f.policy_version().as_u64().unwrap();
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        // 減らすだけならロック中でも受け、ID とポリシーの名前を出す（9-5 #33）
        let line = extension_change_line(&[], &["web"]);
        let c = f.challenge(&line);
        let req = request_of(&c);
        let body = prompt_body(&req);
        assert!(body.contains("解除（1 件）: web（ウェブ）"), "{body}");
        assert!(body.contains("web（ウェブ）"), "{body}");
        assert_eq!(req["subject"]["policy_base_version"], version);
        assert_eq!(req["subject"]["policy_version"], version + 1);
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(v["result"]["applied"], true, "{v}");
        let cfg = f.svc.core().config().clone();
        assert_eq!(exposed(&cfg), ["web2"]);
        assert_eq!(cfg.vault("web").display_name.as_deref(), Some("ウェブ"));
        assert_eq!(f.mock.st().policy.as_ref().unwrap().0, version + 1);
        // 解錠はしていない（ロックのまま保存した）
        assert_eq!(
            f.send(r#"{"v":2,"cmd":"extension_status"}"#)["result"]["locked"],
            true
        );
    }

    #[test]
    fn extension_status_reports_lock_generation_policy_and_vaults() {
        let f = ext_service();
        let st = || f.send(r#"{"v":2,"cmd":"extension_status"}"#)["result"].clone();
        let a = st();
        assert_eq!(a["locked"], false, "{a}");
        assert_eq!(a["policy_version"], 1);
        // 対応している受け渡しの形（ADR 0014 の 9-2）。形 1 は名乗らない
        assert_eq!(a["transfer_formats"], json!([2, 3]), "{a}");
        // 高機密の prod は、相手を書いてあっても出さない
        let peer = |id| json!({"vault_id": id, "origin": PAIR_ORIGIN, "account_id": PAIR_ACCOUNT});
        assert_eq!(
            a["extension_permissions"],
            json!([peer("web"), peer("web2")])
        );
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        let b = st();
        assert_eq!(b["locked"], true);
        assert!(b["unlock_generation"].is_null());
        assert_ne!(a["lock_epoch"], b["lock_epoch"]);
        f.unlock();
        let c = st();
        assert_ne!(a["unlock_generation"], c["unlock_generation"]);
        // user モードには無い
        let u = Fixture::new();
        let (v, _) = u.send(r#"{"v":1,"cmd":"extension_status"}"#);
        assert_eq!(code(&v), "unsupported", "{v}");
    }

    /// ポリシーの変更だけでは解錠セッションの番号は変わらず、解錠し直し・ペアリングのやり直し・サービスの
    /// 再起動では変わる（#420）。
    #[test]
    fn extension_status_keeps_the_unlock_session_only_across_policy_changes() {
        let f = ext_service();
        let status = |f: &Signed| f.send(r#"{"v":2,"cmd":"extension_status"}"#)["result"].clone();
        let a = status(&f);
        assert!(a["unlock_session"].is_string());
        assert_eq!(a["unlock_timeout_secs"], 900);

        f.set_policy(r#"{"unlock_timeout_secs":60}"#);
        let b = status(&f);
        assert_eq!(b["unlock_session"], a["unlock_session"]);
        assert_ne!(b["unlock_generation"], a["unlock_generation"]);
        assert_eq!(b["extension_permissions"], json!([]));
        assert_eq!(b["unlock_timeout_secs"], 60);

        f.svc.core().advance_generation();
        let c = status(&f);
        assert_ne!(c["unlock_session"], b["unlock_session"]);

        f.send(r#"{"v":2,"cmd":"lock"}"#);
        assert!(status(&f)["unlock_session"].is_null());
        f.unlock();
        assert_ne!(status(&f)["unlock_session"], c["unlock_session"]);

        // 再起動：ロックの世代と解錠の世代が前と同じ値に戻っても、番号は違う
        let (x, y) = (ext_service(), ext_service());
        let (x, y) = (status(&x), status(&y));
        assert_eq!(x["lock_epoch"], y["lock_epoch"]);
        assert_eq!(x["unlock_generation"], y["unlock_generation"]);
        assert_ne!(x["unlock_session"], y["unlock_session"]);
    }

    #[test]
    fn extension_unlock_wraps_only_for_the_signed_recipient() {
        let f = ext_service();
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let line = ext_line(&r.public_key(), WEB_REF);
        let c = f.challenge(&line);
        assert_eq!(c.choices, vec![CHOICE_ONCE.to_string()]);
        let req = request_of(&c);
        assert_eq!(req["format"], crate::approval::EXTENSION_REQUEST_FORMAT);
        assert_eq!(req["subject"]["kind"], "extension_unlock");
        assert_eq!(req["subject"]["recipient"], b64(&r.public_key()));
        assert_eq!(req["subject"]["unlock_agent"], false);
        let body = prompt_body(&req);
        assert!(body.contains("web（ウェブ）"), "{body}");
        // 受取先の指紋を出す（拡張のポップアップと見比べる。#135）
        assert!(
            body.contains(&format!(
                "確認コード: {}",
                serk_core::transfer::recipient_fingerprint(&r.public_key())
            )),
            "{body}"
        );
        assert_eq!(req["prompt"]["heading"], "拡張機能のロック解除");

        // 署名のあとに受取先を差し替えた送り直しは断る
        let other = serk_core::transfer::TransferSecret::generate().unwrap();
        let v = f.send(&with_proof(
            &ext_line(&other.public_key(), WEB_REF),
            &c,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(code(&v), "bad_request", "{v}");

        let c = f.challenge(&line);
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(v["ok"], true, "{v}");
        assert_eq!(v["result"]["agent_unlocked"], false);
        let wrapped = v["result"]["vaults"][0]["wrapped"].as_str().unwrap();
        // 応答に平文の鍵は無い
        assert!(!v.to_string().contains(&b64(&WEB_KEY)), "{v}");
        assert_eq!(open_web(&r, wrapped), WEB_KEY);
        // 受取先でない鍵では開けない
        assert!(other.unwrap_v3(wrapped, &WEB_BINDING).is_err());
        // 使った署名は送り直せない
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "denied", "{v}");
    }

    /// `ext_line` の相手（origin とアカウント ID）を替えた要求。
    fn ext_line_for(line: &str, origin: &str, account_id: &str) -> String {
        let mut line: Value = serde_json::from_str(line).unwrap();
        line["transfer_origin"] = json!(origin);
        line["transfer_account_id"] = json!(account_id);
        line.to_string()
    }

    const OTHER_ORIGIN: &str = "https://other.example.com";
    const OTHER_ACCOUNT: &str = "AgICAgICAgICAgICAgICAg";

    /// [`ext_service`] の web を、どの相手の拡張にも出したもの（許可のほかの照合を確かめるため）。
    fn ext_service_for_every_peer() -> Signed {
        let f = ext_service();
        let peers: Vec<Value> = [
            (PAIR_ORIGIN, PAIR_ACCOUNT),
            (OTHER_ORIGIN, PAIR_ACCOUNT),
            (PAIR_ORIGIN, OTHER_ACCOUNT),
        ]
        .iter()
        .map(|(origin, account_id)| json!({"origin": origin, "account_id": account_id}))
        .collect();
        f.set_policy(&json!({"vaults": {"web": {"extension_accounts": peers}}}).to_string());
        f
    }

    /// 相手が無い・正規の形でない要求は、承認を求める前に断る（#368）。
    #[test]
    fn extension_unlock_refuses_an_invalid_peer_before_asking() {
        let f = ext_service();
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let line = ext_line(&r.public_key(), WEB_REF);
        for field in ["transfer_origin", "transfer_account_id"] {
            let mut missing: Value = serde_json::from_str(&line).unwrap();
            missing.as_object_mut().unwrap().remove(field);
            let v = f.send(&missing.to_string());
            assert_eq!(code(&v), "bad_request", "{v}");
            assert!(
                v.to_string()
                    .contains(crate::protocol::EXTENSION_UPDATE_REQUIRED),
                "{v}"
            );
        }
        for (origin, account_id) in [
            ("https://example.com/", PAIR_ACCOUNT),
            ("https://Example.com", PAIR_ACCOUNT),
            ("http://example.com", PAIR_ACCOUNT),
            (PAIR_ORIGIN, "short"),
        ] {
            let v = f.send(&ext_line_for(&line, origin, account_id));
            assert_eq!(code(&v), "bad_request", "{origin} {account_id}: {v}");
        }
    }

    /// 承認の画面と署名の対象に、要求の相手が入る。同じ origin の別のアカウントも画面で見分けられる（#368）。
    #[test]
    fn extension_unlock_shows_and_signs_the_requested_peer() {
        let f = ext_service_for_every_peer();
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let line = ext_line(&r.public_key(), WEB_REF);
        let shown = |origin: &str, account_id: &str| {
            let req = request_of(&f.challenge(&ext_line_for(&line, origin, account_id)));
            assert_eq!(req["subject"]["extension_origin"], origin);
            assert_eq!(req["subject"]["extension_account_id"], account_id);
            let body = prompt_body(&req).to_string();
            let lines: Vec<&str> = body.split('\n').collect();
            assert!(
                lines.contains(&format!("サーバ（未確認）: {origin}").as_str()),
                "{body}"
            );
            assert!(
                lines.contains(&format!("アカウント ID（未確認）: {account_id}").as_str()),
                "{body}"
            );
            body
        };
        assert_ne!(
            shown(PAIR_ORIGIN, PAIR_ACCOUNT),
            shown(PAIR_ORIGIN, OTHER_ACCOUNT)
        );
    }

    /// 承認のあとに相手を替えた送り直しは断り、鍵を渡さない。ロック中なら解錠もしない（#368）。
    #[test]
    fn extension_unlock_refuses_a_peer_changed_after_the_approval() {
        for locked in [false, true] {
            for (origin, account_id) in [(OTHER_ORIGIN, PAIR_ACCOUNT), (PAIR_ORIGIN, OTHER_ACCOUNT)]
            {
                let f = ext_service_for_every_peer();
                if locked {
                    f.send(r#"{"v":2,"cmd":"lock"}"#);
                }
                let r = serk_core::transfer::TransferSecret::generate().unwrap();
                let line = ext_line(&r.public_key(), WEB_REF);
                let c = f.challenge(&line);
                let changed = ext_line_for(&line, origin, account_id);
                let v = f.send(&with_proof(&changed, &c, key(), CHOICE_ONCE));
                assert_eq!(code(&v), "bad_request", "{v}");
                assert!(v["result"].is_null(), "{v}");
                let st = f.send(r#"{"v":2,"cmd":"status"}"#);
                assert_eq!(st["result"]["locked"], locked, "{st}");
            }
        }
    }

    /// 応答は承認した相手を返し、包んだ鍵はその相手のものとしてしか開けない（#368）。
    #[test]
    fn extension_unlock_binds_the_wrapped_key_to_the_peer() {
        let f = ext_service();
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let v = f.approved(&ext_line(&r.public_key(), WEB_REF), key(), CHOICE_ONCE);
        assert_eq!(v["result"]["origin"], PAIR_ORIGIN, "{v}");
        assert_eq!(v["result"]["account_id"], PAIR_ACCOUNT, "{v}");
        let item = &v["result"]["vaults"][0];
        assert_eq!(item["transfer_format"], 3, "{v}");
        let wrapped = item["wrapped"].as_str().unwrap();
        assert!(wrapped.starts_with(serk_core::transfer::PREFIX_V3));
        assert_eq!(open_web(&r, wrapped), WEB_KEY);
        for changed in [
            serk_core::transfer::TransferBindingV3 {
                origin: OTHER_ORIGIN,
                ..WEB_BINDING
            },
            serk_core::transfer::TransferBindingV3 {
                account_id: OTHER_ACCOUNT,
                ..WEB_BINDING
            },
        ] {
            assert!(r.unwrap_v3(wrapped, &changed).is_err());
        }
    }

    #[test]
    fn extension_unlock_signature_is_not_interchangeable_with_other_approvals() {
        let f = ext_service();
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let line = ext_line(&r.public_key(), WEB_REF);
        // 拡張の要求に、ほかの承認の区切りで署名しても通らない
        let c = f.challenge(&line);
        let proof = crate::approval::ApprovalProof {
            nonce: c.nonce.clone(),
            choice: CHOICE_ONCE.to_string(),
            signature: key().sign(&crate::approval::signed_message(
                c.request.as_bytes(),
                CHOICE_ONCE,
            )),
        };
        let mut req: Value = serde_json::from_str(&line).unwrap();
        req["approval"] = json!({"nonce": proof.nonce, "choice": proof.choice, "signature": b64(&proof.signature)});
        let v = f.send(&req.to_string());
        assert_eq!(code(&v), "denied", "{v}");
        // 逆に、解錠の要求に拡張の区切りで署名しても通らない
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        let unlock = r#"{"v":2,"cmd":"unlock"}"#;
        let c = f.challenge(unlock);
        let sig = key().sign(
            &crate::approval::signed_message_for(
                crate::approval::EXTENSION_REQUEST_FORMAT,
                c.request.as_bytes(),
                CHOICE_ONCE,
            )
            .unwrap(),
        );
        let mut req: Value = serde_json::from_str(unlock).unwrap();
        req["approval"] = json!({"nonce": c.nonce, "choice": CHOICE_ONCE, "signature": b64(&sig)});
        let v = f.send(&req.to_string());
        assert_eq!(code(&v), "denied", "{v}");
    }

    #[test]
    fn extension_unlock_refuses_vaults_the_policy_does_not_expose() {
        let f = ext_service();
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        for vaults in [
            r#"[{"vault_id":"prod","generation":1,"key_epoch":1}]"#,
            r#"[{"vault_id":"dev","generation":1,"key_epoch":1}]"#,
            r#"[{"vault_id":"web","generation":1,"key_epoch":2},{"vault_id":"other","generation":1,"key_epoch":1}]"#,
        ] {
            // 承認の画面も出さない
            let v = f.send(&ext_line(&r.public_key(), vaults));
            assert_eq!(code(&v), "denied", "{vaults}: {v}");
        }
        // 預けていない鍵の世代は、包まずに null で返す
        let line = ext_line(
            &r.public_key(),
            r#"[{"vault_id":"web","generation":1,"key_epoch":3},{"vault_id":"web2","generation":1,"key_epoch":1}]"#,
        );
        let v = f.approved(&line, key(), CHOICE_ONCE);
        assert_eq!(v["ok"], true, "{v}");
        assert!(v["result"]["vaults"][0]["wrapped"].is_null(), "{v}");
        assert!(v["result"]["vaults"][1]["wrapped"].is_null(), "{v}");
        // user モードには無い
        let u = Fixture::new();
        let (v, _) = u.send(&ext_line(&r.public_key(), WEB_REF).replace(r#""v":2"#, r#""v":1"#));
        assert_eq!(code(&v), "unsupported", "{v}");
    }

    #[test]
    fn extension_unlock_also_unlocks_a_locked_agent() {
        let f = ext_service();
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let line = ext_line(&r.public_key(), WEB_REF);
        let c = f.challenge(&line);
        let req = request_of(&c);
        assert_eq!(req["subject"]["unlock_agent"], true);
        assert_eq!(req["prompt"]["heading"], "拡張機能と CLI のロック解除");
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(v["result"]["agent_unlocked"], true, "{v}");
        // 封印して預けた鍵が戻り、包まれている
        let wrapped = v["result"]["vaults"][0]["wrapped"].as_str().unwrap();
        assert_eq!(open_web(&r, wrapped), WEB_KEY);
        let st = f.send(r#"{"v":2,"cmd":"status"}"#);
        assert_eq!(st["result"]["locked"], false, "{st}");
    }

    #[test]
    fn extension_unlock_is_voided_by_lock_and_policy_change() {
        let f = ext_service();
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let line = ext_line(&r.public_key(), WEB_REF);
        // 承認のあいだにロックされたら通らない
        let c = f.challenge(&line);
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "locked", "{v}");
        f.unlock();
        // 承認のあいだにポリシーが変わったら通らない（web を拡張に出さなくしたとき）
        let c = f.challenge(&line);
        f.set_policy(r#"{"vaults":{"web":{}}}"#);
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_ne!(v["ok"], true, "{v}");
        assert!(v["result"]["vaults"].is_null(), "{v}");
    }

    /// ロック中に作った拡張の承認の要求は、ポリシーを変えたら（拡張に出す Vault が残っていても）捨てる。
    /// ロック中は解錠の世代が無く、世代の照合では古いポリシーの承認を断れないため。
    #[test]
    fn extension_challenge_made_while_locked_is_dropped_by_a_policy_change() {
        let f = ext_service();
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let line = ext_line(&r.public_key(), WEB_REF);
        let c = f.challenge(&line);
        f.set_policy(r#"{"vaults":{"web":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}]},"web3":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}]}}}"#);
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "denied", "{v}");
        assert!(v["result"].is_null(), "{v}");
    }

    /// ロック中に作った拡張の承認の要求は、ほかの接続が解錠したら捨てる（期限でロックに戻っても使わせない）。
    #[test]
    fn extension_challenge_made_while_locked_is_dropped_when_the_agent_unlocks() {
        let f = ext_service();
        f.set_policy(&EXT_POLICY.replacen(
            '{',
            r#"{"unlock_timeout_secs":60,"max_grant_secs":60,"#,
            1,
        ));
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let line = ext_line(&r.public_key(), WEB_REF);
        let c = f.challenge(&line);
        f.unlock();
        // 期限でロックに戻る（ロックの世代は変わらない）
        f.advance(61);
        assert_eq!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["locked"],
            true
        );
        let v = f.send(&with_proof(&line, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "denied", "{v}");
    }

    /// 同じ Vault・世代の鍵が、別のアカウントの識別子で 2 つ預けてあれば、どちらも渡さない。
    #[test]
    fn extension_unlock_does_not_pick_between_two_keys_for_the_same_vault() {
        let f = ext_service();
        let key_id = format!("zz{}", crate::engine::extension_key_suffix("web", 1, 2));
        let line = format!(
            r#"{{"v":2,"cmd":"store_key","key_id":"{key_id}","vault_id":"web","material":"{}","persist":false}}"#,
            b64(&[7u8; 32])
        );
        let mut v = f.send(&line);
        if code(&v) == "approval_required" {
            v = f.approved(&line, key(), CHOICE_ONCE);
        }
        assert_eq!(v["ok"], true, "{v}");
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let v = f.approved(&ext_line(&r.public_key(), WEB_REF), key(), CHOICE_ONCE);
        assert!(v["result"]["vaults"][0]["wrapped"].is_null(), "{v}");
    }

    #[test]
    fn extension_unlock_refuses_a_low_order_recipient_before_asking() {
        let f = ext_service();
        let v = f.send(&ext_line(&[0u8; 32], WEB_REF));
        assert_eq!(code(&v), "bad_request", "{v}");
    }

    /// WebUI から預けた `:w:` の鍵は、記録と今のペアリングが合うときだけ渡す（ADR 0014 の 9-1）。
    #[test]
    fn extension_unlock_returns_web_deposited_key_when_record_and_pairing_match() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(EXT_POLICY);
        let (pairing, account_id) = web_pair(&f);
        let deposit = web_deposit(&f, &pairing, &account_id, "web", 1, 2, 9);
        assert_eq!(deposit["result"]["stored"], true, "{deposit}");
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let v = f.approved(&ext_line(&r.public_key(), WEB_REF), key(), CHOICE_ONCE);
        assert_eq!(v["ok"], true, "{v}");
        let wrapped = v["result"]["vaults"][0]["wrapped"].as_str().unwrap();
        assert_eq!(open_web(&r, wrapped), WEB_KEY);
    }

    /// ペアリングをやり直したら、前のペアリングで預けた `:w:` の鍵は渡さない（ADR 0020 の
    /// 「ペアリングをやり直したとき」）。
    #[test]
    fn extension_unlock_refuses_web_deposited_key_after_pairing_replace() {
        let f = Signed::new();
        f.unlock();
        f.set_policy(EXT_POLICY);
        let (pairing, account_id) = web_pair(&f);
        let deposit = web_deposit(&f, &pairing, &account_id, "web", 1, 2, 9);
        assert_eq!(deposit["result"]["stored"], true, "{deposit}");
        // 同じ識別子のまま、別の鍵でペアリングをやり直す（やり直しの番号が上がる）
        let replacement = serk_core::local_transfer::PairingKey::generate().unwrap();
        let v = f.approved(
            &local_pair_line(DEP_TAG, &replacement, true),
            key(),
            CHOICE_ONCE,
        );
        assert_eq!(v["ok"], true, "{v}");
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let v = f.approved(&ext_line(&r.public_key(), WEB_REF), key(), CHOICE_ONCE);
        assert_eq!(v["ok"], true, "{v}");
        assert!(v["result"]["vaults"][0]["wrapped"].is_null(), "{v}");
    }

    /// 記録のファイルがあるのに読めないときは、`:v:` の鍵も含めて 1 つも渡さない（ADR 0014 の 9-1）。
    #[test]
    fn extension_unlock_refuses_all_keys_when_records_cannot_be_read() {
        let f = ext_service();
        f.mock.st().fail_records_load = true;
        let r = serk_core::transfer::TransferSecret::generate().unwrap();
        let v = f.approved(&ext_line(&r.public_key(), WEB_REF), key(), CHOICE_ONCE);
        assert_eq!(code(&v), "internal", "{v}");
        assert!(v["result"].is_null(), "{v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("保存した鍵の記録を読めません"),
            "{v}"
        );
    }

    // ---------------------------------------------------------------------
    // 公開鍵ラップ（`:c:`）の鍵を形 2 で渡す（#271。ADR 0014 の 9-2）
    // ---------------------------------------------------------------------

    const CREATOR_ORIGIN: &str = "https://example.com";
    const CREATOR_ACCOUNT: &str = "AQEBAQEBAQEBAQEBAQEBAQ";
    const CREATOR_ACCOUNT_KEY: &str = "0123456789abcdef0123456789abcdef";
    const CREATOR_KEY: [u8; 32] = [7u8; 32];
    const REGISTRY_VERSION: u64 = 5;
    const REGISTRY_DIGEST: [u8; 32] = [9u8; 32];

    /// 形 2 で渡す `:c:` の鍵を預け、検証済みの記録と署名鍵一覧の確認値を置いたサービス。
    fn creator_ext_service() -> Signed {
        let f = Signed::new();
        f.unlock();
        f.set_policy(EXT_POLICY);
        let key_id = format!(
            "acc:c:{}",
            crate::engine::extension_key_suffix("web", 1, 2)
                .strip_prefix(":v:")
                .unwrap()
        );
        // :c: の鍵は store_key では預けないので、封印したファイルに直接置いて解錠し直す
        let entry = seal(&f.mock.luk, &key_id, "web", &CREATOR_KEY).unwrap();
        f.mock
            .st()
            .sealed
            .get_or_insert_with(SealedFile::default)
            .keys
            .insert(key_id.clone(), entry);
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        f.unlock();
        // 今のペアリング（記録の pairing_id・pairing_number と合わせる）
        let scope = pair_scope(CREATOR_ORIGIN, CREATOR_ACCOUNT);
        let pairing = serk_core::local_transfer::PairingKey::generate().unwrap();
        let pairing_id = pairing.service_id(CREATOR_ORIGIN, CREATOR_ACCOUNT).unwrap();
        f.mock
            .st()
            .web_pairs
            .insert(format!("{scope}-acc"), pairing);
        let creator = crate::key_records::CreatorMetadata {
            account_key_id: CREATOR_ACCOUNT_KEY.into(),
            recipient_key_id: "recipient-1".into(),
            recipient_key_epoch: 4,
            signing_key_id: "signing-key-1".into(),
            wrapped_key_sha256: [7u8; 32],
            registry_version: REGISTRY_VERSION,
            registry_digest: REGISTRY_DIGEST,
            state: crate::key_records::CreatorState::Verified,
        };
        let record = crate::key_records::KeyRecord {
            origin: CREATOR_ORIGIN.into(),
            account_id: CREATOR_ACCOUNT.into(),
            account_tag: "acc".into(),
            vault_id: "web".into(),
            generation: 1,
            key_epoch: 2,
            route: crate::key_records::RecordRoute::CreatorVerified,
            pairing_id,
            pairing_number: FIRST_PAIRING_NUMBER,
            mac: b64(&crate::key_records::record_mac(
                &f.mock.luk,
                &key_id,
                "web",
                &CREATOR_KEY,
            )),
            creator: Some(creator),
        };
        let mut records = crate::key_records::KeyRecords::default();
        records.records.insert(key_id, record);
        f.mock.st().key_records = Some(records.seal(&f.mock.luk).unwrap());
        let pin = serk_core::creator::CreatorRegistryPin {
            account_id: CREATOR_ACCOUNT.into(),
            account_key_id: CREATOR_ACCOUNT_KEY.into(),
            version: REGISTRY_VERSION,
            digest: URL_SAFE_NO_PAD.encode(REGISTRY_DIGEST),
        };
        f.mock.st().checkpoints.insert(
            (
                CREATOR_ORIGIN.into(),
                CREATOR_ACCOUNT.into(),
                CREATOR_ACCOUNT_KEY.into(),
            ),
            pin,
        );
        f
    }

    /// 形 2 で求めた Vault だけ、`:c:` の鍵を形 2 で渡す（ADR 0014 の 9-2）。
    #[test]
    fn extension_unlock_returns_creator_key_in_v2_format_only_when_requested() {
        use serk_core::transfer::{TransferBindingV2, TransferSecret};
        let f = creator_ext_service();
        let r = TransferSecret::generate().unwrap();

        // 形 2 の指定が無ければ、`:c:` の鍵は渡さない（形 3 で求めたとみなす）
        let v = f.approved(&ext_line(&r.public_key(), WEB_REF), key(), CHOICE_ONCE);
        assert_eq!(v["ok"], true, "{v}");
        let item = &v["result"]["vaults"][0];
        assert_eq!(item["transfer_format"], 3, "{v}");
        assert!(item["wrapped"].is_null(), "{v}");

        // 形 2 の指定があれば、包んで、拡張が照合する値を添えて渡す
        let line = ext_line_v2(&r.public_key(), WEB_REF, r#"["web"]"#);
        let v = f.approved(&line, key(), CHOICE_ONCE);
        assert_eq!(v["ok"], true, "{v}");
        let item = &v["result"]["vaults"][0];
        assert_eq!(item["transfer_format"], 2, "{v}");
        assert_eq!(item["origin"], CREATOR_ORIGIN, "{v}");
        assert_eq!(item["account_id"], CREATOR_ACCOUNT, "{v}");
        assert_eq!(item["account_key_id"], CREATOR_ACCOUNT_KEY, "{v}");
        assert_eq!(item["recipient_key_id"], "recipient-1", "{v}");
        assert_eq!(item["recipient_key_epoch"], 4, "{v}");
        assert_eq!(item["signing_key_id"], "signing-key-1", "{v}");
        assert_eq!(item["wrapped_key_sha256"], b64url(&[7u8; 32]), "{v}");
        assert_eq!(item["registry_version"], REGISTRY_VERSION, "{v}");
        assert_eq!(item["registry_digest"], b64url(&REGISTRY_DIGEST), "{v}");
        // 応答の値は URL_SAFE_NO_PAD。拡張はバイトに戻して控えと比べる
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(item["wrapped_key_sha256"].as_str().unwrap())
                .unwrap(),
            [7u8; 32]
        );
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(item["registry_digest"].as_str().unwrap())
                .unwrap(),
            REGISTRY_DIGEST
        );
        let binding = TransferBindingV2 {
            vault_id: "web",
            generation: 1,
            key_epoch: 2,
            request_nonce: "00112233445566778899aabbccddeeff",
            origin: CREATOR_ORIGIN,
            account_id: CREATOR_ACCOUNT,
            account_key_id: CREATOR_ACCOUNT_KEY,
            recipient_key_id: "recipient-1",
            recipient_key_epoch: 4,
            signing_key_id: "signing-key-1",
            wrapped_key_sha256: &[7u8; 32],
            registry_version: REGISTRY_VERSION,
            registry_digest: &REGISTRY_DIGEST,
        };
        let opened = r
            .unwrap_v2(item["wrapped"].as_str().unwrap(), &binding)
            .unwrap();
        assert_eq!(opened.as_bytes(), &CREATOR_KEY);

        // 控えの版が記録と違えば渡さない（失効を反映していないかもしれない記録）
        let f = creator_ext_service();
        f.mock.st().checkpoints.values_mut().for_each(|pin| {
            pin.version += 1;
        });
        let v = f.approved(&line, key(), CHOICE_ONCE);
        assert_eq!(v["ok"], true, "{v}");
        assert!(v["result"]["vaults"][0]["wrapped"].is_null(), "{v}");

        // 控えのダイジェストが記録と違っても渡さない
        let f = creator_ext_service();
        f.mock.st().checkpoints.values_mut().for_each(|pin| {
            pin.digest = URL_SAFE_NO_PAD.encode([10u8; 32]);
        });
        let v = f.approved(&line, key(), CHOICE_ONCE);
        assert_eq!(v["ok"], true, "{v}");
        assert!(v["result"]["vaults"][0]["wrapped"].is_null(), "{v}");

        // ペアリングをやり直したら（`--replace`）、前のペアリングの `:c:` は渡さない
        let f = creator_ext_service();
        let replacement = serk_core::local_transfer::PairingKey::generate().unwrap();
        let v = f.approved(
            &local_pair_line(DEP_TAG, &replacement, true),
            key(),
            CHOICE_ONCE,
        );
        assert_eq!(v["ok"], true, "{v}");
        let v = f.approved(&line, key(), CHOICE_ONCE);
        assert_eq!(v["ok"], true, "{v}");
        assert!(v["result"]["vaults"][0]["wrapped"].is_null(), "{v}");

        // `:v:` の鍵を形 2 で求めても渡さない（形 3 に切り替えない）
        let g = ext_service();
        let v = g.approved(
            &ext_line_v2(&r.public_key(), WEB_REF, r#"["web"]"#),
            key(),
            CHOICE_ONCE,
        );
        assert_eq!(v["ok"], true, "{v}");
        let item = &v["result"]["vaults"][0];
        assert_eq!(item["transfer_format"], 2, "{v}");
        assert!(item["wrapped"].is_null(), "{v}");
    }

    #[test]
    fn policy_summary_lists_every_extension_vault() {
        let f = Signed::new();
        let c = f.challenge(&set_policy_line(EXT_POLICY, None));
        let body = prompt_body(&request_of(&c)).to_string();
        assert!(
            body.contains(&format!(
                "サーバ（未確認）: {PAIR_ORIGIN}\nアカウント ID（未確認）: {PAIR_ACCOUNT}\n拡張機能で使う Vault（全 2 件中 2 件）: web（未確認: ウェブ）、\u{200B}web2"
            )),
            "{body}"
        );
        // Vault が 11 件でも、相手が 2 つなら 22 件と数える
        let peers = [PAIR_ORIGIN, "https://other.example.com"]
            .map(|origin| json!({"origin": origin, "account_id": PAIR_ACCOUNT}));
        for (count, want) in [(10, "approval_required"), (11, "bad_request")] {
            let vaults: serde_json::Map<String, Value> = (0..count)
                .map(|i| (format!("w{i}"), json!({"extension_accounts": peers})))
                .collect();
            let v = f.send(&set_policy_line(
                &json!({ "vaults": vaults }).to_string(),
                None,
            ));
            assert_eq!(code(&v), want, "{v}");
        }
    }

    #[test]
    fn user_mode_refuses_set_policy_and_ignores_allow_timed_grant() {
        let f = Fixture::new();
        let v = f.call(&set_policy_line(OPEN_PROD, None).replace(r#""v":2"#, r#""v":1"#));
        assert_eq!(code(&v), "unsupported", "{v}");
        assert!(f.mock.st().policy.is_none());
        assert!(f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["policy_version"].is_null());
        assert!(f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["policy_present"].is_null());
    }

    fn table(now: Arc<Mutex<Instant>>) -> (UserTable<Mock>, Mock, Mock) {
        let (a, b) = (Mock::new(), Mock::new());
        let (ma, mb) = (a.clone(), b.clone());
        let t = UserTable::new(Box::new(move |sid| {
            Ok(match sid {
                SID => Some(signed_service(ma.clone(), now.clone(), key(), SID)),
                SID_B => Some(signed_service(mb.clone(), now.clone(), other_key(), SID_B)),
                _ => None,
            })
        }));
        (t, a, b)
    }

    fn send_as(t: &UserTable<Mock>, sid: &str, session: u32, line: &str) -> Value {
        let (resp, _) = t.handle_line(
            sid,
            session,
            line.as_bytes(),
            &ConnectionInfo { pipe_client_pid: 7 },
        );
        serde_json::from_slice(&resp.to_line_version(2)).unwrap()
    }

    fn unlock_as(t: &UserTable<Mock>, sid: &str, session: u32, k: &TestKey) -> Value {
        let line = r#"{"v":2,"cmd":"unlock"}"#;
        let c = challenge_of(&send_as(t, sid, session, line));
        send_as(t, sid, session, &with_proof(line, &c, k, CHOICE_ONCE))
    }

    #[test]
    fn users_have_separate_state_and_challenges() {
        let now = Arc::new(Mutex::new(Instant::now()));
        let (t, a, b) = table(now);
        assert_eq!(unlock_as(&t, SID, 1, key())["result"]["unlocked"], true);
        assert_eq!(a.st().unlock_calls, 1);
        // B はロックのまま。A の鍵の署名は B には通らない
        let status = r#"{"v":2,"cmd":"status"}"#;
        assert_eq!(send_as(&t, SID_B, 2, status)["result"]["locked"], true);
        assert_eq!(code(&unlock_as(&t, SID_B, 2, key())), "denied");
        // A の承認の要求の署名を、B の接続から使う
        let line = r#"{"v":2,"cmd":"unlock"}"#;
        let a_c = {
            send_as(&t, SID, 1, r#"{"v":2,"cmd":"lock"}"#);
            challenge_of(&send_as(&t, SID, 1, line))
        };
        let v = send_as(&t, SID_B, 2, &with_proof(line, &a_c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "denied");
        assert_eq!(b.st().unlock_calls, 0);
        assert_eq!(
            unlock_as(&t, SID_B, 2, other_key())["result"]["unlocked"],
            true
        );
        // B のロックは A に効かない
        assert_eq!(unlock_as(&t, SID, 1, key())["result"]["unlocked"], true);
        send_as(&t, SID_B, 2, r#"{"v":2,"cmd":"lock"}"#);
        assert_eq!(send_as(&t, SID, 1, status)["result"]["locked"], false);
    }

    #[test]
    fn logoff_locks_only_users_of_that_session() {
        let now = Arc::new(Mutex::new(Instant::now()));
        let (t, _, _) = table(now.clone());
        let status = r#"{"v":2,"cmd":"status"}"#;
        unlock_as(&t, SID, 1, key());
        unlock_as(&t, SID_B, 2, other_key());
        assert_eq!(t.lock_session(1), 1);
        assert_eq!(send_as(&t, SID, 1, status)["result"]["locked"], true);
        assert_eq!(send_as(&t, SID_B, 2, status)["result"]["locked"], false);
        // 解錠の期限は利用者ごとに見回る
        *now.lock().unwrap() += Duration::from_secs(901);
        assert_eq!(t.tick(), 1);
        assert_eq!(send_as(&t, SID_B, 2, status)["result"]["locked"], true);
        unlock_as(&t, SID, 3, key());
        t.wipe_all();
        assert_eq!(send_as(&t, SID, 3, status)["result"]["locked"], true);
    }

    #[test]
    fn users_without_enrollment_get_not_enrolled() {
        let now = Arc::new(Mutex::new(Instant::now()));
        let (t, _, _) = table(now);
        let other = "S-1-5-21-1111111111-2222222222-3333333333-1003";
        let v = send_as(&t, other, 1, r#"{"v":2,"id":9,"cmd":"ping"}"#);
        assert_eq!(v["id"], 9);
        assert_eq!(v["result"]["mode"], "service");
        assert_eq!(v["result"]["enrolled"], false);
        for line in [
            r#"{"v":2,"cmd":"unlock"}"#,
            r#"{"v":2,"cmd":"status"}"#,
            r#"{"v":2,"cmd":"lock"}"#,
        ] {
            assert_eq!(code(&send_as(&t, other, 1, line)), "not_enrolled");
        }
        assert_eq!(
            code(&send_as(&t, other, 1, r#"{"v":1,"cmd":"ping"}"#)),
            "unsupported_version"
        );
        assert_eq!(
            code(&send_as(&t, "not-a-sid", 1, r#"{"v":2,"cmd":"ping"}"#)),
            "internal"
        );
        // 開けないフォルダ（確かめに失敗した）は internal
        let t: UserTable<Mock> = UserTable::new(Box::new(|_| Err("folder check failed".into())));
        assert_eq!(
            code(&send_as(&t, SID, 1, r#"{"v":2,"cmd":"ping"}"#)),
            "internal"
        );
    }

    #[test]
    fn signed_forget_is_not_replayed_as_a_locked_forget() {
        let f = Signed::new();
        f.unlock();
        let store =
            |id: &str| STORE_PROD.replace(r#""key_id":"p""#, &format!(r#""key_id":"{id}""#));
        assert_eq!(f.approved(&store("p:1"), key(), CHOICE_ONCE)["ok"], true);
        let forget = r#"{"v":2,"cmd":"forget_keys","key_prefix":"p:"}"#;
        let c = f.challenge(forget);
        assert_eq!(f.approved(&store("p:2"), key(), CHOICE_ONCE)["ok"], true);
        // 承認不要な通常の Vault の鍵も預けておく
        let store_dev = STORE_PROD
            .replace(r#""key_id":"p""#, r#""key_id":"d:1""#)
            .replace(r#""vault_id":"prod""#, r#""vault_id":"dev""#);
        assert_eq!(f.send(&store_dev)["ok"], true);
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        // 署名つきの送り直しは、ロック中の削除（前置きで p:2 まで消す）に回さない
        let v = f.send(&with_proof(forget, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "locked", "{v}");
        assert_eq!(f.mock.st().sealed.as_ref().unwrap().keys.len(), 3);
        // 署名の無いロック中の削除も、高機密 Vault の鍵は消さない
        let v = f.send(forget);
        assert_eq!(code(&v), "locked");
        assert_eq!(f.mock.st().sealed.as_ref().unwrap().keys.len(), 3);
        // 通常の Vault の鍵は、今までどおり承認なしで消す
        let v = f.send(r#"{"v":2,"cmd":"forget_keys","key_prefix":"d:"}"#);
        assert_eq!(v["result"]["forgotten"], 1);
        assert_eq!(f.mock.st().sealed.as_ref().unwrap().keys.len(), 2);
    }

    #[test]
    fn forget_approval_is_bound_to_the_vault_of_each_target() {
        let f = Signed::new();
        f.unlock();
        let store_in = |vault: &str| {
            STORE_PROD.replace(r#""vault_id":"prod""#, &format!(r#""vault_id":"{vault}""#))
        };
        assert_eq!(
            f.approved(&store_in("prod"), key(), CHOICE_ONCE)["ok"],
            true
        );
        let forget = r#"{"v":2,"cmd":"forget_keys","key_ids":["p"]}"#;
        let c = f.challenge(forget);
        // 承認のあとに、同じ key_id を別の高機密の Vault の鍵として預け直す
        assert_eq!(
            f.approved(forget, key(), CHOICE_ONCE)["result"]["forgotten"],
            1
        );
        assert_eq!(
            f.approved(&store_in("prod2"), key(), CHOICE_ONCE)["ok"],
            true
        );
        let v = f.send(&with_proof(forget, &c, key(), CHOICE_ONCE));
        assert_ne!(v["ok"], true, "{v}");
        assert_eq!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["key_count"],
            1
        );
    }

    #[test]
    fn other_unlock_challenges_are_dropped_when_one_succeeds() {
        let f = Signed::with_unlock_timeout(30);
        let line = r#"{"v":2,"cmd":"unlock"}"#;
        let first = f.challenge(line);
        let second = f.challenge(line);
        assert_eq!(
            f.send(&with_proof(line, &first, key(), CHOICE_ONCE))["result"]["unlocked"],
            true
        );
        // 期限でのロック（ロックの世代番号は変わらない）のあとに、残っていた要求の署名で解錠し直せない
        f.advance(31);
        assert!(f.svc.tick());
        let v = f.send(&with_proof(line, &second, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "denied", "{v}");
        assert_eq!(f.mock.st().unlock_calls, 1);
    }

    #[test]
    fn signed_forget_is_checked_even_when_no_approval_is_needed_any_more() {
        let f = Signed::new();
        f.unlock();
        let store = |id: &str, vault: &str| {
            STORE_PROD
                .replace(r#""key_id":"p""#, &format!(r#""key_id":"{id}""#))
                .replace(r#""vault_id":"prod""#, &format!(r#""vault_id":"{vault}""#))
        };
        assert_eq!(
            f.approved(&store("p:1", "prod"), key(), CHOICE_ONCE)["ok"],
            true
        );
        assert_eq!(f.send(&store("p:dev", "dev"))["ok"], true);
        let forget = r#"{"v":2,"cmd":"forget_keys","key_prefix":"p:"}"#;
        let c = f.challenge(forget);
        // 承認の要求のあとに、高機密の Vault の鍵が対象から外れる
        let one = r#"{"v":2,"cmd":"forget_keys","key_ids":["p:1"]}"#;
        assert_eq!(
            f.approved(one, key(), CHOICE_ONCE)["result"]["forgotten"],
            1
        );
        assert_eq!(f.send(&store("p:dev2", "dev"))["ok"], true);
        // 承認が要らなくなっても、署名つきの送り直しは対象を確かめる（p:dev2 は承認画面に出ていない）
        let v = f.send(&with_proof(forget, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert_eq!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["key_count"],
            2
        );
        // 署名の無い要求は、承認不要な通常の Vault の鍵だけを消す
        let v = f.send(r#"{"v":2,"cmd":"forget_keys","key_ids":["p:dev2"]}"#);
        assert_eq!(v["result"]["forgotten"], 1, "{v}");
        assert_eq!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["key_count"],
            1
        );
    }

    #[test]
    fn signed_resend_switched_to_a_vault_without_approval_is_refused() {
        let f = Signed::new();
        f.unlock();
        let c = f.challenge(STORE_PROD);
        // 承認の要求のあとに、承認の要らない Vault・別の key_id に差し替えて送り直す
        let switched = STORE_PROD
            .replace(r#""vault_id":"prod""#, r#""vault_id":"dev""#)
            .replace(r#""key_id":"p""#, r#""key_id":"d""#);
        let v = f.send(&with_proof(&switched, &c, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert_eq!(
            f.send(r#"{"v":2,"cmd":"status"}"#)["result"]["key_count"],
            0
        );
        // ノンスは使い切った
        assert_eq!(
            code(&f.send(&with_proof(STORE_PROD, &c, key(), CHOICE_ONCE))),
            "denied"
        );
        // 合っている署名なら通る。承認の要らない Vault への署名の無い要求は今までどおり
        let c = f.challenge(STORE_PROD);
        let v = f.send(&with_proof(STORE_PROD, &c, key(), CHOICE_ONCE));
        assert_eq!(v["result"]["stored"], true, "{v}");
        let v = f.send(r#"{"v":2,"cmd":"authorize","vault_id":"dev","operation":"read"}"#);
        assert_eq!(v["result"]["via"], "session");
        // 偽の署名を付けた、承認の要らない要求は断る
        let fake = r#"{"v":2,"cmd":"authorize","vault_id":"dev","operation":"read","approval":{"nonce":"00000000000000000000000000000000","choice":"once","signature":"AAAA"}}"#;
        assert_eq!(code(&f.send(fake)), "denied");
    }

    // ---------------------------------------------------------------------
    // WebUI とのペアリング（#277）
    // ---------------------------------------------------------------------

    #[test]
    fn pairing_begin_is_replaced_and_status_tracks_it() {
        let f = Signed::new();
        let first = pair_begin(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false).0;
        assert_eq!(
            f.send(&pair_status_line(&first))["result"]["status"],
            "pending"
        );
        let second = pair_begin(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false).0;
        assert_ne!(first, second);
        // 保留は利用者ごとに 1 つ。古い要求は捨てる
        assert_eq!(
            f.send(&pair_status_line(&first))["result"]["status"],
            "gone"
        );
        assert_eq!(
            f.send(&pair_status_line(&second))["result"]["status"],
            "pending"
        );
        assert_eq!(
            code(&f.send(&pair_commit_line(PAIR_ORIGIN, &first, &"A".repeat(43)))),
            "not_found"
        );
        // 取り消すと消える
        assert_eq!(
            f.send(&pair_cancel_line(PAIR_ORIGIN, &second))["result"]["cancelled"],
            true
        );
        assert_eq!(
            f.send(&pair_status_line(&second))["result"]["status"],
            "gone"
        );
        assert_eq!(
            code(&f.send(&pair_cancel_line(PAIR_ORIGIN, &second))),
            "not_found"
        );
    }

    #[test]
    fn pairing_commit_is_limited_to_five_per_ten_minutes_per_user() {
        let f = Signed::new();
        let value = "A".repeat(43);
        let commit = |f: &Signed, origin: &str, account: &str, tag: &str, replace: bool| {
            let (request_id, _) = pair_begin(f, origin, account, tag, replace);
            f.send(&pair_commit_line(origin, &request_id, &value))
        };
        for _ in 0..2 {
            assert!(
                commit(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false)["result"]["service_random"]
                    .is_string()
            );
        }
        f.advance(500);
        for _ in 0..3 {
            assert!(
                commit(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false)["result"]["service_random"]
                    .is_string()
            );
        }
        // 6 回目は断り、rB を返さない
        let v = commit(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false);
        assert_eq!(code(&v), "denied", "{v}");
        assert!(v["result"].is_null(), "{v}");
        // ロックと解錠をはさんでも、アカウント・origin・replace を変えても戻らない
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        f.unlock();
        let v = commit(
            &f,
            "https://other.example",
            "EBESExQVFhcYGRobHB0eHw",
            "aabbccddeeff",
            true,
        );
        assert_eq!(code(&v), "denied", "{v}");
        // 10 分たつと、古い分だけ戻る（最初の 2 回は 601 秒前、次の 3 回は 101 秒前）
        f.advance(101);
        assert!(
            commit(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false)["result"]["service_random"]
                .is_string()
        );
        assert!(
            commit(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false)["result"]["service_random"]
                .is_string()
        );
        assert_eq!(
            code(&commit(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false)),
            "denied"
        );
    }

    /// 要求が無いときと origin が違うときで、断り方を変えない。
    #[test]
    fn pairing_requests_are_bound_to_their_origin() {
        let f = Signed::new();
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false);
        let value = "A".repeat(43);
        let unknown = f.send(&pair_commit_line(PAIR_ORIGIN, PAIR_REQUEST_ID, &value));
        let wrong = f.send(&pair_commit_line(
            "https://other.example",
            &p.request_id,
            &value,
        ));
        assert_eq!(code(&unknown), "not_found");
        assert_eq!(unknown["error"], wrong["error"]);

        let public = b64url(p.response.browser_public());
        let random = b64url(p.response.browser_random());
        let unknown = f.send(&pair_reveal_line(
            PAIR_ORIGIN,
            PAIR_REQUEST_ID,
            &public,
            &random,
        ));
        let wrong = f.send(&pair_reveal_line(
            "https://other.example",
            &p.request_id,
            &public,
            &random,
        ));
        assert_eq!(unknown["error"], wrong["error"]);

        let unknown = f.send(&pair_cancel_line(PAIR_ORIGIN, PAIR_REQUEST_ID));
        let wrong = f.send(&pair_cancel_line("https://other.example", &p.request_id));
        assert_eq!(unknown["error"], wrong["error"]);
    }

    #[test]
    fn pairing_reveal_shows_one_approval_with_the_code_and_then_registers() {
        let f = Signed::new();
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false);
        let receipt = p.receipt(PAIR_ORIGIN, PAIR_ACCOUNT);
        // commit の返事にも receipt は無い
        assert!(!serde_json::to_string(&p.commit).unwrap().contains(&receipt));
        let line = p.reveal_line(PAIR_ORIGIN);
        let v = f.send(&line);
        assert_eq!(code(&v), "approval_required", "{v}");
        assert!(!v.to_string().contains(&receipt), "{v}");
        let challenge = challenge_of(&v);
        let request = request_of(&challenge);
        assert_eq!(request["subject"]["kind"], "local_transfer");
        assert_eq!(request["prompt"]["heading"], "WebUI の登録");
        assert_eq!(request["prompt"]["approve_label"], "登録");
        let shown = p.response.code();
        let body = prompt_body(&request);
        assert!(
            body.starts_with(&format!(
                "確認コード: {} {}\n一致しない場合は拒否\n\n要求元（未確認）: CLI（WSL）\nサーバ（未確認）: {PAIR_ORIGIN}\nアカウント ID（未確認）: {PAIR_ACCOUNT}",
                &shown[..3],
                &shown[3..]
            )),
            "{body}"
        );
        // 承認の画面は 1 つの要求に 1 回だけ
        assert_eq!(code(&f.send(&line)), "bad_request");
        // 署名つきなら、承認を確かめてから登録する
        let v = f.send(&with_proof(&line, &challenge, key(), CHOICE_ONCE));
        assert_eq!(v["result"]["paired"], true, "{v}");
        assert_eq!(v["result"]["receipt"], receipt);
        assert_eq!(
            f.mock
                .st()
                .web_pairs
                .values()
                .next()
                .unwrap()
                .as_bytes()
                .to_vec(),
            p.response.pairing_key().as_bytes().to_vec()
        );
        // 登録できた要求はしばらく paired で、そのあと gone
        assert_eq!(
            f.send(&pair_status_line(&p.request_id))["result"]["status"],
            "paired"
        );
        f.advance(301);
        assert_eq!(
            f.send(&pair_status_line(&p.request_id))["result"]["status"],
            "gone"
        );
        // 同じ署名は送り直せない
        let v = f.send(&with_proof(&line, &challenge, key(), CHOICE_ONCE));
        assert_ne!(v["ok"], true);
    }

    #[test]
    fn pairing_replace_shows_the_replacement_lines() {
        let f = Signed::new();
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, true);
        let challenge = f.challenge(&p.reveal_line(PAIR_ORIGIN));
        let request = request_of(&challenge);
        assert_eq!(request["prompt"]["heading"], "WebUI の登録の更新");
        assert_eq!(request["prompt"]["approve_label"], "更新");
        assert!(prompt_body(&request).ends_with("登録済みのブラウザとの接続を解除します"));
    }

    #[test]
    fn pairing_reveal_refuses_different_values_and_drops_the_request() {
        let f = Signed::new();
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false);
        let other = b64url(&[7u8; 32]);
        let v = f.send(&pair_reveal_line(
            PAIR_ORIGIN,
            &p.request_id,
            &other,
            &other,
        ));
        assert_eq!(code(&v), "bad_request", "{v}");
        // 要求は捨てられ、K も残らない
        assert_eq!(
            f.send(&pair_status_line(&p.request_id))["result"]["status"],
            "gone"
        );
        assert_eq!(code(&f.send(&p.reveal_line(PAIR_ORIGIN))), "not_found");
    }

    #[test]
    fn pairing_approval_signature_is_not_reusable() {
        let f = Signed::new();
        let first = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false);
        let challenge = f.challenge(&first.reveal_line(PAIR_ORIGIN));
        // 別の要求（replace が違う）に流用できない
        let second = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, true);
        let v = f.send(&with_proof(
            &second.reveal_line(PAIR_ORIGIN),
            &challenge,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(code(&v), "bad_request", "{v}");
        // 今の local_pair にも流用できない
        let pairing_key = serk_core::local_transfer::PairingKey::generate().unwrap();
        let pair = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": PAIR_ORIGIN,
            "transfer_account_id": PAIR_ACCOUNT, "transfer_account_tag": PAIR_TAG,
            "material": B64.encode(pairing_key.as_bytes()),
        })
        .to_string();
        let v = f.send(&with_proof(&pair, &challenge, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert!(f.mock.st().web_pairs.is_empty());
        // 逆：local_pair の承認を pair_reveal に流用できない
        let pair_challenge = f.challenge(&pair);
        let third = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false);
        let v = f.send(&with_proof(
            &third.reveal_line(PAIR_ORIGIN),
            &pair_challenge,
            key(),
            CHOICE_ONCE,
        ));
        assert_eq!(code(&v), "bad_request", "{v}");
    }

    #[test]
    fn pairing_receipt_is_not_returned_before_the_approval() {
        let f = Signed::new();
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false);
        let receipt = p.receipt(PAIR_ORIGIN, PAIR_ACCOUNT);
        let line = p.reveal_line(PAIR_ORIGIN);
        let challenge = f.challenge(&line);
        assert!(!challenge.request.contains(&receipt));
        // 別の鍵の署名では承認されない。応答に receipt を入れない
        let v = f.send(&with_proof(&line, &challenge, other_key(), CHOICE_ONCE));
        assert_eq!(code(&v), "denied", "{v}");
        assert!(!v.to_string().contains(&receipt));
        // 拒否されたら K を捨てる
        assert_eq!(
            f.send(&pair_status_line(&p.request_id))["result"]["status"],
            "gone"
        );
    }

    #[test]
    fn pairing_begin_refuses_a_registered_webui_without_replace() {
        let f = Signed::new();
        let pairing = serk_core::local_transfer::PairingKey::generate().unwrap();
        let pair = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": PAIR_ORIGIN,
            "transfer_account_id": PAIR_ACCOUNT, "transfer_account_tag": PAIR_TAG,
            "material": B64.encode(pairing.as_bytes()),
        })
        .to_string();
        assert_eq!(f.approved(&pair, key(), CHOICE_ONCE)["ok"], true);
        // 登録済みで replace が無ければ、承認の要求を出す前に断る
        let v = f.send(&pair_begin_line(PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false));
        assert_eq!(code(&v), "bad_request", "{v}");
        // replace なら始まる
        assert_eq!(
            f.send(&pair_begin_line(PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, true))["ok"],
            true
        );
    }

    #[test]
    fn pairing_rechecks_the_registration_after_the_approval() {
        let f = Signed::new();
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false);
        let line = p.reveal_line(PAIR_ORIGIN);
        let challenge = f.challenge(&line);
        // 承認の要求を出したあと、別の接続が先に登録した
        let pairing = serk_core::local_transfer::PairingKey::generate().unwrap();
        let pair = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": PAIR_ORIGIN,
            "transfer_account_id": PAIR_ACCOUNT, "transfer_account_tag": PAIR_TAG,
            "material": B64.encode(pairing.as_bytes()),
        })
        .to_string();
        assert_eq!(f.approved(&pair, key(), CHOICE_ONCE)["ok"], true);
        // 承認は正しいが、保存の直前に登録済みだと分かるので保存しない
        let v = f.send(&with_proof(&line, &challenge, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert_eq!(
            f.mock
                .st()
                .web_pairs
                .values()
                .next()
                .unwrap()
                .as_bytes()
                .to_vec(),
            pairing.as_bytes().to_vec()
        );
    }

    #[test]
    fn lock_drops_the_pairing_request_and_voids_the_approval() {
        let f = Signed::new();
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false);
        let line = p.reveal_line(PAIR_ORIGIN);
        let challenge = f.challenge(&line);
        f.send(r#"{"v":2,"cmd":"lock"}"#);
        assert_eq!(
            f.send(&pair_status_line(&p.request_id))["result"]["status"],
            "gone"
        );
        let v = f.send(&with_proof(&line, &challenge, key(), CHOICE_ONCE));
        // ロックで要求ごと捨てたので、署名は使えない（登録もしない）
        assert_eq!(code(&v), "not_found", "{v}");
        assert!(f.mock.st().web_pairs.is_empty());
    }

    #[test]
    fn pairing_registration_drops_pending_transfers_of_the_account() {
        let f = Signed::new();
        f.unlock();
        let pairing = serk_core::local_transfer::PairingKey::generate().unwrap();
        let pair = json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": PAIR_ORIGIN,
            "transfer_account_id": PAIR_ACCOUNT, "transfer_account_tag": PAIR_TAG,
            "material": B64.encode(pairing.as_bytes()),
        })
        .to_string();
        assert_eq!(f.approved(&pair, key(), CHOICE_ONCE)["ok"], true);
        let scope = json!({
            "origin": PAIR_ORIGIN, "account_id": PAIR_ACCOUNT,
            "account_key_id": "ab".repeat(16), "subject": {"purpose": "creator_checkpoint"},
        });
        let begin = json!({
            "v": 2, "cmd": "local_transfer_begin",
            "transfer_scope": scope, "transfer_account_tag": PAIR_TAG,
        })
        .to_string();
        let v = f.send(&begin);
        let request_id = v["result"]["offer"]["request"]["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        // 新しいペアリングで登録し直す
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, true);
        let line = p.reveal_line(PAIR_ORIGIN);
        let challenge = f.challenge(&line);
        let v = f.send(&with_proof(&line, &challenge, key(), CHOICE_ONCE));
        assert_eq!(v["result"]["paired"], true, "{v}");
        // そのアカウントの古い保留は捨てられた
        let offer = json!({
            "v": 2, "cmd": "local_checkpoint_offer",
            "transfer_origin": PAIR_ORIGIN, "request_nonce": request_id,
        })
        .to_string();
        assert_eq!(code(&f.send(&offer)), "not_found");
    }

    #[test]
    fn pairing_commands_are_service_mode_only() {
        let f = Fixture::new();
        let value = "A".repeat(43);
        for line in [
            pair_begin_line(PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false),
            pair_commit_line(PAIR_ORIGIN, PAIR_REQUEST_ID, &value),
            pair_reveal_line(PAIR_ORIGIN, PAIR_REQUEST_ID, &value, &value),
            pair_cancel_line(PAIR_ORIGIN, PAIR_REQUEST_ID),
            pair_status_line(PAIR_REQUEST_ID),
        ] {
            let line = line.replace(r#""v":2"#, r#""v":1"#);
            assert_eq!(code(&f.call(&line)), "unsupported", "{line}");
        }
    }

    // ---------------------------------------------------------------------
    // ペアリングのやり直しの番号と `--replace`（ADR 0020）
    // ---------------------------------------------------------------------

    use crate::key_records::FIRST_PAIRING_NUMBER;
    use serk_core::local_transfer::PairingKey;

    /// 今の `local_pair`（コードを打つ形）の 1 行。
    fn local_pair_line(tag: &str, pairing: &PairingKey, replace: bool) -> String {
        json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": PAIR_ORIGIN,
            "transfer_account_id": PAIR_ACCOUNT, "transfer_account_tag": tag,
            "material": B64.encode(pairing.as_bytes()),
            "replace_web_pairing": replace,
        })
        .to_string()
    }

    /// やり直しの番号の組の名前（origin とアカウント ID の組）。
    fn pair_scope(origin: &str, account_id: &str) -> String {
        serk_core::local_transfer::pairing_slot(origin, account_id).unwrap()
    }

    /// やり直しで無効になる、別の識別子のタグ（12 桁の小文字の 16 進数）。
    const OTHER_TAG: &str = "ffffffffffff";

    #[test]
    fn pairing_replace_bumps_number_and_invalidates_other_tags() {
        let f = Signed::new();
        let (_, account_id) = web_pair(&f);
        let other = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(OTHER_TAG, &other, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        let scope = pair_scope(PAIR_ORIGIN, &account_id);
        let replacement = PairingKey::generate().unwrap();
        let logged = f.mock.st().pair_log.len();
        let v = f.approved(
            &local_pair_line(DEP_TAG, &replacement, true),
            key(),
            CHOICE_ONCE,
        );
        assert_eq!(v["ok"], true, "{v}");
        {
            let st = f.mock.st();
            assert_eq!(st.pairing_numbers.current(&scope), FIRST_PAIRING_NUMBER + 1);
            // 番号を上げて保存してから、ペアリングの鍵を保存する（途中で止まっても古い鍵は使えない）
            let log = &st.pair_log[logged..];
            let numbers = log.iter().position(|s| *s == "numbers").unwrap();
            let pairing = log.iter().position(|s| *s == "pairing").unwrap();
            assert!(numbers < pairing, "{log:?}");
        }
        // 番号の違うペアリングは無いものとして扱うので、replace なしで始められる
        let v = f.send(&pair_begin_line(PAIR_ORIGIN, &account_id, OTHER_TAG, false));
        assert_eq!(v["ok"], true, "{v}");
        // 新しく預けた記録には、上げた番号が入る
        f.unlock();
        let v = web_deposit(&f, &replacement, &account_id, "dev", 1, 1, 42);
        assert_eq!(v["result"]["stored"], true, "{v}");
        let records = open_records(&f);
        assert_eq!(
            records.records[&deposit_key_id("dev", 1, 1)].pairing_number,
            FIRST_PAIRING_NUMBER + 1
        );
    }

    #[test]
    fn pairing_replace_via_pair_reveal_shows_other_count_and_bumps_number() {
        let f = Signed::new();
        let pairing = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &pairing, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        let other = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(OTHER_TAG, &other, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, true);
        let line = p.reveal_line(PAIR_ORIGIN);
        let challenge = f.challenge(&line);
        let request = request_of(&challenge);
        let body = prompt_body(&request);
        assert!(
            body.contains("登録済みのブラウザ（ほか 1 件）との接続をすべて解除します"),
            "{body}"
        );
        let v = f.send(&with_proof(&line, &challenge, key(), CHOICE_ONCE));
        assert_eq!(v["result"]["paired"], true, "{v}");
        let scope = pair_scope(PAIR_ORIGIN, PAIR_ACCOUNT);
        let st = f.mock.st();
        assert_eq!(st.pairing_numbers.current(&scope), FIRST_PAIRING_NUMBER + 1);
        assert!(
            !st.pairing_numbers
                .is_current(&scope, &format!("{scope}-{OTHER_TAG}"))
        );
    }

    #[test]
    fn pairing_replace_works_while_locked_and_advances_generation_when_unlocked() {
        let f = Signed::new();
        let first = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &first, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        // ロック中でも、番号を上げて登録し直せる（アンロック鍵で封印しない）
        let second = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &second, true),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        f.unlock();
        let now = *f.now.lock().unwrap();
        let before = {
            let mut core = f.svc.core();
            core.generation(now).unwrap()
        };
        let third = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(&local_pair_line(PAIR_TAG, &third, true), key(), CHOICE_ONCE)["ok"],
            true
        );
        let after = {
            let mut core = f.svc.core();
            core.generation(now).unwrap()
        };
        // 解錠中なら、やり直しで世代が進む（拡張に渡した鍵を無効にする）
        assert!(after > before, "generation {before} -> {after}");
    }

    #[test]
    fn pairing_replace_failing_after_number_bump_keeps_old_pair_invalid() {
        let f = Signed::new();
        let original = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &original, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        f.mock.st().fail_pairing_save = true;
        let replacement = PairingKey::generate().unwrap();
        let v = f.approved(
            &local_pair_line(PAIR_TAG, &replacement, true),
            key(),
            CHOICE_ONCE,
        );
        assert_ne!(v["ok"], true, "{v}");
        f.mock.st().fail_pairing_save = false;
        let scope = pair_scope(PAIR_ORIGIN, PAIR_ACCOUNT);
        let slot = format!("{scope}-{PAIR_TAG}");
        {
            let st = f.mock.st();
            assert_eq!(st.pairing_numbers.registered(&slot), FIRST_PAIRING_NUMBER);
            assert_eq!(st.pairing_numbers.current(&scope), FIRST_PAIRING_NUMBER + 1);
        }
        // 番号を上げたままなので、元のペアリングは無いものとして扱われる
        let v = f.send(&pair_begin_line(PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false));
        assert_eq!(v["ok"], true, "{v}");
    }

    #[test]
    fn pairing_fails_when_numbers_file_cannot_be_read() {
        let f = Signed::new();
        let pairing = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &pairing, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        f.mock.st().fail_numbers_load = true;
        // 読めない番号のファイルを、最初の番号とみなさない（承認の要求も出さない）
        let other = PairingKey::generate().unwrap();
        let v = f.send(&local_pair_line(PAIR_TAG, &other, false));
        assert_ne!(v["ok"], true, "{v}");
        let v = f.send(&pair_begin_line(PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false));
        assert_ne!(v["ok"], true, "{v}");
    }

    #[test]
    fn pairing_replace_prompt_for_local_pair_shows_other_count() {
        let f = Signed::new();
        let first = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &first, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        let second = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(OTHER_TAG, &second, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        let replacement = PairingKey::generate().unwrap();
        let challenge = f.challenge(&local_pair_line(PAIR_TAG, &replacement, true));
        let request = request_of(&challenge);
        let body = prompt_body(&request);
        assert!(
            body.contains("登録済みのブラウザ（ほか 1 件）との接続をすべて解除します"),
            "{body}"
        );
    }

    #[test]
    fn pairing_approved_before_replace_is_refused_after_replace() {
        let f = Signed::new();
        let first = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &first, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        // 別タグの非 replace で、承認のチャレンジと署名だけ先に取る（確定はしない）
        let candidate = PairingKey::generate().unwrap();
        let line = local_pair_line(OTHER_TAG, &candidate, false);
        let challenge = f.challenge(&line);
        // 確定の前に、別の経路で --replace が完了する
        let replacement = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &replacement, true),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        // 承認の時点の番号と今の番号が違うので、元の署名では確定できない
        let v = f.send(&with_proof(&line, &challenge, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "bad_request", "{v}");
    }

    #[test]
    fn pairing_reveal_approval_is_dropped_by_replace() {
        let f = Signed::new();
        let first = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &first, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, OTHER_TAG, false);
        let line = p.reveal_line(PAIR_ORIGIN);
        let challenge = f.challenge(&line);
        let replacement = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &replacement, true),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        // --replace が同じアカウントの保留の要求を捨てたので、元の署名は使えない
        let v = f.send(&with_proof(&line, &challenge, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "not_found", "{v}");
    }

    #[test]
    fn pairing_registration_refuses_a_number_changed_after_the_approval() {
        let f = Signed::new();
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, PAIR_TAG, false);
        let line = p.reveal_line(PAIR_ORIGIN);
        let challenge = f.challenge(&line);
        // 承認のあと、確定の前に番号が変わった（別の接続の --replace と同じ）
        let scope = pair_scope(PAIR_ORIGIN, PAIR_ACCOUNT);
        {
            let mut st = f.mock.st();
            st.pairing_numbers.bump(&scope);
        }
        let v = f.send(&with_proof(&line, &challenge, key(), CHOICE_ONCE));
        assert_eq!(code(&v), "bad_request", "{v}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("やり直しの番号が変わりました"),
            "{v}"
        );
    }

    #[test]
    fn pairing_non_replace_prompt_shows_other_pairings_notice() {
        let f = Signed::new();
        let first = PairingKey::generate().unwrap();
        assert_eq!(
            f.approved(
                &local_pair_line(PAIR_TAG, &first, false),
                key(),
                CHOICE_ONCE
            )["ok"],
            true
        );
        let notice = "このアカウントには、ほかの登録があります（ほか 1 件）";
        // コードを打つ形の承認画面
        let second = PairingKey::generate().unwrap();
        let challenge = f.challenge(&local_pair_line(OTHER_TAG, &second, false));
        let body = prompt_body(&request_of(&challenge)).to_owned();
        assert!(body.ends_with(notice), "{body}");
        // ブラウザの要求（pair_reveal）の承認画面
        let p = pair_up_to_reveal(&f, PAIR_ORIGIN, PAIR_ACCOUNT, OTHER_TAG, false);
        let challenge = f.challenge(&p.reveal_line(PAIR_ORIGIN));
        let body = prompt_body(&request_of(&challenge)).to_owned();
        assert!(body.ends_with(notice), "{body}");
    }

    // ---------------------------------------------------------------------
    // バッチ検索・一覧（#442 PR1）
    // ---------------------------------------------------------------------

    struct BatchCase {
        f: Fixture,
        vault: &'static str,
        batch_id: String,
    }

    impl BatchCase {
        fn new(vault: &'static str, mode: &str, title: Option<&str>, count: usize) -> Self {
            let f = Fixture::new();
            assert_eq!(f.call(r#"{"v":1,"cmd":"unlock"}"#)["ok"], true);
            if vault == "prod" {
                f.approve(APPROVE_ONCE);
            }
            assert_eq!(f.store("k", vault, false)["ok"], true);
            let mut begin = json!({
                "v": 1, "cmd": "batch_begin", "key_id": "k", "vault_id": vault,
                "batch_mode": mode, "item_count": count,
            });
            if let Some(t) = title {
                begin["target_title"] = json!(t);
            }
            let r = f.call(&begin.to_string());
            assert_eq!(r["ok"], true, "{r}");
            let batch_id = r["result"]["batch_id"].as_str().unwrap().to_string();
            assert_eq!(batch_id.len(), 32);
            Self { f, vault, batch_id }
        }

        fn pair(&self, item: &str, payload: &[u8]) -> (Value, Value) {
            let env = self.f.envelope(self.vault, item, payload);
            let sha = payload_digest("envelope", env.as_bytes());
            (
                json!({"item_id": item, "revision": 1, "sha256": sha}),
                json!({"item_id": item, "revision": 1, "envelope": env}),
            )
        }

        fn manifest(&self, chunk: usize, entries: Vec<Value>) -> Value {
            self.f.call(
                &json!({
                    "v": 1, "cmd": "batch_manifest", "batch_id": self.batch_id,
                    "chunk_index": chunk, "entries": entries,
                })
                .to_string(),
            )
        }

        fn approve(&self) -> Value {
            if self.vault == "prod" {
                self.f.approve(APPROVE_ONCE);
            }
            self.f.call(
                &json!({
                    "v": 1, "cmd": "batch_approve", "batch_id": self.batch_id,
                    "declared_caller": {"pid": 42, "command": "serk item get x"},
                })
                .to_string(),
            )
        }

        fn chunks(&self, chunk: usize, entries: Vec<Value>) -> Value {
            self.f.call(
                &json!({
                    "v": 1, "cmd": "batch_chunks", "batch_id": self.batch_id,
                    "chunk_index": chunk, "entries": entries,
                })
                .to_string(),
            )
        }

        fn result_response(&self, offset: usize) -> Response {
            let line = json!({
                "v": 1, "cmd": "batch_result", "batch_id": self.batch_id, "offset": offset,
            })
            .to_string();
            self.f
                .svc
                .handle_line(
                    line.as_bytes(),
                    &ConnectionInfo {
                        pipe_client_pid: 555,
                    },
                )
                .0
        }

        fn result_line(&self, offset: usize) -> Zeroizing<Vec<u8>> {
            self.result_response(offset).to_line()
        }

        fn result(&self, offset: usize) -> Value {
            serde_json::from_slice(&self.result_line(offset)).unwrap()
        }
    }

    fn batch_large_meta_payload() -> Vec<u8> {
        let escaped = "\"\\".repeat(MAX_TITLE_LEN / 2);
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "kind": "login",
            "title": escaped,
            "tags": vec![escaped; MAX_TAGS],
            "notes": "notes",
            "sections": [],
        }))
        .unwrap()
    }

    fn batch_item_payload(title: &str, notes: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "kind": "login",
            "title": title,
            "tags": ["tag1"],
            "notes": notes,
            "sections": [{"name": "s", "fields": [{"name": "password", "value": "field-secret"}]}],
        }))
        .unwrap()
    }

    #[test]
    fn batch_find_by_title_returns_only_the_match() {
        let b = BatchCase::new("prod", "find_by_title", Some("db"), 3);
        let (m1, c1) = b.pair("a", &batch_item_payload("other", "secret-a"));
        let target = batch_item_payload("db", "top-secret");
        let (m2, c2) = b.pair("b", &target);
        let (m3, c3) = b.pair("c", &batch_item_payload("other2", "secret-c"));
        let r = b.manifest(0, vec![m1, m2, m3]);
        assert_eq!(r["result"]["ready"], true, "{r}");
        assert_eq!(r["result"]["received"], 3);
        assert_eq!(b.approve()["result"]["via"], "prompt");
        let r = b.chunks(0, vec![c1, c2, c3]);
        assert_eq!(r["result"]["total"], 1, "{r}");
        let r = b.result(0);
        assert_eq!(r["result"]["done"], true);
        assert_eq!(r["result"]["found"]["item_id"], "b");
        assert_eq!(r["result"]["found"]["plaintext"], B64.encode(&target));
        assert_eq!(code(&b.result(0)), "batch_not_found");
    }

    #[test]
    fn batch_find_by_title_zero_and_duplicate_never_expose_plaintext() {
        let b = BatchCase::new("dev", "find_by_title", Some("db"), 1);
        let (m, c) = b.pair("a", &batch_item_payload("other", "secret-a"));
        assert_eq!(b.manifest(0, vec![m])["result"]["ready"], true);
        assert_eq!(b.approve()["result"]["via"], "session");
        assert_eq!(b.chunks(0, vec![c])["result"]["total"], 0);
        let r = b.result(0);
        assert_eq!(r["result"]["done"], true);
        assert_eq!(r["result"]["status"], "not_found");

        let b = BatchCase::new("dev", "find_by_title", Some("db"), 2);
        let (m1, c1) = b.pair("a", &batch_item_payload("db", "secret-a"));
        let (m2, c2) = b.pair("b", &batch_item_payload("db", "secret-b"));
        assert_eq!(b.manifest(0, vec![m1, m2])["result"]["ready"], true);
        assert_eq!(b.approve()["result"]["via"], "session");
        assert_eq!(b.chunks(0, vec![c1, c2])["result"]["total"], 2);
        let raw = b.result_line(0);
        let line = String::from_utf8_lossy(&raw);
        assert!(!line.contains(&B64.encode(b"secret-a")), "{line}");
        assert!(!line.contains(&B64.encode(b"secret-b")), "{line}");
        let r: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(r["result"]["ambiguous_ids"], json!(["a", "b"]));
        assert!(r["result"].get("found").is_none());
    }

    #[test]
    fn batch_list_metadata_excludes_sections_and_notes() {
        let b = BatchCase::new("dev", "list_metadata", None, 2);
        let (m1, c1) = b.pair("a", &batch_item_payload("first", "note-secret"));
        let (m2, c2) = b.pair("b", &batch_item_payload("second", "other-note"));
        assert_eq!(b.manifest(0, vec![m1, m2])["result"]["ready"], true);
        assert_eq!(b.approve()["result"]["via"], "session");
        assert_eq!(b.chunks(0, vec![c1, c2])["result"]["total"], 2);
        let raw = b.result_line(0);
        let line = String::from_utf8_lossy(&raw);
        assert!(!line.contains("note-secret"), "{line}");
        assert!(!line.contains("field-secret"), "{line}");
        let r: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(r["result"]["done"], true);
        let items = r["result"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["item_id"], "a");
        assert_eq!(items[0]["title"], "first");
        assert_eq!(items[0]["kind"], "login");
        assert_eq!(items[0]["tags"], json!(["tag1"]));
        for item in items {
            assert!(item.get("notes").is_none());
            assert!(item.get("sections").is_none());
            assert!(item.get("fields").is_none());
        }
    }

    #[test]
    fn batch_ciphertext_swap_discards_the_whole_batch() {
        let b = BatchCase::new("dev", "find_by_title", Some("db"), 2);
        let (m1, c1) = b.pair("a", &batch_item_payload("other", "s1"));
        let (m2, _) = b.pair("b", &batch_item_payload("db", "s2"));
        let (_, swapped) = b.pair("b", &batch_item_payload("db", "evil"));
        assert_eq!(b.manifest(0, vec![m1, m2])["result"]["ready"], true);
        assert_eq!(b.approve()["result"]["via"], "session");
        let r = b.chunks(0, vec![c1, swapped]);
        assert_eq!(code(&r), "batch_mismatch", "{r}");
        assert_eq!(code(&b.result(0)), "batch_not_found");
        let r = b.f.call(
            &json!({
                "v": 1, "cmd": "batch_begin", "key_id": "k", "vault_id": "dev",
                "batch_mode": "list_metadata", "item_count": 1,
            })
            .to_string(),
        );
        assert_eq!(r["ok"], true, "{r}");
    }

    #[test]
    fn batch_approved_then_lock_returns_locked() {
        let b = BatchCase::new("dev", "find_by_title", Some("db"), 1);
        let (m, c) = b.pair("a", &batch_item_payload("db", "s"));
        assert_eq!(b.manifest(0, vec![m])["result"]["ready"], true);
        assert_eq!(b.approve()["result"]["via"], "session");
        assert_eq!(b.f.call(r#"{"v":1,"cmd":"lock"}"#)["ok"], true);
        assert_eq!(code(&b.chunks(0, vec![c])), "locked");
    }

    #[test]
    fn batch_expires_after_ttl() {
        let b = BatchCase::new("dev", "list_metadata", None, 1);
        let (m, _) = b.pair("a", &batch_item_payload("t", "s"));
        assert_eq!(b.manifest(0, vec![m])["result"]["ready"], true);
        b.f.advance(BATCH_TTL.as_secs() + 1);
        assert_eq!(code(&b.approve()), "batch_expired");
        assert_eq!(code(&b.approve()), "batch_not_found");
    }

    #[test]
    fn batch_pending_limit_is_four_per_sid() {
        let f = Fixture::new();
        assert_eq!(f.call(r#"{"v":1,"cmd":"unlock"}"#)["ok"], true);
        assert_eq!(f.store("k", "dev", false)["ok"], true);
        let begin = |f: &Fixture| {
            f.call(
                &json!({
                    "v": 1, "cmd": "batch_begin", "key_id": "k", "vault_id": "dev",
                    "batch_mode": "list_metadata", "item_count": 1,
                })
                .to_string(),
            )
        };
        let mut ids = Vec::new();
        for _ in 0..MAX_PENDING_BATCHES {
            let v = begin(&f);
            assert_eq!(v["ok"], true, "{v}");
            ids.push(v["result"]["batch_id"].as_str().unwrap().to_string());
        }
        assert_eq!(code(&begin(&f)), "batch_too_large");
        let v = f.call(&json!({"v":1,"cmd":"batch_abort","batch_id":ids[0]}).to_string());
        assert_eq!(v["result"]["aborted"], true);
        assert_eq!(begin(&f)["ok"], true);
        assert_eq!(code(&begin(&f)), "batch_too_large");
    }

    #[test]
    fn batch_result_over_max_result_bytes_discards_batch() {
        let b = BatchCase::new("dev", "list_metadata", None, 1);
        let (m, c) = b.pair("a", &batch_item_payload("title", "notes"));
        assert_eq!(b.manifest(0, vec![m])["result"]["ready"], true);
        assert_eq!(b.approve()["result"]["via"], "session");
        {
            let mut batches = lock_ignoring_poison(&b.f.svc.batches);
            if let Some(batch) = batches.get_mut(&b.batch_id) {
                batch.result_bytes = MAX_RESULT_BYTES - 16;
            }
        }
        assert_eq!(code(&b.chunks(0, vec![c])), "batch_too_large");
        assert_eq!(code(&b.result(0)), "batch_not_found");
    }

    #[test]
    fn batch_entry_json_len_counts_escapes_and_separator() {
        let id = "\"\\".repeat(8);
        assert_eq!(batch_entry_json_len(&id, false), 34);
        assert_eq!(batch_entry_json_len(&id, true), 35);
    }

    #[test]
    fn batch_result_paginates_escaped_metadata_within_max_line_bytes() {
        let count = 31;
        let payload = batch_large_meta_payload();
        let escaped = "\"\\".repeat(MAX_TITLE_LEN / 2);
        let b = BatchCase::new("dev", "list_metadata", None, count);
        let mut pairs = Vec::new();
        for i in 0..count {
            pairs.push(b.pair(&format!("item-{i:03}"), &payload));
        }
        let entries: Vec<Value> = pairs.iter().map(|(m, _)| m.clone()).collect();
        assert_eq!(b.manifest(0, entries)["result"]["ready"], true);
        assert_eq!(b.approve()["result"]["via"], "session");
        for (chunk, group) in pairs.chunks(8).enumerate() {
            let c: Vec<Value> = group.iter().map(|(_, c)| c.clone()).collect();
            let v = b.chunks(chunk, c);
            assert_eq!(v["ok"], true, "{v}");
        }

        let mut offset = 0;
        let mut seen = Vec::new();
        let mut pages = 0;
        loop {
            let resp = b.result_response(offset);
            let line = resp.to_line();
            assert!(line.len() <= MAX_LINE_BYTES, "line {}", line.len());
            let v: Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(v["ok"], true, "offset {offset}: {}", code(&v));
            let line2 = resp.to_line_version(SERVICE_PROTOCOL_VERSION);
            assert!(line2.len() <= MAX_LINE_BYTES, "line2 {}", line2.len());
            let v2: Value = serde_json::from_slice(&line2).unwrap();
            assert_eq!(v2["ok"], true, "offset {offset}: {}", code(&v2));
            assert_eq!(v2["result"], v["result"]);
            let done = v["result"]["done"].as_bool().unwrap();
            assert_eq!(v["result"]["offset"], offset);
            for item in v["result"]["items"].as_array().unwrap() {
                assert_eq!(item["title"], escaped);
                assert_eq!(item["tags"].as_array().unwrap().len(), MAX_TAGS);
                assert!(
                    item["tags"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|t| t == &escaped)
                );
                seen.push(item["item_id"].as_str().unwrap().to_string());
            }
            pages += 1;
            if done {
                break;
            }
            offset += v["result"]["items"].as_array().unwrap().len();
        }
        assert!(pages >= 2, "expected multiple pages, got {pages}");
        assert_eq!(seen.len(), count);
        for i in 0..count {
            assert!(seen.contains(&format!("item-{i:03}")));
        }
    }

    #[test]
    fn batch_approve_respects_allow_timed_grant() {
        let f = Signed::new();
        f.unlock();
        let v = f.approved(STORE_PROD, key(), CHOICE_ONCE);
        assert_eq!(v["result"]["stored"], true, "{v}");
        let env = prod_envelope("a", &batch_item_payload("t", "n"));
        let sha = payload_digest("envelope", env.as_bytes());

        let begin = f.send(
            r#"{"v":2,"cmd":"batch_begin","key_id":"p","vault_id":"prod","batch_mode":"list_metadata","item_count":1}"#,
        );
        let id = begin["result"]["batch_id"].as_str().unwrap().to_string();
        let manifest = f.send(
            &json!({"v":2,"cmd":"batch_manifest","batch_id":id,"chunk_index":0,"entries":[{"item_id":"a","revision":1,"sha256":sha}]})
                .to_string(),
        );
        assert_eq!(manifest["result"]["ready"], true, "{manifest}");
        let approve_line =
            format!(r#"{{"v":2,"cmd":"batch_approve","batch_id":"{id}","grant_secs":300}}"#);
        let c = f.challenge(&approve_line);
        assert_eq!(c.choices, vec![CHOICE_ONCE.to_string()]);
        assert_eq!(request_of(&c)["format"], "serk-approval-request/v2");
        assert_eq!(request_of(&c)["subject"]["batch_mode"], "list_metadata");
        assert_eq!(request_of(&c)["subject"]["item_count"], 1);
        assert_eq!(
            request_of(&c)["subject"]["list_digest"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        assert_eq!(
            f.send(&with_proof(&approve_line, &c, key(), CHOICE_ONCE))["result"]["via"],
            "prompt"
        );

        f.set_policy(TIMED_PROD);
        let begin = f.send(
            r#"{"v":2,"cmd":"batch_begin","key_id":"p","vault_id":"prod","batch_mode":"find_by_title","target_title":"t","item_count":1}"#,
        );
        let id = begin["result"]["batch_id"].as_str().unwrap().to_string();
        let manifest = f.send(
            &json!({"v":2,"cmd":"batch_manifest","batch_id":id,"chunk_index":0,"entries":[{"item_id":"a","revision":1,"sha256":sha}]})
                .to_string(),
        );
        assert_eq!(manifest["result"]["ready"], true, "{manifest}");
        let approve_line =
            format!(r#"{{"v":2,"cmd":"batch_approve","batch_id":"{id}","grant_secs":300}}"#);
        let c = f.challenge(&approve_line);
        assert_eq!(
            c.choices,
            vec![CHOICE_ONCE.to_string(), "grant:300".to_string()]
        );
        assert_eq!(request_of(&c)["subject"]["target_title"], "t");
        let v = f.send(&with_proof(&approve_line, &c, key(), "grant:300"));
        assert_eq!(v["result"]["status"], "approved", "{v}");

        let begin = f.send(
            r#"{"v":2,"cmd":"batch_begin","key_id":"p","vault_id":"prod","batch_mode":"list_metadata","item_count":1}"#,
        );
        let id = begin["result"]["batch_id"].as_str().unwrap().to_string();
        assert_eq!(
            f.send(
                &json!({"v":2,"cmd":"batch_manifest","batch_id":id,"chunk_index":0,"entries":[{"item_id":"a","revision":1,"sha256":sha}]})
                    .to_string()
            )["result"]["ready"],
            true
        );
        let v = f.send(&format!(
            r#"{{"v":2,"cmd":"batch_approve","batch_id":"{id}"}}"#
        ));
        assert_eq!(v["result"]["via"], "grant", "{v}");
    }
}
