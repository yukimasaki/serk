//! WSL2 から Windows の常駐エージェント（`serk-win-agent.exe`）を使う（ADR 0004）。
//!
//! ```text
//! serk ──stdin/stdout（NDJSON）──▶ serk-wsl-bridge.exe ──Named Pipe──▶ serk-win-agent.exe
//! ```
//!
//! - ブリッジは 1 回の実行で 1 本だけ起動し、要求を何行も流す（起動は 1 回 90 ms 前後かかる）
//! - ブリッジの `.exe` は NTFS 上に置いたものを起動する（[`install_bridge`]）
//! - 要求には `declared_caller`（WSL 側の PID とコマンド）と `intent`（`--intent`）を付ける。
//!   エージェントの承認画面に「申告・未確認」として出る
//! - 秘密のフィールド（`material`・`plaintext`）は base64 で送る（JSON のエスケープを含まない）
//! - 行の読み書きには、ドロップ時にゼロ化するバッファを使う
//! - サービスモード（プロトコル v2、ADR 0011）では、承認が要る要求にサービスが `approval_required` を返す。
//!   ブリッジが承認ヘルパー（`serk-approver.exe`）で署名させ、署名（`error.approval.proof`）を応答に添える。
//!   [`Link`] は、その署名を `approval` に入れて同じ要求を 1 回だけ送り直す
//! - どちらのモードで動かすかは、サービスの登録（SCM の `ImagePath`）で決める（[`detect_mode`]・
//!   [`open_link`]。ADR 0011 の 2・7）。登録されていれば、`ImagePath` と同じフォルダのブリッジを
//!   `--service` で起動し、v2 で話す。ブリッジは置き場所とパイプの所有者を確かめてから中継する。
//!   どの失敗でも user モードに切り替えない。切り替えるのは、所有者を確かめたサービスが
//!   「この利用者は登録されていない」（`not_enrolled`、`ping` の `enrolled: false`）と答えたときだけ

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

/// サービスモードのプロトコルの版（ADR 0011）。
pub const SERVICE_PROTOCOL_VERSION: u32 = 2;

/// ブリッジの実行ファイルの名前。
pub const BRIDGE_EXE: &str = "serk-wsl-bridge.exe";
/// サービスモードのサービスの名前（`serk-win-agent` の `pipe::SERVICE_NAME` と同じ）。
pub const SERVICE_NAME: &str = "serk-agent";
/// エンベロープの上限（サーバがアイテムの暗号文に受け付ける 1.5 MiB。エージェントも同じ）。
pub const MAX_ENVELOPE: usize = 1536 * 1024;
/// 1 行の上限（エージェントと同じ。Vault メタデータのエンベロープの上限 + 16 KiB）。
const MAX_LINE: usize = serk_core::envelope::MAX_VAULT_METADATA_ENVELOPE_LEN + 16 * 1024;
/// `encrypt` で送れる平文の上限（エージェントの上限）。暗号化したエンベロープが
/// [`MAX_ENVELOPE`] に収まる最大の大きさ。
pub const MAX_PLAINTEXT: usize = 1_179_591;
/// 以前のエージェント（1 行 64 KiB）が受け付けた平文の上限。これを超える要求を古いエージェントが
/// 断ったときに、エージェントが古いことを知らせるのに使う。
const OLD_MAX_PLAINTEXT: usize = 32 * 1024;
/// 応答を読むときに、1 回に読む大きさ。
const READ_CHUNK: usize = 64 * 1024;

/// 1 回のバッチで扱うアイテムの数の上限（エージェントと同じ）。
const MAX_BATCH_ITEMS: usize = 100_000;
/// `batch_manifest` の 1 チャンクの合計バイト上限（エージェントと同じ）。
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// `batch_manifest` / `batch_chunks` の 1 チャンクの件数上限（エージェントと同じ）。
const MAX_CHUNK_ITEMS: usize = 512;
/// `batch_chunks` の 1 チャンクの暗号文の合計バイト上限（エージェントと同じ）。
const MAX_CHUNK_BYTES: usize = MAX_ENVELOPE;
/// エンベロープ 1 行の上限（エージェントの `MAX_ITEM_LINE_BYTES` と同じ）。
const MAX_ITEM_LINE: usize = MAX_ENVELOPE + 16 * 1024;
/// バッチの要求 1 行の実バイト上限（エージェントと同じ）。
const MAX_BATCH_LINE: usize = MAX_ITEM_LINE - 2048;
/// 検索対象のタイトルの長さ上限（エージェントと同じ）。
const MAX_TITLE_LEN: usize = 1024;

/// 承認画面に出る、要求の出どころ。
#[derive(Debug, Clone, Default)]
pub struct Caller {
    /// WSL 側のコマンド（例：`serk read serk://dev/api/token`）。秘密の値は入れない。
    pub command: String,
    /// `--intent` の理由。
    pub intent: Option<String>,
    /// 承認の選択画面で「時間付き」を選べるようにする秒数（`--grant`）。
    pub grant_secs: Option<u64>,
}

/// つないだ相手の種類（案内の文面を選ぶのに使う）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentPeer {
    /// Windows サービス（サービスモード、プロトコル v2）。
    Service,
    /// user モードのエージェント（プロトコル v1）。
    UserMode,
    /// どちらか分からない相手（`v` を返さない・要求と応答の版が合わない古いエージェントなど）。
    Unknown,
}

impl AgentPeer {
    /// 要求の版と応答の版から、相手を確かめる。
    /// サービスは v2、user モードは v1 で応答する（[`SERVICE_PROTOCOL_VERSION`]、ADR 0011）。
    /// 版が無いか食い違うときは `Unknown` にして、user モード専用の案内を出さない。
    fn from_response(sent_version: u32, replied_version: Option<u32>) -> Self {
        match (sent_version, replied_version) {
            (SERVICE_PROTOCOL_VERSION, Some(SERVICE_PROTOCOL_VERSION)) => Self::Service,
            (1, Some(1)) => Self::UserMode,
            _ => Self::Unknown,
        }
    }
}

/// エージェントとの連携の失敗。
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error(
        "user モードのエージェント（serk-win-agent.exe）が動いていません。\
         Windows 側でエージェントを起動してから、もう一度実行してください"
    )]
    NotRunning,
    #[error(
        "user モードのエージェントのパイプの所有者が、現在の Windows のユーザーではありません。\
         別のユーザーか別のプログラムが同じ名前のパイプを作っている可能性があるので、何も送らずに止めました。\
         Windows を再起動するか、正しいエージェントを起動してから実行してください"
    )]
    OwnerMismatch,
    #[error(
        "ブリッジ（{exe}）を起動できません（{reason}）。WSL から Windows の実行ファイルを起動できない状態です。\
         WSL の interop が無効になっていないか、Smart App Control がブロックしていないかを確認してください。\
         一時的な失敗（WSL のメモリの断片化など）なら、少し待ってからやり直すと通ることがあります"
    )]
    Spawn { exe: String, reason: String },
    #[error("ブリッジが終了しました（終了コード {code:?}）: {message}")]
    Bridge { code: Option<i32>, message: String },
    #[error("ロックされています。`serk unlock` を実行してください")]
    Locked,
    /// `detail` は、エージェントが理由（`reason`）を添えたときの文（古いエージェントは添えない）。
    #[error("承認されませんでした{}", denied_detail(.detail))]
    Denied { detail: Option<String> },
    #[error(
        "この Vault の鍵が保存されていません。`serk agent deposit-vault <Vault ID>` で保存してください\
         （パスワードで保存した Vault は、`serk unlock --rekey` でも保存し直せます）"
    )]
    KeyNotFound,
    /// `message` はエージェントが返した説明（古いエージェントは空のことがある）。
    #[error("{}", unlock_key_unavailable_detail(.message, .peer))]
    UnlockKeyUnavailable { message: String, peer: AgentPeer },
    #[error("Windows Hello を使えません: {0}")]
    HelloUnavailable(String),
    #[error("暗号化・復号できませんでした（鍵・アイテム・暗号文のいずれかが合いません）")]
    CryptoFailed,
    #[error(
        "保存した鍵で、Vault の今の名前を開けません\
         （鍵が入れ替わったか、サーバが別の暗号文を返した疑いがあります）"
    )]
    VaultKeyMismatch,
    #[error(
        "Windows サービスか user モードのエージェントがエラーを返しました（{code}）: {message}"
    )]
    Other { code: String, message: String },
    /// エージェントが、利用者に伝える理由を付けて断った。
    #[error("{0}")]
    Refused(String),
    #[error("Windows サービスか user モードのエージェントの応答の形式が不正です")]
    Malformed,
    #[error("暗号化する中身が大きすぎます（Windows サービス経由では {MAX_PLAINTEXT} バイトまで）")]
    TooLarge,
    #[error("Vault のメタデータが Windows サービスのサイズ上限を超えています")]
    VaultMetadataTooLarge,
    #[error(
        "暗号化する中身と、Vault の今の名前と説明を合わせた大きさが、Windows サービスの上限を超えています。\
         Vault の説明を短くしてから、もう一度実行してください"
    )]
    TooLargeWithMetadata,
    #[error(
        "要求が 1 行の上限を超えました。Windows サービスか user モードのエージェント（serk-win-agent.exe）、\
         またはブリッジ（serk-wsl-bridge.exe）が古い可能性があります。serk と同じバージョンに入れ替えてください"
    )]
    LineTooLong,
    #[error(
        "Windows サービスか user モードのエージェント（serk-win-agent.exe）が古く、\
         この操作（{0}）に対応していません。serk と同じバージョンの serk-win-agent.exe に入れ替えてください"
    )]
    Unsupported(&'static str),
    /// サービスが承認を求めたが、送り直せる署名が無い（ブリッジが承認ヘルパーを使えない・古い）か、
    /// 送り直したあとにも承認を求められた。
    #[error(
        "サービスが承認を求めましたが、承認ヘルパー（serk-approver.exe）の署名を得られませんでした。\
         serk-wsl-bridge.exe と serk-approver.exe が、サービスと同じフォルダの同じバージョンか確認してください"
    )]
    ApprovalRequired(Option<ApprovalProof>),
    #[error(
        "サービスに、この Windows ユーザーの承認の鍵が登録されていません。\
         昇格したターミナルで承認の鍵を登録（enroll）してください"
    )]
    NotEnrolled,
    #[error(
        "Windows サービス（serk-agent）が動いていません。サービスが登録されたデバイスでは、\
         user モードのエージェントには切り替えません。サービスを起動してから、もう一度実行してください"
    )]
    ServiceNotRunning,
    #[error(
        "サービスのパイプ（\\\\.\\pipe\\serk-agent）の所有者が、サービス（NT SERVICE\\serk-agent）ではありません。\
         別のプログラムが同じ名前のパイプを作っている可能性があるので、何も送らずに止めました。\
         Windows を再起動してから実行してください"
    )]
    ServiceOwnerMismatch,
    /// サービスモードのブリッジが、自分の置き場所かサービスの登録を確かめられなかった。
    #[error(
        "サービスモードのブリッジを使えません（{0}）。serk-wsl-bridge.exe が、サービスと同じ \
         %ProgramFiles%\\serk のフォルダにあるか確認してください"
    )]
    ServiceBridge(String),
    /// サービスモードでしか使えない操作を、user モードで頼んだ。
    #[error(
        "{0}は、Windows サービス（サービスモード）でしか使えません。このデバイスにはサービスが登録されていないか、\
         この Windows ユーザーがサービスに登録されていません。user モードのポリシーは、user モードのエージェントのフォルダの \
         policy.json を書き換え、`serk agent approve-policy` で承認します"
    )]
    ServiceModeOnly(&'static str),
    /// バッチ検索・一覧の要求を、常駐エージェントが受け付けなかった。
    #[error("{0}")]
    BatchRefused(String),
}

/// 承認ヘルパーの署名（ブリッジが `error.approval.proof` に添える）。送り直す要求の `approval` に入れる。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalProof {
    nonce: String,
    choice: String,
    /// 署名（base64）。秘密ではない。
    signature: String,
}

#[derive(Deserialize)]
struct ApprovalBody {
    #[serde(default)]
    proof: Option<ApprovalProof>,
}

#[derive(Deserialize)]
struct ResponseLine<'a> {
    #[serde(default)]
    v: Option<u32>,
    #[serde(default)]
    id: Option<u64>,
    ok: bool,
    #[serde(borrow, default)]
    result: Option<&'a RawValue>,
    #[serde(default)]
    error: Option<ErrorBody>,
}

#[derive(Deserialize)]
struct ErrorBody {
    code: String,
    #[serde(default)]
    message: String,
    /// `approval_required` のときの承認の要求（CLI が使うのは `proof` だけ）。
    #[serde(default)]
    approval: Option<ApprovalBody>,
    /// `denied` のときの理由（`rejected`・`timeout` など）。古いエージェントは送らない。
    #[serde(default)]
    reason: Option<String>,
}

/// `status` の結果。
#[derive(Debug, Clone, Deserialize)]
pub struct Status {
    pub locked: bool,
    #[serde(default)]
    pub policy_trusted: Option<bool>,
    #[serde(default)]
    pub key_count: u64,
    #[serde(default)]
    pub unrestored_keys: u64,
    #[serde(default)]
    pub expires_in_secs: Option<u64>,
    /// サービスモードのポリシーの版番号（`set_policy` で上がる）。user モードと古いサービスは返さない。
    #[serde(default)]
    pub policy_version: Option<u64>,
    /// サービスモードで、利用者のフォルダに policy.json があるか。user モードと古いサービスは返さない。
    #[serde(default)]
    pub policy_present: Option<bool>,
    /// サービスが名前を控えていない Vault（[`Link::status_for`]）。承認なしで開けるもの。古いサービスは返さない。
    #[serde(default)]
    pub unnamed_vaults: Option<Vec<String>>,
    /// 同じく、開くのに承認が要るもの。
    #[serde(default)]
    pub unnamed_vaults_needing_approval: Option<Vec<String>>,
}

impl Status {
    /// サービスで今使われているポリシーの版番号。ポリシーがまだ無ければ `None`。
    ///
    /// 端末の控え（[`crate::state::PolicyMarks`]）の版は、必ずこれと比べる。版番号はポリシーとは別の
    /// ファイルにあり、ポリシーが無くなっても残ることがある。
    pub fn applied_policy(&self) -> Option<u64> {
        self.policy_version
            .filter(|_| self.policy_present != Some(false))
    }
}

/// `unlock` の結果。
#[derive(Debug, Clone, Deserialize)]
pub struct Unlocked {
    #[serde(default)]
    pub already_unlocked: bool,
    #[serde(default)]
    pub policy_trusted: Option<bool>,
    #[serde(default)]
    pub restored_keys: u64,
    /// `approve_policy` の要約に、このあと預ける Vault（`upcoming_vaults`）を出せるエージェントか（#64）。
    #[serde(default)]
    pub policy_summary_upcoming: bool,
    #[serde(default)]
    pub unrestored_keys: u64,
}

/// `forget_keys` の結果。
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Forgotten {
    /// 消した鍵の数（メモリとファイルを合わせて）。
    pub forgotten: u64,
    /// そのうち、エージェントの保存ファイル（`keys.json`）から消した数。
    #[serde(default)]
    pub forgotten_from_disk: u64,
    /// エージェントがロック中だったか（ロック中はファイルからだけ消す）。
    #[serde(default)]
    pub was_locked: bool,
}

/// `encrypt` / `decrypt` の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// 現行のアイテム（サーバのアイテムの `revision`）。
    Item(u64),
    /// 履歴（`revision_number`）。
    History(u64),
    /// Vault のメタデータ（アイテム ID と版番号は持たない）。
    VaultMetadata,
}

#[derive(Serialize)]
struct DeclaredCaller {
    pid: u32,
    command: String,
}

#[derive(Deserialize)]
pub struct CreatorEnrollment {
    pub signer_id: String,
    pub service_id: String,
    pub public_key: String,
    pub proof: String,
}

/// `local_pair_begin` の結果（#277）。どれも公開の値。
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct LocalPairOffer {
    pub request_id: String,
    /// サービスの使い捨て公開鍵（B、base64url）。WebUI の URL の `#` の後ろで渡す。
    pub service_public: String,
    pub expires_at_ms: u64,
}

/// `local_pair_status` の結果（#277）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocalPairStatus {
    /// WebUI がまだ登録を終えていない。
    Pending,
    /// WebUI の登録が済んだ。
    Paired(Leftovers),
    /// 要求が無い（取り消された・期限切れ・サービスが再起動した）。
    Gone,
}

/// ペアリングをやり直したあとに残っている鍵。サービスが分からない（ロック中・古い版）ときは `None`。
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Leftovers {
    /// WebUI から預け直すまで、ブラウザ拡張に渡らない Vault の ID。
    #[serde(default)]
    pub redeposit: Option<Vec<String>>,
    /// WebUI から預けた記録の無い鍵が残っている Vault の ID。
    #[serde(default)]
    pub unrecorded: Option<Vec<String>>,
}

/// 預託の確定の応答。古いサービスは `recorded` を返さない。
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Deposited {
    /// ブラウザ拡張に渡すための記録を残せたか。
    #[serde(default)]
    pub recorded: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
    /// 同じ Vault の鍵が残っている、ほかの識別子。
    #[serde(default)]
    pub other_account_tags: Vec<String>,
}

#[derive(Deserialize)]
pub(crate) struct CreatedVaultMetadata {
    pub name: String,
    pub sensitive: bool,
}

/// バッチに投入する 1 件（暗号文のまま）。
#[derive(Debug, Clone, Copy)]
pub struct BatchItem<'a> {
    pub item_id: &'a str,
    pub revision: u64,
    pub envelope: &'a str,
}

/// バッチ検索で一致した 1 件、または 0 件・重複。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchFindResult {
    Found {
        item_id: String,
        /// アイテムの JSON（復号済み）。ドロップ時にゼロ化する。
        plaintext: serk_core::Plaintext,
    },
    NotFound,
    Ambiguous(Vec<String>),
}

/// `batch_manifest` の 1 件。
#[derive(Clone, Serialize)]
struct BatchManifestEntryArg<'a> {
    item_id: &'a str,
    revision: u64,
    sha256: &'a str,
}

/// `batch_chunks` の 1 件。
#[derive(Clone, Serialize)]
struct BatchChunkEntryArg<'a> {
    item_id: &'a str,
    revision: u64,
    envelope: &'a str,
}

#[derive(Serialize)]
#[serde(untagged)]
enum BatchEntries<'a> {
    Manifest(Vec<BatchManifestEntryArg<'a>>),
    Chunk(Vec<BatchChunkEntryArg<'a>>),
}

#[derive(Serialize)]
struct Req<'a> {
    v: u32,
    id: u64,
    cmd: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    creator_account: Option<&'a serk_core::vault_creation::CreatorServiceAccount>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault_creation: Option<&'a serk_core::vault_creation::NewVaultRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resume_existing: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_vault: Option<&'a serk_core::vault_creation::CreatedVault>,
    #[serde(skip_serializing_if = "Option::is_none")]
    server_generation: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault_receipt: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_scope: Option<&'a serk_core::local_transfer::Scope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer_scope: Option<&'a serk_core::local_transfer::Scope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer_reply: Option<&'a serk_core::local_transfer::Reply>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    item_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    record_kind: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    material: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    persist: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    envelope: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plaintext: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_metadata: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer_origin: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replace_web_pairing: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer_account_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer_account_tag: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer_signer_ids: Option<&'a [String]>,
    /// ペアリングの要求の ID（#277。`local_pair_status`・`pair_commit`・`pair_reveal`・`pair_cancel`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pair_request_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_prefix: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_ids: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    declared_caller: Option<DeclaredCaller>,
    #[serde(skip_serializing_if = "Option::is_none")]
    intent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval: Option<ApprovalProof>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upcoming_vaults: Option<&'a [UpcomingVault]>,
    /// `set_policy` の本文（policy.json の中身）。
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_tag: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vaults: Option<&'a [PolicyMarkVault]>,
    /// `set_extension_vaults` で拡張に出す Vault を増やす一覧。
    #[serde(skip_serializing_if = "Option::is_none")]
    add: Option<&'a [ExtensionVaultAddArg]>,
    /// `set_extension_vaults` で拡張に出すのをやめる Vault の ID。
    #[serde(skip_serializing_if = "Option::is_none")]
    remove: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    batch_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    batch_mode: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_title: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    item_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunk_index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entries: Option<BatchEntries<'a>>,
}

#[derive(Serialize)]
pub struct PolicyMarkVault {
    pub vault_id: String,
    pub generation: u64,
    pub key_epoch: u64,
}

/// `set_extension_vaults` の結果。
#[derive(Debug, Clone, Deserialize)]
pub struct AppliedExtensionVaults {
    /// 変えるものが無ければ偽（版は進まない）。
    pub applied: bool,
    pub policy_version: u64,
}

/// `set_extension_vaults` で拡張に出す Vault を増やすときの 1 件（ADR 0014 の 9-3）。
///
/// `metadata_ciphertext` は Vault のメタデータのエンベロープ（キャッシュの
/// `encrypted_metadata`）。サービスが預かっている鍵で復号して、承認の画面に出す名前を得る。
#[derive(Debug, Clone, Serialize)]
pub struct ExtensionVaultAddArg {
    pub vault_id: String,
    pub generation: u64,
    pub key_epoch: u64,
    pub metadata_ciphertext: String,
}

/// サービスが 1 回の承認画面に出す Vault の数の上限。
pub const MAX_POLICY_MARK_VAULTS: usize = 20;

#[derive(Deserialize)]
pub struct AppliedPolicyMarks {
    pub applied: bool,
    pub previous_policy_version: u64,
    pub policy_version: u64,
    pub inherited_vaults: std::collections::BTreeSet<String>,
}

/// `approve_policy` に添える、このあと預ける Vault（エージェントは申告として要約に出す。#64）。
#[derive(Debug, Clone, Serialize)]
pub struct UpcomingVault {
    pub id: String,
    /// 復号済みの名前なので、破棄するときにゼロ化する。
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_secret"
    )]
    pub name: Option<Zeroizing<String>>,
}

fn serialize_secret<S: serde::Serializer>(
    v: &Option<Zeroizing<String>>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match v {
        Some(v) => s.serialize_some(v.as_str()),
        None => s.serialize_none(),
    }
}

impl<'a> Req<'a> {
    fn new(cmd: &'a str) -> Self {
        Self {
            v: 1,
            id: 0,
            cmd,
            account_id: None,
            creator_account: None,
            vault_creation: None,
            resume_existing: None,
            created_vault: None,
            server_generation: None,
            vault_receipt: None,
            checkpoint_scope: None,
            transfer_scope: None,
            transfer_reply: None,
            request_nonce: None,
            key_id: None,
            vault_id: None,
            item_id: None,
            record_kind: None,
            operation: None,
            revision: None,
            material: None,
            persist: None,
            envelope: None,
            plaintext: None,
            current_metadata: None,
            transfer_origin: None,
            replace_web_pairing: None,
            transfer_account_id: None,
            transfer_account_tag: None,
            transfer_signer_ids: None,
            pair_request_id: None,
            key_prefix: None,
            key_ids: None,
            declared_caller: None,
            intent: None,
            grant_secs: None,
            approval: None,
            upcoming_vaults: None,
            policy: None,
            policy_version: None,
            account_tag: None,
            vaults: None,
            add: None,
            remove: None,
            batch_id: None,
            batch_mode: None,
            target_title: None,
            item_count: None,
            chunk_index: None,
            offset: None,
            entries: None,
        }
    }

    fn kind(mut self, kind: Kind) -> Self {
        let (record_kind, revision) = match kind {
            Kind::Item(rev) => ("item", rev),
            Kind::History(rev) => ("history", rev),
            Kind::VaultMetadata => ("vault_metadata", 0),
        };
        self.record_kind = Some(record_kind);
        self.revision = Some(revision);
        self
    }
}

/// ブリッジとの接続。最初の要求のときに起動する。
pub struct Link {
    bridge: PathBuf,
    pipe: Option<String>,
    caller: Caller,
    proc: Option<Proc>,
    next_id: u64,
    /// 要求に入れるプロトコルの版（user モードは 1、サービスモードは 2）。
    version: u32,
    /// サービスモードか（ブリッジを `--service` で起動する）。`pipe` は、サービスが `not_enrolled` を
    /// 返して user モードに切り替えたあとにだけ使う。
    service: bool,
    /// サービスが `not_enrolled` を返したときに、user モードに切り替えてよいか（[`Link::pin_service_mode`]）。
    user_fallback: bool,
    vault_metadata: bool,
    /// `encrypt` の `current_metadata` を確かめるエージェントか（`ping` の応答）。
    checks_current_metadata: bool,
    scoped_key_ids: bool,
    /// `ping` の `"batch_query": true` を見たか（バッチ検索・一覧に対応するエージェントか）。
    batch_query: bool,
    /// `ping` の `"creator_key_states": true` を見たか（署名鍵の状態を運ぶ新用途に対応するか）。
    creator_key_states: bool,
}

struct Proc {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    /// 読み終えていない応答のバイト。使い終えた領域はゼロ化する。
    buf: Zeroizing<Vec<u8>>,
}

impl Drop for Proc {
    fn drop(&mut self) {
        // stdin を閉じるとブリッジは終わる。
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

impl Link {
    pub fn new(bridge: PathBuf, pipe: Option<String>, caller: Caller) -> Self {
        Self {
            bridge,
            pipe,
            caller,
            proc: None,
            next_id: 1,
            version: 1,
            service: false,
            user_fallback: true,
            vault_metadata: false,
            checks_current_metadata: false,
            scoped_key_ids: false,
            batch_query: false,
            creator_key_states: false,
        }
    }

    /// サービスモードの接続（ADR 0011 の 2）。`bridge` は、サービスの `ImagePath` と同じフォルダの
    /// ブリッジ。`--service` で起動し、v2 で話す。`pipe` は user モードに切り替えたあとにだけ使う。
    pub fn service(bridge: PathBuf, pipe: Option<String>, caller: Caller) -> Self {
        let mut link =
            Self::new(bridge, pipe, caller).with_protocol_version(SERVICE_PROTOCOL_VERSION);
        link.service = true;
        link
    }

    /// サービスが `not_enrolled` を返しても、user モードに切り替えない（`serk agent migrate` 用）。
    /// 切り替えずに [`AgentError::NotEnrolled`] を返す。サービスに送るつもりの鍵を、user モードの
    /// エージェントに送らないため。
    pub fn pin_service_mode(mut self) -> Self {
        self.user_fallback = false;
        self
    }

    /// いまサービスモードで話しているか（`not_enrolled` で user モードに切り替えたら `false`）。
    pub fn is_service(&self) -> bool {
        self.service
    }

    /// 同じブリッジを user モードで使う接続（サービスモードに移る前に user モードのエージェントへ
    /// 預けた鍵を、消す・ロックするためだけに使う。鍵や平文を送らない要求に限る）。
    pub fn user_mode_twin(&self) -> Link {
        Link::new(self.bridge.clone(), self.pipe.clone(), self.caller.clone())
    }

    /// 起動するブリッジのパス（WSL から見たもの）。
    pub fn bridge(&self) -> &Path {
        &self.bridge
    }

    /// 所有者を確かめたサービスが、この利用者は登録されていないと答えたので、user モードに切り替える
    /// （ADR 0011 の 7）。ブリッジは同じもの（サービスのフォルダのもの）を、`--service` を付けずに起動し直す。
    fn leave_service_mode(&mut self) {
        self.proc = None;
        self.service = false;
        self.version = 1;
        self.vault_metadata = false;
        self.checks_current_metadata = false;
        self.scoped_key_ids = false;
        self.batch_query = false;
        eprintln!(
            "注意: Windows サービス（serk-agent）に、この Windows ユーザーの承認の鍵が登録されていないので、\
             user モードのエージェント（同じユーザーのコードからは守られていません）を使います"
        );
    }

    /// 要求に入れるプロトコルの版を変える（サービスモードは [`SERVICE_PROTOCOL_VERSION`]）。
    /// どちらのモードで動かすかは、呼び出し側がサービスの登録から決める（ADR 0011 の 7）。
    pub fn with_protocol_version(mut self, version: u32) -> Self {
        self.version = version;
        self
    }

    fn spawn(&self) -> Result<Proc, AgentError> {
        let mut cmd = Command::new(&self.bridge);
        if self.service {
            cmd.arg("--service");
        } else if let Some(pipe) = &self.pipe {
            cmd.arg("--pipe").arg(pipe);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AgentError::Spawn {
                exe: self.bridge.display().to_string(),
                reason: e.to_string(),
            })?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            return Err(AgentError::Spawn {
                exe: self.bridge.display().to_string(),
                reason: "標準入出力を接続できません".into(),
            });
        };
        Ok(Proc {
            child,
            stdin: Some(stdin),
            stdout,
            // 伸ばすときは古い領域をゼロ化して写す（extend_zeroizing）。上限ぶんは先に確保しない
            buf: Zeroizing::new(Vec::new()),
        })
    }

    /// ブリッジが終わっていれば、終了コードから理由を作る。
    fn bridge_failure(&mut self) -> AgentError {
        let Some(mut proc) = self.proc.take() else {
            return AgentError::Malformed;
        };
        drop(proc.stdin.take());
        let status = proc.child.wait().ok();
        let mut stderr = String::new();
        if let Some(mut e) = proc.child.stderr.take() {
            let _ = e.read_to_string(&mut stderr);
        }
        let first_line = || -> String {
            stderr
                .lines()
                .next()
                .unwrap_or("応答がありません")
                .chars()
                .take(300)
                .collect()
        };
        match (self.service, status.and_then(|s| s.code())) {
            (false, Some(3)) => AgentError::NotRunning,
            (false, Some(4)) => AgentError::OwnerMismatch,
            (true, Some(3)) => AgentError::ServiceNotRunning,
            (true, Some(4)) => AgentError::ServiceOwnerMismatch,
            (true, Some(5)) => AgentError::ServiceBridge(first_line()),
            (_, code) => AgentError::Bridge {
                code,
                message: first_line(),
            },
        }
    }

    /// 要求を送って応答を受け取る。サービスモードで、サービスが `not_enrolled` を返したら、user モードに
    /// 切り替えて同じ要求を 1 回だけ送り直す（ADR 0011 の 7）。ほかの失敗では切り替えない。
    fn roundtrip(&mut self, mut req: Req<'_>) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        match self.roundtrip_once(&mut req) {
            Err(AgentError::NotEnrolled) if self.service && self.user_fallback => {
                self.leave_service_mode();
                if req.current_metadata.is_some() {
                    // 切り替えた先が古ければ、平文を送る前に止める
                    self.require_key_check()?;
                }
                req.approval = None;
                self.roundtrip_once(&mut req)
            }
            r => r,
        }
    }

    /// 要求を送って応答を受け取る。サービスが承認を求め、ブリッジが署名を添えてきたら、
    /// その署名を `approval` に入れて同じ要求を 1 回だけ送り直す（ADR 0011 の 3）。
    fn roundtrip_once(&mut self, req: &mut Req<'_>) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        req.v = self.version;
        req.declared_caller = Some(DeclaredCaller {
            pid: std::process::id(),
            command: self.caller.command.clone(),
        });
        req.intent = self.caller.intent.clone();
        if req.grant_secs.is_none() {
            req.grant_secs = self.caller.grant_secs;
        }
        match self.exchange(req) {
            Err(AgentError::ApprovalRequired(Some(proof))) if req.approval.is_none() => {
                req.approval = Some(proof);
                // 送り直したあとに、また承認を求められたら止める（署名の付いた要求を繰り返さない）
                self.exchange(req).map_err(|e| match e {
                    AgentError::ApprovalRequired(_) => AgentError::ApprovalRequired(None),
                    e => e,
                })
            }
            r => r,
        }
    }

    /// 1 往復。
    fn exchange(&mut self, req: &mut Req<'_>) -> Result<Zeroizing<Vec<u8>>, AgentError> {
        if self.proc.is_none() {
            self.proc = Some(self.spawn()?);
        }
        let id = self.next_id;
        self.next_id += 1;
        req.id = id;
        let line = encode_line(req)?;
        let written = {
            let proc = self.proc.as_mut().ok_or(AgentError::Malformed)?;
            match proc.stdin.as_mut() {
                Some(stdin) => stdin.write_all(&line).and_then(|()| stdin.flush()),
                None => Err(std::io::ErrorKind::BrokenPipe.into()),
            }
        };
        if written.is_err() {
            return Err(self.bridge_failure());
        }
        match self.read_line() {
            Ok(Some(resp)) => {
                let parsed: ResponseLine<'_> =
                    serde_json::from_slice(&resp).map_err(|_| AgentError::Malformed)?;
                if parsed.id.is_some_and(|got| got != id) {
                    return Err(AgentError::Malformed);
                }
                if !parsed.ok {
                    let e = parsed.error.ok_or(AgentError::Malformed)?;
                    let peer = AgentPeer::from_response(req.v, parsed.v);
                    return Err(match map_error(e, peer) {
                        // 署名つきの送り直しは、サービスモード（v2）の要求に対する、同じ相関 ID の
                        // v2 の応答に添えられた署名でだけ行う
                        AgentError::ApprovalRequired(Some(_))
                            if !(self.version == SERVICE_PROTOCOL_VERSION
                                && parsed.v == Some(SERVICE_PROTOCOL_VERSION)
                                && parsed.id == Some(id)) =>
                        {
                            AgentError::ApprovalRequired(None)
                        }
                        e => e,
                    });
                }
                let result = parsed.result.map(RawValue::get).unwrap_or("null");
                let mut out = Zeroizing::new(Vec::with_capacity(result.len()));
                out.extend_from_slice(result.as_bytes());
                Ok(out)
            }
            Ok(None) | Err(_) => Err(self.bridge_failure()),
        }
    }

    /// 応答の 1 行（改行を除く）を読む。ブリッジが閉じたら `None`。
    fn read_line(&mut self) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        let proc = self.proc.as_mut().ok_or(std::io::ErrorKind::NotConnected)?;
        loop {
            if let Some(pos) = proc.buf.iter().position(|&b| b == b'\n') {
                let mut line = Zeroizing::new(Vec::with_capacity(pos));
                line.extend_from_slice(&proc.buf[..pos]);
                // 読んだ分を前へ詰め、空いた末尾をゼロ化する。
                let len = proc.buf.len();
                proc.buf.copy_within(pos + 1.., 0);
                let rest = len - pos - 1;
                proc.buf[rest..].iter_mut().for_each(|b| *b = 0);
                proc.buf.truncate(rest);
                return Ok(Some(line));
            }
            if proc.buf.len() > MAX_LINE {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            let mut chunk = Zeroizing::new(vec![0u8; READ_CHUNK]);
            let n = proc.stdout.read(chunk.as_mut())?;
            if n == 0 {
                return Ok(None);
            }
            extend_zeroizing(&mut proc.buf, &chunk[..n]);
        }
    }

    fn typed<T: for<'de> Deserialize<'de>>(&mut self, req: Req<'_>) -> Result<T, AgentError> {
        let cmd = req.cmd;
        let raw = self.roundtrip(req).map_err(|e| unsupported(e, cmd))?;
        serde_json::from_slice(&raw).map_err(|_| AgentError::Malformed)
    }

    /// 疎通を確かめる。サービスモードで、サービスが `enrolled: false`（この利用者は登録されていない）と
    /// 答えたら、user モードに切り替えて確かめ直す（ADR 0011 の 7）。
    pub fn ping(&mut self) -> Result<(), AgentError> {
        let mut pong = self.roundtrip(Req::new("ping"))?;
        if self.service && not_enrolled_pong(&pong) {
            if !self.user_fallback {
                return Err(AgentError::NotEnrolled);
            }
            self.leave_service_mode();
            pong = self.roundtrip(Req::new("ping"))?;
        }
        #[derive(Deserialize)]
        struct Capabilities {
            #[serde(default)]
            vault_metadata: bool,
            #[serde(default)]
            encrypt_checks_current_metadata: bool,
            #[serde(default)]
            scoped_key_ids: bool,
            #[serde(default)]
            batch_query: bool,
            #[serde(default)]
            creator_key_states: bool,
        }
        let capabilities = serde_json::from_slice::<Capabilities>(&pong).ok();
        self.vault_metadata = capabilities.as_ref().is_some_and(|c| c.vault_metadata);
        self.scoped_key_ids = capabilities.as_ref().is_some_and(|c| c.scoped_key_ids);
        self.checks_current_metadata = capabilities
            .as_ref()
            .is_some_and(|c| c.encrypt_checks_current_metadata);
        self.batch_query = capabilities.as_ref().is_some_and(|c| c.batch_query);
        self.creator_key_states = capabilities.is_some_and(|c| c.creator_key_states);
        Ok(())
    }

    /// 常駐サービスが署名鍵の状態を運ぶ新用途に対応しているか（`ping` の応答）。
    pub fn supports_creator_key_states(&self) -> bool {
        self.creator_key_states
    }

    /// バッチ検索・一覧に対応したエージェントか。古いエージェントには N 回の承認が出る経路へ
    /// 黙って落とさず、入れ替えを案内する。
    pub(crate) fn require_batch_query(&mut self) -> Result<(), AgentError> {
        if !self.batch_query {
            self.ping()?;
        }
        if !self.batch_query {
            return Err(AgentError::Unsupported("まとめての検索と一覧"));
        }
        Ok(())
    }

    /// 古いエージェントは、サーバとアカウントを入れた ID の鍵を拡張に渡せず、サービスの側で預かる鍵は前の形の
    /// ID にするので、Vault の鍵を預ける前に止める（#368）。
    pub(crate) fn require_scoped_key_ids(&mut self) -> Result<(), AgentError> {
        if !self.scoped_key_ids {
            self.ping()?;
        }
        if !self.scoped_key_ids {
            return Err(AgentError::Unsupported("サーバとアカウントごとの鍵の保管"));
        }
        Ok(())
    }

    /// 古いエージェントは `current_metadata` を読み飛ばし、鍵を確かめずに暗号化するので、頼む前に止める。
    fn require_key_check(&mut self) -> Result<(), AgentError> {
        if !self.checks_current_metadata {
            self.ping()?;
        }
        if !self.checks_current_metadata {
            return Err(AgentError::Unsupported("書き込む前の鍵の確認"));
        }
        Ok(())
    }

    fn require_vault_metadata(&mut self, kind: Kind) -> Result<(), AgentError> {
        if kind == Kind::VaultMetadata && !self.vault_metadata {
            self.ping()?;
            if !self.vault_metadata {
                return Err(AgentError::Unsupported("Vault の編集"));
            }
        }
        Ok(())
    }

    pub(crate) fn creator_setup(
        &mut self,
        account: &serk_core::vault_creation::CreatorServiceAccount,
    ) -> Result<Option<serk_core::vault_creation::CreatorSetup>, AgentError> {
        let mut req = Req::new("creator_setup");
        req.creator_account = Some(account);
        self.typed(req)
    }

    pub(crate) fn begin_vault_creation(
        &mut self,
        creation: &serk_core::vault_creation::NewVaultRequest,
        resume_existing: bool,
    ) -> Result<serk_core::vault_creation::CreatedVault, AgentError> {
        self.require_scoped_key_ids()?;
        let mut req = Req::new("begin_vault_creation");
        req.vault_creation = Some(creation);
        req.resume_existing = resume_existing.then_some(true);
        self.typed(req)
    }

    /// 作成を確定する。返す値は、ブラウザ拡張に渡すための記録を残せたか。
    pub(crate) fn commit_vault_creation(
        &mut self,
        account: &serk_core::vault_creation::CreatorServiceAccount,
        draft: &serk_core::vault_creation::CreatedVault,
        server_generation: i64,
        receipt: &str,
    ) -> Result<bool, AgentError> {
        #[derive(Deserialize)]
        struct Committed {
            recorded: bool,
        }
        let mut req = Req::new("commit_vault_creation");
        req.creator_account = Some(account);
        req.created_vault = Some(draft);
        req.server_generation = Some(server_generation);
        req.vault_receipt = Some(receipt);
        self.typed::<Committed>(req)
            .map(|committed| committed.recorded)
    }

    pub(crate) fn created_vault_metadata(
        &mut self,
        key_id: &str,
        envelope: &str,
    ) -> Result<CreatedVaultMetadata, AgentError> {
        let mut req = Req::new("created_vault_metadata");
        req.key_id = Some(key_id);
        req.envelope = Some(envelope);
        self.typed(req)
    }

    pub fn creator_enrollment(
        &mut self,
        account_id: &str,
        nonce: &[u8; 32],
    ) -> Result<CreatorEnrollment, AgentError> {
        use base64::Engine as _;
        if !self.service {
            return Err(AgentError::NotEnrolled);
        }
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
        let mut req = Req::new("creator_enrollment");
        req.account_id = Some(account_id);
        req.request_nonce = Some(&encoded);
        self.typed(req)
    }

    pub fn creator_checkpoint(
        &mut self,
        scope: &serk_core::local_transfer::Scope,
        request_id: Option<&str>,
    ) -> Result<Option<serk_core::creator::CreatorRegistryPin>, AgentError> {
        if !self.service {
            return Err(AgentError::NotEnrolled);
        }
        let mut req = Req::new("creator_checkpoint");
        req.checkpoint_scope = Some(scope);
        req.request_nonce = request_id;
        self.typed(req)
    }

    pub fn begin_creator_checkpoint(
        &mut self,
        scope: &serk_core::local_transfer::Scope,
        account_tag: &str,
    ) -> Result<serk_core::local_transfer::Offer, AgentError> {
        self.begin_local_transfer("local_transfer_begin", scope, account_tag)
    }

    /// 記録とサーバの一覧にある署名鍵 ID ごとの状態も運ぶ確認値・受取先の登録を始める。
    pub fn begin_creator_key_states(
        &mut self,
        scope: &serk_core::local_transfer::Scope,
        account_tag: &str,
        signer_ids: &[String],
    ) -> Result<serk_core::local_transfer::Offer, AgentError> {
        let mut req = Req::new("local_creator_key_states_begin");
        req.transfer_scope = Some(scope);
        req.transfer_account_tag = Some(account_tag);
        if !signer_ids.is_empty() {
            req.transfer_signer_ids = Some(signer_ids);
        }
        #[derive(Deserialize)]
        struct ResultBody {
            offer: serk_core::local_transfer::Offer,
        }
        self.typed::<ResultBody>(req).map(|body| body.offer)
    }

    pub(crate) fn begin_local_vault_deposit(
        &mut self,
        scope: &serk_core::local_transfer::Scope,
        account_tag: &str,
    ) -> Result<serk_core::local_transfer::Offer, AgentError> {
        self.require_scoped_key_ids()?;
        self.begin_local_transfer("local_vault_deposit_begin", scope, account_tag)
    }

    fn begin_local_transfer(
        &mut self,
        command: &str,
        scope: &serk_core::local_transfer::Scope,
        account_tag: &str,
    ) -> Result<serk_core::local_transfer::Offer, AgentError> {
        if !self.service {
            return Err(AgentError::NotEnrolled);
        }
        #[derive(Deserialize)]
        struct ResultBody {
            offer: serk_core::local_transfer::Offer,
        }
        let mut req = Req::new(command);
        req.transfer_scope = Some(scope);
        req.transfer_account_tag = Some(account_tag);
        self.typed::<ResultBody>(req).map(|body| body.offer)
    }

    pub fn status(&mut self) -> Result<Status, AgentError> {
        self.typed(Req::new("status"))
    }

    /// 状態と、`tag` のアカウントの鍵のうち、サービスが名前を控えていない Vault（#414）。
    pub fn status_for(&mut self, tag: &str) -> Result<Status, AgentError> {
        let mut req = Req::new("status");
        req.transfer_account_tag = Some(tag);
        self.typed(req)
    }

    pub fn unlock(&mut self) -> Result<Unlocked, AgentError> {
        self.typed(Req::new("unlock"))
    }

    pub fn lock(&mut self) -> Result<(), AgentError> {
        self.roundtrip(Req::new("lock")).map(drop)
    }

    /// アイテムへの操作を承認させる（`operation` は `read`／`write`）。高機密の Vault では
    /// ダイアログが出る。サーバの状態だけを変える操作（削除・ゴミ箱からの復元）の前に使う。
    pub fn authorize(
        &mut self,
        vault_id: &str,
        item_id: Option<&str>,
        operation: &str,
    ) -> Result<(), AgentError> {
        let mut req = Req::new("authorize");
        req.vault_id = Some(vault_id);
        req.item_id = item_id;
        req.operation = Some(operation);
        self.roundtrip(req).map(drop)
    }

    /// ポリシー（`policy.json`）の承認を求める（エージェントが要約のダイアログを出す）。
    ///
    /// `names` は、端末鍵の `key_id` と、端末鍵で暗号化した Vault の名前の一覧。エージェントが
    /// 中で復号して、一覧に無い Vault の名前として要約に出す（申告として扱われる）。
    ///
    /// `upcoming` は、このあと預ける Vault（初めてのログインで、鍵を預ける前に承認を求めるとき）。
    /// 空なら送らない。
    pub fn approve_policy(
        &mut self,
        names: Option<(&str, &str)>,
        upcoming: &[UpcomingVault],
    ) -> Result<(), AgentError> {
        let mut req = Req::new("approve_policy");
        if let Some((key_id, envelope)) = names {
            req.key_id = Some(key_id);
            req.envelope = Some(envelope);
        }
        if !upcoming.is_empty() {
            req.upcoming_vaults = Some(upcoming);
        }
        self.roundtrip(req).map(drop)
    }

    /// サービスモードのポリシーを `body`（[`check_policy_body`] で確かめた policy.json の中身）に変える
    /// （`set_policy`、ADR 0011 の 4）。適用した版番号を返す。
    ///
    /// サービスが承認を求め、承認ヘルパーの署名が添えられたら、同じ本文に署名を付けて 1 回だけ送り直す。
    /// `version` を省略すると、サービスが今の版 + 1 を使う。user モードでは送らずに断る。サービスが
    /// `not_enrolled` を返しても、user モードに切り替えて送り直さない（user モードには `set_policy` が無い）。
    pub fn set_policy(&mut self, body: &str, version: Option<u64>) -> Result<u64, AgentError> {
        #[derive(Deserialize)]
        struct R {
            policy_version: u64,
        }
        if !self.service {
            return Err(AgentError::ServiceModeOnly("ポリシーの変更（set-policy）"));
        }
        let mut req = Req::new("set_policy");
        req.policy = Some(body);
        req.policy_version = version;
        let raw = self.roundtrip_once(&mut req)?;
        let r: R = serde_json::from_slice(&raw).map_err(|_| AgentError::Malformed)?;
        Ok(r.policy_version)
    }

    /// ポリシー本文を受け取らず、サービス内で指定 Vault の都度承認を有効にする。
    pub fn set_policy_from_marks(
        &mut self,
        account: &serk_core::local_transfer::ServerAccount,
        account_tag: &str,
        vaults: &[PolicyMarkVault],
    ) -> Result<AppliedPolicyMarks, AgentError> {
        const CMD: &str = "set_policy_from_marks";
        if !self.service {
            return Err(AgentError::ServiceModeOnly("高機密の設定の反映"));
        }
        let mut req = Req::new(CMD);
        req.transfer_origin = Some(account.origin());
        req.transfer_account_id = Some(account.account_id());
        req.account_tag = Some(account_tag);
        req.vaults = Some(vaults);
        let raw = self
            .roundtrip_once(&mut req)
            .map_err(|e| match unsupported(e, CMD) {
                // どの Vault を、なぜ設定できないかの文なので、コードを付けずにそのまま出す。
                AgentError::Other { code, message } if code == "bad_request" => {
                    let reason = message.strip_prefix("invalid request: ");
                    AgentError::Refused(reason.unwrap_or(&message).to_owned())
                }
                e => e,
            })?;
        serde_json::from_slice(&raw).map_err(|_| AgentError::Malformed)
    }

    /// ブラウザ拡張に鍵を渡す Vault を変える（サービスモードだけ。ADR 0014 の 9-3）。
    ///
    /// サービスが現行のポリシーから変更後のポリシーを作り、承認の画面で要約を出して、Windows Hello で
    /// 承認されたときだけ適用する。適用したかと、今のポリシーの版番号を返す。user モードでは送らずに断る。
    pub fn set_extension_vaults(
        &mut self,
        account: Option<&serk_core::local_transfer::ServerAccount>,
        add: &[ExtensionVaultAddArg],
        remove: &[String],
    ) -> Result<AppliedExtensionVaults, AgentError> {
        const CMD: &str = "set_extension_vaults";
        if !self.service {
            return Err(AgentError::ServiceModeOnly("拡張機能で使う Vault の変更"));
        }
        let mut req = Req::new(CMD);
        req.transfer_origin = account.map(|a| a.origin());
        req.transfer_account_id = account.map(|a| a.account_id());
        if !add.is_empty() {
            req.add = Some(add);
        }
        if !remove.is_empty() {
            req.remove = Some(remove);
        }
        let raw = self
            .roundtrip_once(&mut req)
            .map_err(|e| unsupported(e, CMD))?;
        serde_json::from_slice(&raw).map_err(|_| AgentError::Malformed)
    }

    /// Vault Key を預ける。`persist` なら、エージェントのアンロック鍵で封印して保存させる。
    pub fn store_key(
        &mut self,
        key_id: &str,
        vault_id: &str,
        key: &serk_core::SymmetricKey,
        persist: bool,
    ) -> Result<(), AgentError> {
        let mut material = Zeroizing::new(String::with_capacity(44));
        B64.encode_string(key.as_bytes(), &mut material);
        let mut req = Req::new("store_key");
        req.key_id = Some(key_id);
        req.vault_id = Some(vault_id);
        req.material = Some(&material);
        req.persist = Some(persist);
        self.roundtrip(req).map(drop)
    }

    pub(crate) fn local_pair(
        &mut self,
        origin: &str,
        account_id: &str,
        tag: &str,
        key: &serk_core::local_transfer::PairingKey,
        replace: bool,
    ) -> Result<(String, Leftovers), AgentError> {
        #[derive(Deserialize)]
        struct Paired {
            receipt: String,
            #[serde(flatten)]
            leftovers: Leftovers,
        }
        let mut material = Zeroizing::new(String::with_capacity(44));
        B64.encode_string(key.as_bytes(), &mut material);
        let mut req = Req::new("local_pair");
        req.transfer_origin = Some(origin);
        req.replace_web_pairing = replace.then_some(true);
        req.transfer_account_id = Some(account_id);
        req.transfer_account_tag = Some(tag);
        req.material = Some(&material);
        self.typed::<Paired>(req)
            .map(|paired| (paired.receipt, paired.leftovers))
    }

    /// WebUI とのペアリングを始める（#277）。要求の ID・サービスの公開鍵 B・期限を受け取る。
    pub(crate) fn local_pair_begin(
        &mut self,
        origin: &str,
        account_id: &str,
        tag: &str,
        replace: bool,
    ) -> Result<LocalPairOffer, AgentError> {
        let mut req = Req::new("local_pair_begin");
        req.transfer_origin = Some(origin);
        req.transfer_account_id = Some(account_id);
        req.transfer_account_tag = Some(tag);
        req.replace_web_pairing = replace.then_some(true);
        self.typed(req)
    }

    /// ペアリングの要求の状態を照会する（#277）。
    pub(crate) fn local_pair_status(
        &mut self,
        request_id: &str,
    ) -> Result<LocalPairStatus, AgentError> {
        #[derive(Deserialize)]
        struct Status {
            status: String,
            #[serde(flatten)]
            leftovers: Leftovers,
        }
        let mut req = Req::new("local_pair_status");
        req.pair_request_id = Some(request_id);
        let status: Status = self.typed(req)?;
        match status.status.as_str() {
            "pending" => Ok(LocalPairStatus::Pending),
            "paired" => Ok(LocalPairStatus::Paired(status.leftovers)),
            "gone" => Ok(LocalPairStatus::Gone),
            _ => Err(AgentError::Malformed),
        }
    }

    pub(crate) fn local_transfer_finish(
        &mut self,
        reply: &serk_core::local_transfer::Reply,
    ) -> Result<(), AgentError> {
        let mut req = Req::new("local_transfer_finish");
        req.transfer_reply = Some(reply);
        self.roundtrip(req).map(drop)
    }

    pub(crate) fn local_transfer_commit(
        &mut self,
        request_id: &str,
    ) -> Result<Deposited, AgentError> {
        let mut req = Req::new("local_transfer_commit");
        req.request_nonce = Some(request_id);
        self.typed(req)
    }

    /// 解錠中のエージェントが預かっている、`vault_id` の鍵の `key_id` のすべて（識別子を問わない）。
    pub(crate) fn vault_key_ids(&mut self, vault_id: &str) -> Result<Vec<String>, AgentError> {
        #[derive(Deserialize)]
        struct Ids {
            key_ids: Vec<String>,
        }
        let mut req = Req::new("vault_key_ids");
        req.vault_id = Some(vault_id);
        self.typed::<Ids>(req).map(|ids| ids.key_ids)
    }

    /// 解錠中のエージェントが、指定した Vault Key のすべてを保持しているか確認する。
    pub(crate) fn check_keys(&mut self, key_ids: &[String]) -> Result<bool, AgentError> {
        #[derive(Deserialize)]
        struct Checked {
            available: bool,
        }
        let mut req = Req::new("check_keys");
        req.key_ids = Some(key_ids);
        self.typed::<Checked>(req).map(|checked| checked.available)
    }

    /// `prefix`（`<識別子>:`）で始まる鍵を、エージェントのメモリと保存ファイル（`keys.json`）から
    /// 消させる。解錠中で高機密の Vault の鍵を含むときは、エージェントが承認を求める。
    pub fn forget_keys(&mut self, prefix: &str) -> Result<Forgotten, AgentError> {
        let mut req = Req::new("forget_keys");
        req.key_prefix = Some(prefix);
        self.typed(req)
    }

    /// `key_ids` の鍵を、エージェントのメモリと保存ファイル（`keys.json`）から消させる。
    /// 端末鍵（`<識別子>:local`）のように、前置きでは 1 つだけを狙えない鍵を消すのに使う。
    /// 解錠中で高機密の Vault の鍵を含むときは、エージェントが承認を求める。
    pub fn forget_key_ids(&mut self, key_ids: &[String]) -> Result<Forgotten, AgentError> {
        let mut req = Req::new("forget_keys");
        req.key_ids = Some(key_ids);
        self.typed(req)
    }

    /// 1 つのエンベロープを復号し、平文を返す。
    pub fn decrypt(
        &mut self,
        key_id: &str,
        item_id: &str,
        kind: Kind,
        envelope: &str,
    ) -> Result<serk_core::Plaintext, AgentError> {
        #[derive(Deserialize)]
        struct R {
            #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
            plaintext: Zeroizing<String>,
        }
        self.require_vault_metadata(kind)?;
        let mut req = Req::new("decrypt").kind(kind);
        req.key_id = Some(key_id);
        req.item_id = Some(item_id);
        req.envelope = Some(envelope);
        let r: R = self.typed(req)?;
        let mut out = Zeroizing::new(Vec::with_capacity(r.plaintext.len()));
        B64.decode_vec(r.plaintext.as_bytes(), &mut out)
            .map_err(|_| AgentError::Malformed)?;
        Ok(serk_core::Plaintext::new(core::mem::take(&mut *out)))
    }

    /// 1 つの平文を暗号化し、エンベロープの文字列を返す。
    pub fn encrypt(
        &mut self,
        key_id: &str,
        item_id: &str,
        kind: Kind,
        plaintext: &[u8],
        current_metadata: Option<&str>,
    ) -> Result<String, AgentError> {
        #[derive(Deserialize)]
        struct R {
            envelope: String,
        }
        self.require_vault_metadata(kind)?;
        if kind == Kind::VaultMetadata {
            let max = serk_core::envelope::max_plaintext_for_envelope(
                serk_core::envelope::MAX_VAULT_METADATA_ENVELOPE_LEN,
            );
            if plaintext.len() > max {
                return Err(AgentError::VaultMetadataTooLarge);
            }
        } else if plaintext.len() > MAX_PLAINTEXT {
            return Err(AgentError::TooLarge);
        }
        if let Some(metadata) = current_metadata {
            // 行の残り（ID・申告・理由）に見込む余裕は、エージェントと同じ 16 KiB
            if plaintext.len().div_ceil(3) * 4 + metadata.len() > MAX_LINE - 16 * 1024 {
                return Err(AgentError::TooLargeWithMetadata);
            }
            self.require_key_check()?;
        }
        let mut b64 = Zeroizing::new(String::with_capacity(plaintext.len().div_ceil(3) * 4));
        B64.encode_string(plaintext, &mut b64);
        let mut req = Req::new("encrypt").kind(kind);
        req.key_id = Some(key_id);
        req.item_id = Some(item_id);
        req.plaintext = Some(&b64);
        req.current_metadata = current_metadata;
        let r: R = self.typed(req).map_err(|e| match e {
            // 古いエージェントは 32 KiB を超える平文を bad_request で断る（行の上限か、平文の上限で）
            AgentError::Other { ref code, .. }
                if code == "bad_request" && plaintext.len() > OLD_MAX_PLAINTEXT =>
            {
                AgentError::LineTooLong
            }
            e => e,
        })?;
        Ok(r.envelope)
    }

    /// タイトルで 1 件を探す（承認は 1 回だけ）。
    pub fn batch_query_find_by_title(
        &mut self,
        key_id: &str,
        vault_id: &str,
        target_title: &str,
        items: &[BatchItem<'_>],
    ) -> Result<BatchFindResult, AgentError> {
        self.require_batch_query()?;
        if target_title.len() > MAX_TITLE_LEN {
            return Err(AgentError::BatchRefused(
                "検索するタイトルが長すぎます".into(),
            ));
        }
        match self.batch_query("find_by_title", key_id, vault_id, Some(target_title), items)? {
            BatchQueryOutcome::Find(r) => Ok(r),
            _ => Err(AgentError::Malformed),
        }
    }

    /// ID・タイトル・種別・タグだけを一覧する（承認は 1 回だけ）。
    pub fn batch_query_list_metadata(
        &mut self,
        key_id: &str,
        vault_id: &str,
        items: &[BatchItem<'_>],
    ) -> Result<Vec<(String, crate::store::ItemMetadata)>, AgentError> {
        match self.batch_query("list_metadata", key_id, vault_id, None, items)? {
            BatchQueryOutcome::Metadata(list) => Ok(list),
            _ => Err(AgentError::Malformed),
        }
    }

    fn batch_query(
        &mut self,
        mode: &'static str,
        key_id: &str,
        vault_id: &str,
        target_title: Option<&str>,
        items: &[BatchItem<'_>],
    ) -> Result<BatchQueryOutcome, AgentError> {
        self.require_batch_query()?;
        if items.len() > MAX_BATCH_ITEMS {
            return Err(AgentError::BatchRefused(
                "アイテムの数が一括検索の上限（100,000 件）を超えています。\
                 アイテムの ID を指定して個別に読み取ってください"
                    .into(),
            ));
        }
        if items.is_empty() {
            return Ok(match mode {
                "find_by_title" => BatchQueryOutcome::Find(BatchFindResult::NotFound),
                "list_metadata" => BatchQueryOutcome::Metadata(Vec::new()),
                _ => return Err(AgentError::Malformed),
            });
        }
        let batch_id = self.batch_begin(key_id, vault_id, mode, target_title, items.len())?;
        let result = self.batch_run(&batch_id, mode, items);
        if result.is_err() {
            // ベストエフォート。サービスが既に破棄していても成功として扱う。
            self.batch_abort(&batch_id);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn batch_begin(
        &mut self,
        key_id: &str,
        vault_id: &str,
        mode: &'static str,
        target_title: Option<&str>,
        item_count: usize,
    ) -> Result<String, AgentError> {
        #[derive(Deserialize)]
        struct Begun {
            batch_id: String,
        }
        let mut req = Req::new("batch_begin");
        req.key_id = Some(key_id);
        req.vault_id = Some(vault_id);
        req.batch_mode = Some(mode);
        req.target_title = target_title;
        req.item_count = Some(item_count);
        let r: Begun = self.typed(req).map_err(|e| unsupported(e, "batch_begin"))?;
        if r.batch_id.is_empty() || r.batch_id.len() != 32 {
            return Err(AgentError::Malformed);
        }
        Ok(r.batch_id)
    }

    fn batch_run(
        &mut self,
        batch_id: &str,
        mode: &'static str,
        items: &[BatchItem<'_>],
    ) -> Result<BatchQueryOutcome, AgentError> {
        // 事前に暗号文のハッシュの一覧を送り、封印してから 1 回だけ承認を受ける。
        let digests: Vec<String> = items.iter().map(|i| envelope_digest(i.envelope)).collect();
        let manifest: Vec<BatchManifestEntryArg<'_>> = items
            .iter()
            .zip(&digests)
            .map(|(i, digest)| BatchManifestEntryArg {
                item_id: i.item_id,
                revision: i.revision,
                sha256: digest,
            })
            .collect();
        let overhead = self.batch_line_overhead("batch_manifest", batch_id)?;
        let lines = manifest
            .iter()
            .map(serialized_len)
            .collect::<Result<Vec<_>, _>>()?;
        let ranges = pack_chunks(
            manifest.len(),
            &lines,
            overhead,
            MAX_BATCH_LINE,
            MAX_MANIFEST_BYTES,
            MAX_CHUNK_ITEMS,
            |i| {
                manifest[i]
                    .item_id
                    .len()
                    .saturating_add(manifest[i].sha256.len())
                    .saturating_add(48)
            },
        )?;
        let mut received = 0usize;
        for (index, (start, end)) in ranges.iter().enumerate() {
            #[derive(Deserialize)]
            struct ManifestReply {
                received: usize,
                expected: usize,
                ready: bool,
            }
            let mut req = Req::new("batch_manifest");
            req.batch_id = Some(batch_id);
            req.chunk_index = Some(index);
            req.entries = Some(BatchEntries::Manifest(manifest[*start..*end].to_vec()));
            let r: ManifestReply = self
                .typed(req)
                .map_err(|e| unsupported(e, "batch_manifest"))?;
            if r.expected != items.len() || r.received != *end || r.ready != (*end == items.len()) {
                return Err(AgentError::Malformed);
            }
            received = r.received;
        }
        if received != items.len() {
            return Err(AgentError::Malformed);
        }

        let mut approve = Req::new("batch_approve");
        approve.batch_id = Some(batch_id);
        let raw = self
            .roundtrip_once(&mut approve)
            .map_err(|e| unsupported(e, "batch_approve"))?;
        #[derive(Deserialize)]
        struct Approved {
            status: String,
        }
        let approved: Approved = serde_json::from_slice(&raw).map_err(|_| AgentError::Malformed)?;
        if approved.status != "approved" {
            return Err(AgentError::Malformed);
        }

        let chunks: Vec<BatchChunkEntryArg<'_>> = items
            .iter()
            .map(|i| BatchChunkEntryArg {
                item_id: i.item_id,
                revision: i.revision,
                envelope: i.envelope,
            })
            .collect();
        let overhead = self.batch_line_overhead("batch_chunks", batch_id)?;
        let lines = chunks
            .iter()
            .map(serialized_len)
            .collect::<Result<Vec<_>, _>>()?;
        let ranges = pack_chunks(
            chunks.len(),
            &lines,
            overhead,
            MAX_BATCH_LINE,
            MAX_CHUNK_BYTES,
            MAX_CHUNK_ITEMS,
            |i| chunks[i].envelope.len(),
        )?;
        for (index, (start, end)) in ranges.iter().enumerate() {
            #[derive(Deserialize)]
            struct ChunksReply {
                status: String,
            }
            let mut req = Req::new("batch_chunks");
            req.batch_id = Some(batch_id);
            req.chunk_index = Some(index);
            req.entries = Some(BatchEntries::Chunk(chunks[*start..*end].to_vec()));
            let r: ChunksReply = self
                .typed(req)
                .map_err(|e| unsupported(e, "batch_chunks"))?;
            if r.status != "ready" {
                return Err(AgentError::Malformed);
            }
        }

        self.batch_pages(batch_id, mode)
    }

    fn batch_pages(
        &mut self,
        batch_id: &str,
        mode: &'static str,
    ) -> Result<BatchQueryOutcome, AgentError> {
        #[derive(Deserialize)]
        struct FoundPage {
            item_id: String,
            #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
            plaintext: Zeroizing<String>,
        }
        #[derive(Deserialize)]
        struct ItemMeta {
            item_id: String,
            title: String,
            kind: String,
            tags: Vec<String>,
        }
        #[derive(Deserialize)]
        struct ResultPage {
            done: bool,
            offset: usize,
            #[serde(default)]
            status: Option<String>,
            #[serde(default)]
            found: Option<FoundPage>,
            #[serde(default)]
            ambiguous_ids: Option<Vec<String>>,
            #[serde(default)]
            items: Option<Vec<ItemMeta>>,
        }

        let mut offset = 0usize;
        let mut ambiguous = Vec::new();
        let mut metas: Vec<(String, crate::store::ItemMetadata)> = Vec::new();
        let mut found: Option<BatchFindResult> = None;
        loop {
            let mut req = Req::new("batch_result");
            req.batch_id = Some(batch_id);
            req.offset = Some(offset);
            let raw = self
                .roundtrip(req)
                .map_err(|e| unsupported(e, "batch_result"))?;
            let page: ResultPage =
                serde_json::from_slice(&raw).map_err(|_| AgentError::Malformed)?;
            if page.offset != offset {
                return Err(AgentError::Malformed);
            }
            let page_len = match mode {
                "find_by_title" => {
                    if let Some(f) = page.found {
                        if offset != 0 || found.is_some() {
                            return Err(AgentError::Malformed);
                        }
                        let cap = base64::decoded_len_estimate(f.plaintext.len());
                        let mut bytes = Zeroizing::new(Vec::with_capacity(cap));
                        B64.decode_vec(f.plaintext.as_bytes(), &mut bytes)
                            .map_err(|_| AgentError::Malformed)?;
                        found = Some(BatchFindResult::Found {
                            item_id: f.item_id,
                            plaintext: serk_core::Plaintext::new(core::mem::take(&mut *bytes)),
                        });
                        1
                    } else if page.status.as_deref() == Some("not_found") {
                        if offset != 0 || found.is_some() {
                            return Err(AgentError::Malformed);
                        }
                        found = Some(BatchFindResult::NotFound);
                        1
                    } else if let Some(ids) = page.ambiguous_ids {
                        if found.is_some() {
                            return Err(AgentError::Malformed);
                        }
                        let n = ids.len();
                        ambiguous.extend(ids);
                        n
                    } else {
                        return Err(AgentError::Malformed);
                    }
                }
                "list_metadata" => {
                    if found.is_some() {
                        return Err(AgentError::Malformed);
                    }
                    if let Some(items) = page.items {
                        let n = items.len();
                        metas.extend(items.into_iter().map(|i| {
                            (
                                i.item_id,
                                crate::store::ItemMetadata {
                                    title: i.title,
                                    kind: i.kind,
                                    tags: i.tags,
                                },
                            )
                        }));
                        n
                    } else {
                        return Err(AgentError::Malformed);
                    }
                }
                _ => return Err(AgentError::Malformed),
            };
            // 空ページは最後のページだけ許す（無限ループを避けるため、途中の空ページは不正）。
            if (page_len == 0 && !page.done) || offset.saturating_add(page_len) > MAX_BATCH_ITEMS {
                return Err(AgentError::Malformed);
            }
            offset += page_len;
            if page.done {
                break;
            }
        }
        Ok(match mode {
            "find_by_title" => BatchQueryOutcome::Find(match found {
                Some(r) => r,
                None if !ambiguous.is_empty() => BatchFindResult::Ambiguous(ambiguous),
                None => return Err(AgentError::Malformed),
            }),
            "list_metadata" => BatchQueryOutcome::Metadata(metas),
            _ => return Err(AgentError::Malformed),
        })
    }

    fn batch_abort(&mut self, batch_id: &str) {
        let mut req = Req::new("batch_abort");
        req.batch_id = Some(batch_id);
        let _ = self.roundtrip(req);
    }

    /// `batch_manifest` / `batch_chunks` の 1 行のうち、エントリ以外の固定部分の長さ。
    /// 実際より少し大きく見積もって、後から伸びないようにする。
    fn batch_line_overhead(&self, cmd: &'static str, batch_id: &str) -> Result<usize, AgentError> {
        let mut req = Req::new(cmd);
        req.v = self.version;
        req.id = u64::MAX;
        req.declared_caller = Some(DeclaredCaller {
            pid: u32::MAX,
            command: self.caller.command.clone(),
        });
        req.intent = self.caller.intent.clone();
        req.grant_secs = self.caller.grant_secs;
        req.batch_id = Some(batch_id);
        req.chunk_index = Some(usize::MAX);
        req.entries = Some(BatchEntries::Manifest(Vec::new()));
        serialized_len(&req)
    }
}

enum BatchQueryOutcome {
    Find(BatchFindResult),
    Metadata(Vec<(String, crate::store::ItemMetadata)>),
}

/// `serk-win-agent::approval::payload_digest("envelope", ...)` と同じ値（小文字 16 進）。
fn envelope_digest(envelope: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"serk-approval/payload/v1\0envelope\0");
    h.update(envelope.as_bytes());
    let mut s = String::with_capacity(64);
    for b in h.finalize() {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// 直列化したときの実バイト数（バッファを確保せずに数える）。
fn serialized_len<T: Serialize>(value: &T) -> Result<usize, AgentError> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_err(|_| AgentError::Malformed)?;
    Ok(count.0)
}

/// 1 行の実バイト数・チャンクの合計バイト数・件数の 3 つをすべて満たす範囲に分ける。
fn pack_chunks(
    len: usize,
    item_lines: &[usize],
    fixed_line: usize,
    max_line: usize,
    max_bytes: usize,
    max_items: usize,
    item_bytes: impl Fn(usize) -> usize,
) -> Result<Vec<(usize, usize)>, AgentError> {
    let mut ranges = Vec::new();
    let mut start = 0;
    while start < len {
        let mut end = start;
        let mut line = fixed_line;
        let mut bytes = 0usize;
        while end < len && end - start < max_items {
            let next_line = line
                .saturating_add(usize::from(end > start))
                .saturating_add(item_lines[end]);
            let next_bytes = bytes.saturating_add(item_bytes(end));
            if next_line > max_line || next_bytes > max_bytes {
                break;
            }
            line = next_line;
            bytes = next_bytes;
            end += 1;
        }
        if end == start {
            return Err(AgentError::BatchRefused(
                "アイテム 1 件がバッチのチャンクの上限を超えています".into(),
            ));
        }
        ranges.push((start, end));
        start = end;
    }
    Ok(ranges)
}

/// 要求を 1 行（末尾の改行を含む）にする。
///
/// 先に大きさを数え、改行の分まで含めた容量を一度で確保してから書く。秘密（Vault Key・平文）を
/// 書いたあとに確保し直すと、ゼロ化されない古い領域が解放されるため。
fn encode_line(req: &Req<'_>) -> Result<Zeroizing<Vec<u8>>, AgentError> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, req).map_err(|_| AgentError::Malformed)?;
    let mut line = Zeroizing::new(Vec::with_capacity(count.0 + 1));
    serde_json::to_writer(&mut *line, req).map_err(|_| AgentError::Malformed)?;
    if line.len() + 1 > line.capacity() {
        // 数えた大きさと違う（起こらないはず）。確保し直さずに止める。
        return Err(AgentError::Malformed);
    }
    line.push(b'\n');
    Ok(line)
}

/// `bytes` を `buf` の末尾に足す。容量が足りなければ、新しい領域に写してから古い領域を
/// ゼロ化して捨てる（`Vec` に任せて伸ばすと、平文を含む古い領域がゼロ化されずに解放される）。
fn extend_zeroizing(buf: &mut Vec<u8>, bytes: &[u8]) {
    use zeroize::Zeroize as _;
    let need = buf.len() + bytes.len();
    if need > buf.capacity() {
        let cap = buf.capacity().saturating_mul(2).max(READ_CHUNK).max(need);
        let mut grown = Vec::with_capacity(cap);
        grown.extend_from_slice(buf);
        buf.zeroize();
        *buf = grown;
    }
    buf.extend_from_slice(bytes);
}

/// `set_policy` の本文の上限（バイト。サービスと同じ）。
pub const MAX_POLICY_LEN: usize = 64 * 1024;
/// `set_policy` の版番号の上限（サービスと同じ。JSON の数として、どの実装でも正確に読める範囲）。
pub const MAX_POLICY_VERSION: u64 = (1 << 53) - 1;
/// policy.json の一番上に置けるキー（サービスの `policy::PolicyFile` と同じ）。
const POLICY_KEYS: &[&str] = &[
    "unlock_timeout_secs",
    "max_grant_secs",
    "unlock_method",
    "default_vault",
    "vaults",
];

/// `set_policy` で送る前に、policy.json の中身の形を確かめる（ADR 0011 の 4）。
///
/// 1〜64 KiB の UTF-8 の JSON のオブジェクトで、一番上のキーがポリシーのもの（打ち間違いを、Windows Hello の
/// 前に知らせるため）、`vaults` と `default_vault` がオブジェクトであること。値の範囲などの細かい規則は
/// サービスが確かめる。
pub fn check_policy_body(bytes: &[u8]) -> anyhow::Result<&str> {
    anyhow::ensure!(!bytes.is_empty(), "ポリシーのファイルが空です");
    anyhow::ensure!(
        bytes.len() <= MAX_POLICY_LEN,
        "ポリシーのファイルが大きすぎます（{} バイト。{MAX_POLICY_LEN} バイトまで）",
        bytes.len()
    );
    let text = std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("ポリシーのファイルが UTF-8 ではありません"))?;
    let value: serde_json::Value = serde_json::from_str(text).map_err(|e| {
        anyhow::anyhow!(
            "ポリシーの JSON を解釈できません（{} 行 {} 列）",
            e.line(),
            e.column()
        )
    })?;
    let obj = value.as_object().ok_or_else(|| {
        anyhow::anyhow!("ポリシーは JSON のオブジェクト（{{ … }}）にしてください")
    })?;
    // 知らないキーの名前は出さない（別の JSON のファイルを取り違えて渡したとき、キーに秘密が入っていることがある）
    let unknown = obj
        .keys()
        .filter(|k| !POLICY_KEYS.contains(&k.as_str()))
        .count();
    anyhow::ensure!(
        unknown == 0,
        "ポリシーに知らないキーが {unknown} 個あります。一番上に置けるのは {} です",
        POLICY_KEYS.join("・")
    );
    anyhow::ensure!(
        obj.get("vaults").is_none_or(serde_json::Value::is_object),
        "ポリシーの vaults は JSON のオブジェクトにしてください"
    );
    // default_vault は、サービスと同じく null（省略と同じ）も受け付ける
    anyhow::ensure!(
        obj.get("default_vault")
            .is_none_or(|v| v.is_object() || v.is_null()),
        "ポリシーの default_vault は JSON のオブジェクトにしてください"
    );
    Ok(text)
}

/// `ping` の結果が、サービスの「この利用者は登録されていない」（`enrolled: false`）か。
fn not_enrolled_pong(result: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Pong {
        #[serde(default)]
        enrolled: Option<bool>,
    }
    serde_json::from_slice::<Pong>(result).is_ok_and(|p| p.enrolled == Some(false))
}

/// 承認されなかったときの、エラーの文の続き。
fn denied_detail(detail: &Option<String>) -> String {
    match detail {
        Some(d) => format!(": {d}"),
        None => "（取り消されたか、拒否されました）".to_string(),
    }
}

/// `unlock_key_unavailable` のときの案内。サービスではサービスが返した説明をそのまま出し、
/// user モードと分かっているときだけ今のファイル削除の案内を出す。分からない相手では削除を案内しない。
fn unlock_key_unavailable_detail(message: &str, peer: &AgentPeer) -> String {
    match peer {
        AgentPeer::Service => {
            if message.trim().is_empty() {
                "Windows サービスのロック解除用の鍵を取り出せません。サービスが返した説明はありません"
                    .to_string()
            } else {
                message.to_string()
            }
        }
        AgentPeer::UserMode => "user モードのエージェントのロック解除用の鍵を取り出せません。エージェントのデータのフォルダ\
             （%LOCALAPPDATA%\\serk\\agent）の unlock-key.dpapi と keys.json を削除してエージェントを起動し直し、\
             `serk unlock --rekey` で鍵を保存し直してください"
            .to_string(),
        AgentPeer::Unknown => {
            if message.trim().is_empty() {
                "ロック解除用の鍵を取り出せません。エージェントの状態を確認してから、もう一度実行してください"
                    .to_string()
            } else {
                message.to_string()
            }
        }
    }
}

/// 古いエージェントが知らないコマンドを断ったときの誤りを、分かる文にする。
fn unsupported(e: AgentError, cmd: &str) -> AgentError {
    match e {
        AgentError::Other {
            ref code,
            ref message,
        } if code == "bad_request" && message.contains("unknown command") => match cmd {
            "forget_keys" => AgentError::Unsupported("保存した鍵の削除"),
            "check_keys" => AgentError::Unsupported("保存した鍵の確認"),
            "vault_key_ids" => AgentError::Unsupported("Vault を指定した鍵の削除"),
            "set_policy_from_marks" => AgentError::Unsupported("高機密の設定の反映"),
            "set_extension_vaults" => AgentError::Unsupported("拡張機能で使う Vault の変更"),
            "batch_begin" | "batch_manifest" | "batch_approve" | "batch_chunks"
            | "batch_result" | "batch_abort" => AgentError::Unsupported("まとめての検索と一覧"),
            _ => AgentError::Unsupported("この要求"),
        },
        e => e,
    }
}

fn map_error(e: ErrorBody, peer: AgentPeer) -> AgentError {
    // エージェントのメッセージは秘密を含まない（値を写さない作り）が、長さは切り詰める。
    let message: String = e.message.chars().take(300).collect();
    match e.code.as_str() {
        "approval_required" => AgentError::ApprovalRequired(e.approval.and_then(|a| a.proof)),
        "not_enrolled" => AgentError::NotEnrolled,
        "locked" => AgentError::Locked,
        // 理由が付いていれば、エージェントの文（承認の画面が時間切れになった、など）を出す
        "denied" => AgentError::Denied {
            detail: e
                .reason
                .is_some()
                .then(|| message.chars().filter(|c| !c.is_control()).collect())
                .filter(|m: &String| !m.trim().is_empty()),
        },
        "not_found" => AgentError::KeyNotFound,
        "crypto_failed" => AgentError::CryptoFailed,
        "vault_key_mismatch" => AgentError::VaultKeyMismatch,
        "hello_unavailable" => AgentError::HelloUnavailable(message),
        "unlock_key_unavailable" => AgentError::UnlockKeyUnavailable { message, peer },
        "bad_request" if message.contains("line too long") => AgentError::LineTooLong,
        "batch_not_found" => AgentError::BatchRefused(
            "検索のバッチが見つかりませんでした。もう一度実行してください".into(),
        ),
        "batch_expired" => AgentError::BatchRefused(
            "検索のバッチの期限が切れました。もう一度実行してください".into(),
        ),
        "batch_mismatch" => AgentError::BatchRefused(
            "検索のバッチの内容が一致しませんでした。`serk sync` で同期を取り直してから、もう一度実行してください".into(),
        ),
        "batch_too_large" => AgentError::BatchRefused(
            "検索のバッチが上限を超えました。アイテムの ID を指定して読み取ってください".into(),
        ),
        "batch_state" => AgentError::BatchRefused(
            "検索のバッチの段階が一致しませんでした。もう一度実行してください".into(),
        ),
        _ => AgentError::Other {
            code: e.code.chars().take(64).collect(),
            message,
        },
    }
}

/// エージェントの動き方（ADR 0011 の 7）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentMode {
    /// サービスが登録されていない。利用者のユーザーで動くエージェントを使う。
    User,
    /// サービスが登録されている。`bridge` は `ImagePath` と同じフォルダのブリッジ（WSL から見たパス）。
    Service { bridge: PathBuf },
}

/// エージェントにつなぐ [`Link`] を作る。
///
/// サービスが登録されていれば（[`detect_mode`]）、`ImagePath` と同じフォルダのブリッジでサービスモードに
/// する。`SERK_AGENT_BRIDGE` と `user_bridge`（`%LOCALAPPDATA%` に写したブリッジ、`account.json` の
/// ブリッジ）は使わない。登録されていなければ、`user_bridge` で user モードにする。登録を確かめられ
/// なければ、user モードにせずにエラーを返す。
pub fn open_link(
    caller: Caller,
    pipe: Option<String>,
    user_bridge: impl FnOnce() -> anyhow::Result<PathBuf>,
) -> anyhow::Result<Link> {
    match detect_mode()? {
        AgentMode::User => Ok(Link::new(user_bridge()?, pipe, caller)),
        AgentMode::Service { bridge } => {
            if std::env::var_os("SERK_AGENT_BRIDGE").is_some_and(|v| !v.is_empty()) {
                eprintln!(
                    "注意: Windows サービス（serk-agent）が登録されているので、SERK_AGENT_BRIDGE の指定を使わず、\
                     サービスのフォルダのブリッジ（{}）を使います",
                    bridge.display()
                );
            }
            Ok(Link::service(bridge, pipe, caller))
        }
    }
}

/// サービス（`serk-agent`）が登録されているかを、管理者だけが書ける登録（SCM）から読む（ADR 0011 の 2）。
///
/// Windows のシステムのフォルダの `sc.exe` で `ImagePath` を読む。環境変数・`SERK_AGENT_BRIDGE`・
/// ファイルの有無では決めない。`sc.exe` が「サービスが無い」（エラー 1060）と答えたときだけ
/// [`AgentMode::User`] にし、ほかの失敗はエラーにする。
pub fn detect_mode() -> anyhow::Result<AgentMode> {
    #[cfg(test)]
    return Ok(test_mode::get());
    #[cfg(not(test))]
    detect_mode_with_sc()
}

#[cfg_attr(test, allow(dead_code))]
fn detect_mode_with_sc() -> anyhow::Result<AgentMode> {
    // パスの変換は、利用者の PATH の wslpath を使わずに、/proc/mounts の drvfs のマウントから行う
    let mounts = std::fs::read_to_string("/proc/mounts").context("/proc/mounts を読めません")?;
    let out = run_system_tool(&mounts, "sc.exe", &["qc", SERVICE_NAME])?;
    let Some(image) = sc_qc_image_path(out.status.code(), &out.stdout)? else {
        // sc.exe の「サービスが無い」を、レジストリにサービスのキーが無いことでも確かめる
        // （どちらも表示の言語によらない終了コードで見る）
        let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{SERVICE_NAME}");
        let out = run_system_tool(&mounts, "reg.exe", &["query", &key])?;
        anyhow::ensure!(
            out.status.code() == Some(1) && out.stdout.trim_ascii().is_empty(),
            "サービス（{SERVICE_NAME}）の登録を確認できません（sc.exe と reg.exe の結果が合いません）"
        );
        return Ok(AgentMode::User);
    };
    let dir = image_dir(&image)?;
    // ブリッジを起動する前に、サービスが管理者の保護したフォルダ（%ProgramFiles%\serk）に登録されている
    // ことを確かめる。利用者が書けるフォルダのブリッジに、鍵を含む要求を渡さないため
    let key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion";
    let out = run_system_tool(&mounts, "reg.exe", &["query", key, "/v", "ProgramFilesDir"])?;
    anyhow::ensure!(
        out.status.success(),
        "%ProgramFiles% の場所（ProgramFilesDir）を読めないので、サービスのフォルダを確認できません"
    );
    let pf = reg_sz_value(&out.stdout, "ProgramFilesDir")?;
    check_service_dir(&dir, &pf)?;
    let bridge = drvfs_path(&mounts, &format!("{dir}\\{BRIDGE_EXE}"))?;
    Ok(AgentMode::Service { bridge })
}

/// Windows のシステムのフォルダ（`C:\Windows\System32`）の道具を起動する。
#[cfg_attr(test, allow(dead_code))]
fn run_system_tool(mounts: &str, exe: &str, args: &[&str]) -> anyhow::Result<std::process::Output> {
    let path = drvfs_path(mounts, &format!(r"C:\Windows\System32\{exe}"))?;
    anyhow::ensure!(
        path.is_file(),
        "Windows のシステムのフォルダに {exe} が見つからないので、サービスの登録を確認できません"
    );
    Command::new(&path)
        .args(args)
        .current_dir("/")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| {
            AgentError::Spawn {
                exe: path.display().to_string(),
                reason: e.to_string(),
            }
            .into()
        })
}

/// `reg.exe query <キー> /v <名前>` の出力から、REG_SZ の値を読む。値の行だけを UTF-8 で読む
/// （ほかの行は表示の言語の文字コードのことがある）。
fn reg_sz_value(stdout: &[u8], name: &str) -> anyhow::Result<String> {
    for line in stdout.split(|&b| b == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let mut parts = line.trim().splitn(3, "    ");
        if parts.next().map(str::trim) == Some(name)
            && parts.next().map(str::trim) == Some("REG_SZ")
        {
            if let Some(v) = parts.next().map(str::trim).filter(|v| !v.is_empty()) {
                return Ok(v.to_string());
            }
        }
    }
    anyhow::bail!("{name} を読めません")
}

/// サービスのフォルダ（`ImagePath` のフォルダ）が `<ProgramFilesDir>\serk` かを確かめる。
fn check_service_dir(dir: &str, program_files: &str) -> anyhow::Result<()> {
    let expected = format!("{}\\serk", program_files.trim_end_matches('\\'));
    anyhow::ensure!(
        same_windows_path(dir, &expected),
        "サービスが、管理者の保護したフォルダ（{expected}）の外（{dir}）に登録されているので、\
         そのフォルダのブリッジを起動しません"
    );
    Ok(())
}

/// 2 つの Windows のパスが同じか（大文字と小文字を区別せず、末尾の `\` を無視する）。
/// `serk-win-agent` の `svcpath::same_windows_path` と同じ。
fn same_windows_path(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('\\');
    let b = b.trim_end_matches('\\');
    a.chars().count() == b.chars().count()
        && a.chars()
            .zip(b.chars())
            .all(|(x, y)| x == y || x.to_lowercase().eq(y.to_lowercase()))
}

/// Windows の絶対パス（`C:\…`）を、`/proc/mounts` の drvfs のマウントから WSL のパスにする。
///
/// 利用者の PATH にある `wslpath` は使わない（PATH に利用者が書けるフォルダがあると、変換の結果を
/// 差し替えられるため）。ドライブの根のマウント（`path=C:\`）だけを使う。
fn drvfs_path(mounts: &str, win: &str) -> anyhow::Result<PathBuf> {
    let b = win.as_bytes();
    anyhow::ensure!(
        b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\",
        "{win} がドライブ名から始まる絶対パスではありません"
    );
    let rest = &win[3..];
    anyhow::ensure!(
        !rest.contains('/')
            && !rest
                .split('\\')
                .any(|seg| seg.is_empty() || seg == "." || seg == ".."),
        "{win} の形が想定と違います"
    );
    let drive = b[0].to_ascii_uppercase() as char;
    let root = mounts
        .lines()
        .find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 || !matches!(f[2], "9p" | "drvfs") {
                return None;
            }
            let drvfs = f[3].split([',', ';']).any(|o| o == "aname=drvfs") || f[2] == "drvfs";
            let root = f[3].split([',', ';']).any(|o| {
                o.strip_prefix("path=")
                    .is_some_and(|p| p.len() == 3 && p.eq_ignore_ascii_case(&format!("{drive}:\\")))
            });
            (drvfs && root).then(|| unescape_mount(f[1]))
        })
        .ok_or_else(|| anyhow::anyhow!("{drive}: ドライブのマウントが見つかりません"))?;
    let mut p = PathBuf::from(root);
    for seg in rest.split('\\') {
        p.push(seg);
    }
    Ok(p)
}

/// `/proc/mounts` のマウント先の 8 進のエスケープ（`\040` など）を戻す。
fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `sc.exe qc serk-agent` の結果から `ImagePath`（`BINARY_PATH_NAME`）を読む。サービスが無ければ `None`。
///
/// 「サービスが無い」は終了コード（`ERROR_SERVICE_DOES_NOT_EXIST` の 1060。WSL の interop は 8 ビットに
/// 切り詰めるので 36）で見る（失敗の行の文は、表示の言語によって訳されることがある）。終了コードが
/// 8 ビットに切り詰められて別のエラーと重なる見込みに備え、呼び出し側が `reg.exe` でも確かめる。
/// `BINARY_PATH_NAME` の欄の名前は英語で出る。
fn sc_qc_image_path(code: Option<i32>, stdout: &[u8]) -> anyhow::Result<Option<String>> {
    if code == Some(0) {
        // 欄の行だけを UTF-8 で読む（表示名などほかの欄は、表示の言語の文字コードのことがある）。
        // BINARY_PATH_NAME の行が UTF-8 で読めなければ、読めないとして断る
        let line = stdout
            .split(|&b| b == b'\n')
            .find(|l| l.trim_ascii_start().starts_with(b"BINARY_PATH_NAME"))
            .ok_or_else(|| {
                anyhow::anyhow!("サービス（{SERVICE_NAME}）の ImagePath を読めません")
            })?;
        let text = std::str::from_utf8(line)
            .map_err(|_| anyhow::anyhow!("サービスの ImagePath を UTF-8 で読めません"))?;
        let image = text
            .split_once(':')
            .filter(|(name, _)| name.trim() == "BINARY_PATH_NAME")
            .map(|(_, v)| v.trim().to_string())
            .filter(|v| !v.is_empty());
        return image
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("サービス（{SERVICE_NAME}）の ImagePath を読めません"));
    }
    let not_found = matches!(code, Some(36) | Some(1060));
    anyhow::ensure!(
        not_found,
        "サービス（{SERVICE_NAME}）の登録を確認できません（sc.exe の終了コード {code:?}）"
    );
    Ok(None)
}

/// サービスの `ImagePath` から、実行ファイルのフォルダを取り出す（`serk-win-agent` の
/// `svcpath::image_dir` と同じ規則。ブリッジも同じ規則で自分の置き場所を確かめる）。
///
/// ドライブ名から始まる絶対パスの `.exe` だけを受け付け、環境変数（`%`）・UNC・`\\?\`・`/`・
/// `.`・`..` の段は断る。
fn image_dir(image_path: &str) -> anyhow::Result<String> {
    let s = image_path.trim();
    let exe = if let Some(rest) = s.strip_prefix('"') {
        let end = rest
            .find('"')
            .ok_or_else(|| anyhow::anyhow!("サービスの ImagePath の引用符が閉じていません"))?;
        &rest[..end]
    } else {
        let end = s
            .to_ascii_lowercase()
            .find(".exe")
            .ok_or_else(|| anyhow::anyhow!("サービスの ImagePath に .exe がありません"))?
            + 4;
        anyhow::ensure!(
            s[end..].chars().next().is_none_or(|c| c == ' '),
            "サービスの ImagePath の形が想定と違います"
        );
        &s[..end]
    };
    let b = exe.as_bytes();
    anyhow::ensure!(
        b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\",
        "サービスの ImagePath が、ドライブ名から始まる絶対パスではありません"
    );
    anyhow::ensure!(
        !exe.contains(['%', '/', '"']) && !exe.contains("\\\\"),
        "サービスの ImagePath に、使えない文字があります"
    );
    anyhow::ensure!(
        !exe[3..]
            .split('\\')
            .any(|seg| seg.is_empty() || seg == "." || seg == ".."),
        "サービスの ImagePath に、空・.・.. の段があります"
    );
    anyhow::ensure!(
        exe.to_ascii_lowercase().ends_with(".exe"),
        "サービスの ImagePath が .exe ではありません"
    );
    let (dir, _) = exe
        .rsplit_once('\\')
        .ok_or_else(|| anyhow::anyhow!("サービスの ImagePath にフォルダがありません"))?;
    anyhow::ensure!(
        dir.len() >= 3,
        "サービスの実行ファイルがドライブの直下にあります"
    );
    Ok(dir.to_string())
}

/// Windows のパスを、WSL から見たパスにする（`wslpath -u`）。
fn wsl_path(win: &str) -> anyhow::Result<PathBuf> {
    let out = Command::new("wslpath")
        .args(["-u", win])
        .output()
        .context("wslpath を実行できません")?;
    anyhow::ensure!(out.status.success(), "{win} を WSL のパスに変えられません");
    let unix = String::from_utf8(out.stdout)
        .map_err(|_| anyhow::anyhow!("wslpath の出力が UTF-8 ではありません"))?;
    let unix = unix.trim_end_matches(['\r', '\n']);
    anyhow::ensure!(!unix.is_empty(), "{win} を WSL のパスに変えられません");
    Ok(PathBuf::from(unix))
}

/// テストでの [`detect_mode`] の結果（スレッドごと。既定は user モード）。
#[cfg(test)]
pub(crate) mod test_mode {
    use super::AgentMode;
    use std::cell::RefCell;

    thread_local! {
        static MODE: RefCell<AgentMode> = const { RefCell::new(AgentMode::User) };
    }

    pub(crate) fn get() -> AgentMode {
        MODE.with(|m| m.borrow().clone())
    }

    /// このスレッドの [`super::detect_mode`] が返す動き方を決める。
    pub(crate) fn set(mode: AgentMode) {
        MODE.with(|m| *m.borrow_mut() = mode);
    }
}

/// WSL2 の上で動いているか。
pub fn is_wsl() -> bool {
    std::env::var_os("WSL_INTEROP").is_some()
        || std::env::var_os("WSL_DISTRO_NAME").is_some()
        || Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists()
}

/// ブリッジを NTFS 上に置き、そのパス（WSL から見たもの）を返す。
///
/// - `SERK_AGENT_BRIDGE` があれば、そのパスをそのまま使う（既に NTFS 上に置いたもの）
/// - 無ければ、`serk` と同じフォルダの `serk-wsl-bridge.exe` を
///   `%LOCALAPPDATA%\serk\bin\serk-wsl-bridge.exe` に写す（同じ中身なら写さない）
pub fn install_bridge() -> anyhow::Result<PathBuf> {
    if let Some(p) = std::env::var_os("SERK_AGENT_BRIDGE").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(p);
        anyhow::ensure!(
            p.is_file(),
            "SERK_AGENT_BRIDGE のブリッジが見つかりません（{}）",
            p.display()
        );
        return Ok(p);
    }
    let local = windows_local_appdata()?;
    let dest_dir = local.join("serk").join("bin");
    let dest = dest_dir.join(BRIDGE_EXE);
    let source = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join(BRIDGE_EXE)))
        .filter(|p| p.is_file());
    let Some(source) = source else {
        anyhow::ensure!(
            dest.is_file(),
            "ブリッジ（{BRIDGE_EXE}）が見つかりません。serk と同じフォルダに置くか、\
             NTFS 上に置いたパスを SERK_AGENT_BRIDGE で指定してください"
        );
        return Ok(dest);
    };
    let new =
        std::fs::read(&source).with_context(|| format!("{} を読めません", source.display()))?;
    if std::fs::read(&dest).ok().as_deref() != Some(new.as_slice()) {
        std::fs::create_dir_all(&dest_dir)
            .with_context(|| format!("{} を作れません", dest_dir.display()))?;
        let tmp = dest_dir.join(format!(".{BRIDGE_EXE}.{}.tmp", std::process::id()));
        std::fs::write(&tmp, &new).with_context(|| format!("{} に書けません", tmp.display()))?;
        std::fs::rename(&tmp, &dest).with_context(|| {
            let _ = std::fs::remove_file(&tmp);
            format!("{} を置き換えられません", dest.display())
        })?;
    }
    Ok(dest)
}

/// Windows の `%LOCALAPPDATA%` を、WSL から見たパスで返す。
///
/// `cmd.exe` の出力は Windows のコードページ（日本語の環境では Shift_JIS など）で、利用者の
/// フォルダ名に日本語があると UTF-8 として読めない。PowerShell に出力のエンコーディングを
/// UTF-8 に決めさせてから、既知のフォルダのパスを出させる。
pub fn windows_local_appdata() -> anyhow::Result<PathBuf> {
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); \
             [Environment]::GetFolderPath('LocalApplicationData')",
        ])
        .current_dir("/")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| AgentError::Spawn {
            exe: "powershell.exe".into(),
            reason: e.to_string(),
        })?;
    anyhow::ensure!(
        out.status.success(),
        "Windows の %LOCALAPPDATA% を調べられません"
    );
    let win = decode_windows_path(&out.stdout)?;
    wsl_path(&win)
}

/// PowerShell が UTF-8 で出したパスを読む。BOM と末尾の改行を除く。UTF-8 でなければ、
/// 文字化けしたパスを使わずにエラーにする。
fn decode_windows_path(stdout: &[u8]) -> anyhow::Result<String> {
    let bytes = stdout.strip_prefix(b"\xef\xbb\xbf").unwrap_or(stdout);
    let text = std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("Windows の %LOCALAPPDATA% を UTF-8 で読めません"))?;
    let path = text.trim_end_matches(['\r', '\n']).trim();
    // `C:\...` の形（ドライブ名とコロン、続けて区切り）だけを受け付ける。
    let ok = path.len() >= 3
        && path.as_bytes()[0].is_ascii_alphabetic()
        && &path.as_bytes()[1..3] == b":\\";
    anyhow::ensure!(ok, "Windows の %LOCALAPPDATA% の形が想定と違います");
    Ok(path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_match_the_server_and_the_agent() {
        assert_eq!(MAX_ENVELOPE, serk_server::api::items::MAX_ITEM_ENVELOPE_LEN);
        let k = serk_core::SymmetricKey::from_bytes([3u8; 32]);
        let aad = serk_core::Aad::new("v", "i", serk_core::RecordKind::Item);
        let len = |n: usize| {
            serk_core::encrypt(&k, &vec![0u8; n], &aad)
                .unwrap()
                .to_string()
                .len()
        };
        // 平文の上限で暗号化したエンベロープはサーバの上限に収まり、1 バイト多いと収まらない
        assert!(len(MAX_PLAINTEXT) <= MAX_ENVELOPE);
        assert!(len(MAX_PLAINTEXT + 1) > MAX_ENVELOPE);
    }

    #[test]
    fn extend_zeroizing_copies_into_a_larger_buffer() {
        let mut buf = Vec::new();
        extend_zeroizing(&mut buf, b"abc");
        assert_eq!(buf.capacity(), READ_CHUNK);
        let ptr = buf.as_ptr();
        extend_zeroizing(&mut buf, &[1u8; 100]);
        assert_eq!(buf.as_ptr(), ptr);
        extend_zeroizing(&mut buf, &vec![2u8; 3 * READ_CHUNK]);
        assert_eq!(buf.len(), 103 + 3 * READ_CHUNK);
        assert_eq!(&buf[..3], b"abc");
    }

    #[test]
    fn errors_of_old_agents_are_explained() {
        let old = |m: &str| AgentError::Other {
            code: "bad_request".into(),
            message: m.into(),
        };
        assert!(matches!(
            unsupported(old("invalid request: unknown command"), "forget_keys"),
            AgentError::Unsupported(_)
        ));
        assert!(matches!(
            unsupported(old("invalid request: syntax"), "forget_keys"),
            AgentError::Other { .. }
        ));
        assert!(matches!(
            map_error(
                ErrorBody {
                    code: "bad_request".into(),
                    message: "line too long".into(),
                    approval: None,
                    reason: None,
                },
                AgentPeer::Unknown
            ),
            AgentError::LineTooLong
        ));
    }

    #[test]
    fn request_lines_have_caller_and_no_escapes_in_secrets() {
        let mut req = Req::new("encrypt").kind(Kind::History(7));
        req.key_id = Some("abc:v");
        req.item_id = Some("i");
        req.plaintext = Some("aGk+Lw==");
        req.declared_caller = Some(DeclaredCaller {
            pid: 42,
            command: "serk item edit".into(),
        });
        req.intent = Some("deploy".into());
        let line = serde_json::to_value(&req).unwrap();
        assert_eq!(
            line,
            serde_json::json!({
                "v": 1, "id": 0, "cmd": "encrypt", "key_id": "abc:v", "item_id": "i",
                "record_kind": "history", "revision": 7, "plaintext": "aGk+Lw==",
                "declared_caller": {"pid": 42, "command": "serk item edit"}, "intent": "deploy"
            })
        );
        // base64 の文字は JSON のエスケープを要さない。
        let text = serde_json::to_string(&req).unwrap();
        assert!(!text.contains('\\'));
    }

    #[test]
    fn request_line_is_written_without_reallocation() {
        let mut req = Req::new("store_key");
        req.key_id = Some("t:v");
        req.vault_id = Some("v");
        req.material = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        req.declared_caller = Some(DeclaredCaller {
            pid: 1,
            command: "serk unlock".into(),
        });
        let line = encode_line(&req).unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        // 改行まで含めた大きさで一度だけ確保している（あとから確保し直していない）。
        assert_eq!(line.len(), line.capacity());
        let json: serde_json::Value = serde_json::from_slice(&line[..line.len() - 1]).unwrap();
        assert_eq!(json["cmd"], "store_key");
    }

    #[test]
    fn windows_paths_are_decoded_as_utf8_without_mojibake() {
        let jp = "C:\\Users\\山田\\AppData\\Local";
        let mut out = b"\xef\xbb\xbf".to_vec();
        out.extend_from_slice(jp.as_bytes());
        out.extend_from_slice(b"\r\n");
        assert_eq!(decode_windows_path(&out).unwrap(), jp);
        assert_eq!(
            decode_windows_path(b"C:\\Users\\dev\\AppData\\Local\r\n").unwrap(),
            "C:\\Users\\dev\\AppData\\Local"
        );
        // Shift_JIS で書かれた「山田」（UTF-8 ではない）は、化けたまま使わずに断る。
        let sjis = b"C:\\Users\\\x8eR\x93c\\AppData\\Local\r\n";
        assert!(decode_windows_path(sjis).is_err());
        assert!(decode_windows_path(b"%LOCALAPPDATA%\r\n").is_err());
        assert!(decode_windows_path(b"").is_err());
    }

    /// WSL2 の実機でだけ流す（`cargo test -- --ignored`）。
    #[test]
    #[ignore = "WSL2 の実機で、PowerShell を起動して確かめる"]
    fn local_appdata_resolves_on_wsl() {
        let p = windows_local_appdata().unwrap();
        assert!(p.is_dir(), "{}", p.display());
        assert!(p.to_string_lossy().starts_with("/mnt/"), "{}", p.display());
    }

    #[test]
    fn errors_map_to_actionable_messages() {
        let e = |code: &str| {
            map_error(
                ErrorBody {
                    code: code.into(),
                    message: "m".into(),
                    approval: None,
                    reason: None,
                },
                AgentPeer::Unknown,
            )
        };
        assert!(matches!(e("locked"), AgentError::Locked));
        assert!(matches!(e("denied"), AgentError::Denied { detail: None }));
        assert_eq!(
            e("denied").to_string(),
            "承認されませんでした（取り消されたか、拒否されました）"
        );
        // 理由が付いていれば、エージェントの文を出す（制御文字は除く）
        let d = map_error(
            ErrorBody {
                code: "denied".into(),
                message: "承認の画面が 2 分で時間切れになりました\x1b[2J".into(),
                reason: Some("timeout".into()),
                approval: None,
            },
            AgentPeer::Unknown,
        );
        assert_eq!(
            d.to_string(),
            "承認されませんでした: 承認の画面が 2 分で時間切れになりました[2J"
        );
        assert!(matches!(e("not_found"), AgentError::KeyNotFound));
        let u = e("unlock_key_unavailable");
        assert_eq!(
            u.to_string(),
            "m",
            "分からない相手にはファイルの削除を案内しない"
        );
        assert!(e("locked").to_string().contains("serk unlock"));
        assert!(matches!(e("not_enrolled"), AgentError::NotEnrolled));
        assert!(matches!(
            e("approval_required"),
            AgentError::ApprovalRequired(None)
        ));
    }

    /// ブリッジの代わりに、決まった応答を返すシェルスクリプトを使う。
    #[cfg(target_os = "linux")]
    fn fake_bridge(dir: &Path, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join("fake-bridge.sh");
        std::fs::write(
            &path,
            format!("#!/bin/sh\n[ -n \"$FAKE_BRIDGE_PROBE\" ] && exit 0\n{script}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        // 並列のほかのテストが fork したとき、書き込み中のファイルの fd が子に一瞬残り、
        // 実行が ETXTBSY（Text file busy）になることがある。1 回実行できれば残りは無いので、
        // 実行できるまで試してから返す
        for _ in 0..200 {
            match Command::new(&path).env("FAKE_BRIDGE_PROBE", "1").status() {
                Ok(_) => break,
                Err(e) if e.raw_os_error() == Some(26) => {
                    std::thread::sleep(std::time::Duration::from_millis(5))
                }
                Err(e) => panic!("{e}"),
            }
        }
        path
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exit_codes_3_and_4_become_guidance() {
        let dir = crate::testing::TempDir::new();
        for (code, check) in [
            (
                3,
                (|e: &AgentError| matches!(e, AgentError::NotRunning)) as fn(&AgentError) -> bool,
            ),
            (4, |e| matches!(e, AgentError::OwnerMismatch)),
            (1, |e| matches!(e, AgentError::Bridge { code: Some(1), .. })),
        ] {
            let bridge = fake_bridge(dir.path(), &format!("echo 'msg' >&2; exit {code}"));
            let mut link = Link::new(bridge, None, Caller::default());
            let err = link.ping().unwrap_err();
            assert!(check(&err), "{code}: {err}");
        }
        let mut link = Link::new(dir.path().join("missing.exe"), None, Caller::default());
        assert!(matches!(link.ping().unwrap_err(), AgentError::Spawn { .. }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_bridge_process_serves_many_requests() {
        let dir = crate::testing::TempDir::new();
        // 起動の回数を数え、各行に id を写した応答を返す。
        let count = dir.path().join("count");
        let bridge = fake_bridge(
            dir.path(),
            &format!(
                "echo x >> '{}'\nwhile IFS= read -r line; do\n  id=$(printf '%s' \"$line\" | sed 's/.*\"id\":\\([0-9]*\\).*/\\1/')\n  printf '{{\"v\":1,\"id\":%s,\"ok\":true,\"result\":{{\"plaintext\":\"aGk=\",\"locked\":false}}}}\\n' \"$id\"\ndone",
                count.display()
            ),
        );
        let mut link = Link::new(bridge, None, Caller::default());
        for _ in 0..3 {
            let pt = link.decrypt("k", "i", Kind::Item(1), "env").unwrap();
            assert_eq!(pt.as_bytes(), b"hi");
        }
        assert!(!link.status().unwrap().locked);
        drop(link);
        assert_eq!(std::fs::read_to_string(count).unwrap().lines().count(), 1);
    }

    /// 承認を求める応答（`proof` があれば、ブリッジが署名を添えた形）。
    #[cfg(target_os = "linux")]
    fn approval_reply(with_proof: bool) -> String {
        let proof = if with_proof {
            r#","proof":{"nonce":"00112233445566778899aabbccddeeff","choice":"once","signature":"c2ln"}"#
        } else {
            ""
        };
        format!(
            r#"{{"v":2,"id":%s,"ok":false,"error":{{"code":"approval_required","message":"m","approval":{{"request":"{{}}","nonce":"00112233445566778899aabbccddeeff","choices":["once"],"expires_in_secs":120{proof}}}}}}}"#
        )
    }

    /// 1 行目に `first`、2 行目以降に `rest` を返すブリッジ。受けた行を `log` に書く。
    #[cfg(target_os = "linux")]
    fn scripted_bridge(dir: &Path, log: &Path, first: &str, rest: &str) -> PathBuf {
        fake_bridge(
            dir,
            &format!(
                "n=0\nwhile IFS= read -r line; do\n  n=$((n+1))\n  printf '%s\\n' \"$line\" >> '{}'\n  id=$(printf '%s' \"$line\" | sed 's/.*\"id\":\\([0-9]*\\).*/\\1/')\n  if [ $n -eq 1 ]; then printf '{}\\n' \"$id\"; else printf '{}\\n' \"$id\"; fi\ndone",
                log.display(),
                first.replace('%', "%%").replace("%%s", "%s"),
                rest.replace('%', "%%").replace("%%s", "%s"),
            ),
        )
    }

    /// 引数で動きを変えるブリッジ：`--service` で起動されたら各行に `service`、そうでなければ `user` を
    /// 返す（`%s` に id が入る）。起動の引数を `args` に、受けた行を `log` に書く。
    #[cfg(target_os = "linux")]
    fn mode_bridge(dir: &Path, log: &Path, args: &Path, service: &str, user: &str) -> PathBuf {
        let esc = |r: &str| r.replace('%', "%%").replace("%%s", "%s");
        fake_bridge(
            dir,
            &format!(
                "printf '%s\\n' \"$*\" >> '{}'\nif [ \"$1\" = \"--service\" ]; then reply='{}'; else reply='{}'; fi\nwhile IFS= read -r line; do\n  printf '%s\\n' \"$line\" >> '{}'\n  id=$(printf '%s' \"$line\" | sed 's/.*\"id\":\\([0-9]*\\).*/\\1/')\n  printf \"$reply\\n\" \"$id\"\ndone",
                args.display(),
                esc(service),
                esc(user),
                log.display(),
            ),
        )
    }

    #[cfg(target_os = "linux")]
    fn lines_of(p: &Path) -> Vec<String> {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// 鍵を確かめない古いエージェントには、平文を送る前に止める。user モードへ切り替えたあとも確かめる。
    #[cfg(target_os = "linux")]
    #[test]
    fn plaintext_is_not_sent_to_an_agent_that_does_not_check_the_key() {
        let old = r#"{"v":2,"id":%s,"ok":true,"result":{"pong":true,"vault_metadata":true}}"#;
        let old_user = r#"{"v":1,"id":%s,"ok":true,"result":{"pong":true}}"#;
        let not_enrolled =
            r#"{"v":2,"id":%s,"ok":false,"error":{"code":"not_enrolled","message":"x"}}"#;
        for (service, prepared) in [(old, false), (not_enrolled, true)] {
            for kind in [Kind::Item(1), Kind::History(1), Kind::VaultMetadata] {
                let dir = crate::testing::TempDir::new();
                let (log, args) = (dir.path().join("log"), dir.path().join("args"));
                let bridge = mode_bridge(dir.path(), &log, &args, service, old_user);
                let mut link = Link::service(bridge, None, Caller::default());
                // 前の `ping` では、新しいサービスだった
                (link.checks_current_metadata, link.vault_metadata) = (prepared, prepared);
                let error = link
                    .encrypt("t:v:x", "i", kind, b"plain-text", Some("current"))
                    .unwrap_err();
                assert!(matches!(error, AgentError::Unsupported(_)), "{error}");
                let user: Vec<_> = sent(&log)
                    .into_iter()
                    .filter(|line| !prepared || line["v"] == 1)
                    .collect();
                assert!(!user.is_empty());
                assert!(user.iter().all(|line| line.get("plaintext").is_none()));
            }
        }
    }

    #[test]
    fn oversized_metadata_is_refused_before_sending() {
        let mut link = Link::new("/nonexistent/bridge".into(), None, Caller::default());
        let metadata = "x".repeat(1024 * 1024);
        let plain = vec![0; 900 * 1024];
        let error = link
            .encrypt("t:v:x", "i", Kind::Item(1), &plain, Some(&metadata))
            .unwrap_err();
        assert!(matches!(error, AgentError::TooLargeWithMetadata));
        assert!(error.to_string().contains("説明を短く"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn service_link_starts_the_bridge_with_service_and_speaks_v2() {
        let dir = crate::testing::TempDir::new();
        let (log, args) = (dir.path().join("log"), dir.path().join("args"));
        let ok = r#"{"v":2,"id":%s,"ok":true,"result":{"locked":false}}"#;
        let bridge = mode_bridge(dir.path(), &log, &args, ok, "unused");
        // user モードに切り替えたあとに使うパイプの名前は、サービスモードのブリッジには渡さない
        let mut link = Link::service(bridge, Some(r"\\.\pipe\x".into()), Caller::default());
        assert!(link.is_service());
        assert!(!link.status().unwrap().locked);
        assert_eq!(lines_of(&args), ["--service"]);
        assert_eq!(sent(&log)[0]["v"], 2);
        assert!(link.is_service());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn not_enrolled_from_the_service_switches_to_user_mode_once() {
        let dir = crate::testing::TempDir::new();
        let (log, args) = (dir.path().join("log"), dir.path().join("args"));
        let not_enrolled =
            r#"{"v":2,"id":%s,"ok":false,"error":{"code":"not_enrolled","message":"m"}}"#;
        let ok = r#"{"v":1,"id":%s,"ok":true,"result":{"locked":true}}"#;
        let bridge = mode_bridge(dir.path(), &log, &args, not_enrolled, ok);
        let mut link = Link::service(bridge, Some(r"\\.\pipe\x".into()), Caller::default());
        assert!(link.status().unwrap().locked);
        assert!(!link.is_service());
        // サービスモードで 1 回、user モードのブリッジ（同じ実行ファイル、--service なし）で 1 回
        assert_eq!(lines_of(&args), ["--service", r"--pipe \\.\pipe\x"]);
        let lines = sent(&log);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            (lines[0]["v"].clone(), lines[1]["v"].clone()),
            (2.into(), 1.into())
        );
        assert_eq!(lines[1]["cmd"], "status");
        // 切り替えたあとの要求は、そのまま user モードで送る
        link.lock().unwrap();
        assert_eq!(lines_of(&args).len(), 2);
        assert_eq!(sent(&log).len(), 3);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ping_switches_to_user_mode_only_when_the_service_says_not_enrolled() {
        let dir = crate::testing::TempDir::new();
        let (log, args) = (dir.path().join("log"), dir.path().join("args"));
        let pong = |enrolled: &str| {
            format!(
                r#"{{"v":2,"id":%s,"ok":true,"result":{{"pong":true,"mode":"service"{enrolled}}}}}"#
            )
        };
        let user = r#"{"v":1,"id":%s,"ok":true,"result":{"pong":true}}"#;
        let bridge = mode_bridge(dir.path(), &log, &args, &pong(r#","enrolled":false"#), user);
        let mut link = Link::service(bridge, None, Caller::default());
        link.ping().unwrap();
        assert!(!link.is_service());
        assert_eq!(lines_of(&args), ["--service", ""]);

        // 登録されていれば（enrolled が true か無い）、サービスモードのまま
        for enrolled in [r#","enrolled":true"#, ""] {
            let dir = crate::testing::TempDir::new();
            let (log, args) = (dir.path().join("log"), dir.path().join("args"));
            let bridge = mode_bridge(dir.path(), &log, &args, &pong(enrolled), "unused");
            let mut link = Link::service(bridge, None, Caller::default());
            link.ping().unwrap();
            assert!(link.is_service(), "{enrolled}");
            assert_eq!(lines_of(&args), ["--service"]);
        }
        // user モードの接続は、enrolled: false を見ても切り替えない（切り替える先が無い）
        let dir = crate::testing::TempDir::new();
        let (log, args) = (dir.path().join("log"), dir.path().join("args"));
        let bridge = mode_bridge(
            dir.path(),
            &log,
            &args,
            "unused",
            &pong(r#","enrolled":false"#),
        );
        let mut link = Link::new(bridge, None, Caller::default());
        link.ping().unwrap();
        assert_eq!(lines_of(&args), [""]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ping_reports_creator_key_states_support() {
        let dir = crate::testing::TempDir::new();
        let (log, args) = (dir.path().join("log"), dir.path().join("args"));
        let pong = r#"{"v":2,"id":%s,"ok":true,"result":{"pong":true,"creator_key_states":true}}"#;
        let bridge = mode_bridge(dir.path(), &log, &args, pong, "unused");
        let mut link = Link::service(bridge, None, Caller::default());
        assert!(!link.supports_creator_key_states());
        link.ping().unwrap();
        assert!(link.supports_creator_key_states());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn service_mode_never_falls_back_to_user_mode_on_other_failures() {
        let dir = crate::testing::TempDir::new();
        // ブリッジの失敗（サービスが動いていない・所有者が違う・置き場所を確かめられない・ほか）
        for (code, check) in [
            (
                3,
                (|e: &AgentError| matches!(e, AgentError::ServiceNotRunning))
                    as fn(&AgentError) -> bool,
            ),
            (4, |e| matches!(e, AgentError::ServiceOwnerMismatch)),
            (
                5,
                |e| matches!(e, AgentError::ServiceBridge(m) if m == "msg"),
            ),
            (1, |e| matches!(e, AgentError::Bridge { code: Some(1), .. })),
        ] {
            let args = dir.path().join(format!("args{code}"));
            let bridge = fake_bridge(
                dir.path(),
                &format!(
                    "printf '%s\\n' \"$*\" >> '{}'; echo 'msg' >&2; exit {code}",
                    args.display()
                ),
            );
            let mut link = Link::service(bridge, None, Caller::default());
            let err = link.ping().unwrap_err();
            assert!(check(&err), "{code}: {err}");
            assert!(link.is_service());
            assert_eq!(lines_of(&args), ["--service"], "{code}");
        }
        // サービスのエラーの応答（not_enrolled 以外）でも切り替えない
        for code in [
            "locked",
            "denied",
            "internal",
            "bad_request",
            "unsupported_version",
        ] {
            let (log, args) = (dir.path().join("log"), dir.path().join(format!("a-{code}")));
            let reply = format!(
                r#"{{"v":2,"id":%s,"ok":false,"error":{{"code":"{code}","message":"m"}}}}"#
            );
            let bridge = mode_bridge(dir.path(), &log, &args, &reply, "unused");
            let mut link = Link::service(bridge, None, Caller::default());
            assert!(link.status().is_err());
            assert!(link.is_service(), "{code}");
            assert_eq!(lines_of(&args), ["--service"], "{code}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn set_policy_is_resent_once_with_the_same_body_and_the_signature() {
        let dir = crate::testing::TempDir::new();
        let log = dir.path().join("log");
        let ok = r#"{"v":2,"id":%s,"ok":true,"result":{"applied":true,"policy_version":3}}"#;
        let bridge = scripted_bridge(dir.path(), &log, &approval_reply(true), ok);
        let mut link = Link::service(bridge, None, Caller::default());
        let body = r#"{"vaults":{"v1":{"require_prompt_every_time":true}}}"#;
        assert_eq!(link.set_policy(body, Some(3)).unwrap(), 3);
        let lines = sent(&log);
        assert_eq!(lines.len(), 2);
        for l in &lines {
            assert_eq!(
                (l["v"].clone(), l["cmd"].clone()),
                (2.into(), "set_policy".into())
            );
            // 送り直しにも同じ本文と版番号を付ける
            assert_eq!(l["policy"], body);
            assert_eq!(l["policy_version"], 3);
        }
        assert!(lines[0].get("approval").is_none());
        assert_eq!(lines[1]["approval"]["choice"], "once");

        // 版番号を省略すれば送らない（サービスが今の版 + 1 を使う）
        let dir = crate::testing::TempDir::new();
        let log = dir.path().join("log");
        let bridge = scripted_bridge(dir.path(), &log, &approval_reply(true), ok);
        let mut link = Link::service(bridge, None, Caller::default());
        link.set_policy("{}", None).unwrap();
        assert!(sent(&log).iter().all(|l| l.get("policy_version").is_none()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn set_policy_is_refused_in_user_mode_and_never_falls_back() {
        // user モードの接続では、ブリッジを起動せずに断る
        let dir = crate::testing::TempDir::new();
        let mut link = Link::new(dir.path().join("missing.exe"), None, Caller::default());
        assert!(matches!(
            link.set_policy("{}", None).unwrap_err(),
            AgentError::ServiceModeOnly(_)
        ));
        // サービスが not_enrolled を返しても、user モードに切り替えて送り直さない
        let (log, args) = (dir.path().join("log"), dir.path().join("args"));
        let not_enrolled =
            r#"{"v":2,"id":%s,"ok":false,"error":{"code":"not_enrolled","message":"m"}}"#;
        let bridge = mode_bridge(dir.path(), &log, &args, not_enrolled, "unused");
        let mut link = Link::service(bridge, None, Caller::default());
        assert!(matches!(
            link.set_policy("{}", None).unwrap_err(),
            AgentError::NotEnrolled
        ));
        assert_eq!(lines_of(&args), ["--service"]);
        // 承認されなかった・古い版は、サービスの答えのまま返す（送り直さない）
        for (reply, check) in [
            (
                r#"{"v":2,"id":%s,"ok":false,"error":{"code":"denied","reason":"rejected","message":"m"}}"#,
                (|e: &AgentError| matches!(e, AgentError::Denied { .. }))
                    as fn(&AgentError) -> bool,
            ),
            (
                r#"{"v":2,"id":%s,"ok":false,"error":{"code":"bad_request","message":"版番号 1 は今のポリシーの版（2）以下なので、適用しません"}}"#,
                |e| matches!(e, AgentError::Other { code, message } if code == "bad_request" && message.contains("以下")),
            ),
        ] {
            let dir = crate::testing::TempDir::new();
            let log = dir.path().join("log");
            let bridge = scripted_bridge(dir.path(), &log, reply, "unused");
            let mut link = Link::service(bridge, None, Caller::default());
            let e = link.set_policy("{}", Some(1)).unwrap_err();
            assert!(check(&e), "{e}");
            assert_eq!(sent(&log).len(), 1);
        }
    }

    #[test]
    fn policy_bodies_are_checked_before_sending() {
        assert!(check_policy_body(br#"{"vaults":{"v1":{}},"unlock_timeout_secs":600}"#).is_ok());
        assert!(check_policy_body(b"{}").is_ok());
        assert!(check_policy_body(br#"{"default_vault":null,"vaults":{}}"#).is_ok());
        // 知らないキーの名前は、エラーの文に出さない
        let e = check_policy_body(br#"{"sk-secret-token":1}"#)
            .unwrap_err()
            .to_string();
        assert!(e.contains("知らないキーが 1 個"), "{e}");
        assert!(!e.contains("sk-secret-token"), "{e}");
        assert!(check_policy_body(&vec![b' '; MAX_POLICY_LEN]).is_err());
        let mut big = br#"{"vaults":{}}"#.to_vec();
        big.resize(MAX_POLICY_LEN, b' ');
        assert!(check_policy_body(&big).is_ok());
        big.push(b' ');
        let e = check_policy_body(&big).unwrap_err().to_string();
        assert!(e.contains("大きすぎます"), "{e}");
        for (bad, want) in [
            (&b""[..], "空"),
            (b"\xff", "UTF-8"),
            (b"{", "解釈できません"),
            (b"[]", "オブジェクト"),
            (br#"{"vault":{}}"#, "知らないキー"),
            (br#"{"vaults":[]}"#, "vaults"),
            (br#"{"vaults":null}"#, "vaults"),
            (br#"{"default_vault":true}"#, "default_vault"),
        ] {
            let e = check_policy_body(bad).unwrap_err().to_string();
            assert!(e.contains(want), "{e}");
        }
    }

    #[test]
    fn open_link_uses_only_the_service_bridge_when_the_service_is_registered() {
        let service = PathBuf::from("/mnt/c/Program Files/serk/serk-wsl-bridge.exe");
        test_mode::set(AgentMode::Service {
            bridge: service.clone(),
        });
        let link = open_link(Caller::default(), None, || -> anyhow::Result<PathBuf> {
            panic!("サービスモードでは user モードのブリッジを用意しない")
        })
        .unwrap();
        assert!(link.is_service());
        assert_eq!(link.bridge(), service);
        test_mode::set(AgentMode::User);
        let link = open_link(Caller::default(), None, || {
            Ok(PathBuf::from("/user/bridge.exe"))
        })
        .unwrap();
        assert!(!link.is_service());
        assert_eq!(link.bridge(), Path::new("/user/bridge.exe"));
    }

    #[test]
    fn sc_qc_output_decides_the_mode() {
        let ok = b"[SC] QueryServiceConfig SUCCESS\r\n\r\nSERVICE_NAME: serk-agent\r\n        TYPE               : 10  WIN32_OWN_PROCESS \r\n        BINARY_PATH_NAME   : \"C:\\Program Files\\serk\\serk-win-agent.exe\" service run\r\n        SERVICE_START_NAME : NT SERVICE\\serk-agent\r\n";
        assert_eq!(
            sc_qc_image_path(Some(0), ok).unwrap().as_deref(),
            Some(r#""C:\Program Files\serk\serk-win-agent.exe" service run"#)
        );
        // 「サービスが無い」（1060。interop は 8 ビットに切り詰めて 36）だけが user モード
        let missing =
            b"[SC] OpenService FAILED 1060:\r\n\r\n\x8ew\x92\xe8\x82\xb3\x82\xea\x82\xbd\r\n";
        assert_eq!(sc_qc_image_path(Some(36), missing).unwrap(), None);
        assert_eq!(sc_qc_image_path(Some(1060), missing).unwrap(), None);
        // ほかの失敗は、どれもエラー（user モードにしない）
        let denied = b"[SC] OpenService FAILED 5:\r\n\r\n";
        assert!(sc_qc_image_path(Some(5), denied).is_err());
        // 失敗の行が訳されていても、終了コードで見る（reg.exe での確かめは呼び出し側）
        assert_eq!(sc_qc_image_path(Some(36), b"").unwrap(), None);
        assert!(sc_qc_image_path(Some(1), missing).is_err());
        assert!(sc_qc_image_path(None, missing).is_err());
        // 登録はあるのに ImagePath を読めない
        assert!(sc_qc_image_path(Some(0), b"[SC] QueryServiceConfig SUCCESS\r\n").is_err());
        assert!(sc_qc_image_path(Some(0), b"        BINARY_PATH_NAME   : \r\n").is_err());
        assert!(sc_qc_image_path(Some(0), b"BINARY_PATH_NAME : C:\\\x8e\x52.exe\r\n").is_err());
        // 表示名などほかの欄が UTF-8 でなくても、ImagePath の行が読めれば読む
        let sjis_name = b"[SC] QueryServiceConfig SUCCESS\r\n        BINARY_PATH_NAME   : C:\\serk\\a.exe\r\n        DISPLAY_NAME       : \x83T\x81[\x83r\x83X\r\n";
        assert_eq!(
            sc_qc_image_path(Some(0), sjis_name).unwrap().as_deref(),
            Some(r"C:\serk\a.exe")
        );
    }

    #[test]
    fn windows_paths_map_to_drvfs_mounts_without_wslpath() {
        let mounts = "none /usr/lib/wsl/drivers 9p ro,dirsync,aname=drivers;fmask=222 0 0\n\
            C:\\134Program\\040Files\\134Docker /Docker/host 9p rw,aname=drvfs;path=C:\\Program Files\\Docker;uid=1000 0 0\n\
            C:\\134 /mnt/my\\040c 9p rw,noatime,aname=drvfs;path=C:\\;uid=1000;gid=1000 0 0\n\
            D:\\134 /mnt/d 9p rw,aname=drvfs;path=D:\\;uid=1000 0 0\n";
        assert_eq!(
            drvfs_path(mounts, r"C:\Windows\System32\sc.exe").unwrap(),
            Path::new("/mnt/my c/Windows/System32/sc.exe")
        );
        assert_eq!(
            drvfs_path(mounts, r"c:\Program Files\serk\serk-wsl-bridge.exe").unwrap(),
            Path::new("/mnt/my c/Program Files/serk/serk-wsl-bridge.exe")
        );
        assert_eq!(
            drvfs_path(mounts, r"D:\x.exe").unwrap(),
            Path::new("/mnt/d/x.exe")
        );
        // ドライブの根のマウントが無い・形の違うパス
        assert!(drvfs_path(mounts, r"E:\x.exe").is_err());
        for bad in [
            r"C:\a\..\x.exe",
            r"C:\a\\x.exe",
            r"C:/x.exe",
            r"\\srv\x.exe",
            "C:",
        ] {
            assert!(drvfs_path(mounts, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_service_must_be_registered_in_program_files_serk() {
        let out = b"\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\r\n    ProgramFilesDir    REG_SZ    C:\\Program Files\r\n\r\n";
        let pf = reg_sz_value(out, "ProgramFilesDir").unwrap();
        assert_eq!(pf, r"C:\Program Files");
        assert!(reg_sz_value(b"\x8ew\x92\xe8\r\n", "ProgramFilesDir").is_err());
        assert!(check_service_dir(r"C:\Program Files\serk", &pf).is_ok());
        assert!(check_service_dir(r"c:\program files\SERK", r"C:\Program Files\").is_ok());
        for bad in [
            r"C:\Users\u\serk",
            r"C:\Program Files\serk\bin",
            r"C:\Program Files",
        ] {
            assert!(check_service_dir(bad, &pf).is_err(), "{bad}");
        }
    }

    #[test]
    fn image_dir_accepts_only_unambiguous_absolute_exe_paths() {
        assert_eq!(
            image_dir(r#""C:\Program Files\serk\serk-win-agent.exe" service run"#).unwrap(),
            r"C:\Program Files\serk"
        );
        assert_eq!(
            image_dir(r"C:\serk\serk-win-agent.exe service run").unwrap(),
            r"C:\serk"
        );
        for bad in [
            r"%ProgramFiles%\serk\serk-win-agent.exe",
            r"\\server\share\serk-win-agent.exe",
            r"\\?\C:\serk\serk-win-agent.exe",
            r"C:\serk-win-agent.exe",
            r"C:\a\..\serk-win-agent.exe",
            r"C:/serk/serk-win-agent.exe",
            r#""C:\serk\serk-win-agent.exe"#,
            r"C:\serk\serk-win-agent.exex",
        ] {
            assert!(image_dir(bad).is_err(), "{bad}");
        }
    }

    #[cfg(target_os = "linux")]
    fn sent(log: &Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn approval_required_with_a_proof_is_resent_once_with_the_signature() {
        let dir = crate::testing::TempDir::new();
        let log = dir.path().join("log");
        let ok = r#"{"v":2,"id":%s,"ok":true,"result":{"unlocked":true}}"#;
        let bridge = scripted_bridge(dir.path(), &log, &approval_reply(true), ok);
        let mut link = Link::new(bridge, None, Caller::default())
            .with_protocol_version(SERVICE_PROTOCOL_VERSION);
        link.unlock().unwrap();
        let lines = sent(&log);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["v"], 2);
        assert!(lines[0].get("approval").is_none());
        // 送り直しは同じ要求に、ブリッジが添えた署名を付けたもの（id だけが変わる）
        assert_eq!(lines[1]["cmd"], "unlock");
        assert_eq!(
            lines[1]["approval"],
            serde_json::json!({"nonce":"00112233445566778899aabbccddeeff","choice":"once","signature":"c2ln"})
        );
        assert_ne!(lines[0]["id"], lines[1]["id"]);
        let mut a = lines[0].clone();
        let mut b = lines[1].clone();
        for v in [&mut a, &mut b] {
            let o = v.as_object_mut().unwrap();
            o.remove("id");
            o.remove("approval");
        }
        assert_eq!(a, b);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn approval_required_without_a_proof_or_twice_is_not_resent_again() {
        let dir = crate::testing::TempDir::new();
        // 署名が無い（ブリッジが古い・ヘルパーが無い）：送り直さない
        let log = dir.path().join("log1");
        let bridge = scripted_bridge(dir.path(), &log, &approval_reply(false), "unused");
        let mut link = Link::new(bridge, None, Caller::default())
            .with_protocol_version(SERVICE_PROTOCOL_VERSION);
        let e = link.unlock().unwrap_err();
        assert!(matches!(e, AgentError::ApprovalRequired(None)), "{e}");
        drop(link);
        assert_eq!(sent(&log).len(), 1);
        // 送り直しにも承認を求められた：3 回目は送らない
        let log = dir.path().join("log2");
        let bridge = scripted_bridge(
            dir.path(),
            &log,
            &approval_reply(true),
            &approval_reply(true),
        );
        let mut link = Link::new(bridge, None, Caller::default())
            .with_protocol_version(SERVICE_PROTOCOL_VERSION);
        let e = link.unlock().unwrap_err();
        assert!(matches!(e, AgentError::ApprovalRequired(None)), "{e}");
        drop(link);
        assert_eq!(sent(&log).len(), 2);
        // v1 の要求（user モード）・v1 の応答・相関 ID の無い応答に添えられた署名では送り直さない
        for (version, reply) in [
            (1, approval_reply(true)),
            (2, approval_reply(true).replace(r#""v":2"#, r#""v":1"#)),
            (2, approval_reply(true).replace(r#""id":%s,"#, "")),
        ] {
            let log = dir.path().join(format!("log-v{version}"));
            let _ = std::fs::remove_file(&log);
            let bridge = scripted_bridge(dir.path(), &log, &reply, "unused");
            let mut link =
                Link::new(bridge, None, Caller::default()).with_protocol_version(version);
            let e = link.unlock().unwrap_err();
            assert!(matches!(e, AgentError::ApprovalRequired(None)), "{e}");
            drop(link);
            assert_eq!(sent(&log).len(), 1, "{reply}");
        }
        // ほかのエラーは送り直さない
        let log = dir.path().join("log3");
        let bridge = scripted_bridge(
            dir.path(),
            &log,
            r#"{"v":2,"id":%s,"ok":false,"error":{"code":"denied","message":"m"}}"#,
            "unused",
        );
        let mut link = Link::new(bridge, None, Caller::default());
        assert!(matches!(
            link.unlock().unwrap_err(),
            AgentError::Denied { .. }
        ));
        drop(link);
        let lines = sent(&log);
        assert_eq!(lines.len(), 1);
        // 既定は v1（user モード）
        assert_eq!(lines[0]["v"], 1);
    }

    /// サービスの `unlock_key_unavailable` では、サービスが返した説明だけを出す。
    #[cfg(target_os = "linux")]
    #[test]
    fn service_unlock_key_error_shows_the_service_explanation() {
        let dir = crate::testing::TempDir::new();
        let explanation = "keys.json があるのに unlock-key.dpapi がありません。管理者が unlock-key.dpapi と keys.json と key-records.json を退避すると、次のロック解除で作り直します";
        let reply = format!(
            r#"{{"v":2,"id":%s,"ok":false,"error":{{"code":"unlock_key_unavailable","message":"{explanation}"}}}}"#
        );
        let bridge = scripted_bridge(dir.path(), &dir.path().join("log"), &reply, "unused");
        let mut link = Link::service(bridge, None, Caller::default());
        let err = link.ping().unwrap_err();
        assert_eq!(err.to_string(), explanation);
        assert!(!err.to_string().contains("削除して"));
    }

    /// user モードだと分かっているときだけ、今のファイル削除の案内を出す。
    #[cfg(target_os = "linux")]
    #[test]
    fn user_mode_unlock_key_error_keeps_the_existing_guidance() {
        let dir = crate::testing::TempDir::new();
        let reply =
            r#"{"v":1,"id":%s,"ok":false,"error":{"code":"unlock_key_unavailable","message":""}}"#;
        let bridge = scripted_bridge(dir.path(), &dir.path().join("log"), reply, "unused");
        let mut link = Link::new(bridge, None, Caller::default());
        let err = link.ping().unwrap_err();
        assert_eq!(
            err.to_string(),
            "user モードのエージェントのロック解除用の鍵を取り出せません。エージェントのデータのフォルダ\
             （%LOCALAPPDATA%\\serk\\agent）の unlock-key.dpapi と keys.json を削除してエージェントを起動し直し、\
             `serk unlock --rekey` で鍵を保存し直してください"
        );
    }

    /// `v` が無い古いエージェントや、要求と応答の版が合わない相手には、ファイルの削除を案内しない。
    #[cfg(target_os = "linux")]
    #[test]
    fn unknown_agent_unlock_key_error_never_advises_deleting_files() {
        for (service, version, reply) in [
            // `v` を返さない古いエージェント（user モードの要求）
            (
                false,
                1,
                r#"{"id":%s,"ok":false,"error":{"code":"unlock_key_unavailable","message":"古いエージェントの理由"}}"#,
            ),
            // `v` を返さない古いエージェント（サービスの要求）
            (
                true,
                SERVICE_PROTOCOL_VERSION,
                r#"{"id":%s,"ok":false,"error":{"code":"unlock_key_unavailable","message":""}}"#,
            ),
            // 要求と応答の版が合わない相手
            (
                false,
                1,
                r#"{"v":2,"id":%s,"ok":false,"error":{"code":"unlock_key_unavailable","message":""}}"#,
            ),
            (
                true,
                SERVICE_PROTOCOL_VERSION,
                r#"{"v":1,"id":%s,"ok":false,"error":{"code":"unlock_key_unavailable","message":""}}"#,
            ),
        ] {
            let dir = crate::testing::TempDir::new();
            let bridge = scripted_bridge(dir.path(), &dir.path().join("log"), reply, "unused");
            let mut link = if service {
                Link::service(bridge, None, Caller::default())
            } else {
                Link::new(bridge, None, Caller::default()).with_protocol_version(version)
            };
            let err = link.ping().unwrap_err();
            let text = err.to_string();
            assert!(!text.contains("削除して"), "{service} {version}: {text}");
            assert!(
                !text.contains("%LOCALAPPDATA%"),
                "{service} {version}: {text}"
            );
        }
    }

    #[test]
    fn batch_error_codes_become_actionable_refusals() {
        for code in [
            "batch_not_found",
            "batch_expired",
            "batch_mismatch",
            "batch_too_large",
            "batch_state",
        ] {
            let err = map_error(
                ErrorBody {
                    code: code.into(),
                    message: "raw".into(),
                    approval: None,
                    reason: None,
                },
                AgentPeer::Service,
            );
            let AgentError::BatchRefused(text) = &err else {
                panic!("{code}: {err:?}");
            };
            assert!(text.contains("バッチ"), "{code}: {text}");
            assert!(!text.contains("raw"), "{code}: {text}");
        }
        for cmd in [
            "batch_begin",
            "batch_manifest",
            "batch_approve",
            "batch_chunks",
            "batch_result",
            "batch_abort",
        ] {
            let err = unsupported(
                AgentError::Other {
                    code: "bad_request".into(),
                    message: "invalid request: unknown command".into(),
                },
                cmd,
            );
            assert!(
                matches!(err, AgentError::Unsupported("まとめての検索と一覧")),
                "{cmd}: {err:?}"
            );
        }
    }

    #[test]
    fn envelope_digest_matches_the_agent_domain() {
        let env = "v1:AAAA:BBBB:CCCC";
        assert_eq!(
            envelope_digest(env),
            serk_win_agent::approval::payload_digest("envelope", env.as_bytes())
        );
        assert_eq!(envelope_digest(env).len(), 64);
        assert!(
            envelope_digest(env)
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }

    #[test]
    fn batch_packing_respects_line_bytes_and_item_count() {
        let digests = vec!["a".repeat(64); MAX_CHUNK_ITEMS + 3];
        let ids: Vec<String> = (0..digests.len()).map(|i| format!("item-{i:04}")).collect();
        let entries: Vec<BatchManifestEntryArg<'_>> = ids
            .iter()
            .zip(&digests)
            .map(|(id, d)| BatchManifestEntryArg {
                item_id: id,
                revision: 1,
                sha256: d,
            })
            .collect();
        let lines: Vec<usize> = entries
            .iter()
            .map(serialized_len)
            .collect::<Result<_, _>>()
            .unwrap();
        let overhead = 500;
        let ranges = pack_chunks(
            entries.len(),
            &lines,
            overhead,
            MAX_BATCH_LINE,
            MAX_MANIFEST_BYTES,
            MAX_CHUNK_ITEMS,
            |i| {
                entries[i]
                    .item_id
                    .len()
                    .saturating_add(entries[i].sha256.len())
                    .saturating_add(48)
            },
        )
        .unwrap();
        assert_eq!(ranges.first().unwrap().0, 0);
        assert_eq!(ranges.last().unwrap().1, entries.len());
        for w in ranges.windows(2) {
            assert_eq!(w[0].1, w[1].0);
        }
        for (start, end) in ranges {
            assert!(end - start <= MAX_CHUNK_ITEMS);
            let mut line = overhead;
            let mut bytes = 0usize;
            for (n, e) in entries[start..end].iter().enumerate() {
                line += usize::from(n > 0) + lines[start + n];
                bytes += e.item_id.len() + e.sha256.len() + 48;
            }
            assert!(line <= MAX_BATCH_LINE, "{line}");
            assert!(bytes <= MAX_MANIFEST_BYTES, "{bytes}");
            // 実際の要求 1 行も上限以下
            let mut req = Req::new("batch_manifest");
            req.declared_caller = Some(DeclaredCaller {
                pid: u32::MAX,
                command: "x".repeat(200),
            });
            req.batch_id = Some("0123456789abcdef0123456789abcdef");
            req.chunk_index = Some(usize::MAX);
            req.entries = Some(BatchEntries::Manifest(entries[start..end].to_vec()));
            let encoded = encode_line(&req).unwrap();
            assert!(encoded.len() - 1 <= MAX_ITEM_LINE);
            assert!(encoded.len() - 1 <= MAX_BATCH_LINE);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn batch_query_capability_is_required_before_sending_commands() {
        let dir = crate::testing::TempDir::new();
        let agent = crate::testing::service::ServiceAgent::new(dir.path());
        agent.use_service();
        let mut link = Link::service(agent.script.clone(), None, Caller::default());
        link.ping().unwrap();
        assert!(link.batch_query);
        agent.hide_capability("batch_query");
        link.ping().unwrap();
        assert!(!link.batch_query);
        let items = [BatchItem {
            item_id: "i",
            revision: 1,
            envelope: "v1:AAAA:BBBB:CCCC",
        }];
        let err = link
            .batch_query_find_by_title("t:v:x", "v", "title", &items)
            .unwrap_err();
        assert!(
            matches!(err, AgentError::Unsupported("まとめての検索と一覧")),
            "{err:?}"
        );
        // タイトル長の検査より能力判定が先（入れ替えの案内が出る）。
        let long_title = "t".repeat(MAX_TITLE_LEN + 1);
        let err = link
            .batch_query_find_by_title("t:v:x", "v", &long_title, &items)
            .unwrap_err();
        assert!(
            matches!(err, AgentError::Unsupported("まとめての検索と一覧")),
            "{err:?}"
        );
        assert!(!agent.log().iter().any(|l| l.contains("batch_begin")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn batch_query_refuses_over_limit_before_sending_anything() {
        let dir = crate::testing::TempDir::new();
        let fake = crate::testing::FakeAgent::new(dir.path());
        let mut link = Link::new(fake.script.clone(), None, Caller::default());
        link.ping().unwrap();
        let items = vec![
            BatchItem {
                item_id: "i",
                revision: 1,
                envelope: "v1:AAAA:BBBB:CCCC",
            };
            MAX_BATCH_ITEMS + 1
        ];
        let err = link
            .batch_query_list_metadata("t:v:x", "v", &items)
            .err()
            .unwrap();
        let AgentError::BatchRefused(text) = &err else {
            panic!("{err:?}");
        };
        assert!(
            text.contains("100,000") && text.contains("ID を指定して"),
            "{text}"
        );
        assert!(!fake.log().iter().any(|l| l.starts_with("batch_begin")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn batch_too_large_aborts_and_guides_to_read_by_id() {
        let dir = crate::testing::TempDir::new();
        let fake = crate::testing::FakeAgent::new(dir.path());
        fake.fail_with("user", "batch_chunks", "batch_too_large");
        let mut link = Link::new(fake.script.clone(), None, Caller::default());
        link.ping().unwrap();
        let items = [BatchItem {
            item_id: "i",
            revision: 1,
            envelope: "v1:AAAA:BBBB:CCCC",
        }];
        let err = link
            .batch_query_find_by_title("t:v:x", "v", "title", &items)
            .err()
            .unwrap();
        let AgentError::BatchRefused(text) = &err else {
            panic!("{err:?}");
        };
        assert!(text.contains("ID を指定して"), "{text}");
        assert!(
            fake.log().iter().any(|l| l.starts_with("batch_abort")),
            "{:?}",
            fake.log()
        );
    }

    /// 本物の常駐サービスに 200 件を渡し、承認 1 回で検索・一覧が終わることを確かめる。
    #[cfg(target_os = "linux")]
    #[test]
    fn batch_query_uses_one_approval_for_200_items() {
        let dir = crate::testing::TempDir::new();
        let agent = crate::testing::service::ServiceAgent::new(dir.path());
        agent.use_service();
        agent
            .service
            .install_policy(1, br#"{"vaults":{"v":{"require_prompt_every_time":true}}}"#)
            .unwrap();
        let mut link = Link::service(agent.script.clone(), None, Caller::default());
        link.unlock().unwrap();
        let vk = serk_core::generate_vault_key().unwrap();
        link.store_key("t:v:x", "v", &vk, true).unwrap();
        agent.take_approvals();

        let mut items = Vec::new();
        let mut envelopes = Vec::new();
        for i in 0..200 {
            let title = if i == 137 { "target" } else { "other" };
            let mut payload = serk_core::ItemPayload::new("secret_bundle", title);
            payload.tags.push("tag".into());
            let env = serk_core::encrypt_item(&vk, "v", &format!("i{i:03}"), 1, &payload)
                .unwrap()
                .to_string();
            envelopes.push(env);
        }
        let ids: Vec<String> = (0..200).map(|i| format!("i{i:03}")).collect();
        for (i, env) in envelopes.iter().enumerate() {
            items.push(BatchItem {
                item_id: &ids[i],
                revision: 1,
                envelope: env,
            });
        }

        let found = link
            .batch_query_find_by_title("t:v:x", "v", "target", &items)
            .unwrap();
        let BatchFindResult::Found { item_id, plaintext } = found else {
            panic!("{found:?}");
        };
        assert_eq!(item_id, "i137");
        let parsed: serk_core::ItemPayload = serde_json::from_slice(plaintext.as_bytes()).unwrap();
        assert_eq!(parsed.title, "target");
        assert_eq!(agent.take_approvals(), ["batch_approve"]);

        let metas = link
            .batch_query_list_metadata("t:v:x", "v", &items)
            .unwrap();
        assert_eq!(metas.len(), 200);
        assert_eq!(metas[137].1.title, "target");
        assert_eq!(metas[137].1.tags, ["tag"]);
        assert_eq!(agent.take_approvals(), ["batch_approve"]);
    }
}
