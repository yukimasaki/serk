//! エージェントと CLI（WSL2 側はブリッジ経由）のあいだの IPC プロトコル（user モードは v1、サービスモードは v2）。
//!
//! # フレーミング
//!
//! NDJSON（1 行 = 1 つの JSON）。1 行の上限は [`MAX_LINE_BYTES`]（2 MiB + 16 KiB）。上限を超えた行は
//! 改行まで読み捨て、その行にだけ `bad_request` を 1 回返す（[`crate::framing`]）。
//!
//! # 版
//!
//! リクエストには必ず `"v": 1` を入れる。無い、または対応していない版なら
//! `unsupported_version` を返す。レスポンスにも `"v"` を入れる。
//!
//! サービスモード（ADR 0011）のサービスは `"v": 2` だけを受け付ける。v2 は v1 に次を足したもの。
//!
//! - 承認が要る要求には、`approval_required` のエラーと承認の要求（`error.approval`）を返す
//!   （[`crate::approval`]）。クライアントは、同じ要求に `approval`（`nonce`・`choice`・`signature`）を
//!   付けて送り直す。v1 の要求に `approval` があれば `bad_request`
//! - 承認の鍵を登録していない利用者には、`ping` 以外のすべてに `not_enrolled` を返す
//! - サービスモードで使えないコマンド（`approve_policy`）には `unsupported` を返す
//! - ポリシーは `set_policy` で変える（サービスモードだけ。user モードは `unsupported`）。本文
//!   （`policy`、`policy.json` の中身の文字列）を送ると、本文の SHA-256 と新しい版番号を対象にした承認の
//!   要求が返る。署名を付けて同じ要求を送り直すと、今の版より大きい版番号のときだけ適用する
//! - ブラウザ拡張に鍵を渡す Vault は `set_extension_vaults` で変える（サービスモードだけ。ADR 0014 の 9-3）。
//!   変更後のポリシーは常駐サービスが作り、増える Vault のメタデータの名前も、預かっている鍵で復号した
//!   ものだけを承認の画面に出す
//!
//! ```text
//! → {"v":1,"id":1,"cmd":"ping"}
//! ← {"v":1,"id":1,"ok":true,"result":{"pong":true,...}}
//! → {"v":1,"id":2,"cmd":"decrypt","key_id":"dev","item_id":"db","envelope":"v1:..."}
//! ← {"v":1,"id":2,"ok":false,"error":{"code":"locked","message":"..."}}
//! ```
//!
//! # 秘密の値の扱い
//!
//! Vault 鍵はエージェントの外に出さない（ADR 0004）。CLI は `store_key` で Vault 鍵を預け、
//! 以後は承認された 1 つのエンベロープの `decrypt` / `encrypt` の結果だけを受け取る。
//!
//! 秘密の値（`material`・`plaintext`）は base64 で受け取り、汎用の JSON ツリー
//! （`serde_json::Value`）に置かずに、破棄時にゼロ化する [`SecretString`] に直接入れる。
//! 秘密のフィールドは `RawValue` で展開前の表記のまま受け取り、エスケープ（`\`）を含む表記は断る。
//! エスケープを展開すると、`serde_json` がゼロ化されない内部バッファに値を書くため。
//! base64 の文字はエスケープを要しない。エラーの文に入力の中身を写さない。

use std::fmt;

use serde::de::{Deserializer, IgnoredAny};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use serk_core::local_transfer::ServerAccount;
use zeroize::Zeroizing;

use serk_core::envelope::MAX_VAULT_METADATA_ENVELOPE_LEN;
pub use serk_core::envelope::{envelope_len, max_plaintext_for_envelope};

use crate::approval::{
    ApprovalChallenge, ApprovalProof, MAX_CHOICE_LEN, MAX_SIGNATURE_LEN, NONCE_LEN,
};

/// プロトコルの版。互換性の無い変更をしたら上げる（コマンドやフィールドを足すだけなら上げない）。
pub const PROTOCOL_VERSION: u32 = 1;
/// サービスモードのプロトコルの版（ADR 0011）。
pub const SERVICE_PROTOCOL_VERSION: u32 = 2;
/// エンベロープ（暗号文の文字列）の上限（バイト）。サーバがアイテムの暗号文に受け付ける上限
/// （`serk-server` の `MAX_ITEM_ENVELOPE_LEN`、1.5 MiB）と同じにする。
pub const MAX_ENVELOPE_LEN: usize = 1536 * 1024;
/// 1 行のうち、エンベロープか平文（base64）以外の部分（キー名・ID・申告・理由）に見込む余裕。
/// ID と申告の上限（`MAX_ID_LEN`・`MAX_ITEM_ID_LEN`・`MAX_TEXT_LEN`）を、すべて `\uXXXX` で
/// 書いた（6 倍に膨らんだ）ときでも収まる大きさにする。
pub const LINE_OVERHEAD: usize = 16 * 1024;
/// 1 行（リクエスト・レスポンスとも）の上限。改行を含まない。
///
/// 最大のエンベロープ（`decrypt` の要求と `encrypt` の応答）と、最大の平文の base64
/// （`encrypt` の要求と `decrypt` の応答。エンベロープより短い）が 1 行に収まる大きさ。`encrypt` の要求には
/// Vault のメタデータも入るので、両方が上限に近いと収まらない（CLI が、送る前に説明を短くするよう案内する）。
pub const MAX_LINE_BYTES: usize = MAX_VAULT_METADATA_ENVELOPE_LEN + LINE_OVERHEAD;
const MAX_ITEM_LINE_BYTES: usize = MAX_ENVELOPE_LEN + LINE_OVERHEAD;
/// `vault_id`・`key_id` の上限（バイト）。
pub const MAX_ID_LEN: usize = 128;
/// `item_id` の上限（バイト）。
pub const MAX_ITEM_ID_LEN: usize = 256;
/// `intent`・`declared_caller.command` の上限（バイト）。
pub const MAX_TEXT_LEN: usize = 512;
/// Vault 鍵の長さ（`store_key` の `material` を base64 から解いたあとのバイト数）。
pub const VAULT_KEY_LEN: usize = 32;
/// `encrypt` の平文と `decrypt` の結果の上限（バイト）。暗号化したエンベロープが
/// [`MAX_ENVELOPE_LEN`] に収まる最大の大きさ（1,179,591 バイト、約 1.12 MiB）。
pub const MAX_PLAINTEXT_LEN: usize = max_plaintext_for_envelope(MAX_ENVELOPE_LEN);
/// 1 回の要求に指定する鍵 ID の数の上限。
pub const MAX_KEY_IDS: usize = 1024;

/// 1 回のバッチで扱うアイテムの数の上限（ADR 0008 のアカウント上限）。
pub const MAX_BATCH_ITEMS: usize = 100_000;
/// `batch_manifest` の 1 チャンクの合計バイト上限。
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// `batch_manifest` / `batch_chunks` の 1 チャンクの件数上限。
pub const MAX_CHUNK_ITEMS: usize = 512;
/// `batch_chunks` の 1 チャンクの暗号文の合計バイト上限。
pub const MAX_CHUNK_BYTES: usize = MAX_ENVELOPE_LEN;
/// バッチの要求 1 行の実バイト上限（申告と JSON の余裕を 2 KiB 確保する）。
pub const MAX_BATCH_LINE_BYTES: usize = MAX_ITEM_LINE_BYTES - 2048;
/// `batch_result` の 1 ページの件数上限。
pub const MAX_PAGE_ENTRIES: usize = 512;
/// `batch_result` の 1 ページのバイト上限（1 応答を必ず `MAX_LINE_BYTES` 以下に収める）。
pub const MAX_PAGE_BYTES: usize = MAX_LINE_BYTES - LINE_OVERHEAD - 4096;
/// 検索対象のタイトルの長さ上限（バイト）。
pub const MAX_TITLE_LEN: usize = 1024;
/// メタ情報のタグ 1 つの長さ上限（バイト）。
pub const MAX_TAG_LEN: usize = 1024;
/// メタ情報のタグの数の上限。
pub const MAX_TAGS: usize = 64;

/// バッチで行う処理の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchMode {
    /// タイトルで 1 件を探す（重複時は ID 一覧のみ）。
    FindByTitle,
    /// ID・タイトル・種別・タグだけを一覧する。
    ListMetadata,
}

impl BatchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            BatchMode::FindByTitle => "find_by_title",
            BatchMode::ListMetadata => "list_metadata",
        }
    }
}

/// `batch_manifest` の 1 件（事前ハッシュ）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchManifestEntry {
    pub item_id: String,
    pub revision: u64,
    /// [`crate::approval::payload_digest`] の `"envelope"` の値（64 桁の小文字 16 進）。
    pub sha256: String,
}

/// `batch_chunks` の 1 件（エスケープの無いエンベロープを [`SecretString`] で保持する）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchChunkEntry {
    pub item_id: String,
    pub revision: u64,
    /// エンベロープの本文（引用符を除いた表記）。
    pub envelope: SecretString,
}

/// base64（パディングあり）にしたときの長さ。
pub const fn base64_len(n: usize) -> usize {
    n.div_ceil(3) * 4
}

/// 承認を求める操作の種別。承認ダイアログに表示する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Read,
    Write,
}

impl Operation {
    /// 承認ダイアログに出す呼び名。
    pub fn label(self) -> &'static str {
        match self {
            Operation::Read => "読み取り",
            Operation::Write => "書き込み",
        }
    }
}

/// `encrypt` / `decrypt` で扱うレコードの種別（AAD に入る）。
///
/// Vault 鍵のラップ（`vault-key`）は受け付けない。エージェントに別の鍵を取り出させないため。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    #[default]
    Item,
    History,
    VaultMetadata,
}

impl RecordKind {
    pub const fn max_envelope_len(self) -> usize {
        match self {
            Self::VaultMetadata => MAX_VAULT_METADATA_ENVELOPE_LEN,
            Self::Item | Self::History => MAX_ENVELOPE_LEN,
        }
    }

    pub const fn max_plaintext_len(self) -> usize {
        max_plaintext_for_envelope(self.max_envelope_len())
    }

    /// 暗号化と復号に使う AAD。現行のアイテムも履歴も版番号を含める
    /// （ADR 0006 / 0008、serk-core の `Aad::item` / `Aad::revision`）。
    pub fn aad(self, vault_id: &str, item_id: &str, revision: u64) -> serk_core::Aad {
        match self {
            RecordKind::Item => serk_core::Aad::item(vault_id, item_id, revision),
            RecordKind::History => serk_core::Aad::revision(vault_id, item_id, revision),
            RecordKind::VaultMetadata => serk_core::Aad::vault_metadata(vault_id),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RecordKind::Item => "アイテム",
            RecordKind::History => "アイテムの履歴",
            RecordKind::VaultMetadata => "メタデータ",
        }
    }
}

/// WSL 側の呼び出し元が自分で書いて送る情報。
///
/// エージェントからは確かめられない**自己申告**で、承認ダイアログには「申告」と明示して出す。
/// エージェントが確かめられるのは、パイプの相手（Windows 側のブリッジ）の PID とトークンだけ。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredCaller {
    /// WSL 側のプロセスの PID（申告）。
    #[serde(default)]
    pub pid: Option<u32>,
    /// WSL 側のコマンド（申告）。
    #[serde(default)]
    pub command: Option<String>,
}

/// 秘密の文字列。`Debug` に中身を出さず、破棄時にゼロ化する。
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// 秘密のフィールドの展開前の表記（`"..."`）から、エスケープを含まない中身を借用する。
fn raw_string_inner<'a>(raw: &'a RawValue, field: &'static str) -> Result<&'a str, String> {
    raw.get()
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .filter(|inner| !inner.contains('\\'))
        .ok_or_else(|| format!("{field} must be a JSON string without escapes"))
}

/// 秘密のフィールドの展開前の表記から、エスケープを含まない中身だけを取り出す。
fn secret_from_raw(raw: &RawValue, field: &'static str) -> Result<SecretString, String> {
    Ok(SecretString::new(raw_string_inner(raw, field)?.to_owned()))
}

/// `forget_keys` で消す鍵の指定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySelector {
    /// `key_id` の一覧。
    Ids(Vec<String>),
    /// この前置き（`:` で終わる）で始まる `key_id` のすべて。CLI はアカウントの識別子
    /// （`<識別子>:`）を渡し、そのアカウントの鍵をまとめて消す。
    Prefix(String),
}

impl KeySelector {
    /// `key_id` が対象か。
    pub fn matches(&self, key_id: &str) -> bool {
        match self {
            KeySelector::Ids(ids) => ids.iter().any(|i| i == key_id),
            KeySelector::Prefix(p) => key_id.starts_with(p.as_str()),
        }
    }
}

/// 承認つきの操作に共通する、呼び出し元の申告と許可の求め方。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallerContext {
    pub declared_caller: Option<DeclaredCaller>,
    /// 呼び出し元が示す理由（`--intent`）。承認ダイアログに表示する。
    pub intent: Option<String>,
    /// 時間付き許可を求める秒数。省略か 0 なら「今回のみ」だけを提示する。
    /// 時間付きにするかは、利用者が承認画面で選ぶ。
    pub grant_secs: Option<u64>,
}

/// CLI からエージェントへの要求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// 生存確認。Windows Hello のダイアログは出さない。
    Ping,
    /// ロック状態と、解錠の残り時間を返す。
    Status {
        /// 名前を控えていない Vault を返すアカウントの識別子（#414）。
        account_tag: Option<String>,
    },
    /// 解錠中に指定した鍵をすべて保持しているか返す。鍵や Vault のメタデータは返さない。
    CheckKeys {
        key_ids: Vec<String>,
    },
    /// 解錠中に、`vault_id` の鍵の `key_id` をすべて返す（アカウントの識別子・種別・世代を問わない）。
    /// 残っている鍵を消すときに、`forget_keys` に渡す一覧を作るため。
    VaultKeyIds {
        vault_id: String,
    },
    CreatorSetup {
        account: serk_core::vault_creation::CreatorServiceAccount,
    },
    BeginVaultCreation {
        request: Box<serk_core::vault_creation::NewVaultRequest>,
        resume_existing: bool,
    },
    CommitVaultCreation {
        account: serk_core::vault_creation::CreatorServiceAccount,
        draft: Box<serk_core::vault_creation::CreatedVault>,
        server_generation: i64,
        receipt: String,
    },
    CreatedVaultMetadata {
        key_id: String,
        envelope: String,
        ctx: CallerContext,
    },
    /// サービス内の署名公開鍵と、登録専用チャレンジへの署名を返す。
    CreatorEnrollment {
        account_id: String,
        nonce: [u8; 32],
    },
    /// サービスが登録した署名鍵一覧の確認値を読む。
    CreatorCheckpoint {
        scope: serk_core::local_transfer::Scope,
        request_id: Option<String>,
    },
    LocalCheckpointOffer {
        origin: String,
        request_id: String,
    },
    LocalPair {
        origin: String,
        account_id: String,
        account_tag: String,
        material: SecretString,
        replace: bool,
    },
    /// WebUI とサービスのペアリングを始める（#277。CLI だけが送れ、ホストは受け付けない）。
    /// 要求の ID・サービスの使い捨て公開鍵 B・期限を返す。
    LocalPairBegin {
        origin: String,
        account_id: String,
        account_tag: String,
        replace: bool,
    },
    /// ペアリングの C（WebUI の A と rA への約束）を受け取り、rB を返す（#277。ホスト経由の WebUI だけ）。
    PairCommit {
        origin: String,
        request_id: String,
        commitment: String,
    },
    /// ペアリングの A と rA を明かす（#277）。証明なしなら確認コードを入れた承認の要求を返し、
    /// 承認の署名つきなら確かめて WebUI のペアリング鍵を登録する。
    PairReveal {
        origin: String,
        request_id: String,
        browser_public: String,
        browser_random: String,
    },
    /// ペアリングの要求を取り消す（#277）。
    PairCancel {
        origin: String,
        request_id: String,
    },
    /// ペアリングの要求の状態（`pending`・`paired`・`gone`）を返す（#277。CLI だけ）。
    LocalPairStatus {
        request_id: String,
    },
    LocalTransferBegin {
        scope: serk_core::local_transfer::Scope,
        account_tag: String,
        vault_deposit: bool,
    },
    /// 確認値または受取先の登録で、署名鍵 ID ごとの状態も運ぶ要求を始める（CLI 用）。
    /// サービスが記録から署名鍵 ID を埋めてから要求を作る。
    BeginCreatorKeyStates {
        scope: serk_core::local_transfer::Scope,
        account_tag: String,
        /// CLI がサーバの一覧から読み、状態を聞く署名鍵 ID（記録に無い別 PC の鍵を含む）。
        signer_ids: Vec<String>,
    },
    /// 拡張の止めた画面から、確認値の登録の要求を始める（ADR 0020 の `checkpoint_begin`）。
    CheckpointBegin {
        origin: String,
        account_id: String,
        account_key_id: String,
    },
    LocalTransferFinish {
        reply: serk_core::local_transfer::Reply,
        checkpoint_origin: Option<String>,
    },
    LocalTransferCommit {
        request_id: String,
    },
    /// Windows Hello で本人確認し、ローカルのアンロック鍵を DPAPI から取り出して解錠する。
    Unlock,
    /// ロックし、メモリ上の鍵とグラントをゼロ化する。
    Lock,
    /// 起動時に読んだポリシーの中身を承認ダイアログに出し、承認されたらアンロック鍵で MAC を付ける。
    /// MAC が無い・合わないポリシーは使わず、全 Vault を都度承認として扱う。
    ///
    /// `names` は、CLI が端末鍵で暗号化した Vault の名前の一覧。エージェントの中で復号して要約の
    /// 文面にだけ使い、復号した名前は応答に返さない。名前は CLI の申告として扱う（確かめられない）。
    ///
    /// `upcoming` は、CLI がこのあと預ける Vault の ID と名前（初めてのログインで、鍵を預ける前に
    /// 承認を求めるとき。#64）。要約の件数と上限に含める。どちらも CLI の申告として扱う。
    ApprovePolicy {
        names: Option<SealedNames>,
        upcoming: Vec<DeclaredVault>,
    },
    /// Vault の操作を承認してもらう（高機密 Vault では毎回 Windows Hello を求める）。
    Authorize {
        vault_id: String,
        item_id: Option<String>,
        operation: Operation,
        ctx: CallerContext,
    },
    /// Vault 鍵を預ける。解錠中だけ受け付け、Vault への書き込みとして承認を求める。
    StoreKey {
        key_id: String,
        vault_id: String,
        /// Vault 鍵（base64、32 バイト）。
        material: SecretString,
        /// 真なら、アンロック鍵で封印してディスクにも保存する（次回の解錠で戻る）。
        persist: bool,
        ctx: CallerContext,
    },
    /// 預けた Vault 鍵で 1 つのエンベロープを復号し、平文だけを返す。読み取りとして承認を求める。
    Decrypt {
        key_id: String,
        item_id: String,
        record_kind: RecordKind,
        /// アイテムの版番号（現行のアイテムはサーバの `revision`、履歴は `revision_number`）。
        revision: u64,
        envelope: String,
        ctx: CallerContext,
    },
    /// 預けた Vault 鍵で 1 つの平文を暗号化し、エンベロープを返す。書き込みとして承認を求める。
    ///
    /// Vault の鍵では、その鍵で `current_metadata` を開けるときだけ暗号化する（ADR 0011）。
    Encrypt {
        key_id: String,
        item_id: String,
        record_kind: RecordKind,
        /// アイテムの版番号（現行のアイテムはサーバの `revision`、履歴は `revision_number`）。
        revision: u64,
        /// 平文（base64）。
        plaintext: SecretString,
        /// 呼び出し側が見ている、Vault の今のメタデータのエンベロープ。端末鍵のときだけ省ける。
        current_metadata: Option<String>,
        ctx: CallerContext,
    },
    /// 預けた鍵を、メモリと封印した鍵のファイル（`keys.json`）の両方から消す。
    /// 解錠中に高機密 Vault の鍵を含むときは、書き込みとして承認を求める。
    /// ロック中は、ファイルからだけ消す（承認は求めない）。
    ForgetKeys {
        selector: KeySelector,
        ctx: CallerContext,
    },
    /// メモリ上の鍵をゼロ化してエージェントを終了する。
    Shutdown,
    /// ポリシーを変える（サービスモードだけ。ADR 0011 の 4）。1 回目は承認の要求を返し、署名つきの
    /// 送り直しで、署名した本文と同じ本文・今の版より大きい版番号のときだけ適用する。
    ///
    /// `version` は適用する版番号。省略すると今の版 + 1。
    SetPolicy {
        policy: String,
        version: Option<u64>,
    },
    /// 指定された Vault を、現在のポリシーの上で都度承認にする（サービスモードだけ）。
    SetPolicyFromMarks {
        /// 印を付けた CLI の設定の、サーバとアカウント（鍵の ID を作るのに使う。#368）。
        account: ServerAccount,
        account_tag: String,
        vaults: Vec<ExtensionVaultRef>,
    },
    /// ブラウザ拡張に鍵を渡す Vault を増やす・減らす（サービスモードだけ。ADR 0014 の 9-3）。
    ///
    /// 変更後のポリシーは常駐サービスが現行から作る。1 回目は承認の要求を返し、署名つきの送り直しで、
    /// 署名した本文・元の版・次の版・増える Vault の鍵と同じ条件のときだけ保存する。
    SetExtensionVaults {
        /// 増やす Vault のサーバとアカウント（#368）。減らすだけの要求では無くてもよい。
        account: Option<ServerAccount>,
        add: Vec<ExtensionVaultAdd>,
        remove: Vec<String>,
    },
    /// ブラウザ拡張のための状態（サービスモードだけ。ADR 0014 の 6）：ロックしているか、ロックと解錠の
    /// 世代、ポリシーの版、拡張に出す Vault の ID。承認は求めない（秘密の値を含まない）。
    ExtensionStatus,
    /// ブラウザ拡張に Vault の鍵を渡す（サービスモードだけ。ADR 0014 の 6）。`recipient`（拡張の使い捨ての
    /// X25519 の公開鍵）・`request_nonce`・`vaults` を含む要求全体に Windows Hello で署名させ、署名の対象に
    /// 書かれた公開鍵で、ポリシーで拡張に出す Vault の鍵だけを包んで返す。ロック中なら、同じ承認で
    /// 常駐エージェントも解錠する。
    ExtensionUnlock {
        recipient: [u8; EXTENSION_RECIPIENT_LEN],
        request_nonce: String,
        vaults: Vec<ExtensionVaultRef>,
        /// 形 2（ADR 0014 の 9-2）で渡す Vault の ID。承認の署名の対象には入れない
        /// （中継の途中で書き換えられても、`:c:` の鍵が渡らないか、拡張が開けないかのどちらかになる）。
        v2_vault_ids: Vec<String>,
        /// 鍵を使う相手（拡張のログイン中のサーバとアカウント。#368）。申告の値なので、承認の画面に出して
        /// 署名の対象に入れ、形 3 の AAD にも入れる。渡す鍵も、この相手のものだけから選ぶ。
        account: ServerAccount,
    },
    /// バッチ検索・一覧を予約する（承認なし）。
    BatchBegin {
        key_id: String,
        vault_id: String,
        batch_mode: BatchMode,
        target_title: Option<String>,
        item_count: usize,
    },
    /// `(item_id, revision, SHA-256(envelope))` の一覧をチャンクで登録し、封印する（承認なし）。
    BatchManifest {
        batch_id: String,
        chunk_index: usize,
        entries: Vec<BatchManifestEntry>,
    },
    /// 封印済みの一覧に対して承認を得る（承認あり）。
    BatchApprove {
        batch_id: String,
        ctx: CallerContext,
    },
    /// 暗号文のチャンクを送り、照合・復号・絞り込みを実行する（承認済みのバッチのみ）。
    BatchChunks {
        batch_id: String,
        chunk_index: usize,
        entries: Vec<BatchChunkEntry>,
    },
    /// 結果を 1 ページずつ取り出す。
    BatchResult {
        batch_id: String,
        offset: usize,
    },
    /// バッチを破棄してゼロ化する。
    BatchAbort {
        batch_id: String,
    },
}

/// `extension_unlock` に相手が無いときの文。相手を送らない古い拡張からの要求で起きる。
pub const EXTENSION_UPDATE_REQUIRED: &str = "拡張機能を更新してください";
/// CLI の要求に相手が無いときの文。相手を送らない古い CLI からの要求で起きる。
pub const CLI_UPDATE_REQUIRED: &str = "serk の CLI を更新してください";

/// 拡張の受取先の公開鍵（X25519）の長さ。
pub const EXTENSION_RECIPIENT_LEN: usize = 32;
/// 拡張の要求のノンスの長さ（16 進の文字数）。
pub const EXTENSION_NONCE_HEX_LEN: usize = 32;
/// `extension_unlock` で一度に求められる Vault の数の上限（ポリシーの上限と同じ）。
pub const MAX_EXTENSION_UNLOCK_VAULTS: usize = crate::policy::MAX_EXTENSION_VAULTS;

/// 拡張が鍵を求める Vault：ID と、拡張が同期で確かめた作成世代・鍵の世代。
///
/// 常駐エージェントは、この 3 つで CLI が預けた鍵（`key_id` に作成世代と鍵の世代が入っている）を探し、
/// 包むときの AAD にも入れる。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionVaultRef {
    pub vault_id: String,
    pub generation: u64,
    pub key_epoch: u64,
}

/// `set_extension_vaults` で拡張に出す Vault を増やすときの 1 件（ADR 0014 の 9-3）。
///
/// Vault の名前は CLI の申告を使わない。`metadata_ciphertext`（`vault_metadata` の AAD で暗号化した
/// エンベロープ）を、常駐サービスが預かっている鍵で復号して得る。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionVaultAdd {
    /// Vault の ID。
    pub vault_id: String,
    /// 作成世代。
    pub generation: u64,
    /// 鍵の世代。
    pub key_epoch: u64,
    /// Vault のメタデータのエンベロープ（base64）。`item_id` を空、版番号を 0 にした
    /// `vault_metadata` の AAD（`Aad::vault_metadata(vault_id)`）で暗号化したもの。
    pub metadata_ciphertext: String,
}

/// `set_policy` の本文の上限（バイト）。
pub const MAX_POLICY_LEN: usize = 64 * 1024;
/// 1 回の承認画面で全件を表示できる Vault 数。
pub const MAX_POLICY_MARK_VAULTS: usize = 20;
/// `set_policy` の版番号の上限（JSON の数として、どの実装でも正確に読める範囲）。
pub const MAX_POLICY_VERSION: u64 = (1 << 53) - 1;

/// `approve_policy` に添える、これから預ける Vault（CLI の申告）。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DeclaredVault {
    pub id: String,
    /// 復号済みの名前なので、破棄するときにゼロ化する。
    #[serde(default, deserialize_with = "optional_secret_string")]
    pub name: Option<zeroize::Zeroizing<String>>,
}

/// 省略できる秘密の文字列を、ドロップ時にゼロ化される型で読む。
fn optional_secret_string<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<zeroize::Zeroizing<String>>, D::Error> {
    struct Secret(zeroize::Zeroizing<String>);
    impl<'de> Deserialize<'de> for Secret {
        fn deserialize<D2: serde::Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
            serk_core::json::secret_zeroizing_string(d).map(Secret)
        }
    }
    Ok(Option::<Secret>::deserialize(d)?.map(|s| s.0))
}

/// `approve_policy` に添えられる、これから預ける Vault の数の上限（サーバの 1 アカウントの上限と同じ）。
pub const MAX_UPCOMING_VAULTS: usize = 10_000;
/// これから預ける Vault の名前の長さの上限（バイト）。要約には切り詰めて出す。
pub const MAX_UPCOMING_NAME_LEN: usize = 1024;

/// 端末鍵で暗号化した Vault の名前の一覧（`approve_policy` に添える）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedNames {
    /// 端末鍵の `key_id`。
    pub key_id: String,
    pub envelope: String,
}

/// 1 行のリクエスト。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// 応答に写す相関 ID（任意）。
    pub id: Option<u64>,
    pub command: Command,
    /// サービスモード（v2）で、承認の要求に署名して送り直すときの署名。
    pub approval: Option<ApprovalProof>,
}

/// `approval` の表記（署名は base64）。
#[derive(Deserialize)]
struct RawApproval {
    nonce: String,
    choice: String,
    signature: String,
}

impl RawApproval {
    fn into_proof(self) -> Result<ApprovalProof, String> {
        if self.nonce.len() != NONCE_LEN * 2
            || !self
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(format!(
                "approval.nonce must be {} lowercase hex digits",
                NONCE_LEN * 2
            ));
        }
        if self.choice.is_empty()
            || self.choice.len() > MAX_CHOICE_LEN
            || !self.choice.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(format!(
                "approval.choice must be 1-{MAX_CHOICE_LEN} printable ASCII characters"
            ));
        }
        if self.signature.len() > base64_len(MAX_SIGNATURE_LEN) {
            return Err(format!(
                "approval.signature must be base64 of at most {MAX_SIGNATURE_LEN} bytes"
            ));
        }
        use base64::Engine;
        let signature = base64::engine::general_purpose::STANDARD
            .decode(&self.signature)
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or("approval.signature must be base64")?;
        Ok(ApprovalProof {
            nonce: self.nonce,
            choice: self.choice,
            signature,
        })
    }
}

/// `batch_manifest` / `batch_chunks` の 1 件。`envelope` は借用して展開前の表記のまま受け取る。
#[derive(Deserialize)]
struct RawBatchEntry<'a> {
    item_id: String,
    revision: u64,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default, borrow)]
    envelope: Option<&'a RawValue>,
}

/// 受け取る JSON の全フィールド。タグ付きの enum や `flatten` を使うと serde が中間表現に
/// 文字列を写すので、平らな構造体に直接読む。知らないフィールドは読み飛ばす（文字列を作らない）。
#[derive(Deserialize)]
struct RawRequest<'a> {
    #[serde(default)]
    v: Option<IgnoredValue>,
    #[serde(default)]
    id: Option<IgnoredValue>,
    cmd: String,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    account_key_id: Option<String>,
    #[serde(default)]
    creator_account: Option<serk_core::vault_creation::CreatorServiceAccount>,
    #[serde(default, borrow)]
    vault_creation: Option<&'a RawValue>,
    #[serde(default)]
    resume_existing: bool,
    #[serde(default)]
    created_vault: Option<Box<serk_core::vault_creation::CreatedVault>>,
    #[serde(default)]
    server_generation: Option<i64>,
    #[serde(default)]
    vault_receipt: Option<String>,
    #[serde(default)]
    checkpoint_scope: Option<serk_core::local_transfer::Scope>,
    #[serde(default)]
    vault_id: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    operation: Option<Operation>,
    #[serde(default)]
    record_kind: Option<RecordKind>,
    #[serde(default)]
    revision: Option<u64>,
    #[serde(default)]
    envelope: Option<String>,
    #[serde(default)]
    #[serde(borrow)]
    material: Option<&'a RawValue>,
    #[serde(default, borrow)]
    plaintext: Option<&'a RawValue>,
    #[serde(default)]
    current_metadata: Option<String>,
    #[serde(default)]
    persist: Option<bool>,
    #[serde(default)]
    key_ids: Option<Vec<String>>,
    #[serde(default)]
    key_prefix: Option<String>,
    #[serde(default)]
    declared_caller: Option<DeclaredCaller>,
    #[serde(default)]
    intent: Option<String>,
    #[serde(default)]
    grant_secs: Option<u64>,
    #[serde(default)]
    approval: Option<RawApproval>,
    #[serde(default)]
    upcoming_vaults: Option<Vec<DeclaredVault>>,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    policy_version: Option<u64>,
    #[serde(default)]
    account_tag: Option<String>,
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    request_nonce: Option<String>,
    #[serde(default)]
    replace_web_pairing: Option<bool>,
    #[serde(default)]
    pair_request_id: Option<String>,
    #[serde(default)]
    pair_commitment: Option<String>,
    #[serde(default)]
    pair_public: Option<String>,
    #[serde(default)]
    pair_random: Option<String>,
    #[serde(default)]
    transfer_origin: Option<String>,
    #[serde(default)]
    transfer_account_id: Option<String>,
    #[serde(default)]
    transfer_scope: Option<serk_core::local_transfer::Scope>,
    #[serde(default)]
    transfer_reply: Option<serk_core::local_transfer::Reply>,
    #[serde(default)]
    transfer_account_tag: Option<String>,
    /// 確認値の登録で状態を聞く署名鍵 ID（CLI がサーバの一覧から読む）。
    #[serde(default)]
    transfer_signer_ids: Option<Vec<String>>,
    #[serde(default)]
    vaults: Option<Vec<ExtensionVaultRef>>,
    /// 形 2 で渡す Vault の ID（ADR 0014 の 9-2）。
    #[serde(default)]
    v2_vault_ids: Option<Vec<String>>,
    /// 拡張に出す Vault を増やす（ADR 0014 の 9-3）。
    #[serde(default)]
    add: Option<Vec<ExtensionVaultAdd>>,
    /// 拡張に出す Vault を減らす（ADR 0014 の 9-3）。
    #[serde(default)]
    remove: Option<Vec<String>>,
    #[serde(default)]
    batch_id: Option<String>,
    #[serde(default)]
    batch_mode: Option<BatchMode>,
    #[serde(default)]
    target_title: Option<String>,
    #[serde(default)]
    item_count: Option<usize>,
    #[serde(default)]
    chunk_index: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default, borrow)]
    entries: Option<Vec<RawBatchEntry<'a>>>,
}

/// `v` と `id` を、型を問わずに受ける（符号なし整数だけを使う）。文字列なら中身を持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IgnoredValue {
    U64(u64),
    Other,
}

impl<'de> Deserialize<'de> for IgnoredValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = IgnoredValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_u64<E>(self, n: u64) -> Result<IgnoredValue, E> {
                Ok(IgnoredValue::U64(n))
            }
            fn visit_i64<E>(self, _: i64) -> Result<IgnoredValue, E> {
                Ok(IgnoredValue::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<IgnoredValue, E> {
                Ok(IgnoredValue::Other)
            }
            fn visit_bool<E>(self, _: bool) -> Result<IgnoredValue, E> {
                Ok(IgnoredValue::Other)
            }
            fn visit_str<E>(self, _: &str) -> Result<IgnoredValue, E> {
                Ok(IgnoredValue::Other)
            }
            fn visit_unit<E>(self) -> Result<IgnoredValue, E> {
                Ok(IgnoredValue::Other)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<IgnoredValue, A::Error> {
                while a.next_element::<IgnoredAny>()?.is_some() {}
                Ok(IgnoredValue::Other)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<IgnoredValue, A::Error> {
                while a.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(IgnoredValue::Other)
            }
        }
        d.deserialize_any(V)
    }
}

impl IgnoredValue {
    fn as_u64(self) -> Option<u64> {
        match self {
            IgnoredValue::U64(n) => Some(n),
            IgnoredValue::Other => None,
        }
    }
}

/// 解釈に失敗したときに `id` だけを拾う。ほかのフィールドは読み飛ばす。
#[derive(Deserialize)]
struct IdOnly {
    #[serde(default)]
    id: Option<IgnoredValue>,
}

/// エラーの種別。CLI はこれで分岐する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// 解釈できない・上限を超えた・値が不正なリクエスト。
    BadRequest,
    /// `v` が無いか、対応していない版。
    UnsupportedVersion,
    /// エージェントがロックされている（`unlock` が要る）。承認の途中でロック・再解錠されたときも返す。
    Locked,
    /// 承認されなかった（ダイアログの取り消し・本人確認の失敗）。
    Denied,
    /// 指定された鍵が無い。
    NotFound,
    /// エンベロープを復号できない（鍵・`item_id`・`record_kind`・暗号文のいずれかが合わない）。
    CryptoFailed,
    /// 預かっている鍵で、Vault の今のメタデータを開けないので、暗号化しなかった。
    VaultKeyMismatch,
    /// Windows Hello が使えない・呼び出しに失敗した。
    HelloUnavailable,
    /// アンロック鍵を取り出せない（Windows Hello の鍵が作り直された、など）。
    UnlockKeyUnavailable,
    /// エージェントの内部エラー。
    Internal,
    /// サービスモード：承認が要る。`error.approval` の要求に署名して、同じ要求を送り直す。
    ApprovalRequired,
    /// サービスモード：この利用者は承認の鍵を登録していない（user モードを使う）。
    NotEnrolled,
    /// この動き方（サービスモード・user モード）では使えないコマンド。
    Unsupported,
    /// 指定されたバッチが無い。
    BatchNotFound,
    /// バッチの期限が切れた。
    BatchExpired,
    /// 事前ハッシュ・暗号文・件数などが封印済みの一覧と合わない（バッチごと破棄する）。
    BatchMismatch,
    /// バッチの結果や保持する値が上限を超えた。
    BatchTooLarge,
    /// バッチの現在の段階で受け付けられない要求。
    BatchState,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::BadRequest => "bad_request",
            ErrorCode::UnsupportedVersion => "unsupported_version",
            ErrorCode::Locked => "locked",
            ErrorCode::Denied => "denied",
            ErrorCode::NotFound => "not_found",
            ErrorCode::CryptoFailed => "crypto_failed",
            ErrorCode::VaultKeyMismatch => "vault_key_mismatch",
            ErrorCode::HelloUnavailable => "hello_unavailable",
            ErrorCode::UnlockKeyUnavailable => "unlock_key_unavailable",
            ErrorCode::Internal => "internal",
            ErrorCode::ApprovalRequired => "approval_required",
            ErrorCode::NotEnrolled => "not_enrolled",
            ErrorCode::Unsupported => "unsupported",
            ErrorCode::BatchNotFound => "batch_not_found",
            ErrorCode::BatchExpired => "batch_expired",
            ErrorCode::BatchMismatch => "batch_mismatch",
            ErrorCode::BatchTooLarge => "batch_too_large",
            ErrorCode::BatchState => "batch_state",
        }
    }
}

/// 承認されなかった理由（`denied` のエラーに添える）。CLI はこれで文面を選べる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// 確認のウィンドウで［拒否］が押されたか、ウィンドウが閉じられた。
    Rejected,
    /// 確認のウィンドウが、押されないまま時間切れで閉じた。
    Timeout,
    /// 確認のウィンドウを表示できなかった。
    NoWindow,
    /// Windows Hello の本人確認が取り消された。
    HelloCanceled,
    /// Windows Hello の本人確認に失敗した（試行の回数の上限など）。
    HelloFailed,
}

/// 確認のウィンドウが、押されないまま閉じるまでの時間。
pub const CONFIRM_TIMEOUT_SECS: u64 = 120;

impl DenyReason {
    pub fn as_str(self) -> &'static str {
        match self {
            DenyReason::Rejected => "rejected",
            DenyReason::Timeout => "timeout",
            DenyReason::NoWindow => "no_window",
            DenyReason::HelloCanceled => "hello_canceled",
            DenyReason::HelloFailed => "hello_failed",
        }
    }

    /// 利用者に見せる文（秘密の値を含まない）。
    pub fn message(self) -> String {
        match self {
            DenyReason::Rejected => {
                "承認ウィンドウで［拒否］が選ばれたか、画面が閉じられました".to_string()
            }
            DenyReason::Timeout => format!(
                "承認ウィンドウが {} 分で時間切れになりました",
                CONFIRM_TIMEOUT_SECS / 60
            ),
            DenyReason::NoWindow => "承認ウィンドウを表示できませんでした".to_string(),
            DenyReason::HelloCanceled => {
                "Windows Hello の本人確認がキャンセルされました".to_string()
            }
            DenyReason::HelloFailed => "Windows Hello の本人確認に失敗しました".to_string(),
        }
    }
}

/// エラーの中身。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    /// `denied` のときの理由。
    pub reason: Option<DenyReason>,
    /// `approval_required` のときの承認の要求。
    /// （応答を小さく保つため、箱に入れる）
    pub approval: Option<Box<ApprovalChallenge>>,
}

/// `decrypt` の結果。平文を持つので、破棄時にゼロ化する。
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedPayload {
    pub key_id: String,
    pub vault_id: String,
    pub item_id: String,
    /// 平文（base64）。
    pub plaintext_b64: Zeroizing<String>,
}

impl fmt::Debug for DecryptedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedPayload")
            .field("key_id", &self.key_id)
            .field("vault_id", &self.vault_id)
            .field("item_id", &self.item_id)
            .field("plaintext_b64", &"<redacted>")
            .finish()
    }
}

/// 成功したときの結果。
#[derive(Debug, Clone, PartialEq)]
pub enum Payload {
    Json(Value),
    Decrypted(DecryptedPayload),
    /// `batch_result` で一致 1 件の平文を返す（`done` と `offset` を添える）。
    BatchFound {
        done: bool,
        offset: usize,
        /// `Response` の大きさを既存のままに保つため箱に入れる。
        found: Box<DecryptedPayload>,
    },
}

/// エージェントから CLI への応答。
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    pub id: Option<u64>,
    pub body: Result<Payload, ErrorBody>,
}

impl Response {
    pub fn ok(id: Option<u64>, result: Value) -> Self {
        Self {
            id,
            body: Ok(Payload::Json(result)),
        }
    }

    pub fn decrypted(id: Option<u64>, p: DecryptedPayload) -> Self {
        Self {
            id,
            body: Ok(Payload::Decrypted(p)),
        }
    }

    /// `batch_result` の一致 1 件。平文を [`serde_json::Value`] に写さずに返す。
    pub fn batch_found(
        id: Option<u64>,
        done: bool,
        offset: usize,
        found: DecryptedPayload,
    ) -> Self {
        Self {
            id,
            body: Ok(Payload::BatchFound {
                done,
                offset,
                found: Box::new(found),
            }),
        }
    }

    pub fn err(id: Option<u64>, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            id,
            body: Err(ErrorBody {
                code,
                message: message.into(),
                reason: None,
                approval: None,
            }),
        }
    }

    /// 承認されなかったときの応答（`denied` と理由）。
    pub fn denied(id: Option<u64>, reason: DenyReason, message: impl Into<String>) -> Self {
        Self {
            id,
            body: Err(ErrorBody {
                code: ErrorCode::Denied,
                message: message.into(),
                reason: Some(reason),
                approval: None,
            }),
        }
    }

    /// 承認が要ることと、署名させる承認の要求を返す（サービスモード）。
    pub fn approval_required(id: Option<u64>, challenge: ApprovalChallenge) -> Self {
        Self {
            id,
            body: Err(ErrorBody {
                code: ErrorCode::ApprovalRequired,
                message: "承認が必要です。承認の要求に署名して、同じ要求を送り直してください"
                    .into(),
                reason: None,
                approval: Some(Box::new(challenge)),
            }),
        }
    }

    /// エラーなら、その種別。
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.body.as_ref().err().map(|e| e.code)
    }

    /// 1 行に直列化したときのバイト数（改行を含まない）。中身を確保せずに数える。
    pub(crate) fn serialized_len(&self, version: u32) -> Option<usize> {
        serialized_json_len(&Versioned(self, version))
    }

    /// 改行で終わる 1 行の JSON にする。平文を含み得るので、ゼロ化するバッファで返す。
    ///
    /// 直列化に失敗したときと、上限（[`MAX_LINE_BYTES`]）を超えたときは、固定の `internal` エラーを返す。
    pub fn to_line(&self) -> Zeroizing<Vec<u8>> {
        self.to_line_version(PROTOCOL_VERSION)
    }

    /// [`Response::to_line`] の、`"v"` に `version` を書く版（サービスモードは
    /// [`SERVICE_PROTOCOL_VERSION`]）。
    pub fn to_line_version(&self, version: u32) -> Zeroizing<Vec<u8>> {
        let versioned = Versioned(self, version);
        // 再確保で古いバッファ（平文を含み得る）がゼロ化されずに残らないよう、先に長さを数え、
        // 改行まで含めた大きさを一度で確保する（上限ぶんを毎回確保すると、1 行の上限が大きいので無駄が多い）
        let mut count = ByteCount(0);
        let len = serde_json::to_writer(&mut count, &versioned)
            .ok()
            .map(|()| count.0)
            .filter(|&n| n <= MAX_LINE_BYTES);
        let Some(len) = len else {
            return internal_error_line(version);
        };
        let mut buf = Zeroizing::new(Vec::with_capacity(len + 1));
        if serde_json::to_writer(&mut *buf, &versioned).is_err() || buf.len() != len {
            // 数えた長さと違う（起こらないはず）。確保し直さずに捨てる
            crate::framing::zero_and_clear(&mut buf);
            return internal_error_line(version);
        }
        buf.push(b'\n');
        buf
    }
}

fn internal_error_line(version: u32) -> Zeroizing<Vec<u8>> {
    let line = format!(
        r#"{{"v":{version},"ok":false,"error":{{"code":"internal","message":"failed to encode response"}}}}"#
    );
    let mut buf = Zeroizing::new(Vec::with_capacity(line.len() + 1));
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    buf
}

/// JSON に直列化した実バイト数を、バッファを確保せずに数える。
pub(crate) fn serialized_json_len<T: Serialize>(value: &T) -> Option<usize> {
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, value).ok()?;
    Some(count.0)
}

/// 書かれたバイト数だけを数える（中身は捨てる）。
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Versioned(self, PROTOCOL_VERSION).serialize(s)
    }
}

/// `"v"` に書く版を指定した応答。
struct Versioned<'a>(&'a Response, u32);

impl Serialize for Versioned<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let Versioned(resp, version) = self;
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("v", version)?;
        if let Some(id) = resp.id {
            map.serialize_entry("id", &id)?;
        }
        match &resp.body {
            Ok(Payload::Json(v)) => {
                map.serialize_entry("ok", &true)?;
                map.serialize_entry("result", v)?;
            }
            Ok(Payload::Decrypted(p)) => {
                map.serialize_entry("ok", &true)?;
                map.serialize_entry("result", &DecryptedSer(p))?;
            }
            Ok(Payload::BatchFound {
                done,
                offset,
                found,
            }) => {
                map.serialize_entry("ok", &true)?;
                map.serialize_entry(
                    "result",
                    &BatchFoundSer {
                        done: *done,
                        offset: *offset,
                        found,
                    },
                )?;
            }
            Err(e) => {
                map.serialize_entry("ok", &false)?;
                map.serialize_entry("error", &ErrorSer(e))?;
            }
        }
        map.end()
    }
}

struct DecryptedSer<'a>(&'a DecryptedPayload);

impl Serialize for DecryptedSer<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(4))?;
        map.serialize_entry("key_id", &self.0.key_id)?;
        map.serialize_entry("vault_id", &self.0.vault_id)?;
        map.serialize_entry("item_id", &self.0.item_id)?;
        map.serialize_entry("plaintext", self.0.plaintext_b64.as_str())?;
        map.end()
    }
}

struct BatchFoundSer<'a> {
    done: bool,
    offset: usize,
    found: &'a DecryptedPayload,
}

impl Serialize for BatchFoundSer<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(3))?;
        map.serialize_entry("done", &self.done)?;
        map.serialize_entry("offset", &self.offset)?;
        map.serialize_entry("found", &DecryptedSer(self.found))?;
        map.end()
    }
}

struct ErrorSer<'a>(&'a ErrorBody);

impl Serialize for ErrorSer<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("code", self.0.code.as_str())?;
        map.serialize_entry("message", &self.0.message)?;
        if let Some(r) = self.0.reason {
            map.serialize_entry("reason", r.as_str())?;
        }
        if let Some(a) = &self.0.approval {
            map.serialize_entry(
                "approval",
                &serde_json::json!({
                    "request": a.request,
                    "nonce": a.nonce,
                    "choices": a.choices,
                    "expires_in_secs": a.expires_in_secs,
                }),
            )?;
        }
        map.end()
    }
}

/// 上限を超えた行に返すエラー。
pub fn too_long_response() -> Response {
    Response::err(None, ErrorCode::BadRequest, "line too long")
}

/// 1 行（改行を含まないバイト列）を解釈し、値を検査する。
/// 失敗したら、そのまま返せるエラーレスポンスを返す。
pub fn parse_request(line: &[u8]) -> Result<Request, Response> {
    parse_request_version(line, PROTOCOL_VERSION)
}

/// [`parse_request`] の、受け付ける版を `version` にする版。`approval` は
/// [`SERVICE_PROTOCOL_VERSION`] でだけ受け付ける。
pub fn parse_request_version(line: &[u8], version: u32) -> Result<Request, Response> {
    let bad = |id, m: &str| Response::err(id, ErrorCode::BadRequest, m);
    let text = std::str::from_utf8(line).map_err(|_| bad(None, "invalid request: not utf-8"))?;
    let text = text.trim();
    if text.is_empty() {
        return Err(bad(None, "empty line"));
    }
    if text.len() > MAX_LINE_BYTES {
        return Err(bad(None, "line too long"));
    }
    let mut raw: RawRequest = match serde_json::from_str(text) {
        Ok(r) => r,
        Err(e) => {
            // id だけを拾い直す（ほかのフィールドは読み飛ばし、文字列を作らない）
            let id = serde_json::from_str::<IdOnly>(text)
                .ok()
                .and_then(|h| h.id)
                .and_then(IgnoredValue::as_u64);
            return Err(bad(id, &format!("invalid request: {}", category(&e))));
        }
    };
    let id = raw.id.and_then(IgnoredValue::as_u64);
    match raw.v {
        None => {
            return Err(Response::err(
                id,
                ErrorCode::UnsupportedVersion,
                format!("missing protocol version \"v\" (supported: {version})"),
            ));
        }
        Some(v) if v.as_u64() != Some(u64::from(version)) => {
            return Err(Response::err(
                id,
                ErrorCode::UnsupportedVersion,
                format!("unsupported protocol version (supported: {version})"),
            ));
        }
        Some(_) => {}
    }
    let approval = match raw.approval.take() {
        None => None,
        Some(_) if version != SERVICE_PROTOCOL_VERSION => {
            return Err(bad(
                id,
                "invalid request: approval is only accepted by the service (protocol v2)",
            ));
        }
        Some(a) => Some(
            a.into_proof()
                .map_err(|m| bad(id, &format!("invalid request: {m}")))?,
        ),
    };
    let command = Command::from_raw(raw).map_err(|m| bad(id, &format!("invalid request: {m}")))?;
    if text.len()
        > match command {
            Command::BatchManifest { .. } | Command::BatchChunks { .. } => MAX_BATCH_LINE_BYTES,
            _ => MAX_ITEM_LINE_BYTES,
        }
        && !matches!(
            command,
            Command::Encrypt { .. }
                | Command::Decrypt {
                    record_kind: RecordKind::VaultMetadata,
                    ..
                }
        )
    {
        return Err(bad(id, "line too long"));
    }
    command
        .validate()
        .map_err(|m| bad(id, &format!("invalid request: {m}")))?;
    Ok(Request {
        id,
        command,
        approval,
    })
}

/// serde_json のエラーを、入力の中身を含まない短い分類にする。
fn category(e: &serde_json::Error) -> &'static str {
    match e.classify() {
        serde_json::error::Category::Io => "io",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "malformed fields",
        serde_json::error::Category::Eof => "eof",
    }
}

fn required<T>(v: Option<T>, field: &'static str) -> Result<T, String> {
    v.ok_or_else(|| format!("{field} is required"))
}

/// 要求のサーバの origin とアカウント ID。無ければ `missing` の文、正規の形でなければ断る。
fn transfer_account(
    origin: Option<String>,
    account_id: Option<String>,
    missing: &str,
) -> Result<ServerAccount, String> {
    let (Some(origin), Some(account_id)) = (origin, account_id) else {
        return Err(missing.into());
    };
    ServerAccount::from_origin(&origin, &account_id).map_err(|_| "invalid transfer scope".into())
}

impl Command {
    fn from_raw(r: RawRequest<'_>) -> Result<Self, String> {
        let ctx = CallerContext {
            declared_caller: r.declared_caller,
            intent: r.intent,
            grant_secs: r.grant_secs,
        };
        Ok(match r.cmd.as_str() {
            "ping" => Command::Ping,
            "status" => Command::Status {
                account_tag: r.transfer_account_tag,
            },
            "creator_setup" => Command::CreatorSetup {
                account: required(r.creator_account, "creator_account")?,
            },
            "begin_vault_creation" => Command::BeginVaultCreation {
                request: serde_json::from_str(required(r.vault_creation, "vault_creation")?.get())
                    .map_err(
                        |_| "Vault の作成の要求の形が違います。serk の CLI を更新してください",
                    )?,
                resume_existing: r.resume_existing,
            },
            "commit_vault_creation" => Command::CommitVaultCreation {
                account: required(r.creator_account, "creator_account")?,
                draft: required(r.created_vault, "created_vault")?,
                server_generation: required(r.server_generation, "server_generation")?,
                receipt: required(r.vault_receipt, "vault_receipt")?,
            },
            "created_vault_metadata" => Command::CreatedVaultMetadata {
                key_id: required(r.key_id, "key_id")?,
                envelope: required(r.envelope, "envelope")?,
                ctx,
            },
            "creator_checkpoint" => Command::CreatorCheckpoint {
                scope: required(r.checkpoint_scope, "checkpoint_scope")?,
                request_id: r.request_nonce,
            },
            "local_checkpoint_offer" => Command::LocalCheckpointOffer {
                origin: required(r.transfer_origin, "transfer_origin")?,
                request_id: required(r.request_nonce, "request_nonce")?,
            },
            "creator_enrollment" => {
                use base64::Engine as _;
                let text = required(r.request_nonce, "request_nonce")?;
                let mut nonce = [0; 32];
                if text.len() != 43
                    || base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode_slice(&text, &mut nonce)
                        != Ok(32)
                {
                    return Err("invalid creator enrollment nonce".into());
                }
                Command::CreatorEnrollment {
                    account_id: required(r.account_id, "account_id")?,
                    nonce,
                }
            }

            "local_pair" => Command::LocalPair {
                origin: required(r.transfer_origin, "transfer_origin")?,
                account_id: required(r.transfer_account_id, "transfer_account_id")?,
                account_tag: required(r.transfer_account_tag, "transfer_account_tag")?,
                material: secret_from_raw(required(r.material, "material")?, "material")?,
                replace: r.replace_web_pairing.unwrap_or(false),
            },
            "local_pair_begin" => Command::LocalPairBegin {
                origin: required(r.transfer_origin, "transfer_origin")?,
                account_id: required(r.transfer_account_id, "transfer_account_id")?,
                account_tag: required(r.transfer_account_tag, "transfer_account_tag")?,
                replace: r.replace_web_pairing.unwrap_or(false),
            },
            "pair_commit" => Command::PairCommit {
                origin: required(r.transfer_origin, "transfer_origin")?,
                request_id: required(r.pair_request_id, "pair_request_id")?,
                commitment: required(r.pair_commitment, "pair_commitment")?,
            },
            "pair_reveal" => Command::PairReveal {
                origin: required(r.transfer_origin, "transfer_origin")?,
                request_id: required(r.pair_request_id, "pair_request_id")?,
                browser_public: required(r.pair_public, "pair_public")?,
                browser_random: required(r.pair_random, "pair_random")?,
            },
            "pair_cancel" => Command::PairCancel {
                origin: required(r.transfer_origin, "transfer_origin")?,
                request_id: required(r.pair_request_id, "pair_request_id")?,
            },
            "local_pair_status" => Command::LocalPairStatus {
                request_id: required(r.pair_request_id, "pair_request_id")?,
            },
            "local_transfer_begin" | "local_vault_deposit_begin" => Command::LocalTransferBegin {
                scope: required(r.transfer_scope, "transfer_scope")?,
                account_tag: required(r.transfer_account_tag, "transfer_account_tag")?,
                vault_deposit: r.cmd == "local_vault_deposit_begin",
            },
            "local_creator_key_states_begin" => Command::BeginCreatorKeyStates {
                scope: required(r.transfer_scope, "transfer_scope")?,
                account_tag: required(r.transfer_account_tag, "transfer_account_tag")?,
                signer_ids: r.transfer_signer_ids.unwrap_or_default(),
            },
            "checkpoint_begin" => Command::CheckpointBegin {
                origin: required(r.transfer_origin, "transfer_origin")?,
                account_id: required(r.transfer_account_id, "transfer_account_id")?,
                account_key_id: required(r.account_key_id, "account_key_id")?,
            },
            "local_transfer_finish" => Command::LocalTransferFinish {
                reply: required(r.transfer_reply, "transfer_reply")?,
                checkpoint_origin: None,
            },
            "local_checkpoint_finish" => Command::LocalTransferFinish {
                reply: required(r.transfer_reply, "transfer_reply")?,
                checkpoint_origin: Some(required(r.transfer_origin, "transfer_origin")?),
            },
            "check_keys" => Command::CheckKeys {
                key_ids: required(r.key_ids, "key_ids")?,
            },
            "vault_key_ids" => Command::VaultKeyIds {
                vault_id: required(r.vault_id, "vault_id")?,
            },
            "local_transfer_commit" => Command::LocalTransferCommit {
                request_id: required(r.request_nonce, "request_nonce")?,
            },
            "unlock" => Command::Unlock,
            "lock" => Command::Lock,
            "approve_policy" => Command::ApprovePolicy {
                names: match (r.key_id, r.envelope) {
                    (Some(key_id), Some(envelope)) => Some(SealedNames { key_id, envelope }),
                    (None, None) => None,
                    _ => return Err("key_id and envelope must be given together".into()),
                },
                upcoming: r.upcoming_vaults.unwrap_or_default(),
            },
            "shutdown" => Command::Shutdown,
            "extension_status" => Command::ExtensionStatus,
            "extension_unlock" => Command::ExtensionUnlock {
                recipient: {
                    use base64::Engine;
                    let text = required(r.recipient, "recipient")?;
                    base64::engine::general_purpose::STANDARD
                        .decode(text)
                        .ok()
                        .and_then(|b| <[u8; EXTENSION_RECIPIENT_LEN]>::try_from(b).ok())
                        .ok_or_else(|| {
                            format!("recipient must be base64 of {EXTENSION_RECIPIENT_LEN} bytes")
                        })?
                },
                request_nonce: required(r.request_nonce, "request_nonce")?,
                vaults: required(r.vaults, "vaults")?,
                v2_vault_ids: r.v2_vault_ids.unwrap_or_default(),
                account: transfer_account(
                    r.transfer_origin,
                    r.transfer_account_id,
                    EXTENSION_UPDATE_REQUIRED,
                )?,
            },
            "set_policy_from_marks" => Command::SetPolicyFromMarks {
                account: transfer_account(
                    r.transfer_origin,
                    r.transfer_account_id,
                    CLI_UPDATE_REQUIRED,
                )?,
                account_tag: required(r.account_tag, "account_tag")?,
                vaults: required(r.vaults, "vaults")?,
            },
            "set_extension_vaults" => {
                let add = r.add.unwrap_or_default();
                let named = r.transfer_origin.is_some() || r.transfer_account_id.is_some();
                Command::SetExtensionVaults {
                    account: (named || !add.is_empty())
                        .then(|| {
                            transfer_account(
                                r.transfer_origin,
                                r.transfer_account_id,
                                CLI_UPDATE_REQUIRED,
                            )
                        })
                        .transpose()?,
                    add,
                    remove: r.remove.unwrap_or_default(),
                }
            }
            "set_policy" => Command::SetPolicy {
                policy: required(r.policy, "policy")?,
                version: r.policy_version,
            },
            "authorize" => Command::Authorize {
                vault_id: required(r.vault_id, "vault_id")?,
                item_id: r.item_id,
                operation: required(r.operation, "operation")?,
                ctx,
            },
            "store_key" => Command::StoreKey {
                key_id: required(r.key_id, "key_id")?,
                vault_id: required(r.vault_id, "vault_id")?,
                material: secret_from_raw(required(r.material, "material")?, "material")?,
                persist: r.persist.unwrap_or(false),
                ctx,
            },
            "decrypt" => Command::Decrypt {
                key_id: required(r.key_id, "key_id")?,
                item_id: required(r.item_id, "item_id")?,
                record_kind: r.record_kind.unwrap_or_default(),
                revision: required(r.revision, "revision")?,
                envelope: required(r.envelope, "envelope")?,
                ctx,
            },
            "encrypt" => Command::Encrypt {
                key_id: required(r.key_id, "key_id")?,
                item_id: required(r.item_id, "item_id")?,
                record_kind: r.record_kind.unwrap_or_default(),
                revision: required(r.revision, "revision")?,
                plaintext: secret_from_raw(required(r.plaintext, "plaintext")?, "plaintext")?,
                current_metadata: r.current_metadata,
                ctx,
            },
            "forget_keys" => Command::ForgetKeys {
                selector: match (r.key_ids, r.key_prefix) {
                    (Some(ids), None) => KeySelector::Ids(ids),
                    (None, Some(prefix)) => KeySelector::Prefix(prefix),
                    _ => return Err("exactly one of key_ids or key_prefix is required".into()),
                },
                ctx,
            },
            "batch_begin" => Command::BatchBegin {
                key_id: required(r.key_id, "key_id")?,
                vault_id: required(r.vault_id, "vault_id")?,
                batch_mode: required(r.batch_mode, "batch_mode")?,
                target_title: r.target_title,
                item_count: required(r.item_count, "item_count")?,
            },
            "batch_manifest" => {
                let entries = required(r.entries, "entries")?
                    .into_iter()
                    .map(|e| {
                        Ok(BatchManifestEntry {
                            item_id: e.item_id,
                            revision: e.revision,
                            sha256: required(e.sha256, "sha256")?,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                Command::BatchManifest {
                    batch_id: required(r.batch_id, "batch_id")?,
                    chunk_index: required(r.chunk_index, "chunk_index")?,
                    entries,
                }
            }
            "batch_approve" => Command::BatchApprove {
                batch_id: required(r.batch_id, "batch_id")?,
                ctx,
            },
            "batch_chunks" => {
                let entries = required(r.entries, "entries")?
                    .into_iter()
                    .map(|e| {
                        let raw = required(e.envelope, "envelope")?;
                        Ok(BatchChunkEntry {
                            item_id: e.item_id,
                            revision: e.revision,
                            envelope: secret_from_raw(raw, "envelope")?,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?;
                Command::BatchChunks {
                    batch_id: required(r.batch_id, "batch_id")?,
                    chunk_index: required(r.chunk_index, "chunk_index")?,
                    entries,
                }
            }
            "batch_result" => Command::BatchResult {
                batch_id: required(r.batch_id, "batch_id")?,
                offset: required(r.offset, "offset")?,
            },
            "batch_abort" => Command::BatchAbort {
                batch_id: required(r.batch_id, "batch_id")?,
            },
            _ => return Err("unknown command".into()),
        })
    }

    /// 値の長さと形を検査する。
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Command::Ping
            | Command::Unlock
            | Command::Lock
            | Command::Shutdown
            | Command::ExtensionStatus => Ok(()),
            Command::Status { account_tag } => {
                account_tag.as_deref().map_or(Ok(()), check_transfer_tag)
            }
            Command::CheckKeys { key_ids } => check_key_ids(key_ids),
            Command::VaultKeyIds { vault_id } => check_id("vault_id", vault_id),
            Command::LocalCheckpointOffer { origin, request_id } => {
                if origin.len() > 512 || request_id.len() != 22 {
                    return Err("invalid checkpoint request".into());
                }
                check_id("request_id", request_id)
            }
            Command::CreatorSetup { .. }
            | Command::BeginVaultCreation { .. }
            | Command::CommitVaultCreation { .. } => Ok(()),
            Command::CreatedVaultMetadata {
                key_id, envelope, ..
            } => {
                check_id("key_id", key_id)?;
                if envelope.len() > MAX_ENVELOPE_LEN {
                    return Err("envelope too long".into());
                }
                Ok(())
            }
            Command::CreatorCheckpoint { scope, request_id } => {
                if let Some(request_id) = request_id {
                    check_id("request_id", request_id)?;
                    if request_id.len() != 22 {
                        return Err("invalid checkpoint request".into());
                    }
                }
                if !scope.subject.is_creator_transfer()
                    || (request_id.is_none()
                        && scope.subject != serk_core::local_transfer::Subject::CreatorCheckpoint)
                {
                    return Err("invalid checkpoint purpose".into());
                }
                scope
                    .validate()
                    .map_err(|_| "invalid checkpoint scope".into())
            }
            Command::CreatorEnrollment { account_id, .. } => {
                if !account_id.is_empty()
                    && account_id.len() <= 128
                    && account_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    Ok(())
                } else {
                    Err("invalid creator enrollment account ID".into())
                }
            }
            Command::LocalPair {
                origin,
                account_id,
                account_tag,
                material,
                ..
            } => {
                check_transfer_tag(account_tag)?;
                serk_core::local_transfer::pairing_slot(origin, account_id)
                    .map_err(|_| "invalid pairing scope")?;
                if material.expose().len() != base64_len(VAULT_KEY_LEN) {
                    return Err("invalid pairing key length".into());
                }
                Ok(())
            }
            Command::LocalPairBegin {
                origin,
                account_id,
                account_tag,
                ..
            } => {
                check_transfer_tag(account_tag)?;
                serk_core::local_transfer::pairing_slot(origin, account_id)
                    .map_err(|_| "invalid pairing scope")?;
                Ok(())
            }
            Command::PairCommit {
                origin,
                request_id,
                commitment,
            } => {
                check_pair_origin(origin)?;
                check_pair_request_id(request_id)?;
                check_fixed_b64("pair_commitment", commitment, 32)
            }
            Command::PairReveal {
                origin,
                request_id,
                browser_public,
                browser_random,
            } => {
                check_pair_origin(origin)?;
                check_pair_request_id(request_id)?;
                check_fixed_b64("pair_public", browser_public, 32)?;
                check_fixed_b64("pair_random", browser_random, 32)
            }
            Command::PairCancel { origin, request_id } => {
                check_pair_origin(origin)?;
                check_pair_request_id(request_id)
            }
            Command::LocalPairStatus { request_id } => check_pair_request_id(request_id),
            Command::LocalTransferBegin {
                scope, account_tag, ..
            }
            | Command::BeginCreatorKeyStates {
                scope, account_tag, ..
            } => {
                scope.validate().map_err(|_| "invalid transfer scope")?;
                check_transfer_tag(account_tag)?;
                Ok(())
            }
            Command::CheckpointBegin {
                origin,
                account_id,
                account_key_id,
            } => {
                if account_key_id.len() != 32
                    || !account_key_id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err("invalid account key ID".into());
                }
                serk_core::local_transfer::pairing_slot(origin, account_id)
                    .map_err(|_| "invalid pairing scope")?;
                Ok(())
            }
            Command::LocalTransferCommit { request_id } => check_id("request_nonce", request_id),
            Command::LocalTransferFinish {
                reply,
                checkpoint_origin,
            } => {
                if checkpoint_origin
                    .as_ref()
                    .is_some_and(|origin| origin.len() > 512)
                {
                    return Err("invalid checkpoint origin".into());
                }
                check_id("request_id", &reply.request_id)?;
                if reply.request_id.len() != 22
                    || reply.ciphertext.len() > 6000
                    || reply.sender.len() != 43
                    || reply.nonce.len() != 32
                    || reply.authentication.len() != 43
                {
                    return Err("invalid transfer reply".into());
                }
                Ok(())
            }
            Command::ExtensionUnlock {
                request_nonce,
                vaults,
                v2_vault_ids,
                ..
            } => {
                if request_nonce.len() != EXTENSION_NONCE_HEX_LEN
                    || !request_nonce
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(format!(
                        "request_nonce must be {EXTENSION_NONCE_HEX_LEN} lowercase hex digits"
                    ));
                }
                if vaults.is_empty() || vaults.len() > MAX_EXTENSION_UNLOCK_VAULTS {
                    return Err(format!(
                        "vaults must have 1-{MAX_EXTENSION_UNLOCK_VAULTS} entries"
                    ));
                }
                let mut seen = std::collections::BTreeSet::new();
                for v in vaults {
                    check_id("vaults.vault_id", &v.vault_id)?;
                    if v.generation == 0 || v.key_epoch == 0 {
                        return Err(
                            "vaults.generation and vaults.key_epoch must be 1 or more".into()
                        );
                    }
                    if v.generation > MAX_POLICY_VERSION || v.key_epoch > MAX_POLICY_VERSION {
                        return Err(format!(
                            "vaults.generation and vaults.key_epoch must be at most {MAX_POLICY_VERSION}"
                        ));
                    }
                    if !seen.insert(v.vault_id.as_str()) {
                        return Err("vaults must not repeat a vault_id".into());
                    }
                }
                // 形 2 で渡す Vault の ID（ADR 0014 の 9-2）。vaults と同じ上限と形を求める。
                if v2_vault_ids.len() > MAX_EXTENSION_UNLOCK_VAULTS {
                    return Err(format!(
                        "v2_vault_ids must have at most {MAX_EXTENSION_UNLOCK_VAULTS} entries"
                    ));
                }
                v2_vault_ids
                    .iter()
                    .try_for_each(|id| check_id("v2_vault_ids", id))?;
                Ok(())
            }
            Command::SetPolicyFromMarks {
                account_tag,
                vaults,
                ..
            } => {
                if account_tag.len() != 12
                    || !account_tag
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err("account_tag must be 12 lowercase hex digits".into());
                }
                if vaults.is_empty() || vaults.len() > MAX_POLICY_MARK_VAULTS {
                    return Err(format!(
                        "vaults must have 1-{MAX_POLICY_MARK_VAULTS} entries"
                    ));
                }
                let mut seen = std::collections::BTreeSet::new();
                for v in vaults {
                    check_id("vaults.vault_id", &v.vault_id)?;
                    if !v
                        .vault_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    {
                        return Err("invalid server vault_id".into());
                    }
                    if !(1..=MAX_POLICY_VERSION).contains(&v.generation)
                        || !(1..=MAX_POLICY_VERSION).contains(&v.key_epoch)
                        || !seen.insert(v.vault_id.as_str())
                    {
                        return Err("vaults must have unique IDs and valid generations".into());
                    }
                }
                Ok(())
            }
            Command::SetExtensionVaults { add, remove, .. } => {
                if add.is_empty() && remove.is_empty() {
                    return Err("add or remove is required".into());
                }
                if add.len() > crate::policy::MAX_EXTENSION_VAULTS
                    || remove.len() > crate::policy::MAX_EXTENSION_VAULTS
                {
                    return Err(format!(
                        "add and remove must have at most {} entries",
                        crate::policy::MAX_EXTENSION_VAULTS
                    ));
                }
                let mut seen = std::collections::BTreeSet::new();
                for v in add {
                    check_id("add.vault_id", &v.vault_id)?;
                    if !v
                        .vault_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    {
                        return Err("invalid server vault_id".into());
                    }
                    if !(1..=MAX_POLICY_VERSION).contains(&v.generation)
                        || !(1..=MAX_POLICY_VERSION).contains(&v.key_epoch)
                    {
                        return Err("add.generation and add.key_epoch must be 1 or more".into());
                    }
                    if v.metadata_ciphertext.is_empty()
                        || v.metadata_ciphertext.len() > MAX_VAULT_METADATA_ENVELOPE_LEN
                    {
                        return Err(format!(
                            "metadata_ciphertext must be 1-{MAX_VAULT_METADATA_ENVELOPE_LEN} bytes"
                        ));
                    }
                    if !seen.insert(v.vault_id.as_str()) {
                        return Err("add must not repeat a vault_id".into());
                    }
                }
                for vault_id in remove {
                    check_id("remove", vault_id)?;
                    if !vault_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    {
                        return Err("invalid server vault_id".into());
                    }
                    if !seen.insert(vault_id.as_str()) {
                        return Err("add and remove must not repeat or share a vault_id".into());
                    }
                }
                Ok(())
            }
            Command::SetPolicy { policy, version } => {
                if policy.is_empty() || policy.len() > MAX_POLICY_LEN {
                    return Err(format!("policy must be 1-{MAX_POLICY_LEN} bytes"));
                }
                if version.is_some_and(|v| v == 0 || v > MAX_POLICY_VERSION) {
                    return Err(format!("policy_version must be 1-{MAX_POLICY_VERSION}"));
                }
                Ok(())
            }
            Command::ApprovePolicy { names, upcoming } => {
                if let Some(SealedNames { key_id, envelope }) = names {
                    check_id("key_id", key_id)?;
                    if envelope.is_empty() || envelope.len() > MAX_ENVELOPE_LEN {
                        return Err(format!("envelope must be 1-{MAX_ENVELOPE_LEN} bytes"));
                    }
                }
                if upcoming.len() > MAX_UPCOMING_VAULTS {
                    return Err(format!(
                        "upcoming_vaults must have at most {MAX_UPCOMING_VAULTS} entries"
                    ));
                }
                for v in upcoming {
                    check_id("upcoming_vaults.id", &v.id)?;
                    if v.name
                        .as_ref()
                        .is_some_and(|n| n.len() > MAX_UPCOMING_NAME_LEN)
                    {
                        return Err(format!(
                            "upcoming_vaults.name must be at most {MAX_UPCOMING_NAME_LEN} bytes"
                        ));
                    }
                }
                Ok(())
            }
            Command::ForgetKeys { selector, ctx } => {
                match selector {
                    KeySelector::Ids(ids) => check_key_ids(ids)?,
                    KeySelector::Prefix(p) => {
                        // 1 文字や空の前置きで、ほかのアカウントの鍵までまとめて消させない
                        if !is_valid_id(p) || p.len() < 2 || !p.ends_with(':') {
                            return Err(format!(
                                "key_prefix must be 2-{MAX_ID_LEN} bytes of [A-Za-z0-9._:-] ending with ':'"
                            ));
                        }
                    }
                }
                check_ctx(ctx)
            }
            Command::Authorize {
                vault_id,
                item_id,
                ctx,
                ..
            } => {
                check_id("vault_id", vault_id)?;
                if let Some(item) = item_id {
                    check_item_id(item)?;
                }
                check_ctx(ctx)
            }
            Command::StoreKey {
                key_id,
                vault_id,
                material,
                ctx,
                ..
            } => {
                check_id("key_id", key_id)?;
                check_id("vault_id", vault_id)?;
                if material.expose().len() != base64_len(VAULT_KEY_LEN) {
                    return Err(format!("material must be base64 of {VAULT_KEY_LEN} bytes"));
                }
                check_ctx(ctx)
            }
            Command::Decrypt {
                key_id,
                item_id,
                record_kind,
                revision,
                envelope,
                ctx,
            } => {
                check_id("key_id", key_id)?;
                check_crypto_target(*record_kind, item_id, *revision)?;
                let max = record_kind.max_envelope_len();
                if envelope.is_empty() || envelope.len() > max {
                    return Err(format!("envelope must be 1-{max} bytes"));
                }
                check_ctx(ctx)
            }
            Command::Encrypt {
                key_id,
                item_id,
                record_kind,
                revision,
                plaintext,
                current_metadata,
                ctx,
            } => {
                check_id("key_id", key_id)?;
                check_crypto_target(*record_kind, item_id, *revision)?;
                let max = record_kind.max_plaintext_len();
                if plaintext.expose().len() > base64_len(max) {
                    return Err(format!("plaintext must be base64 of at most {max} bytes"));
                }
                if current_metadata
                    .as_ref()
                    .is_some_and(|m| m.len() > MAX_VAULT_METADATA_ENVELOPE_LEN)
                {
                    return Err("current_metadata is too long".into());
                }
                check_ctx(ctx)
            }
            Command::BatchBegin {
                key_id,
                vault_id,
                batch_mode,
                target_title,
                item_count,
            } => {
                check_id("key_id", key_id)?;
                check_id("vault_id", vault_id)?;
                if !(1..=MAX_BATCH_ITEMS).contains(item_count) {
                    return Err(format!("item_count must be 1-{MAX_BATCH_ITEMS}"));
                }
                match batch_mode {
                    BatchMode::FindByTitle => {
                        let title = required(target_title.as_deref(), "target_title")?;
                        check_text("target_title", Some(title), MAX_TITLE_LEN)?;
                    }
                    BatchMode::ListMetadata => {
                        if target_title.is_some() {
                            return Err("target_title is only allowed for find_by_title".into());
                        }
                    }
                }
                Ok(())
            }
            Command::BatchManifest {
                batch_id,
                chunk_index,
                entries,
            } => {
                check_batch_id(batch_id)?;
                check_chunk_index(*chunk_index)?;
                check_chunk_entries(entries.len())?;
                let mut bytes = 0usize;
                for e in entries {
                    check_item_id(&e.item_id)?;
                    check_sha256_hex(&e.sha256)?;
                    // 1 件の JSON 表記に見込む余裕（引用符・カンマ・版番号）を含めて数える
                    bytes = bytes
                        .saturating_add(e.item_id.len())
                        .saturating_add(e.sha256.len())
                        .saturating_add(48);
                    if bytes > MAX_MANIFEST_BYTES {
                        return Err("manifest chunk is too large".into());
                    }
                }
                Ok(())
            }
            Command::BatchApprove { batch_id, ctx } => {
                check_batch_id(batch_id)?;
                check_ctx(ctx)
            }
            Command::BatchChunks {
                batch_id,
                chunk_index,
                entries,
            } => {
                check_batch_id(batch_id)?;
                check_chunk_index(*chunk_index)?;
                check_chunk_entries(entries.len())?;
                let mut bytes = 0usize;
                for e in entries {
                    check_item_id(&e.item_id)?;
                    if e.envelope.expose().is_empty()
                        || e.envelope.expose().len() > MAX_ENVELOPE_LEN
                    {
                        return Err(format!("envelope must be 1-{MAX_ENVELOPE_LEN} bytes"));
                    }
                    bytes = bytes.saturating_add(e.envelope.expose().len());
                    if bytes > MAX_CHUNK_BYTES {
                        return Err("chunk is too large".into());
                    }
                }
                Ok(())
            }
            Command::BatchResult { batch_id, offset } => {
                check_batch_id(batch_id)?;
                if *offset > MAX_BATCH_ITEMS {
                    return Err(format!("offset must be at most {MAX_BATCH_ITEMS}"));
                }
                Ok(())
            }
            Command::BatchAbort { batch_id } => check_batch_id(batch_id),
        }
    }
}

/// `vault_id`・`key_id` として受け付ける形か。英数字と `.` `_` `-` `:` だけ。
pub fn is_valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

fn check_transfer_tag(tag: &str) -> Result<(), String> {
    if tag.len() == 12
        && tag
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Ok(());
    }
    Err("invalid local account tag".into())
}

/// ペアリングの要求の送信元。形は要求を作ったときに `pairing_slot` で確かめるので、ここでは長さだけ見る。
fn check_pair_origin(origin: &str) -> Result<(), String> {
    if origin.is_empty() || origin.len() > 512 {
        return Err("invalid pairing origin".into());
    }
    Ok(())
}

/// ペアリングの要求の ID（16 バイトの base64url で 22 文字）。
fn check_pair_request_id(request_id: &str) -> Result<(), String> {
    if request_id.len() != 22 {
        return Err("invalid pairing request ID".into());
    }
    check_id("pair_request_id", request_id)
}

/// 決まった長さの値を base64url（パディングなし）で受け取ったか。中身の値は error に書かない。
fn check_fixed_b64(field: &'static str, text: &str, len: usize) -> Result<(), String> {
    use base64::Engine as _;
    let expected = (len * 4).div_ceil(3);
    let ok = text.len() == expected
        && base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .is_ok_and(|bytes| bytes.len() == len);
    if ok {
        Ok(())
    } else {
        Err(format!("{field} must be base64url of {len} bytes"))
    }
}

fn check_key_ids(ids: &[String]) -> Result<(), String> {
    if ids.is_empty() || ids.len() > MAX_KEY_IDS {
        return Err(format!("key_ids must have 1-{MAX_KEY_IDS} entries"));
    }
    ids.iter().try_for_each(|id| check_id("key_ids", id))
}

fn check_id(field: &'static str, s: &str) -> Result<(), String> {
    if is_valid_id(s) {
        Ok(())
    } else {
        Err(format!(
            "{field} must be 1-{MAX_ID_LEN} bytes of [A-Za-z0-9._:-]"
        ))
    }
}

/// 画面に出すと見えない・空白に化ける文字か（制御文字、半角スペース以外の空白類、
/// 双方向の書式文字、幅の無い文字）。
pub fn is_hidden_char(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(
            c,
            '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
        )
}

/// 承認画面にそのまま全体を出しても、ほかの値と見分けがつく文字列か。
/// 見えない文字を含まず、前後に空白が無い。
pub fn is_display_safe(s: &str) -> bool {
    !s.chars().any(is_hidden_char) && s.trim() == s
}

/// `item_id` は AAD に入り、承認画面に省略せずに出すので、見分けのつく文字だけを受け付ける。
fn check_item_id(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > MAX_ITEM_ID_LEN || !is_display_safe(s) {
        Err(format!(
            "item_id must be 1-{MAX_ITEM_ID_LEN} bytes without control, invisible or non-space whitespace characters, and without leading or trailing spaces"
        ))
    } else {
        Ok(())
    }
}

fn check_crypto_target(kind: RecordKind, item_id: &str, revision: u64) -> Result<(), String> {
    if kind == RecordKind::VaultMetadata {
        if item_id.is_empty() && revision == 0 {
            Ok(())
        } else {
            Err("vault_metadata requires an empty item_id and revision 0".to_owned())
        }
    } else {
        check_item_id(item_id)
    }
}

fn check_text(field: &'static str, s: Option<&str>, max: usize) -> Result<(), String> {
    match s {
        Some(s) if s.len() > max => Err(format!("{field} is longer than {max} bytes")),
        _ => Ok(()),
    }
}

/// `batch_id` は 16 バイト乱数の小文字 16 進（32 桁）。
fn check_batch_id(s: &str) -> Result<(), String> {
    if s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err("batch_id must be 32 lowercase hex digits".into())
    }
}

fn check_sha256_hex(s: &str) -> Result<(), String> {
    if s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err("sha256 must be 64 lowercase hex digits".into())
    }
}

fn check_chunk_index(index: usize) -> Result<(), String> {
    if index > MAX_BATCH_ITEMS {
        Err(format!("chunk_index must be at most {MAX_BATCH_ITEMS}"))
    } else {
        Ok(())
    }
}

fn check_chunk_entries(len: usize) -> Result<(), String> {
    if (1..=MAX_CHUNK_ITEMS).contains(&len) {
        Ok(())
    } else {
        Err(format!("entries must have 1-{MAX_CHUNK_ITEMS} entries"))
    }
}

fn check_ctx(ctx: &CallerContext) -> Result<(), String> {
    check_text(
        "declared_caller.command",
        ctx.declared_caller
            .as_ref()
            .and_then(|c| c.command.as_deref()),
        MAX_TEXT_LEN,
    )?;
    check_text("intent", ctx.intent.as_deref(), MAX_TEXT_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn line_json(resp: &Response) -> Value {
        let line = resp.to_line();
        assert_eq!(line.last(), Some(&b'\n'));
        assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
        serde_json::from_slice(&line).unwrap()
    }

    fn batch_id() -> String {
        "0123456789abcdef0123456789abcdef".into()
    }

    #[test]
    fn parses_all_six_batch_commands() {
        let id = batch_id();
        let begin = parse_request_version(
            br#"{"v":1,"id":1,"cmd":"batch_begin","key_id":"acc:v:1","vault_id":"prod","batch_mode":"find_by_title","target_title":"db","item_count":200}"#,
            PROTOCOL_VERSION,
        )
        .unwrap();
        assert_eq!(
            begin.command,
            Command::BatchBegin {
                key_id: "acc:v:1".into(),
                vault_id: "prod".into(),
                batch_mode: BatchMode::FindByTitle,
                target_title: Some("db".into()),
                item_count: 200,
            }
        );
        let manifest = parse_request_version(
            format!(
                r#"{{"v":1,"cmd":"batch_manifest","batch_id":"{id}","chunk_index":0,"entries":[{{"item_id":"a","revision":3,"sha256":"{}"}}]}}"#,
                "f".repeat(64)
            )
            .as_bytes(),
            PROTOCOL_VERSION,
        )
        .unwrap();
        assert_eq!(
            manifest.command,
            Command::BatchManifest {
                batch_id: id.clone(),
                chunk_index: 0,
                entries: vec![BatchManifestEntry {
                    item_id: "a".into(),
                    revision: 3,
                    sha256: "f".repeat(64),
                }],
            }
        );
        let approve = parse_request_version(
            format!(
                r#"{{"v":2,"cmd":"batch_approve","batch_id":"{id}","declared_caller":{{"pid":42,"command":"serk item get db"}},"intent":"確認","grant_secs":300}}"#
            )
            .as_bytes(),
            SERVICE_PROTOCOL_VERSION,
        )
        .unwrap();
        assert_eq!(
            approve.command,
            Command::BatchApprove {
                batch_id: id.clone(),
                ctx: CallerContext {
                    declared_caller: Some(DeclaredCaller {
                        pid: Some(42),
                        command: Some("serk item get db".into()),
                    }),
                    intent: Some("確認".into()),
                    grant_secs: Some(300),
                },
            }
        );
        let chunks = parse_request_version(
            format!(
                r#"{{"v":1,"cmd":"batch_chunks","batch_id":"{id}","chunk_index":1,"entries":[{{"item_id":"a","revision":3,"envelope":"v1:AA:BB:CC"}}]}}"#
            )
            .as_bytes(),
            PROTOCOL_VERSION,
        )
        .unwrap();
        assert_eq!(
            chunks.command,
            Command::BatchChunks {
                batch_id: id.clone(),
                chunk_index: 1,
                entries: vec![BatchChunkEntry {
                    item_id: "a".into(),
                    revision: 3,
                    envelope: SecretString::new("v1:AA:BB:CC".into()),
                }],
            }
        );
        let result = parse_request_version(
            format!(r#"{{"v":1,"cmd":"batch_result","batch_id":"{id}","offset":2}}"#).as_bytes(),
            PROTOCOL_VERSION,
        )
        .unwrap();
        assert_eq!(
            result.command,
            Command::BatchResult {
                batch_id: id.clone(),
                offset: 2,
            }
        );
        let abort = parse_request_version(
            format!(r#"{{"v":1,"cmd":"batch_abort","batch_id":"{id}"}}"#).as_bytes(),
            PROTOCOL_VERSION,
        )
        .unwrap();
        assert_eq!(abort.command, Command::BatchAbort { batch_id: id });
    }

    #[test]
    fn batch_requests_enforce_limits_and_no_escapes_in_envelope() {
        let id = batch_id();
        let bad = |line: String| {
            parse_request_version(line.as_bytes(), SERVICE_PROTOCOL_VERSION)
                .unwrap_err()
                .error_code()
        };
        assert_eq!(
            bad(format!(
                r#"{{"v":2,"cmd":"batch_begin","key_id":"k","vault_id":"v","batch_mode":"list_metadata","item_count":{}}}"#,
                MAX_BATCH_ITEMS + 1
            )),
            Some(ErrorCode::BadRequest)
        );
        assert_eq!(
            bad(
                r#"{"v":2,"cmd":"batch_begin","key_id":"k","vault_id":"v","batch_mode":"find_by_title","item_count":1}"#
                    .to_string()
            ),
            Some(ErrorCode::BadRequest)
        );
        assert_eq!(
            bad(
                r#"{"v":2,"cmd":"batch_begin","key_id":"k","vault_id":"v","batch_mode":"list_metadata","target_title":"x","item_count":1}"#
                    .to_string()
            ),
            Some(ErrorCode::BadRequest)
        );
        assert_eq!(
            bad(format!(
                r#"{{"v":2,"cmd":"batch_begin","key_id":"k","vault_id":"v","batch_mode":"find_by_title","target_title":"{}","item_count":1}}"#,
                "あ".repeat(400)
            )),
            Some(ErrorCode::BadRequest)
        );
        assert_eq!(
            bad(format!(
                r#"{{"v":2,"cmd":"batch_manifest","batch_id":"{id}","chunk_index":0,"entries":[{{"item_id":"a","revision":1,"sha256":"{}"}}]}}"#,
                "F".repeat(64)
            )),
            Some(ErrorCode::BadRequest)
        );
        assert_eq!(
            bad(format!(
                r#"{{"v":2,"cmd":"batch_chunks","batch_id":"{id}","chunk_index":0,"entries":[{{"item_id":"a","revision":1,"envelope":"v1:\\u0041:BB:CC"}}]}}"#
            )),
            Some(ErrorCode::BadRequest)
        );
        assert_eq!(
            bad(format!(
                r#"{{"v":2,"cmd":"batch_chunks","batch_id":"{id}","chunk_index":0,"entries":[]}}"#
            )),
            Some(ErrorCode::BadRequest)
        );
        assert_eq!(
            bad(format!(
                r#"{{"v":2,"cmd":"batch_abort","batch_id":"{}"}}"#,
                "short"
            )),
            Some(ErrorCode::BadRequest)
        );
        assert_eq!(
            bad(format!(
                r#"{{"v":2,"cmd":"batch_result","batch_id":"{id}","offset":{}}}"#,
                MAX_BATCH_ITEMS + 1
            )),
            Some(ErrorCode::BadRequest)
        );
    }

    #[test]
    fn parses_versioned_ping_with_id() {
        let r = parse_request(br#"{"v":1,"id":7,"cmd":"ping"}"#).unwrap();
        assert_eq!(r.id, Some(7));
        assert_eq!(r.command, Command::Ping);
    }

    #[test]
    fn missing_or_unknown_version_is_rejected_and_keeps_id() {
        let e = parse_request(br#"{"id":3,"cmd":"ping"}"#).unwrap_err();
        assert_eq!(e.error_code(), Some(ErrorCode::UnsupportedVersion));
        assert_eq!(e.id, Some(3));
        let e = parse_request(br#"{"v":2,"id":4,"cmd":"ping"}"#).unwrap_err();
        assert_eq!(e.error_code(), Some(ErrorCode::UnsupportedVersion));
        assert_eq!(e.id, Some(4));
        let e = parse_request(br#"{"v":"1","cmd":"ping"}"#).unwrap_err();
        assert_eq!(e.error_code(), Some(ErrorCode::UnsupportedVersion));
    }

    #[test]
    fn parses_authorize_with_declared_caller() {
        let r = parse_request(
            br#"{"v":1,"cmd":"authorize","vault_id":"prod","item_id":"db","operation":"read",
                "declared_caller":{"pid":42,"command":"serk run -- deploy"},"intent":"deploy","grant_secs":300}"#,
        )
        .unwrap();
        assert_eq!(
            r.command,
            Command::Authorize {
                vault_id: "prod".into(),
                item_id: Some("db".into()),
                operation: Operation::Read,
                ctx: CallerContext {
                    declared_caller: Some(DeclaredCaller {
                        pid: Some(42),
                        command: Some("serk run -- deploy".into())
                    }),
                    intent: Some("deploy".into()),
                    grant_secs: Some(300),
                },
            }
        );
    }

    #[test]
    fn parses_store_key_decrypt_and_encrypt() {
        let key = "A".repeat(44);
        let line = format!(
            r#"{{"v":1,"cmd":"store_key","key_id":"k1","vault_id":"dev","material":"{key}","persist":true}}"#
        );
        match parse_request(line.as_bytes()).unwrap().command {
            Command::StoreKey {
                key_id,
                material,
                persist,
                ..
            } => {
                assert_eq!(key_id, "k1");
                assert_eq!(material.expose(), key);
                assert!(persist);
                assert_eq!(format!("{material:?}"), "SecretString(<redacted>)");
            }
            other => panic!("unexpected {other:?}"),
        }
        let r = parse_request(
            br#"{"v":1,"cmd":"decrypt","key_id":"k1","item_id":"db","record_kind":"history","revision":7,"envelope":"v1:x:y:z"}"#,
        )
        .unwrap();
        assert!(matches!(
            r.command,
            Command::Decrypt {
                record_kind: RecordKind::History,
                revision: 7,
                ..
            }
        ));
        // 現行のアイテムも履歴も、版番号が無ければ受け付けない（AAD に入るため）。
        for bad in [
            br#"{"v":1,"cmd":"decrypt","key_id":"k1","item_id":"db","record_kind":"history","envelope":"v1:x:y:z"}"#.as_slice(),
            br#"{"v":1,"cmd":"decrypt","key_id":"k1","item_id":"db","envelope":"v1:x:y:z"}"#.as_slice(),
            br#"{"v":1,"cmd":"encrypt","key_id":"k1","item_id":"db","plaintext":"AQID"}"#.as_slice(),
        ] {
            assert!(parse_request(bad).is_err());
        }
        let r = parse_request(
            br#"{"v":1,"cmd":"encrypt","key_id":"k1","item_id":"db","revision":3,"plaintext":"AQID"}"#,
        )
        .unwrap();
        assert!(matches!(
            r.command,
            Command::Encrypt {
                record_kind: RecordKind::Item,
                revision: 3,
                ..
            }
        ));
    }

    #[test]
    fn parses_simple_commands() {
        for (cmd, want) in [
            ("status", Command::Status { account_tag: None }),
            ("unlock", Command::Unlock),
            ("lock", Command::Lock),
            (
                "approve_policy",
                Command::ApprovePolicy {
                    names: None,
                    upcoming: vec![],
                },
            ),
            ("shutdown", Command::Shutdown),
        ] {
            let line = format!(r#"{{"v":1,"cmd":"{cmd}"}}"#);
            assert_eq!(parse_request(line.as_bytes()).unwrap().command, want);
        }
    }

    /// 相手（origin とアカウント ID）が無い要求と、正規の形でない要求を断る（#368）。
    #[test]
    fn extension_unlock_requires_a_canonical_peer() {
        const ACCOUNT: &str = "AQEBAQEBAQEBAQEBAQEBAQ";
        let parse = |origin: Option<&str>, account_id: Option<&str>| {
            let mut line = serde_json::json!({
                "v": 2, "cmd": "extension_unlock",
                "recipient": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "request_nonce": "00112233445566778899aabbccddeeff",
                "vaults": [{"vault_id": "w", "generation": 1, "key_epoch": 2}],
            });
            if let Some(v) = origin {
                line["transfer_origin"] = v.into();
            }
            if let Some(v) = account_id {
                line["transfer_account_id"] = v.into();
            }
            parse_request_version(line.to_string().as_bytes(), SERVICE_PROTOCOL_VERSION)
                .map(|r| r.command)
        };
        for origin in ["https://example.com", "http://localhost:3000"] {
            match parse(Some(origin), Some(ACCOUNT)).unwrap() {
                Command::ExtensionUnlock { account, .. } => {
                    assert_eq!((account.origin(), account.account_id()), (origin, ACCOUNT));
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        for (origin, account_id) in [(None, Some(ACCOUNT)), (Some("https://example.com"), None)] {
            let refused = parse(origin, account_id).unwrap_err();
            assert_eq!(refused.error_code(), Some(ErrorCode::BadRequest));
            assert!(
                serde_json::to_string(&refused)
                    .unwrap()
                    .contains(EXTENSION_UPDATE_REQUIRED)
            );
        }
        for (origin, account_id) in [
            ("https://example.com/", ACCOUNT),
            ("https://Example.com", ACCOUNT),
            ("https://example.com:443", ACCOUNT),
            ("http://example.com", ACCOUNT),
            ("", ACCOUNT),
            ("https://example.com", "short"),
            ("https://example.com", ""),
        ] {
            assert_eq!(
                parse(Some(origin), Some(account_id))
                    .unwrap_err()
                    .error_code(),
                Some(ErrorCode::BadRequest),
                "{origin} {account_id}"
            );
        }
    }

    /// 形 2 で渡す Vault の ID は、承認の署名の対象（`vaults`）と別に受ける（ADR 0014 の 9-2）。
    #[test]
    fn parses_extension_unlock_with_v2_vault_ids_and_checks_them() {
        let line = |ids: &str| {
            format!(
                r#"{{"v":2,"cmd":"extension_unlock","recipient":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","request_nonce":"00112233445566778899aabbccddeeff","vaults":[{{"vault_id":"w","generation":1,"key_epoch":2}}],"v2_vault_ids":{ids},"transfer_origin":"https://example.com","transfer_account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}}"#
            )
        };
        let parse = |line: String| {
            parse_request_version(line.as_bytes(), SERVICE_PROTOCOL_VERSION).map(|r| r.command)
        };
        match parse(line(r#"["w","other"]"#)).unwrap() {
            Command::ExtensionUnlock {
                vaults,
                v2_vault_ids,
                ..
            } => {
                // 承認の署名の対象の `vaults` は変わらない
                assert_eq!(vaults.len(), 1);
                assert_eq!(v2_vault_ids, vec!["w", "other"]);
            }
            other => panic!("unexpected {other:?}"),
        }
        // 省略すると空
        match parse(line("[]").replace(r#","v2_vault_ids":[]"#, "")).unwrap() {
            Command::ExtensionUnlock { v2_vault_ids, .. } => assert!(v2_vault_ids.is_empty()),
            other => panic!("unexpected {other:?}"),
        }
        // 空の ID と、vaults の上限を超える件数は断る
        assert_eq!(
            parse(line(r#"[""]"#)).unwrap_err().error_code(),
            Some(ErrorCode::BadRequest)
        );
        let too_many = format!(
            r#"["{}"]"#,
            vec!["v"; MAX_EXTENSION_UNLOCK_VAULTS + 1].join(",")
        );
        assert_eq!(
            parse(line(&too_many)).unwrap_err().error_code(),
            Some(ErrorCode::BadRequest)
        );
    }

    #[test]
    fn parses_set_policy_and_checks_body_and_version() {
        let r = parse_request_version(
            br#"{"v":2,"cmd":"set_policy","policy":"{\"vaults\":{}}","policy_version":4}"#,
            SERVICE_PROTOCOL_VERSION,
        )
        .unwrap();
        assert_eq!(
            r.command,
            Command::SetPolicy {
                policy: r#"{"vaults":{}}"#.into(),
                version: Some(4),
            }
        );
        let r = parse_request(br#"{"v":1,"cmd":"set_policy","policy":"{}"}"#).unwrap();
        assert_eq!(
            r.command,
            Command::SetPolicy {
                policy: "{}".into(),
                version: None,
            }
        );
        let big = format!(
            r#"{{"v":1,"cmd":"set_policy","policy":"{}"}}"#,
            "a".repeat(MAX_POLICY_LEN + 1)
        );
        for line in [
            &br#"{"v":1,"cmd":"set_policy"}"#[..],
            br#"{"v":1,"cmd":"set_policy","policy":""}"#,
            br#"{"v":1,"cmd":"set_policy","policy":"{}","policy_version":0}"#,
            br#"{"v":1,"cmd":"set_policy","policy":"{}","policy_version":9007199254740992}"#,
            br#"{"v":1,"cmd":"set_policy","policy":"{}","policy_version":-1}"#,
            big.as_bytes(),
        ] {
            assert_eq!(
                parse_request(line).unwrap_err().error_code(),
                Some(ErrorCode::BadRequest),
                "{}",
                String::from_utf8_lossy(&line[..line.len().min(80)])
            );
        }
    }

    #[test]
    fn unknown_or_removed_command_is_bad_request_and_keeps_id() {
        for line in [
            &br#"{"v":1,"id":3,"cmd":"dump_secrets"}"#[..],
            br#"{"v":1,"id":3,"cmd":"get_key","key_id":"k"}"#,
        ] {
            let e = parse_request(line).unwrap_err();
            assert_eq!(e.id, Some(3));
            assert_eq!(e.error_code(), Some(ErrorCode::BadRequest));
        }
    }

    #[test]
    fn vault_key_record_kind_is_rejected() {
        let e = parse_request(
            br#"{"v":1,"id":1,"cmd":"decrypt","key_id":"k","item_id":"i","record_kind":"vault_key","envelope":"x"}"#,
        )
        .unwrap_err();
        assert_eq!(e.error_code(), Some(ErrorCode::BadRequest));
        assert_eq!(e.id, Some(1));
    }

    #[test]
    fn invalid_ids_and_long_fields_are_rejected() {
        for bad in [
            r#"{"v":1,"cmd":"authorize","vault_id":"","operation":"read"}"#,
            r#"{"v":1,"cmd":"authorize","vault_id":"a b","operation":"read"}"#,
            r#"{"v":1,"cmd":"authorize","vault_id":"v"}"#,
            r#"{"v":1,"cmd":"decrypt","key_id":"k\n","item_id":"i","revision":1,"envelope":"x"}"#,
            r#"{"v":1,"cmd":"decrypt","key_id":"k","item_id":"a b","revision":1,"envelope":"x"}"#,
            r#"{"v":1,"cmd":"decrypt","key_id":"k","item_id":"i","revision":1,"envelope":""}"#,
            r#"{"v":1,"cmd":"store_key","key_id":"k","vault_id":"v","material":"AQID"}"#,
            r#"{"v":1,"cmd":"decrypt","key_id":"k","item_id":"a\u200bb","revision":1,"envelope":"x"}"#,
            r#"{"v":1,"cmd":"decrypt","key_id":"k","item_id":"a\u00a0b","revision":1,"envelope":"x"}"#,
            r#"{"v":1,"cmd":"decrypt","key_id":"k","item_id":" a","revision":1,"envelope":"x"}"#,
            r#"{"v":1,"cmd":"authorize","vault_id":"v","item_id":"a\tb","operation":"read"}"#,
        ] {
            let e = parse_request(bad.as_bytes()).unwrap_err();
            assert_eq!(e.error_code(), Some(ErrorCode::BadRequest), "{bad}");
            // 必須の版番号は満たしてあり、検証したいフィールドで断っている。
            let out = String::from_utf8(e.to_line().to_vec()).unwrap();
            assert!(!out.contains("revision"), "{bad}: {out}");
        }
        let long_intent = format!(
            r#"{{"v":1,"cmd":"authorize","vault_id":"v","operation":"read","intent":"{}"}}"#,
            "x".repeat(MAX_TEXT_LEN + 1)
        );
        assert!(parse_request(long_intent.as_bytes()).is_err());
        let ok_intent = format!(
            r#"{{"v":1,"cmd":"authorize","vault_id":"v","operation":"read","intent":"{}"}}"#,
            "x".repeat(MAX_TEXT_LEN)
        );
        assert!(parse_request(ok_intent.as_bytes()).is_ok());
    }

    #[test]
    fn non_utf8_empty_and_oversized_are_bad_request() {
        for line in [&[0xff, 0xfe][..], b"   ", b"{not json"] {
            assert_eq!(
                parse_request(line).unwrap_err().error_code(),
                Some(ErrorCode::BadRequest)
            );
        }
        let big = format!(
            r#"{{"v":1,"cmd":"ping","pad":"{}"}}"#,
            "x".repeat(MAX_LINE_BYTES)
        );
        assert_eq!(
            parse_request(big.as_bytes()).unwrap_err().error_code(),
            Some(ErrorCode::BadRequest)
        );
    }

    #[test]
    fn error_does_not_echo_input() {
        for line in [
            &br#"{"v":1,"cmd":"ping","password":"#[..],
            br#"{"v":1,"cmd":"store_key","key_id":"k","vault_id":"v","material":"c2VjcmV0","extra":"#,
            br#"{"v":1,"cmd":"no_such","material":"c2VjcmV0"}"#,
            br#"{"v":2,"cmd":"store_key","material":"c2VjcmV0"}"#,
        ] {
            let e = parse_request(line).unwrap_err();
            let out = String::from_utf8(e.to_line().to_vec()).unwrap();
            assert!(!out.contains("password"));
            assert!(!out.contains("c2VjcmV0"));
        }
    }

    #[test]
    fn response_wire_format() {
        let v = line_json(&Response::ok(Some(1), json!({"pong": true})));
        assert_eq!(v, json!({"v":1,"id":1,"ok":true,"result":{"pong":true}}));
        let v = line_json(&Response::err(None, ErrorCode::Locked, "locked"));
        assert_eq!(
            v,
            json!({"v":1,"ok":false,"error":{"code":"locked","message":"locked"}})
        );
        let p = DecryptedPayload {
            key_id: "k".into(),
            vault_id: "dev".into(),
            item_id: "db".into(),
            plaintext_b64: Zeroizing::new("AAEC".into()),
        };
        assert!(!format!("{p:?}").contains("AAEC"));
        let v = line_json(&Response::decrypted(Some(2), p));
        assert_eq!(
            v,
            json!({"v":1,"id":2,"ok":true,"result":{"key_id":"k","vault_id":"dev","item_id":"db","plaintext":"AAEC"}})
        );
    }

    #[test]
    fn largest_plaintext_fits_in_one_line() {
        let p = DecryptedPayload {
            key_id: "k".repeat(MAX_ID_LEN),
            vault_id: "v".repeat(MAX_ID_LEN),
            item_id: "i".repeat(MAX_ITEM_ID_LEN),
            plaintext_b64: Zeroizing::new("A".repeat(base64_len(MAX_PLAINTEXT_LEN))),
        };
        let v = line_json(&Response::decrypted(Some(u64::MAX), p));
        assert_eq!(v["ok"], true);
    }

    #[test]
    fn max_plaintext_matches_the_server_envelope_limit() {
        // 実際に暗号化したエンベロープの長さと、計算した長さが合う
        let k = serk_core::SymmetricKey::from_bytes([7u8; 32]);
        let aad = serk_core::Aad::new("v", "i", serk_core::RecordKind::Item);
        for n in [0usize, 1, 2, 3, 4, 100, 4096, 65_537] {
            let env = serk_core::encrypt(&k, &vec![0u8; n], &aad)
                .unwrap()
                .to_string();
            assert_eq!(env.len(), envelope_len(n), "n={n}");
        }
        assert_eq!(MAX_ENVELOPE_LEN, 1_572_864);
        assert_eq!(MAX_PLAINTEXT_LEN, 1_179_591);
        assert!(envelope_len(MAX_PLAINTEXT_LEN) <= MAX_ENVELOPE_LEN);
        assert!(envelope_len(MAX_PLAINTEXT_LEN + 1) > MAX_ENVELOPE_LEN);
        let env = serk_core::encrypt(&k, &vec![0u8; MAX_PLAINTEXT_LEN], &aad)
            .unwrap()
            .to_string();
        assert!(env.len() <= MAX_ENVELOPE_LEN);
        // 平文の base64 はエンベロープより短い
        assert!(base64_len(MAX_PLAINTEXT_LEN) < MAX_ENVELOPE_LEN);
    }

    /// 最大のエンベロープと平文の要求を、ID と申告をすべて `\uXXXX` で書いて膨らませても 1 行に収まる。
    #[test]
    fn worst_case_requests_fit_in_one_line() {
        let esc = |n: usize| "\\u0061".repeat(n);
        let ctl = |n: usize| "\\u0001".repeat(n);
        let common = format!(
            r#""v":1,"id":{},"key_id":"{}","item_id":"{}","record_kind":"history","revision":{},"declared_caller":{{"pid":{},"command":"{}"}},"intent":"{}","grant_secs":{}"#,
            u64::MAX,
            "k".repeat(MAX_ID_LEN),
            esc(MAX_ITEM_ID_LEN),
            u64::MAX,
            u32::MAX,
            ctl(MAX_TEXT_LEN),
            ctl(MAX_TEXT_LEN),
            u64::MAX,
        );
        let env = format!(
            "v1:xchacha20poly1305:{}:{}",
            "A".repeat(32),
            "A".repeat(MAX_ENVELOPE_LEN - 54)
        );
        assert_eq!(env.len(), MAX_ENVELOPE_LEN);
        let decrypt = format!(r#"{{{common},"cmd":"decrypt","envelope":"{env}"}}"#);
        let encrypt = format!(
            r#"{{{common},"cmd":"encrypt","plaintext":"{}"}}"#,
            "A".repeat(base64_len(MAX_PLAINTEXT_LEN))
        );
        // エンベロープ以外の部分は 9 KiB 未満（README の説明）
        assert!(
            decrypt.len() - MAX_ENVELOPE_LEN < 9 * 1024,
            "{}",
            decrypt.len()
        );
        for line in [decrypt, encrypt] {
            assert!(line.len() <= MAX_LINE_BYTES, "{}", line.len());
            parse_request(line.as_bytes()).unwrap();
        }
        // 応答（encrypt の結果のエンベロープ）も収まる
        let resp = Response::ok(
            Some(u64::MAX),
            json!({
                "key_id": "k".repeat(MAX_ID_LEN),
                "vault_id": "v".repeat(MAX_ID_LEN),
                "item_id": "\u{1}".repeat(MAX_ITEM_ID_LEN),
                "envelope": env,
                "via": "session",
                "grant_expires_in_secs": u64::MAX,
            }),
        );
        assert_eq!(line_json(&resp)["ok"], true);
        // 平文の上限を 1 バイトでも超えれば断る
        let over = format!(
            r#"{{"v":1,"cmd":"encrypt","key_id":"k","item_id":"i","revision":1,"plaintext":"{}"}}"#,
            "A".repeat(base64_len(MAX_PLAINTEXT_LEN + 1))
        );
        let e = parse_request(over.as_bytes()).unwrap_err();
        let out = String::from_utf8(e.to_line().to_vec()).unwrap();
        assert!(out.contains("plaintext"), "{out}");
    }

    #[test]
    fn response_line_is_allocated_once_with_exact_capacity() {
        let p = DecryptedPayload {
            key_id: "k".into(),
            vault_id: "v".into(),
            item_id: "i".into(),
            plaintext_b64: Zeroizing::new("A".repeat(base64_len(MAX_PLAINTEXT_LEN))),
        };
        let line = Response::decrypted(Some(1), p).to_line();
        assert_eq!(line.len(), line.capacity());
        assert!(line.len() < MAX_LINE_BYTES);
    }

    #[test]
    fn parses_forget_keys() {
        let r = parse_request(
            br#"{"v":1,"id":4,"cmd":"forget_keys","key_prefix":"abc123:","intent":"logout"}"#,
        )
        .unwrap();
        assert_eq!(
            r.command,
            Command::ForgetKeys {
                selector: KeySelector::Prefix("abc123:".into()),
                ctx: CallerContext {
                    intent: Some("logout".into()),
                    ..CallerContext::default()
                },
            }
        );
        let r = parse_request(br#"{"v":1,"cmd":"forget_keys","key_ids":["a:1","a:2"]}"#).unwrap();
        assert!(matches!(
            r.command,
            Command::ForgetKeys {
                selector: KeySelector::Ids(ref ids),
                ..
            } if ids.len() == 2
        ));
        let sel = KeySelector::Prefix("abc:".into());
        assert!(sel.matches("abc:v:1") && sel.matches("abc:local"));
        assert!(!sel.matches("abcd:local") && !sel.matches("xabc:local"));
        let sel = KeySelector::Ids(vec!["a".into()]);
        assert!(sel.matches("a") && !sel.matches("ab"));
        let too_many = format!(
            r#"{{"v":1,"cmd":"forget_keys","key_ids":[{}]}}"#,
            vec![r#""k""#; MAX_KEY_IDS + 1].join(",")
        );
        for bad in [
            r#"{"v":1,"cmd":"forget_keys"}"#,
            r#"{"v":1,"cmd":"forget_keys","key_ids":["a"],"key_prefix":"a:"}"#,
            r#"{"v":1,"cmd":"forget_keys","key_ids":[]}"#,
            r#"{"v":1,"cmd":"forget_keys","key_ids":["a b"]}"#,
            r#"{"v":1,"cmd":"forget_keys","key_prefix":"abc"}"#,
            r#"{"v":1,"cmd":"forget_keys","key_prefix":":"}"#,
            r#"{"v":1,"cmd":"forget_keys","key_prefix":""}"#,
            r#"{"v":1,"cmd":"forget_keys","key_prefix":"a b:"}"#,
            too_many.as_str(),
        ] {
            let e = parse_request(bad.as_bytes()).unwrap_err();
            assert_eq!(e.error_code(), Some(ErrorCode::BadRequest), "{bad}");
        }
    }

    #[test]
    fn parses_checkpoint_begin_and_creator_key_states_begin() {
        let v = SERVICE_PROTOCOL_VERSION;
        let account = "AQEBAQEBAQEBAQEBAQEBAQ";
        let scope = serde_json::json!({
            "origin": "https://example.com",
            "account_id": account,
            "account_key_id": "a".repeat(32),
            "subject": {"purpose": "creator_checkpoint"}
        });
        let begin = parse_request_version(
            format!(
                r#"{{"v":2,"cmd":"local_creator_key_states_begin","transfer_scope":{scope},"transfer_account_tag":"001122334455"}}"#
            )
            .as_bytes(),
            v,
        )
        .unwrap();
        assert!(matches!(
            begin.command,
            Command::BeginCreatorKeyStates { .. }
        ));
        let checkpoint = parse_request_version(
            format!(
                r#"{{"v":2,"cmd":"checkpoint_begin","transfer_origin":"https://example.com","transfer_account_id":"{account}","account_key_id":"{}"}}"#,
                "a".repeat(32)
            )
            .as_bytes(),
            v,
        )
        .unwrap();
        assert_eq!(
            checkpoint.command,
            Command::CheckpointBegin {
                origin: "https://example.com".into(),
                account_id: account.into(),
                account_key_id: "a".repeat(32),
            }
        );
        for bad in [
            format!(
                r#"{{"v":2,"cmd":"checkpoint_begin","transfer_origin":"https://example.com","transfer_account_id":"{account}","account_key_id":"short"}}"#
            ),
            format!(
                r#"{{"v":2,"cmd":"checkpoint_begin","transfer_origin":"http://example.com","transfer_account_id":"{account}","account_key_id":"{}"}}"#,
                "a".repeat(32)
            ),
        ] {
            let e = parse_request_version(bad.as_bytes(), v).unwrap_err();
            assert_eq!(e.error_code(), Some(ErrorCode::BadRequest), "{bad}");
        }
    }

    #[test]
    fn parses_the_webui_pairing_commands() {
        let v = SERVICE_PROTOCOL_VERSION;
        let account = "AQEBAQEBAQEBAQEBAQEBAQ";
        let value = "A".repeat(43);
        let begin = parse_request_version(
            format!(
                r#"{{"v":2,"cmd":"local_pair_begin","transfer_origin":"https://example.com","transfer_account_id":"{account}","transfer_account_tag":"001122334455","replace_web_pairing":true}}"#
            )
            .as_bytes(),
            v,
        )
        .unwrap();
        assert_eq!(
            begin.command,
            Command::LocalPairBegin {
                origin: "https://example.com".into(),
                account_id: account.into(),
                account_tag: "001122334455".into(),
                replace: true,
            }
        );
        let request_id = "AAAAAAAAAAAAAAAAAAAAAA";
        let commit = parse_request_version(
            format!(
                r#"{{"v":2,"cmd":"pair_commit","transfer_origin":"https://example.com","pair_request_id":"{request_id}","pair_commitment":"{value}"}}"#
            )
            .as_bytes(),
            v,
        )
        .unwrap();
        assert_eq!(
            commit.command,
            Command::PairCommit {
                origin: "https://example.com".into(),
                request_id: request_id.into(),
                commitment: value.clone(),
            }
        );
        let reveal = parse_request_version(
            format!(
                r#"{{"v":2,"cmd":"pair_reveal","transfer_origin":"https://example.com","pair_request_id":"{request_id}","pair_public":"{value}","pair_random":"{value}"}}"#
            )
            .as_bytes(),
            v,
        )
        .unwrap();
        assert!(matches!(reveal.command, Command::PairReveal { .. }));
        let cancel = parse_request_version(
            format!(
                r#"{{"v":2,"cmd":"pair_cancel","transfer_origin":"https://example.com","pair_request_id":"{request_id}"}}"#
            )
            .as_bytes(),
            v,
        )
        .unwrap();
        assert!(matches!(cancel.command, Command::PairCancel { .. }));
        let status = parse_request_version(
            format!(r#"{{"v":2,"cmd":"local_pair_status","pair_request_id":"{request_id}"}}"#)
                .as_bytes(),
            v,
        )
        .unwrap();
        assert_eq!(
            status.command,
            Command::LocalPairStatus {
                request_id: request_id.into()
            }
        );

        // 値の長さ・形・ID の長さが違えば断る。
        for line in [
            format!(
                r#"{{"v":2,"cmd":"local_pair_begin","transfer_origin":"http://example.com","transfer_account_id":"{account}","transfer_account_tag":"001122334455"}}"#
            ),
            r#"{"v":2,"cmd":"local_pair_begin","transfer_origin":"https://example.com","transfer_account_id":"short","transfer_account_tag":"001122334455"}"#.to_string(),
            format!(
                r#"{{"v":2,"cmd":"local_pair_begin","transfer_origin":"https://example.com","transfer_account_id":"{account}","transfer_account_tag":"00112233445"}}"#
            ),
            format!(
                r#"{{"v":2,"cmd":"pair_commit","transfer_origin":"https://example.com","pair_request_id":"{request_id}","pair_commitment":"{}"}}"#,
                "A".repeat(42)
            ),
            format!(
                r#"{{"v":2,"cmd":"pair_commit","transfer_origin":"https://example.com","pair_request_id":"short","pair_commitment":"{value}"}}"#
            ),
            format!(
                r#"{{"v":2,"cmd":"pair_reveal","transfer_origin":"https://example.com","pair_request_id":"{request_id}","pair_public":"{value}","pair_random":"!"}}"#
            ),
        ] {
            let e = parse_request_version(line.as_bytes(), v).unwrap_err();
            assert_eq!(e.error_code(), Some(ErrorCode::BadRequest), "{line}");
        }
    }

    #[test]
    fn oversized_response_becomes_internal_error() {
        let resp = Response::ok(None, json!({"pad": "x".repeat(MAX_LINE_BYTES)}));
        let v = line_json(&resp);
        assert_eq!(v["error"]["code"], "internal");
    }

    #[test]
    fn secret_fields_with_escapes_are_rejected() {
        let plain = "A".repeat(44);
        // \u0041 は "A"。展開すると同じ値になるが、展開させずに断る
        let escaped = format!("\\u0041{}", "A".repeat(43));
        for (cmd, field) in [("store_key", "material"), ("encrypt", "plaintext")] {
            let mk = |v: &str| {
                format!(
                    r#"{{"v":1,"id":5,"cmd":"{cmd}","key_id":"k","vault_id":"v","item_id":"i","revision":1,"{field}":"{v}"}}"#
                )
            };
            assert!(parse_request(mk(&plain).as_bytes()).is_ok(), "{cmd}");
            let e = parse_request(mk(&escaped).as_bytes()).unwrap_err();
            assert_eq!(e.error_code(), Some(ErrorCode::BadRequest));
            assert_eq!(e.id, Some(5));
            let out = String::from_utf8(e.to_line().to_vec()).unwrap();
            assert!(!out.contains("AAAA"));
            // 文字列以外も断る
            let e = parse_request(
                format!(r#"{{"v":1,"cmd":"{cmd}","key_id":"k","vault_id":"v","item_id":"i","{field}":123}}"#)
                    .as_bytes(),
            )
            .unwrap_err();
            assert_eq!(e.error_code(), Some(ErrorCode::BadRequest));
        }
        // 秘密でないフィールドのエスケープは受け付ける
        assert!(
            parse_request(
                br#"{"v":1,"cmd":"authorize","vault_id":"v","operation":"read","intent":"\u30c7\u30d7\u30ed\u30a4"}"#
            )
            .is_ok()
        );
    }

    #[test]
    fn display_safe_item_ids() {
        assert!(is_display_safe("db/password 1"));
        assert!(is_display_safe("本番 DB"));
        for bad in [
            "a\u{200B}b",
            "a\u{00A0}b",
            "a\u{2028}b",
            " a",
            "a ",
            "a\u{202E}b",
            "a\u{061C}",
        ] {
            assert!(!is_display_safe(bad), "{bad:?}");
        }
    }

    #[test]
    fn denied_reason_is_written_and_approve_policy_takes_sealed_names() {
        let v = line_json(&Response::denied(
            Some(3),
            DenyReason::Timeout,
            DenyReason::Timeout.message(),
        ));
        assert_eq!(
            v,
            json!({"v":1,"id":3,"ok":false,"error":{"code":"denied","message":"承認ウィンドウが 2 分で時間切れになりました","reason":"timeout"}})
        );
        // 理由の無いエラーには reason を書かない
        let v = line_json(&Response::err(None, ErrorCode::Locked, "m"));
        assert!(v["error"].get("reason").is_none());

        let req =
            parse_request(br#"{"v":1,"cmd":"approve_policy","key_id":"acc:local","envelope":"e"}"#)
                .unwrap();
        assert_eq!(
            req.command,
            Command::ApprovePolicy {
                names: Some(SealedNames {
                    key_id: "acc:local".into(),
                    envelope: "e".into()
                }),
                upcoming: vec![],
            }
        );
        // これから預ける Vault（#64）。古い CLI は送らない（空）。
        let req = parse_request(
            br#"{"v":1,"cmd":"approve_policy","upcoming_vaults":[{"id":"v1","name":"dev"},{"id":"v2"}]}"#,
        )
        .unwrap();
        assert_eq!(
            req.command,
            Command::ApprovePolicy {
                names: None,
                upcoming: vec![
                    DeclaredVault {
                        id: "v1".into(),
                        name: Some(zeroize::Zeroizing::new("dev".into()))
                    },
                    DeclaredVault {
                        id: "v2".into(),
                        name: None
                    },
                ],
            }
        );
        let long = format!(
            r#"{{"v":1,"cmd":"approve_policy","upcoming_vaults":[{{"id":"v","name":"{}"}}]}}"#,
            "x".repeat(MAX_UPCOMING_NAME_LEN + 1)
        );
        assert!(parse_request(long.as_bytes()).is_err());
        for bad in [
            &br#"{"v":1,"cmd":"approve_policy","envelope":"e"}"#[..],
            br#"{"v":1,"cmd":"approve_policy","key_id":"a b","envelope":"e"}"#,
            br#"{"v":1,"cmd":"approve_policy","key_id":"k","envelope":""}"#,
            br#"{"v":1,"cmd":"approve_policy","upcoming_vaults":[{"id":"a b"}]}"#,
            br#"{"v":1,"cmd":"approve_policy","upcoming_vaults":[{"name":"x"}]}"#,
        ] {
            assert!(parse_request(bad).is_err());
        }
    }

    /// 相手（origin とアカウント ID）を送らない古い CLI には、更新を案内する（#368）。減らすだけなら受ける。
    #[test]
    fn policy_changes_that_pick_keys_require_the_account() {
        let parse = |line: Value| {
            parse_request_version(line.to_string().as_bytes(), SERVICE_PROTOCOL_VERSION)
                .map(|r| r.command)
        };
        let vault = json!({"vault_id": "web", "generation": 1, "key_epoch": 2});
        let mut add = vault.clone();
        add["metadata_ciphertext"] = "AAAA".into();
        for line in [
            json!({"v": 2, "cmd": "set_extension_vaults", "add": [add]}),
            json!({"v": 2, "cmd": "set_policy_from_marks", "account_tag": "001122334455", "vaults": [vault]}),
        ] {
            let refused = parse(line.clone()).unwrap_err();
            assert_eq!(refused.error_code(), Some(ErrorCode::BadRequest));
            assert!(
                serde_json::to_string(&refused)
                    .unwrap()
                    .contains(CLI_UPDATE_REQUIRED)
            );
            for (origin, ok) in [
                ("https://example.com", true),
                ("https://example.com/", false),
            ] {
                let mut line = line.clone();
                line["transfer_origin"] = origin.into();
                line["transfer_account_id"] = "AQEBAQEBAQEBAQEBAQEBAQ".into();
                assert_eq!(parse(line).is_ok(), ok, "{origin}");
            }
        }
        let remove = json!({"v": 2, "cmd": "set_extension_vaults", "remove": ["web"]});
        assert!(parse(remove).is_ok());
    }

    #[test]
    fn set_extension_vaults_requires_a_well_formed_change() {
        let add = |id: &str| json!({"vault_id": id, "generation": 1, "key_epoch": 2, "metadata_ciphertext": "AAAA"});
        let parse = |add: Value, remove: Value| {
            parse_request_version(
                json!({"v":2,"cmd":"set_extension_vaults","add":add,"remove":remove,
                    "transfer_origin":"https://example.com","transfer_account_id":"AQEBAQEBAQEBAQEBAQEBAQ"})
                    .to_string()
                    .as_bytes(),
                SERVICE_PROTOCOL_VERSION,
            )
        };
        let req = parse(json!([add("web")]), json!(["old"])).unwrap();
        assert_eq!(
            req.command,
            Command::SetExtensionVaults {
                account: Some(crate::engine::test_account().clone()),
                add: vec![ExtensionVaultAdd {
                    vault_id: "web".into(),
                    generation: 1,
                    key_epoch: 2,
                    metadata_ciphertext: "AAAA".into(),
                }],
                remove: vec!["old".into()],
            }
        );
        // 片方だけでもよい
        assert!(parse(json!([add("web")]), json!([])).is_ok());
        assert!(parse(json!([]), json!(["old"])).is_ok());
        for (add, remove) in [
            // 両方が空
            (json!([]), json!([])),
            // add の中の重複
            (json!([add("web"), add("web")]), json!([])),
            // add と remove の重複
            (json!([add("web")]), json!(["web"])),
            // remove の中の重複
            (json!([]), json!(["old", "old"])),
            // 世代は 1 以上
            (
                json!([{"vault_id":"web","generation":0,"key_epoch":1,"metadata_ciphertext":"AAAA"}]),
                json!([]),
            ),
            // メタデータは空にできない
            (
                json!([{"vault_id":"web","generation":1,"key_epoch":1,"metadata_ciphertext":""}]),
                json!([]),
            ),
            // Vault の ID の形
            (json!([add("a b")]), json!([])),
            (json!([]), json!(["a:b"])),
        ] {
            assert!(parse(add, remove).is_err());
        }
    }
}
