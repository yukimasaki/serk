//! 解錠状態と段階承認のポリシーエンジン（OS に依存しない）。
//!
//! - 解錠すると、アンロック鍵と預かった Vault 鍵をメモリに持つ。解錠した時刻から
//!   解錠の有効時間が過ぎたら、次に触れたとき（または定期の [`AgentCore::tick`]）にロックしてゼロ化する
//! - Vault 鍵はエンジンの外に出さない。承認された 1 つのエンベロープの復号・暗号化の結果だけを返す
//! - 通常の Vault：解錠中はダイアログを出さずに許可する
//! - 高機密の Vault（`require_prompt_every_time`）：解錠中でも、操作ごとに承認ダイアログを求める。
//!   利用者が承認画面で時間付き許可を選んだときだけ、その Vault・操作に限ったグラントを作る
//! - ポリシーは、アンロック鍵で作った MAC が合うときだけ使う。合わなければ安全側
//!   （[`PolicyConfig::safe_fallback`]：全 Vault を都度承認、時間付き許可なし）で動く
//!
//! 鍵を使う操作は、鍵の所属を確かめた時点の解錠の世代（generation）に結び付ける。承認のあいだに
//! ロック・再解錠されたら、前の判断で別の解錠の鍵を使わない。
//!
//! 時刻は呼び出し側が渡す（テストで時間を進められるようにするため）。
//! 承認ダイアログは時間がかかるので、エンジンはダイアログを出さず、[`Decision::NeedsPrompt`] で
//! 文面を返す。呼び出し側はロックを外してダイアログを出し、承認されたら
//! [`AgentCore::complete_prompt`] を呼ぶ。

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serk_core::{Envelope, Plaintext, SymmetricKey};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::key_records::{
    CreatorMetadata, CreatorState, KeyRecord, KeyRecords, RecordRoute, SealedRecords, record_mac,
};
use crate::policy::{MAX_DISPLAY_NAME_CHARS, PolicyConfig, VaultPolicy};
use crate::protocol::{
    BatchMode, DeclaredCaller, ExtensionVaultRef, KeySelector, Operation, RecordKind,
    is_hidden_char, is_valid_id,
};
use serk_core::local_transfer::{ServerAccount, legacy_vault_key_digest, vault_key_digest};

use crate::sealed::{
    POLICY_MAC_LEN, SealError, SealedEntry, SealedFile, UnlockKey, policy_mac, seal,
};

pub use crate::confirm_text::ConfirmText;
use crate::confirm_text::{
    ConfirmItem, ConfirmOperation, ConfirmVault, DeclaredCommand, Requester, RequesterKind,
    TimedText, VaultChange, VaultGroup,
};
use crate::vault_names::{self, VaultNames};

/// 承認ダイアログに出す 1 項目の上限（文字数）。
pub const MAX_PROMPT_FIELD_CHARS: usize = 120;
/// ポリシーの承認画面に並べる Vault の数の上限。解錠中は承認を省く Vault がこれを超えるポリシーは、
/// 全件を画面で確かめられないので承認させない（都度承認の Vault は省略して「ほか N 件」と出す）。
pub const MAX_POLICY_SUMMARY_VAULTS: usize = 20;

/// CLI の端末鍵を結び付ける `vault_id` の接頭辞（`serk:<識別子>`）。サーバの Vault の ID には
/// `:` が使えないので、Vault と重ならない。
pub const DEVICE_VAULT_PREFIX: &str = "serk:";
/// CLI が端末鍵で暗号化する Secret Key の `item_id`。
pub const DEVICE_ITEM_SECRET_KEY: &str = "secret-key";
/// CLI が端末鍵で暗号化する Vault の名前の一覧の `item_id`。
pub const DEVICE_ITEM_VAULT_NAMES: &str = "vault-names";
/// CLI が端末鍵で暗号化するときの版番号（固定）。
pub const DEVICE_SEALED_REVISION: u64 = 0;

/// CLI の端末鍵（Secret Key と Vault の名前の一覧を暗号化する鍵）の `vault_id` か。
pub fn is_device_vault(vault_id: &str) -> bool {
    vault_id.starts_with(DEVICE_VAULT_PREFIX)
}

/// CLI の端末鍵の `key_id`（`<識別子>:local`）か。
pub fn is_device_key_id(key_id: &str) -> bool {
    key_id.ends_with(":local")
}

/// WebUI から預けた鍵（`:w:`）か、Windows Hello で作った鍵（`:c:`）の `key_id` か。
///
/// どちらも `store_key` では預けず、ロック中も承認なしでは消さない（ADR 0014、ADR 0020）。
pub fn is_deposited_key_id(key_id: &str) -> bool {
    key_id.contains(":w:") || key_id.contains(":c:")
}

/// 預かった Vault 鍵。
pub struct StoredKey {
    pub vault_id: String,
    pub key: SymmetricKey,
    /// 真なら、封印してディスクにも保存する。
    pub persist: bool,
}

/// 解錠に要るもの（呼び出し側が Windows Hello と DPAPI で用意する）。
pub struct UnlockMaterial {
    pub unlock_key: UnlockKey,
    /// 封印から戻せた鍵。
    pub keys: BTreeMap<String, StoredKey>,
    /// 封印から戻せなかった鍵。次に保存するときもそのまま残し、消さない。
    pub unrestored: BTreeMap<String, SealedEntry>,
    /// ポリシーの MAC が合ったか。
    pub policy_trusted: bool,
}

struct Grant {
    vault_id: String,
    operation: Operation,
    expires_at: Instant,
}

struct Session {
    generation: u64,
    /// 解錠セッションの連番（[`AgentCore::unlock_session`]）。
    number: u64,
    unlock_key: UnlockKey,
    keys: BTreeMap<String, StoredKey>,
    unrestored: BTreeMap<String, SealedEntry>,
    grants: Vec<Grant>,
    expires_at: Instant,
    policy_trusted: bool,
}

impl Session {
    /// 鍵をその場でゼロ化してから捨てる。
    fn wipe(&mut self) {
        self.unlock_key.zeroize();
        for k in self.keys.values_mut() {
            k.key.zeroize();
        }
        self.keys.clear();
        self.grants.clear();
    }

    /// 1 つの Vault について、預かっている鍵の ID をすべて返す（[`AgentCore::policy_mark_keys`]）。
    fn mark_keys(
        &self,
        account_tag: &str,
        target: KeyTarget<'_>,
    ) -> Result<Vec<String>, MarkRefusal> {
        let vault_id = &target.vault.vault_id;
        let digest = target.digest();
        // 前の形の ID の鍵も、今の世代の鍵として値を比べる。
        let legacy = target.legacy_digest();
        let is_current = |id: &str| {
            extension_key_kind(id, &digest).is_some() || extension_key_kind(id, &legacy).is_some()
        };
        let restored = || self.keys.iter().filter(|(_, k)| k.vault_id == *vault_id);
        let lost = || {
            self.unrestored
                .iter()
                .filter(|(_, e)| e.vault_id == *vault_id)
        };
        // 値を比べられない鍵があれば、同じ Vault の鍵とみなさない。
        let mut lost_now = lost()
            .filter(|(id, _)| is_current(id))
            .map(|(id, _)| extension_key_account_tag(id) == Some(account_tag))
            .peekable();
        if lost_now.peek().is_some() {
            // 自分の鍵も壊れていれば、直せるほうの理由を返す。
            return Err(if lost_now.any(|own| own) {
                MarkRefusal::NotRestored
            } else {
                MarkRefusal::OtherNotRestored
            });
        }
        let current: Vec<_> = restored()
            .filter(|(id, _)| is_current(id))
            .map(|(id, k)| (extension_key_account_tag(id), k.key.as_bytes()))
            .collect();
        let own = |id: &str| {
            extension_key_account_tag(id) == Some(account_tag)
                && extension_key_kind(id, &digest).is_some()
        };
        let key = restored()
            .find(|(id, _)| own(id))
            .map(|(_, k)| k.key.as_bytes())
            .ok_or(MarkRefusal::Missing)?;
        if current
            .iter()
            .any(|(tag, other)| *tag == Some(account_tag) && !ct_eq_bytes(*other, key))
        {
            return Err(MarkRefusal::DifferentKeys);
        }
        // ほかの識別子（別のアカウントか、同じアカウントの別の設定フォルダ）は、今の世代の同じ鍵を
        // 持っているときだけ、同じ Vault とみなす。前の世代の鍵だけでは見分けられない。サーバの URL が
        // 違う設定の今の世代の ID は分からないので、値が同じ鍵を 1 つでも持っていればよい。
        let mut known: BTreeSet<_> = current.iter().map(|(tag, _)| *tag).collect();
        known.extend(
            restored()
                .filter(|(_, k)| ct_eq_bytes(k.key.as_bytes(), key))
                .map(|(id, _)| extension_key_account_tag(id)),
        );
        let ids = || restored().map(|(id, _)| id).chain(lost().map(|(id, _)| id));
        if current.iter().any(|(_, other)| !ct_eq_bytes(*other, key))
            || !ids().all(|id| known.contains(&extension_key_account_tag(id)))
        {
            return Err(MarkRefusal::OtherAccount);
        }
        Ok(ids().cloned().collect())
    }

    #[cfg(test)]
    fn is_wiped(&self) -> bool {
        self.unlock_key.iter().all(|&b| b == 0) && self.keys.is_empty() && self.grants.is_empty()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// 承認を求める要求の種類（承認ダイアログの見出しを選ぶのに使う）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// `authorize`（鍵を使わない、サーバの状態だけを変える操作の前など）。
    Authorize,
    /// `store_key`（鍵を預ける）。
    StoreKey,
    /// `decrypt`。
    Decrypt,
    /// `encrypt`。
    Encrypt,
    /// バッチ検索・一覧（`batch_approve`）。
    BatchQuery(BatchMode),
}

impl Action {
    /// エージェントの標準エラーに出す呼び名。
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Authorize => "操作",
            Action::StoreKey => "鍵の保存",
            Action::Decrypt => "復号",
            Action::Encrypt => "暗号化",
            Action::BatchQuery(BatchMode::FindByTitle) => "アイテムの検索",
            Action::BatchQuery(BatchMode::ListMetadata) => "アイテムの一覧取得",
        }
    }
}

/// バッチの承認に結び付ける事前ハッシュの一覧の要約。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchBind {
    pub mode: BatchMode,
    pub target_title: Option<String>,
    pub item_count: usize,
    pub list_digest: String,
}

/// 承認を求める操作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRequest {
    pub action: Action,
    pub vault_id: String,
    pub item_id: Option<String>,
    /// 鍵を使う操作のときの鍵の ID。
    pub key_id: Option<String>,
    /// `encrypt` / `decrypt` のときのレコードの種別。
    pub record_kind: Option<RecordKind>,
    pub operation: Operation,
    /// WSL 側の申告。確かめられない。
    pub declared_caller: Option<DeclaredCaller>,
    pub intent: Option<String>,
    /// 時間付き許可として提示する秒数。`None` か 0 なら今回のみ。
    pub grant_secs: Option<u64>,
    /// パイプの相手の PID（Windows 側で確認したもの。WSL から使うときはブリッジ）。
    pub pipe_client_pid: u32,
    /// 鍵の所属を確かめたときの解錠の世代。違う解錠になっていたら判断しない。
    pub generation: Option<u64>,
    /// Vault のメタデータを開く・暗号化する操作で、承認のあとに控える名前。画面には、これを出す。
    pub metadata_name: Option<Zeroizing<String>>,
    /// `batch_approve` のときの、封印済みの一覧の要約。
    pub batch: Option<BatchBind>,
}

/// [`AgentCore::policy_mark_keys`] の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkKeys {
    /// すべての Vault に反映できる。`key_ids` は、承認に結び付ける鍵の ID。
    Ready {
        generation: u64,
        key_ids: Vec<String>,
    },
    /// 反映できない Vault の ID と理由。1 つでもあれば、どの Vault にも反映しない。
    Refused(Vec<(String, MarkRefusal)>),
}

/// 高機密の印を反映できない理由（[`AgentCore::policy_mark_keys`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkRefusal {
    /// 今の世代の鍵を預かっていない。
    Missing,
    /// 同じアカウントの、今の世代の鍵の値が違う。
    DifferentKeys,
    /// 同じ ID の Vault が、別のアカウントにもある。
    OtherAccount,
    /// 今の世代の鍵を復元できず、値を比べられない。
    NotRestored,
    /// 別の識別子の、今の世代の鍵を復元できず、値を比べられない。自分の鍵を預け直しても直らない。
    OtherNotRestored,
}

/// 許可の経路。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// 通常の Vault。解錠中なのでダイアログなしで許可した。
    Session,
    /// 高機密の Vault。前の承認で作ったグラントの期限内。
    Grant,
    /// 高機密の Vault。いま承認ダイアログで承認された。
    Prompt,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Session => "session",
            Via::Grant => "grant",
            Via::Prompt => "prompt",
        }
    }
}

/// 許可したときの中身。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    pub via: Via,
    /// グラントがあれば、その残り時間。
    pub grant_expires_in: Option<Duration>,
}

/// 時間付き許可の提示。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedOffer {
    pub duration: Duration,
    /// 許可の範囲（「この Vault の読み取り」）。
    pub scope: String,
    /// 時間付きを選んだときの注意（「ほかのプログラムも読み取り可」）。
    pub caution: String,
}

/// 承認を求める中身。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptText {
    /// 承認ウィンドウの中身（時間付き許可を除く。[`PromptText::confirm_text`] が足す）。
    pub text: ConfirmText,
    /// 時間付き許可を提示するとき。`None` なら今回のみしか選べない。
    pub timed: Option<TimedOffer>,
    /// 本人確認のダイアログに、`text` の代わりに出す固定の文。ポリシーの承認では、要約に
    /// 申告の名前（復号した平文）が入るので、Windows Hello には名前を含まない文を渡す。
    pub verify_message: Option<&'static str>,
}

/// ポリシーの承認で、本人確認のダイアログに出す文。
pub const POLICY_VERIFY_MESSAGE: &str = "serk: 承認ポリシー（policy.json）を有効にします";

impl PromptText {
    /// ポリシーの承認（時間付き許可を提示しない。本人確認のダイアログには固定の文を出す）。
    pub fn policy(text: ConfirmText) -> Self {
        Self {
            text,
            timed: None,
            verify_message: Some(POLICY_VERIFY_MESSAGE),
        }
    }

    /// 本人確認のダイアログに出す文面。`timed` は、利用者が時間付き許可を選んだか。
    ///
    /// 申告の名前（復号した平文）を含み得るので、破棄するときにゼロ化する文字列で返す。
    pub fn message(&self, timed: bool) -> Zeroizing<String> {
        if let Some(fixed) = self.verify_message {
            return Zeroizing::new(fixed.to_string());
        }
        let mut out = Zeroizing::new(format!("serk: {}\n", self.text.heading));
        out.push_str(&self.text.body());
        out.push_str("\n許可の範囲: ");
        match (&self.timed, timed) {
            (Some(t), true) => out.push_str(&format!(
                "{}、{}（{}）",
                format_duration(t.duration),
                t.scope,
                t.caution
            )),
            _ => out.push_str("今回のみ"),
        }
        out
    }

    /// 標準のダイアログに出す本文（テスト用）。
    #[cfg(test)]
    pub(crate) fn message_body(&self) -> String {
        self.text.body().to_string()
    }

    /// 確認のウィンドウ（本人確認の前に出す、serk 自身のウィンドウ）の中身。
    pub fn confirm_text(&self) -> ConfirmText {
        let mut text = self.text.clone();
        text.timed = self.timed.as_ref().map(|t| TimedText {
            label: format_duration(t.duration),
            scope: t.scope.clone(),
            caution: t.caution.clone(),
        });
        text
    }
}

/// 承認ダイアログを出す必要があるときの中身。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPrompt {
    /// ダイアログを出したときの解錠の世代。承認までのあいだにロック・再解錠されたら無効にする。
    generation: u64,
    pub text: PromptText,
}

impl PendingPrompt {
    /// ダイアログを出したときの解錠の世代。
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// [`AgentCore::evaluate`] の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allowed(Allowed),
    NeedsPrompt(Box<PendingPrompt>),
    Locked,
    /// 鍵の所属を確かめたあとで、ロック・再解錠されたか、ポリシーが変わった。
    SessionChanged,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EngineError {
    #[error("ロックされています")]
    Locked,
    #[error(
        "承認中にロックまたは再度ロック解除されたか、ポリシーが変更されました。やり直してください"
    )]
    SessionChanged,
    #[error("鍵が見つかりません")]
    NotFound,
    #[error(
        "この key_id は別の Vault の鍵か、別の鍵素材か、預託鍵か、復元できなかった鍵として預かっています"
    )]
    KeyConflict,
    #[error("Vault の鍵かラップが、このデバイスに残っている記録と一致しません")]
    RecordConflict,
    #[error(
        "エンベロープを復号・暗号化できません（鍵・item_id・record_kind・暗号文のいずれかが合いません）"
    )]
    Crypto,
    #[error("保存されている鍵で、Vault の今のメタデータを開けないので、暗号化しませんでした")]
    VaultKeyMismatch,
    #[error(
        "Vault の鍵での暗号化には、今のメタデータ（current_metadata）が必要です。serk の CLI を更新してください"
    )]
    MetadataRequired,
    #[error("鍵を封印できません: {0}")]
    Seal(#[from] SealError),
    #[error("鍵をディスクに保存できませんでした: {0}")]
    Persist(String),
}

/// 鍵を消す要求（`forget_keys`）。承認ダイアログの文面に使う。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgetRequest {
    pub selector: KeySelector,
    pub declared_caller: Option<DeclaredCaller>,
    pub intent: Option<String>,
    pub pipe_client_pid: u32,
}

/// 解錠中に鍵を消す前の見積もり（[`AgentCore::plan_forget`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgetPlan {
    /// 見積もった時点の解錠の世代。消すときにこれと違えば消さない。
    pub generation: u64,
    /// 見積もった時点で対象だった鍵の ID（メモリの鍵と、復元できなかった封印の両方）。
    /// 承認したあとは、この一覧の鍵だけを消す（承認のあいだに足された鍵は消さない）。
    pub key_ids: Vec<String>,
    /// `key_ids` と同じ順で、それぞれの鍵の Vault。
    pub key_vaults: Vec<String>,
    /// 高機密 Vault の鍵を含むなら、承認ダイアログの中身。
    pub prompt: Option<PendingPrompt>,
}

/// 消した結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Forgotten {
    /// 消した鍵の数（メモリとファイルを合わせて、`key_id` で数える）。
    pub removed: usize,
    /// そのうち、封印した鍵のファイル（`keys.json`）から消した数。
    pub removed_from_disk: usize,
}

/// 既に預かっている鍵と、預けようとしている鍵の関係（[`AgentCore::check_store_key`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreKeyCheck {
    /// 同じ `key_id` の鍵は無い。
    New,
    /// 同じ `key_id` に、同じ Vault の、同じ鍵素材がある（冪等）。
    /// `persisted` は、いまディスクに保存する設定で預かっているか。
    Same { persisted: bool },
    /// 同じ `key_id` に、別の Vault の鍵か、別の鍵素材の鍵か、復元できなかった鍵がある。
    Conflict,
}

/// 状態の要約（`status` の応答）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusInfo {
    pub locked: bool,
    pub expires_in: Option<Duration>,
    pub unlock_timeout: Duration,
    pub key_count: usize,
    pub unrestored_count: usize,
    /// 解錠中なら、ポリシーの MAC が合ったか。
    pub policy_trusted: Option<bool>,
    pub grants: Vec<(String, Operation, Duration)>,
}

fn random_id() -> Option<u128> {
    let mut id = [0u8; 16];
    getrandom::getrandom(&mut id).ok()?;
    Some(u128::from_be_bytes(id))
}

/// エージェントの状態。
pub struct AgentCore {
    config: PolicyConfig,
    safe_config: PolicyConfig,
    session: Option<Session>,
    next_generation: u64,
    /// サービスの起動ごとの乱数（[`AgentCore::unlock_session`]）。取れなければ `None`。
    boot_id: Option<u128>,
    next_session: u64,
    /// `lock` のたびに増やす。解錠の途中で `lock` されたら、その解錠を捨てるのに使う。
    lock_epoch: u64,
    /// 保存した Vault の名前。ロックでは消さない（ロック中の承認でも出す）。
    names: VaultNames,
}

impl AgentCore {
    pub fn new(config: PolicyConfig) -> Self {
        Self {
            safe_config: config.safe_fallback(),
            config,
            session: None,
            next_generation: 1,
            boot_id: random_id(),
            next_session: 1,
            lock_epoch: 0,
            names: VaultNames::default(),
        }
    }

    /// ファイルから読んだポリシー（MAC が合うかにかかわらず）。
    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    pub fn names(&self) -> &VaultNames {
        &self.names
    }

    pub fn set_names(&mut self, names: VaultNames) {
        self.names = names;
    }

    /// 今のポリシーで、この Vault の操作に毎回の承認が要るか。
    pub fn prompts_every_time(&self, vault_id: &str) -> bool {
        let trusted = self.session.as_ref().is_some_and(|s| s.policy_trusted);
        self.effective(trusted)
            .vault(vault_id)
            .require_prompt_every_time
    }

    /// 承認ウィンドウに出す Vault。名前は、控えたもの、今のポリシーのものの順に使う。
    pub fn shown_vault(&self, vault_id: &str, max_chars: usize) -> ConfirmVault {
        named_vault(&self.names, &self.config, vault_id, max_chars, false)
    }

    /// 預かっている鍵（復元できなかったものも含む）の ID か。
    pub fn holds_key(&self, key_id: &str) -> bool {
        self.session
            .as_ref()
            .is_some_and(|s| s.keys.contains_key(key_id) || s.unrestored.contains_key(key_id))
    }

    /// `account_tag` の鍵があるのに、名前を控えていない Vault の ID。1 つ目は承認なしで開けるもの、
    /// 2 つ目は毎回の承認が要るもの。ロック中は空。
    pub fn unnamed_vaults(
        &mut self,
        now: Instant,
        account_tag: &str,
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let prefix = format!("{account_tag}:");
        let missing: Vec<String> = match self.active(now) {
            None => Vec::new(),
            Some(s) => s
                .keys
                .iter()
                .filter(|(id, k)| id.starts_with(&prefix) && !is_device_vault(&k.vault_id))
                .map(|(_, k)| k.vault_id.clone())
                .collect(),
        };
        missing
            .into_iter()
            .filter(|id| self.names.get(id).is_none())
            .partition(|id| !self.prompts_every_time(id))
    }

    /// 預かっている鍵で、Vault のメタデータの名前を読む。開けなければ `None`。
    pub fn metadata_name(
        &mut self,
        now: Instant,
        generation: u64,
        key_id: &str,
        vault_id: &str,
        envelope: &Envelope,
    ) -> Option<Zeroizing<String>> {
        let k = self.key_in(now, generation, key_id, vault_id).ok()?;
        serk_core::decrypt_vault_metadata(&k.key, vault_id, envelope)
            .ok()
            .map(|m| Zeroizing::new(m.name.clone()))
    }

    fn effective(&self, trusted: bool) -> &PolicyConfig {
        if trusted {
            &self.config
        } else {
            &self.safe_config
        }
    }

    /// 解錠を始めるときに読み、[`AgentCore::unlock`] に渡す。
    pub fn lock_epoch(&self) -> u64 {
        self.lock_epoch
    }

    /// 期限を過ぎていればロックしてゼロ化する。期限切れのグラントも捨てる。
    /// いまロックしたなら真を返す。
    pub fn tick(&mut self, now: Instant) -> bool {
        match &mut self.session {
            Some(s) if now >= s.expires_at => {
                s.wipe();
                self.session = None;
                true
            }
            Some(s) => {
                s.grants.retain(|g| now < g.expires_at);
                false
            }
            None => false,
        }
    }

    fn active(&mut self, now: Instant) -> Option<&mut Session> {
        self.tick(now);
        self.session.as_mut()
    }

    /// 解錠中で、世代が `generation` と同じセッション。
    fn session_for(&mut self, now: Instant, generation: u64) -> Result<&mut Session, EngineError> {
        match self.active(now) {
            None => Err(EngineError::Locked),
            Some(s) if s.generation != generation => Err(EngineError::SessionChanged),
            Some(s) => Ok(s),
        }
    }

    pub fn is_unlocked(&mut self, now: Instant) -> bool {
        self.active(now).is_some()
    }

    /// 解錠する。`epoch` は解錠を始めたときの [`AgentCore::lock_epoch`]。
    /// そのあとに `lock` されていたら、渡された鍵を捨てて `Locked` を返す。
    /// 解錠の残り時間を返す。
    pub fn unlock(
        &mut self,
        now: Instant,
        epoch: u64,
        material: UnlockMaterial,
    ) -> Result<Duration, EngineError> {
        if epoch != self.lock_epoch {
            // material はここで破棄され、鍵はゼロ化される
            return Err(EngineError::Locked);
        }
        self.discard();
        let generation = self.next_generation;
        self.next_generation += 1;
        let timeout = self.effective(material.policy_trusted).unlock_timeout;
        let number = self.take_session_number();
        self.session = Some(Session {
            generation,
            number,
            unlock_key: material.unlock_key,
            keys: material.keys,
            unrestored: material.unrestored,
            grants: Vec::new(),
            expires_at: now + timeout,
            policy_trusted: material.policy_trusted,
        });
        Ok(timeout)
    }

    /// 解錠中なら、解錠の世代を進める（世代を結んだ承認と、拡張に渡した鍵を無効にする）。
    ///
    /// 解錠セッションの番号（[`AgentCore::unlock_session`]）も変え、鍵を受け取った拡張をロックさせる。
    pub fn advance_generation(&mut self) {
        let next = self.next_generation;
        let number = self.take_session_number();
        if let Some(s) = self.session.as_mut() {
            s.generation = next;
            s.number = number;
            self.next_generation += 1;
        }
    }

    fn take_session_number(&mut self) -> u64 {
        let number = self.next_session;
        self.next_session += 1;
        number
    }

    /// 拡張に渡した鍵が、いまの解錠のものかを確かめる番号（ADR 0014 の 6）。ログに出さない。
    ///
    /// 解錠と [`AgentCore::advance_generation`] で変わり、ポリシーの差し替えでは変わらない。起動ごとの乱数と
    /// 連番を組にするので、サービスを再起動しても前の値に戻らない。ロック中と、乱数を取れなかったときは
    /// `None`（拡張は、ポリシーが変わるとロックする）。
    pub fn unlock_session(&mut self, now: Instant) -> Option<String> {
        let boot_id = self.boot_id?;
        let number = self.active(now)?.number;
        Some(format!("{boot_id:032x}-{number}"))
    }

    fn discard(&mut self) -> bool {
        match self.session.take() {
            Some(mut s) => {
                s.wipe();
                true
            }
            None => false,
        }
    }

    /// ロックしてゼロ化する。進行中の解錠も無効にする。解錠していたなら真を返す。
    pub fn lock(&mut self) -> bool {
        self.lock_epoch += 1;
        self.discard()
    }

    pub fn status(&mut self, now: Instant) -> StatusInfo {
        let file_timeout = self.config.unlock_timeout;
        match self.active(now) {
            None => StatusInfo {
                locked: true,
                expires_in: None,
                unlock_timeout: file_timeout,
                key_count: 0,
                unrestored_count: 0,
                policy_trusted: None,
                grants: Vec::new(),
            },
            Some(s) => StatusInfo {
                locked: false,
                expires_in: Some(s.expires_at - now),
                unlock_timeout: file_timeout,
                key_count: s.keys.len(),
                unrestored_count: s.unrestored.len(),
                policy_trusted: Some(s.policy_trusted),
                grants: s
                    .grants
                    .iter()
                    .map(|g| (g.vault_id.clone(), g.operation, g.expires_at - now))
                    .collect(),
            },
        }
    }

    /// 解錠してからロックするまでの時間。解錠中なら、その解錠で使っているポリシーの値。
    pub fn unlock_timeout(&self) -> Duration {
        let trusted = self.session.as_ref().is_none_or(|s| s.policy_trusted);
        self.effective(trusted).unlock_timeout
    }

    /// いまの解錠の世代。
    pub fn generation(&mut self, now: Instant) -> Result<u64, EngineError> {
        self.active(now)
            .map(|s| s.generation)
            .ok_or(EngineError::Locked)
    }

    /// 指定した鍵のすべてが現在の解錠セッションにあるか確認する。
    pub fn check_keys(&mut self, now: Instant, key_ids: &[String]) -> Result<bool, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        Ok(key_ids.iter().all(|id| session.keys.contains_key(id)))
    }

    /// `vault_id` の鍵の `key_id`（復元できていない鍵も含む）。
    pub fn vault_key_ids(
        &mut self,
        now: Instant,
        vault_id: &str,
    ) -> Result<Vec<String>, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        Ok(session
            .keys
            .iter()
            .map(|(id, k)| (id, &k.vault_id))
            .chain(session.unrestored.iter().map(|(id, e)| (id, &e.vault_id)))
            .filter(|(_, v)| *v == vault_id)
            .map(|(id, _)| id.clone())
            .collect())
    }

    /// WebUI から預けた鍵（`:w:`・`:c:`）のうち、`records` に記録が無いものの Vault の ID。
    pub fn unrecorded_deposits(
        &mut self,
        now: Instant,
        records: &KeyRecords,
    ) -> Result<BTreeSet<String>, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        Ok(session
            .keys
            .iter()
            .filter(|(id, _)| is_deposited_key_id(id) && !records.records.contains_key(*id))
            .map(|(_, k)| k.vault_id.clone())
            .collect())
    }

    /// 鍵の所属（無ければ `None`）と、確かめた時点の解錠の世代を返す。
    /// 復元できなかった鍵と同じ ID なら `KeyConflict`。
    pub fn key_lookup(
        &mut self,
        now: Instant,
        key_id: &str,
    ) -> Result<(Option<String>, u64), EngineError> {
        let s = self.active(now).ok_or(EngineError::Locked)?;
        if s.unrestored.contains_key(key_id) {
            return Err(EngineError::KeyConflict);
        }
        Ok((s.keys.get(key_id).map(|k| k.vault_id.clone()), s.generation))
    }

    /// 今の Vault の鍵を預かっているかを確かめ、承認に結び付ける鍵 ID を返す。
    ///
    /// 鍵の預け方（`:v:`・`:w:`・`:c:`）は問わない。ポリシーは Vault ID 単位なので、同じ ID の
    /// Vault が別のアカウントにもあるか、鍵の値を確かめられなければ断る。
    pub fn policy_mark_keys(
        &mut self,
        now: Instant,
        account: &ServerAccount,
        account_tag: &str,
        vaults: &[ExtensionVaultRef],
    ) -> Result<MarkKeys, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        let mut targets = Vec::new();
        let mut refused = Vec::new();
        for vault in vaults {
            match session.mark_keys(account_tag, KeyTarget { account, vault }) {
                Ok(ids) => targets.extend(ids),
                Err(reason) => refused.push((vault.vault_id.clone(), reason)),
            }
        }
        Ok(if refused.is_empty() {
            MarkKeys::Ready {
                generation: session.generation,
                key_ids: targets,
            }
        } else {
            MarkKeys::Refused(refused)
        })
    }

    /// 操作を許可するか、承認ダイアログが要るかを決める。
    pub fn evaluate(&mut self, now: Instant, req: &AccessRequest) -> Decision {
        let Some(session) = self.active(now) else {
            return Decision::Locked;
        };
        if req.generation.is_some_and(|g| g != session.generation) {
            return Decision::SessionChanged;
        }
        let trusted = session.policy_trusted;
        let generation = session.generation;
        let grant = session
            .grants
            .iter()
            .find(|g| g.vault_id == req.vault_id && g.operation == req.operation)
            .map(|g| g.expires_at - now);
        let policy = self.effective(trusted);
        if !policy.vault(&req.vault_id).require_prompt_every_time {
            return Decision::Allowed(Allowed {
                via: Via::Session,
                grant_expires_in: None,
            });
        }
        if let Some(left) = grant {
            return Decision::Allowed(Allowed {
                via: Via::Grant,
                grant_expires_in: Some(left),
            });
        }
        // 名前が変わる承認は、今回だけにする。出た名前を読まずに時間付きの許可を選ぶと、そのあとは画面が出ない
        let previous = previous_name(&self.names, &self.config, trusted, req);
        let offer = req
            .grant_secs
            .filter(|&s| s > 0 && previous.is_none())
            .map(|s| Duration::from_secs(s).min(policy.max_grant))
            .filter(|d| !d.is_zero());
        Decision::NeedsPrompt(Box::new(PendingPrompt {
            generation,
            text: named_prompt_text(&self.names, policy, trusted, req, previous, offer),
        }))
    }

    /// 承認ダイアログで承認されたあとに呼ぶ。`timed` は、利用者が時間付き許可を選んだか。
    ///
    /// ダイアログのあいだにロック・再解錠されていたら `Locked`／`SessionChanged` を返す。
    pub fn complete_prompt(
        &mut self,
        now: Instant,
        req: &AccessRequest,
        pending: &PendingPrompt,
        timed: bool,
    ) -> Result<Allowed, EngineError> {
        let session = self.session_for(now, pending.generation)?;
        let grant_expires_in = match (&pending.text.timed, timed) {
            (Some(offer), true) => {
                // グラントは解錠の期限を越えない
                let expires_at = (now + offer.duration).min(session.expires_at);
                session
                    .grants
                    .retain(|g| !(g.vault_id == req.vault_id && g.operation == req.operation));
                session.grants.push(Grant {
                    vault_id: req.vault_id.clone(),
                    operation: req.operation,
                    expires_at,
                });
                Some(expires_at - now)
            }
            _ => None,
        };
        Ok(Allowed {
            via: Via::Prompt,
            grant_expires_in,
        })
    }

    /// 既にある `key_id` へ預けようとしている鍵を、定数時間の比較で確かめる
    /// （[`AgentCore::store_key`] の前。承認を求める前に断るために使う）。
    ///
    /// ロック中は `New`（このあとの `store_key` が `Locked` を返す）。
    pub fn check_store_key(
        &mut self,
        now: Instant,
        key_id: &str,
        vault_id: &str,
        key: &SymmetricKey,
    ) -> StoreKeyCheck {
        if is_deposited_key_id(key_id) {
            return StoreKeyCheck::Conflict;
        }
        let Some(session) = self.active(now) else {
            return StoreKeyCheck::New;
        };
        if session.unrestored.contains_key(key_id) {
            return StoreKeyCheck::Conflict;
        }
        match session.keys.get(key_id) {
            None => StoreKeyCheck::New,
            Some(old) => {
                use subtle::ConstantTimeEq as _;
                if old.vault_id == vault_id && bool::from(old.key.as_bytes().ct_eq(key.as_bytes()))
                {
                    StoreKeyCheck::Same {
                        persisted: old.persist,
                    }
                } else {
                    StoreKeyCheck::Conflict
                }
            }
        }
    }

    /// 同じ `key_id` で預かっている鍵があれば、同じ Vault の同じ鍵素材か（定数時間で比べる）を確かめる。
    /// 違うか、復元できていない鍵なら `KeyConflict`。
    ///
    /// 鍵より先に記録を保存する経路は、記録を書き換える前にこれを呼ぶ（[`AgentCore::store_key`] が断る鍵で、
    /// 正しい記録を上書きしないため）。
    pub fn check_same_key(
        &mut self,
        now: Instant,
        generation: u64,
        key_id: &str,
        vault_id: &str,
        key: &SymmetricKey,
    ) -> Result<(), EngineError> {
        use subtle::ConstantTimeEq as _;
        let session = self.session_for(now, generation)?;
        if session.unrestored.contains_key(key_id) {
            return Err(EngineError::KeyConflict);
        }
        match session.keys.get(key_id) {
            Some(old)
                if old.vault_id != vault_id
                    || !bool::from(old.key.as_bytes().ct_eq(key.as_bytes())) =>
            {
                Err(EngineError::KeyConflict)
            }
            _ => Ok(()),
        }
    }

    /// Vault 鍵を預かる（承認は済んでいること）。
    ///
    /// ディスクに保存している鍵の集まりが変わるなら、新しい集まりを封印して `save` に渡し、
    /// 保存に成功したときだけメモリの状態を変える（失敗したら何も変えない）。
    ///
    /// 同じ `key_id` に既に鍵があるときは、同じ Vault の、同じ鍵素材のときだけ通す
    /// （素材は定数時間で比べる）。違えば `KeyConflict`。
    ///
    /// ディスクに保存した鍵（`persist: true`）を、`persist: false` で預け直すことはできない
    /// （`KeyConflict`。ディスクから外したいときは、承認つきの `forget_keys` を使う）。
    #[allow(clippy::too_many_arguments)]
    pub fn store_key(
        &mut self,
        now: Instant,
        generation: u64,
        key_id: &str,
        vault_id: &str,
        key: SymmetricKey,
        persist: bool,
        save: &mut dyn FnMut(&SealedFile) -> Result<(), String>,
    ) -> Result<(), EngineError> {
        self.check_same_key(now, generation, key_id, vault_id, &key)?;
        let session = self.session_for(now, generation)?;
        if let Some(old) = session.keys.get(key_id) {
            if old.persist == persist {
                // 同じ鍵を同じ保存の設定で預け直すだけなので、何もしない
                return Ok(());
            }
            // 保存済みの鍵を `persist: false` で預け直すと、黙ってディスクから消えてしまう。
            // 消すのは承認の要る forget_keys の経路だけにする
            if old.persist {
                return Err(EngineError::KeyConflict);
            }
        }
        if persist {
            let mut file = SealedFile::default();
            for (id, k) in session
                .keys
                .iter()
                .filter(|(id, k)| k.persist && id.as_str() != key_id)
            {
                file.keys.insert(
                    id.clone(),
                    seal(&session.unlock_key, id, &k.vault_id, k.key.as_bytes())?,
                );
            }
            file.keys.insert(
                key_id.to_string(),
                seal(&session.unlock_key, key_id, vault_id, key.as_bytes())?,
            );
            // 復元できなかった鍵は、消さずにそのまま書き戻す
            for (id, e) in &session.unrestored {
                file.keys.entry(id.clone()).or_insert_with(|| e.clone());
            }
            save(&file).map_err(EngineError::Persist)?;
        }
        // 前の鍵は、置き換えで破棄されたときにゼロ化される
        session.keys.insert(
            key_id.to_string(),
            StoredKey {
                vault_id: vault_id.to_string(),
                key,
                persist,
            },
        );
        Ok(())
    }

    /// 鍵の記録を足した、封印済みの記録を作る（ADR 0020 の「保存の順」。保存は呼び出し側が、鍵より先に行う）。
    ///
    /// `current` が開けなければエラーを返し、空のもので上書きしない。
    #[allow(clippy::too_many_arguments)]
    pub fn records_with(
        &mut self,
        now: Instant,
        generation: u64,
        key_id: &str,
        mut record: KeyRecord,
        key: &SymmetricKey,
        current: Option<&SealedRecords>,
    ) -> Result<SealedRecords, EngineError> {
        use base64::Engine as _;
        let session = self.session_for(now, generation)?;
        let mut records = match current {
            Some(sealed) => sealed.open(&session.unlock_key)?,
            None => KeyRecords::default(),
        };
        record.mac = base64::engine::general_purpose::STANDARD.encode(record_mac(
            &session.unlock_key,
            key_id,
            &record.vault_id,
            key.as_bytes(),
        ));
        records.records.insert(key_id.to_string(), record);
        Ok(records.seal(&session.unlock_key)?)
    }

    /// `vault_id` の鍵（種別と世代を問わない。復元できていない鍵も含む）か記録があるか。
    pub fn knows_vault(
        &mut self,
        now: Instant,
        generation: u64,
        vault_id: &str,
        current: Option<&SealedRecords>,
    ) -> Result<bool, EngineError> {
        let session = self.session_for(now, generation)?;
        if session.keys.values().any(|k| k.vault_id == vault_id)
            || session.unrestored.values().any(|e| e.vault_id == vault_id)
        {
            return Ok(true);
        }
        let Some(sealed) = current else {
            return Ok(false);
        };
        let records = sealed.open(&session.unlock_key)?;
        Ok(records.records.values().any(|r| r.vault_id == vault_id))
    }

    /// テストで、解錠中の鍵を 1 つ足す。
    #[cfg(test)]
    pub(crate) fn insert_key_for_test(&mut self, key_id: &str, vault_id: &str) {
        let key = StoredKey {
            vault_id: vault_id.into(),
            key: SymmetricKey::from_bytes([7; 32]),
            persist: true,
        };
        self.session
            .as_mut()
            .unwrap()
            .keys
            .insert(key_id.into(), key);
    }

    /// 同じ Vault・作成世代・鍵の世代の `:c:` の鍵（復元できていない鍵も含む）を預かっている、`key_id` のほかの識別子。
    pub fn other_creator_tags(
        &mut self,
        now: Instant,
        key_id: &str,
        target: KeyTarget<'_>,
    ) -> Result<BTreeSet<String>, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        let digest = target.digest();
        Ok(session
            .keys
            .iter()
            .map(|(id, k)| (id, &k.vault_id))
            .chain(session.unrestored.iter().map(|(id, e)| (id, &e.vault_id)))
            .filter(|(id, vault_id)| {
                *id != key_id
                    && **vault_id == target.vault.vault_id
                    && extension_key_kind(id, &digest) == Some(ExtensionKeyKind::Creator)
            })
            .filter_map(|(id, _)| extension_key_account_tag(id).map(str::to_owned))
            .collect())
    }

    /// 復元できていない鍵（`unrestored`）の ID。失効鍵の削除で触らないために使う。
    pub fn unrestored_key_ids(&mut self, now: Instant) -> Result<Vec<String>, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        Ok(session.unrestored.keys().cloned().collect())
    }

    /// 同じ Vault・作成世代・鍵の世代の鍵に、復元できていないものがあるか（識別子と種別は問わない）。
    pub fn has_unrestored_key(
        &mut self,
        now: Instant,
        target: KeyTarget<'_>,
    ) -> Result<bool, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        let digest = target.digest();
        Ok(session.unrestored.iter().any(|(id, entry)| {
            entry.vault_id == target.vault.vault_id && extension_key_kind(id, &digest).is_some()
        }))
    }

    /// 拡張に渡せる `:c:` の鍵（[`select_creator_extension_key`]）があれば、その記録。
    pub fn creator_record_for_extension(
        &mut self,
        now: Instant,
        target: KeyTarget<'_>,
        records: &KeyRecords,
        (registry_version, registry_digest): (u64, [u8; 32]),
        is_current_pairing: impl Fn(&KeyRecord) -> bool,
    ) -> Result<Option<KeyRecord>, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        Ok(select_creator_extension_key(
            &session.keys,
            &session.unrestored,
            &session.unlock_key,
            records,
            target,
            registry_version,
            &registry_digest,
            is_current_pairing,
        )
        .map(|selected| selected.record.clone()))
    }

    /// `:c:` の預託で届いたラップと鍵を、同じ Vault・作成世代・鍵の世代の `:c:` の記録と照らす（ADR 0020 の
    /// 「偽のペアリングでできること」）。`binds` が真を返す記録と、ラップのダイジェスト・署名の鍵の ID・鍵の
    /// どれかが違えば `RecordConflict`。鍵は、記録に残る MAC で比べるので、鍵を消したあとでも比べられる。
    ///
    /// アカウントの識別子では絞らない。別の識別子でペアリングして、照合を避けられないようにするため。
    /// 記録は、`key_id` ではなく中身の値で探す。前の形の `key_id` の記録も比べるため（#368）。前の形の
    /// `:c:` の鍵で記録の無いものとは、鍵の値を比べ、違うか比べられなければ `KeyConflict`。
    /// 返す値は、同じラップと鍵を、常駐サービスが自分で作った記録があるか。
    #[allow(clippy::too_many_arguments)]
    pub fn check_creator_records(
        &mut self,
        now: Instant,
        generation: u64,
        target: KeyTarget<'_>,
        wrapped_key_sha256: &[u8; 32],
        signing_key_id: &str,
        key: &SymmetricKey,
        current: Option<&SealedRecords>,
        binds: impl Fn(&KeyRecord) -> bool,
    ) -> Result<bool, EngineError> {
        let session = self.session_for(now, generation)?;
        let records = match current {
            Some(sealed) => sealed.open(&session.unlock_key)?,
            None => KeyRecords::default(),
        };
        let legacy = target.legacy_digest();
        let is_unrecorded = |id: &str, vault_id: &str| {
            vault_id == target.vault.vault_id
                && extension_key_kind(id, &legacy) == Some(ExtensionKeyKind::Creator)
                && !records.records.contains_key(id)
        };
        if session.keys.iter().any(|(id, k)| {
            is_unrecorded(id, &k.vault_id) && !ct_eq_bytes(k.key.as_bytes(), key.as_bytes())
        }) || session
            .unrestored
            .iter()
            .any(|(id, entry)| is_unrecorded(id, &entry.vault_id))
        {
            return Err(EngineError::KeyConflict);
        }
        let same = |id: &str, r: &KeyRecord| {
            r.creator.as_ref().is_some_and(|c| {
                c.wrapped_key_sha256 == *wrapped_key_sha256 && c.signing_key_id == signing_key_id
            }) && r.verify_mac(&session.unlock_key, id, key.as_bytes())
        };
        if records
            .records
            .iter()
            .any(|(id, r)| target.is_creator_record(id, r) && binds(r) && !same(id, r))
        {
            return Err(EngineError::RecordConflict);
        }
        Ok(records.records.iter().any(|(id, r)| {
            r.route == RecordRoute::CreatorVerified
                && target.is_creator_record(id, r)
                && same(id, r)
        }))
    }

    /// 鍵が無くなった `:w:`（`WebDeposit`）の記録を消した、封印済みの記録を作る。消すものが無ければ `None`。
    ///
    /// 復元できなかった鍵（`unrestored`）がある `key_id` の記録は残す。`:c:` の記録
    /// （[`KeyRecord::is_creator`]。経路が `WebDeposit` でも作成者の記録を持つものを含む）は、
    /// 鍵が無くても必ず残す（ADR 0020 の「記録を消す時」。消すと、同じ鍵を `:v:` の名前で
    /// 預ける抜け道が開くため）。`current` が開けなければエラー（呼び出し側は、書き換えずに諦める）。
    pub fn records_without_orphans(
        &mut self,
        now: Instant,
        generation: u64,
        current: &SealedRecords,
    ) -> Result<Option<SealedRecords>, EngineError> {
        let session = self.session_for(now, generation)?;
        let mut records = current.open(&session.unlock_key)?;
        let before = records.records.len();
        records.records.retain(|id, r| {
            r.is_creator()
                || r.route != RecordRoute::WebDeposit
                || session.keys.contains_key(id)
                || session.unrestored.contains_key(id)
        });
        if records.records.len() == before {
            return Ok(None);
        }
        Ok(Some(records.seal(&session.unlock_key)?))
    }

    fn key_in(
        &mut self,
        now: Instant,
        generation: u64,
        key_id: &str,
        vault_id: &str,
    ) -> Result<&StoredKey, EngineError> {
        let session = self.session_for(now, generation)?;
        let k = session.keys.get(key_id).ok_or(EngineError::NotFound)?;
        if k.vault_id != vault_id {
            return Err(EngineError::SessionChanged);
        }
        Ok(k)
    }

    /// ブラウザ拡張に渡す Vault の鍵を、種別の記録を使って選び、受取先の公開鍵で形 3 で包む
    /// （ADR 0014 の 9-1・9-2。承認は済んでいること）。
    ///
    /// `peer` は承認の署名の対象に入った相手で、この相手の鍵だけから選び、AAD にも入れる（#368）。
    /// 鍵の選び方は [`select_extension_key`]。選ばれなかった Vault は `None`。
    /// 解錠の世代が `generation` と違えば `SessionChanged`。
    #[allow(clippy::too_many_arguments)]
    pub fn wrap_for_extension_with_records(
        &mut self,
        now: Instant,
        generation: u64,
        recipient: &[u8; 32],
        request_nonce: &str,
        peer: &ServerAccount,
        vaults: &[ExtensionVaultRef],
        records: &KeyRecords,
        is_current_pairing: impl Fn(&KeyRecord) -> bool,
    ) -> Result<Vec<Option<String>>, EngineError> {
        let session = self.session_for(now, generation)?;
        vaults
            .iter()
            .map(|v| {
                let Some(k) = select_extension_key(
                    &session.keys,
                    &session.unrestored,
                    &session.unlock_key,
                    records,
                    KeyTarget {
                        account: peer,
                        vault: v,
                    },
                    &is_current_pairing,
                ) else {
                    return Ok(None);
                };
                serk_core::transfer::wrap_for_recipient_v3(
                    recipient,
                    &k.key,
                    &serk_core::transfer::TransferBindingV3 {
                        vault_id: &v.vault_id,
                        generation: v.generation,
                        key_epoch: v.key_epoch,
                        request_nonce,
                        origin: peer.origin(),
                        account_id: peer.account_id(),
                    },
                )
                .map(Some)
                .map_err(|_| EngineError::Crypto)
            })
            .collect()
    }

    /// 公開鍵ラップ（`:c:`）の Vault の鍵を、作成者の記録を確かめてから形 2 で包む
    /// （ADR 0014 の 9-2。承認は済んでいること）。
    ///
    /// 鍵と記録は [`select_creator_extension_key`] で選ぶ。選ばれなければ `None`。
    /// `registry_version`・`registry_digest` は、常駐サービスが最後に確認した署名の鍵の
    /// 一覧の版とダイジェストで、記録の値と照合したうえで AAD
    /// （[`serk_core::transfer::TransferBindingV2`]）に入れる。
    /// `is_current_pairing` は、記録が今のペアリングで作られたものかを返す
    /// （[`CurrentPairingCheck::is_current`] など）。
    /// 解錠の世代が `generation` と違えば `SessionChanged`。
    #[allow(clippy::too_many_arguments)]
    pub fn wrap_creator_for_extension(
        &mut self,
        now: Instant,
        generation: u64,
        recipient: &[u8; 32],
        request_nonce: &str,
        target: KeyTarget<'_>,
        records: &KeyRecords,
        registry_version: u64,
        registry_digest: &[u8; 32],
        is_current_pairing: impl Fn(&KeyRecord) -> bool,
    ) -> Result<Option<WrappedCreatorVault>, EngineError> {
        let session = self.session_for(now, generation)?;
        let Some(selected) = select_creator_extension_key(
            &session.keys,
            &session.unrestored,
            &session.unlock_key,
            records,
            target,
            registry_version,
            registry_digest,
            is_current_pairing,
        ) else {
            return Ok(None);
        };
        let wrapped = serk_core::transfer::wrap_for_recipient_v2(
            recipient,
            &selected.key.key,
            &serk_core::transfer::TransferBindingV2 {
                vault_id: &target.vault.vault_id,
                generation: target.vault.generation,
                key_epoch: target.vault.key_epoch,
                request_nonce,
                origin: &selected.record.origin,
                account_id: &selected.record.account_id,
                account_key_id: &selected.creator.account_key_id,
                recipient_key_id: &selected.creator.recipient_key_id,
                recipient_key_epoch: selected.creator.recipient_key_epoch,
                signing_key_id: &selected.creator.signing_key_id,
                wrapped_key_sha256: &selected.creator.wrapped_key_sha256,
                registry_version,
                registry_digest,
            },
        )
        .map_err(|_| EngineError::Crypto)?;
        Ok(Some(WrappedCreatorVault {
            wrapped,
            record: selected.record.clone(),
            creator: selected.creator.clone(),
        }))
    }

    /// 拡張に渡せる鍵を選び、Vault のメタデータの復号に使う鍵を返す（ADR 0014 の 9-1・9-3）。
    ///
    /// 選び方は [`select_extension_key`]、選ばれなければ `:c:` の
    /// [`select_creator_extension_key`]。`registry` は `:c:` の鍵を選ぶときの一覧の版とダイジェスト
    /// （無ければ `:c:` は選ばない）。選ばれないときに、同じ Vault の ID の `:w:`・`:c:` の鍵を、
    /// サーバ・アカウントと世代を問わず預かっているなら、預け直しで直る見込みとして
    /// [`ExtensionMetadataKey::Redeposit`] を返す。
    ///
    /// 解錠の世代が `generation` と違えば `SessionChanged`。
    pub fn extension_metadata_key(
        &mut self,
        now: Instant,
        generation: u64,
        target: KeyTarget<'_>,
        records: &KeyRecords,
        registry: Option<(u64, [u8; 32])>,
        is_current_pairing: impl Fn(&KeyRecord) -> bool,
    ) -> Result<ExtensionMetadataKey, EngineError> {
        let session = self.session_for(now, generation)?;
        if let Some((key_id, key)) = select_extension_key_with_id(
            &session.keys,
            &session.unrestored,
            &session.unlock_key,
            records,
            target,
            &is_current_pairing,
        ) {
            return Ok(ExtensionMetadataKey::Key {
                key_id: key_id.clone(),
                key: key.key.clone(),
            });
        }
        if let Some((registry_version, registry_digest)) = registry {
            if let Some(selected) = select_creator_extension_key(
                &session.keys,
                &session.unrestored,
                &session.unlock_key,
                records,
                target,
                registry_version,
                &registry_digest,
                is_current_pairing,
            ) {
                return Ok(ExtensionMetadataKey::Key {
                    key_id: selected.key_id.to_string(),
                    key: selected.key.key.clone(),
                });
            }
        }
        let exported = session.keys.iter().any(|(id, key)| {
            key.vault_id == target.vault.vault_id
                && matches!(
                    extension_key_digest(id).and_then(|digest| extension_key_kind(id, digest)),
                    Some(ExtensionKeyKind::Web | ExtensionKeyKind::Creator)
                )
        });
        Ok(if exported {
            ExtensionMetadataKey::Redeposit
        } else {
            ExtensionMetadataKey::Missing
        })
    }

    /// 解錠中に鍵を消す前に、対象の数と、承認ダイアログが要るか（都度承認の Vault・端末鍵の鍵を
    /// 含むか）を決める。ロック中なら `Locked`。
    ///
    /// 時間付きの書き込みの許可（グラント）では消させない。画面の範囲の文に鍵の削除を書いて
    /// いないので、削除は毎回承認を求める。
    pub fn plan_forget(
        &mut self,
        now: Instant,
        req: &ForgetRequest,
    ) -> Result<ForgetPlan, EngineError> {
        self.tick(now);
        let session = self.session.as_ref().ok_or(EngineError::Locked)?;
        let generation = session.generation;
        let trusted = session.policy_trusted;
        let targets: Vec<(&String, &str)> = session
            .keys
            .iter()
            .filter(|(id, _)| req.selector.matches(id))
            .map(|(id, k)| (id, k.vault_id.as_str()))
            .chain(
                session
                    .unrestored
                    .iter()
                    .filter(|(id, _)| req.selector.matches(id))
                    .map(|(id, e)| (id, e.vault_id.as_str())),
            )
            .collect();
        let matched = targets.len();
        let key_ids: Vec<String> = targets.iter().map(|(id, _)| (*id).clone()).collect();
        let key_vaults: Vec<String> = targets.iter().map(|(_, v)| (*v).to_string()).collect();
        let mut vaults: Vec<&str> = targets.iter().map(|(_, v)| *v).collect();
        let policy = self.effective(trusted);
        vaults.sort_unstable();
        vaults.dedup();
        let guarded: Vec<&str> = vaults
            .into_iter()
            .filter(|v| policy.vault(v).require_prompt_every_time)
            .collect();
        let prompt = (!guarded.is_empty()).then(|| PendingPrompt {
            generation,
            text: forget_prompt_text(&self.names, policy, trusted, req, matched, &guarded),
        });
        Ok(ForgetPlan {
            generation,
            key_ids,
            key_vaults,
            prompt,
        })
    }

    /// 対象の鍵を、メモリと封印した鍵のファイルから消す（承認は済んでいること）。
    ///
    /// ファイルにある鍵（`persist` の鍵か、復元できなかった封印）を含むなら、残す鍵だけで
    /// ファイルを作り直して `save` に渡し、保存に成功したときだけメモリから消す（失敗したら
    /// 何も変えない）。消した鍵は、破棄するときにゼロ化される。
    pub fn forget(
        &mut self,
        now: Instant,
        generation: u64,
        selector: &KeySelector,
        save: &mut dyn FnMut(&SealedFile) -> Result<(), String>,
    ) -> Result<Forgotten, EngineError> {
        let session = self.session_for(now, generation)?;
        let in_memory: Vec<String> = session
            .keys
            .keys()
            .filter(|id| selector.matches(id))
            .cloned()
            .collect();
        let lost: Vec<String> = session
            .unrestored
            .keys()
            .filter(|id| selector.matches(id))
            .cloned()
            .collect();
        let from_disk = in_memory
            .iter()
            .filter(|id| session.keys.get(*id).is_some_and(|k| k.persist))
            .count()
            + lost.len();
        if from_disk > 0 {
            let mut file = SealedFile::default();
            for (id, k) in session
                .keys
                .iter()
                .filter(|(id, k)| k.persist && !selector.matches(id))
            {
                file.keys.insert(
                    id.clone(),
                    seal(&session.unlock_key, id, &k.vault_id, k.key.as_bytes())?,
                );
            }
            for (id, e) in session
                .unrestored
                .iter()
                .filter(|(id, _)| !selector.matches(id))
            {
                file.keys.entry(id.clone()).or_insert_with(|| e.clone());
            }
            save(&file).map_err(EngineError::Persist)?;
        }
        for id in &in_memory {
            // SymmetricKey は破棄時にゼロ化される
            session.keys.remove(id);
        }
        for id in &lost {
            session.unrestored.remove(id);
        }
        Ok(Forgotten {
            removed: in_memory.len() + lost.len(),
            removed_from_disk: from_disk,
        })
    }

    /// [`AgentCore::forget`] の、対象の鍵の ID と Vault を指定する版（承認は済んでいること）。
    ///
    /// 消す前に、それぞれの鍵がいま `vaults` の Vault の鍵であることを、同じロックの中で確かめる。
    /// 承認画面に出したあとに、同じ ID の鍵が別の Vault の鍵として預け直されていたら、何も消さずに
    /// `KeyConflict` を返す（もう無い鍵は、消すものが無いだけなので構わない）。
    pub fn forget_targets(
        &mut self,
        now: Instant,
        generation: u64,
        ids: &[String],
        vaults: &[String],
        save: &mut dyn FnMut(&SealedFile) -> Result<(), String>,
    ) -> Result<Forgotten, EngineError> {
        let session = self.session_for(now, generation)?;
        for (id, vault) in ids.iter().zip(vaults) {
            let current = session
                .keys
                .get(id)
                .map(|k| k.vault_id.as_str())
                .or_else(|| session.unrestored.get(id).map(|e| e.vault_id.as_str()));
            if current.is_some_and(|c| c != vault) {
                return Err(EngineError::KeyConflict);
            }
        }
        self.forget(now, generation, &KeySelector::Ids(ids.to_vec()), save)
    }

    /// 作成済みの Vault のメタデータを、Vault 専用の AAD で開く。
    pub fn created_vault_metadata(
        &mut self,
        now: Instant,
        generation: u64,
        key_id: &str,
        vault_id: &str,
        envelope: &str,
    ) -> Result<serk_core::VaultMetadata, EngineError> {
        let entry = self.key_in(now, generation, key_id, vault_id)?;
        let envelope: Envelope = envelope.parse().map_err(|_| EngineError::Crypto)?;
        serk_core::decrypt_vault_metadata(&entry.key, &entry.vault_id, &envelope)
            .map_err(|_| EngineError::Crypto)
    }

    /// 預かった Vault 鍵で 1 つのエンベロープを復号する（承認は済んでいること）。
    #[allow(clippy::too_many_arguments)]
    pub fn decrypt(
        &mut self,
        now: Instant,
        generation: u64,
        key_id: &str,
        vault_id: &str,
        item_id: &str,
        kind: RecordKind,
        revision: u64,
        envelope: &Envelope,
    ) -> Result<Plaintext, EngineError> {
        let k = self.key_in(now, generation, key_id, vault_id)?;
        let aad = kind.aad(vault_id, item_id, revision);
        serk_core::decrypt(&k.key, envelope, &aad).map_err(|_| EngineError::Crypto)
    }

    /// 預かった Vault 鍵で 1 つの平文を暗号化する（承認は済んでいること）。
    ///
    /// 同じユーザーのコードは、預けた鍵を消して、同じ ID で違う鍵を置ける。暗号化に使う鍵そのもので
    /// `current`（呼び出し側が見ている、Vault の今のメタデータ）を開けるときだけ暗号化する（ADR 0011）。
    /// 省けるのは端末鍵だけで、渡されたら、どの鍵でも確かめる。
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        &mut self,
        now: Instant,
        generation: u64,
        key_id: &str,
        vault_id: &str,
        item_id: &str,
        kind: RecordKind,
        revision: u64,
        plaintext: &[u8],
        current: Option<&Envelope>,
    ) -> Result<Envelope, EngineError> {
        let k = self.key_in(now, generation, key_id, vault_id)?;
        match current {
            Some(metadata) => {
                serk_core::decrypt(&k.key, metadata, &serk_core::Aad::vault_metadata(vault_id))
                    .map(drop)
                    .map_err(|_| EngineError::VaultKeyMismatch)?;
            }
            None if is_device_vault(vault_id) => {}
            None => return Err(EngineError::MetadataRequired),
        }
        let aad = kind.aad(vault_id, item_id, revision);
        serk_core::encrypt(&k.key, plaintext, &aad).map_err(|_| EngineError::Crypto)
    }

    /// 解錠中なら、ポリシーの MAC が合ったか。
    pub fn policy_trusted(&mut self, now: Instant) -> Option<bool> {
        self.active(now).map(|s| s.policy_trusted)
    }

    /// いまの解錠のアンロック鍵で、ポリシーの MAC を作る。
    pub fn policy_mac(
        &mut self,
        now: Instant,
        generation: u64,
        policy: Option<&[u8]>,
    ) -> Result<Zeroizing<[u8; POLICY_MAC_LEN]>, EngineError> {
        let s = self.session_for(now, generation)?;
        Ok(Zeroizing::new(policy_mac(&s.unlock_key, policy)))
    }

    /// ポリシーが承認されたことを、いまの解錠に記録する（MAC を保存したあとに呼ぶ）。
    pub fn set_policy_trusted(&mut self, now: Instant, generation: u64) -> Result<(), EngineError> {
        self.session_for(now, generation)?.policy_trusted = true;
        Ok(())
    }

    /// ポリシーの承認画面の文面。ファイルから読んだポリシーの中身を要約する。
    ///
    /// Vault は、ポリシーの一覧にあるものと、一覧に無いがエージェントが鍵を預かっているもの
    /// （既定の扱いになる）を合わせて、解錠中は承認なしと都度承認に分けて並べる。一覧に無い Vault の
    /// 名前は、CLI が送った `declared_names`（Vault の ID から名前）から取り、申告と書く。
    ///
    /// 解錠中は承認なしの Vault は、ID を省略せずに全件並べる。[`MAX_POLICY_SUMMARY_VAULTS`] を
    /// 超えると全件を画面で確かめられないので、エラーにして承認させない。
    pub fn policy_summary(
        &self,
        declared_names: &BTreeMap<String, String>,
    ) -> Result<ConfirmText, String> {
        self.policy_summary_with(declared_names, &[])
    }

    /// [`AgentCore::policy_summary`] に、CLI がこのあと預ける Vault（申告。#64）を足して要約する。
    /// 一覧に無く、まだ鍵を預かっていない Vault も、既定の扱いで件数と上限に含める。
    pub fn policy_summary_with(
        &self,
        declared_names: &BTreeMap<String, String>,
        upcoming: &[crate::protocol::DeclaredVault],
    ) -> Result<ConfirmText, String> {
        let text = ConfirmText::new(
            ConfirmOperation::Policy,
            "承認ポリシーの有効化",
            "有効にする",
        );
        self.summarize(&self.config, text, declared_names, upcoming)
    }

    /// サービスモードの `set_policy` の承認画面の文面（ADR 0011 の 4）。新しいポリシー `new` を、
    /// [`AgentCore::policy_summary`] と同じ規則で要約し、版番号と、時間付きの許可を許した高機密の
    /// Vault（`allow_timed_grant`）の全件を足す。全件を出せないときはエラーにして承認させない。
    pub fn policy_change_summary(
        &self,
        new: &PolicyConfig,
        current_version: u64,
        new_version: u64,
    ) -> Result<ConfirmText, String> {
        let text = ConfirmText::new(ConfirmOperation::Policy, "承認ポリシーの変更", "変更");
        let mut text = self.summarize(new, text, &BTreeMap::new(), &[])?;
        timed_grants(&self.names, new, &mut text)?;
        text.vaults
            .extend(extension_groups(&self.names, new, true)?);
        text.details
            .push(policy_version_item(current_version, new_version));
        Ok(text)
    }

    /// ポリシーを差し替える（サービスモードの `set_policy` で、署名を確かめて保存したあと）。
    ///
    /// 解錠中なら、前のポリシーで作った時間付きの許可を捨て（新しいポリシーで許さない Vault に
    /// 残さないため）、解錠の期限を、いまから新しい解錠の有効時間までに縮める（延ばさない）。
    ///
    /// あわせて解錠の世代を進める。前のポリシーで判定した承認と許可（保留中の承認の要求、判定してから
    /// 実行するまでの復号・暗号化・鍵の保存・削除）は、解錠の世代を照合するところで `SessionChanged` に
    /// なる。解錠セッションの番号（[`AgentCore::unlock_session`]）は変えない。拡張は、許可が残る Vault の鍵を
    /// 持ち続ける（ADR 0014 の 6）。前のポリシーの判定を新しいポリシーのもとで使わせない照合を、ここ 1 か所に集める。解錠の承認は
    /// 世代を持たないので、影響を受けない。
    pub fn replace_config(&mut self, now: Instant, config: PolicyConfig) {
        let cap = now + config.unlock_timeout;
        let generation = self.next_generation;
        let renewed = match self.active(now) {
            Some(s) => {
                s.grants.clear();
                s.expires_at = s.expires_at.min(cap);
                s.generation = generation;
                true
            }
            None => false,
        };
        if renewed {
            self.next_generation += 1;
        }
        self.safe_config = config.safe_fallback();
        self.config = config;
    }

    /// 一覧に無い Vault。控えた名前が無ければ、CLI の申告の名前を未確認として出す。
    fn declared_vault(&self, id: &str, declared: Option<&str>) -> ConfirmVault {
        match self.names.get(id) {
            Some(name) => ConfirmVault::new(id, Some(name), 32),
            None => ConfirmVault::new(id, declared, 32).unverified(true),
        }
    }

    /// ポリシーの要約を `text` に足す。`c` を要約し、預かっている鍵の Vault（一覧に無いもの）も既定の扱いで数える。
    fn summarize(
        &self,
        c: &PolicyConfig,
        mut text: ConfirmText,
        declared_names: &BTreeMap<String, String>,
        upcoming: &[crate::protocol::DeclaredVault],
    ) -> Result<ConfirmText, String> {
        let mins = |d: Duration| {
            if d.is_zero() {
                "なし".to_string()
            } else {
                format_duration(d)
            }
        };
        // 一覧にある Vault。控えた名前が無ければ、このポリシーに書かれた名前を、未確認として出す
        let mut vaults: BTreeMap<&str, (bool, ConfirmVault)> = c
            .vaults
            .iter()
            .filter(|(id, _)| !is_device_vault(id))
            .map(|(id, p)| {
                let vault = proposed_vault(&self.names, c, id);
                (id.as_str(), (p.require_prompt_every_time, vault))
            })
            .collect();
        // 一覧に無いが鍵を預かっている Vault（既定の扱い。名前は CLI の申告）。所属を確かめて
        // 使える鍵だけを数える（復元できなかった鍵の vault_id は確かめていないので、画面に出さない）
        let held: Vec<&str> = self
            .session
            .iter()
            .flat_map(|s| s.keys.values().map(|k| k.vault_id.as_str()))
            .filter(|id| is_valid_id(id))
            .collect();
        let mut by_default = 0usize;
        for id in held.iter().filter(|id| !is_device_vault(id)) {
            if vaults.contains_key(id) {
                continue;
            }
            let name = declared_names.get(*id).map(|n| n.as_str());
            let vault = self.declared_vault(id, name);
            by_default += 1;
            vaults.insert(id, (c.default_vault.require_prompt_every_time, vault));
        }
        // これから預ける Vault（申告）。一覧にあるもの・預かっているものは上で数えた。
        let mut upcoming_count = 0usize;
        for v in upcoming {
            let id = v.id.as_str();
            if !is_valid_id(id) || is_device_vault(id) || vaults.contains_key(id) {
                continue;
            }
            let name = v.name.as_ref().map(|n| n.as_str());
            let vault = self.declared_vault(id, name);
            upcoming_count += 1;
            vaults.insert(id, (c.default_vault.require_prompt_every_time, vault));
        }
        let (prompt, skip): (Vec<_>, Vec<_>) =
            vaults.into_values().partition(|(prompt, _)| *prompt);
        if skip.len() > MAX_POLICY_SUMMARY_VAULTS {
            return Err(format!(
                "ロック解除中は承認なしになる Vault が {} 件（ポリシーの一覧に無いため既定で承認なしのものを含む）あり、\
                 承認ウィンドウに全件を出せません（{MAX_POLICY_SUMMARY_VAULTS} 件まで）",
                skip.len()
            ));
        }
        let vaults_of = |v: Vec<(bool, ConfirmVault)>| {
            v.into_iter()
                .take(MAX_POLICY_SUMMARY_VAULTS)
                .map(|(_, vault)| vault)
                .collect::<Vec<_>>()
        };
        let rule = |p: bool| {
            if p {
                "毎回の承認"
            } else {
                "ロック解除中は承認なし"
            }
        };
        // 承認なしの端末鍵は、Vault と同じく全件出す（出せないなら承認させない）。都度承認は省略してよい
        let devices: std::collections::BTreeSet<&str> = c
            .vaults
            .keys()
            .map(String::as_str)
            .chain(held.iter().copied())
            .filter(|id| is_device_vault(id))
            .collect();
        let (device_prompt, device_skip): (Vec<&str>, Vec<&str>) = devices
            .iter()
            .partition(|id| c.vault(id).require_prompt_every_time);
        if device_skip.len() > MAX_POLICY_SUMMARY_VAULTS {
            return Err(format!(
                "ロック解除中は承認なしになるデバイスの鍵が {} 件あり、承認ウィンドウに全件を出せません（{MAX_POLICY_SUMMARY_VAULTS} 件まで）",
                device_skip.len()
            ));
        }
        text.requester = Some(Requester::new(RequesterKind::Cli));
        text.vaults.push(VaultGroup::labeled(
            format!("ロック解除中は承認なし（全 {} 件）", skip.len()),
            vaults_of(skip),
        ));
        let prompt_count = prompt.len();
        text.vaults.push(VaultGroup {
            more: prompt_count.saturating_sub(MAX_POLICY_SUMMARY_VAULTS),
            ..VaultGroup::labeled(
                format!("毎回の承認（全 {prompt_count} 件）"),
                vaults_of(prompt),
            )
        });
        text.lead_items.push(ConfirmItem::text(
            "一覧に無い Vault（あとから追加する Vault を含む）",
            rule(c.default_vault.require_prompt_every_time),
        ));
        text.items.extend([
            ConfirmItem::text("ロック解除の有効時間", format_duration(c.unlock_timeout)),
            ConfirmItem::text("時間付きの許可の上限", mins(c.max_grant)),
        ]);
        if by_default > 0 {
            text.items.push(ConfirmItem::text(
                "うち一覧に無い Vault",
                format!("{by_default} 件"),
            ));
        }
        if upcoming_count > 0 {
            text.items.push(ConfirmItem::text(
                "うちこのあと保存する Vault（未確認）",
                format!("{upcoming_count} 件"),
            ));
        }
        // デバイスの鍵（Secret Key と Vault の名前の一覧を暗号化する鍵）は Vault に数えず、ポリシーの一覧に
        // あるものと預かっているものを、ID ごとに扱いを書く（Secret Key を承認なしで復号できるかが分かるように）
        text.items.push(ConfirmItem::text(
            "一覧に無いデバイスの鍵（あとから保存する鍵を含む）",
            rule(c.default_vault.require_prompt_every_time),
        ));
        if !devices.is_empty() {
            let ids = |v: &[&str]| {
                if v.is_empty() {
                    "なし".to_string()
                } else {
                    v.join("、")
                }
            };
            let mut prompt_devices =
                ids(&device_prompt[..device_prompt.len().min(MAX_POLICY_SUMMARY_VAULTS)]);
            if device_prompt.len() > MAX_POLICY_SUMMARY_VAULTS {
                prompt_devices.push_str(&format!(
                    " ほか {} 件",
                    device_prompt.len() - MAX_POLICY_SUMMARY_VAULTS
                ));
            }
            text.items.push(ConfirmItem::mono(
                format!(
                    "ロック解除中は承認なしのデバイスの鍵（Secret Key と Vault 名の一覧の暗号化。全 {} 件）",
                    device_skip.len()
                ),
                ids(&device_skip),
            ));
            text.items.push(ConfirmItem::mono(
                format!("毎回の承認のデバイスの鍵（全 {} 件）", device_prompt.len()),
                prompt_devices,
            ));
        }
        text.details.push(ConfirmItem::mono(
            "ロック解除の方式",
            c.unlock_method.as_str(),
        ));
        Ok(text)
    }
}

/// どのサーバのどのアカウントの、どの Vault・作成世代・鍵の世代の鍵か。
///
/// `key_id` は `<アカウントの識別子>:<種別>:<末尾>` で、末尾はこの組から決まる
/// （[`vault_key_digest`]）。拡張は識別子を知らないので、末尾で探す。
#[derive(Debug, Clone, Copy)]
pub struct KeyTarget<'a> {
    pub account: &'a ServerAccount,
    pub vault: &'a ExtensionVaultRef,
}

impl KeyTarget<'_> {
    /// `key_id` の末尾。
    fn digest(&self) -> String {
        vault_key_digest(
            self.account,
            &self.vault.vault_id,
            self.vault.generation as i64,
            self.vault.key_epoch as i64,
        )
    }

    /// サーバとアカウントを入れる前の形の末尾。前の版で預けた鍵を見つけるためだけに使う。
    fn legacy_digest(&self) -> String {
        legacy_vault_key_digest(
            &self.vault.vault_id,
            self.vault.generation as i64,
            self.vault.key_epoch as i64,
        )
    }

    /// 記録が、同じサーバ・同じアカウントのものか。
    pub fn is_same_account(&self, record: &KeyRecord) -> bool {
        record.origin == self.account.origin() && record.account_id == self.account.account_id()
    }

    /// 記録が、同じ Vault・作成世代・鍵の世代のものか。
    pub fn is_same_vault(&self, record: &KeyRecord) -> bool {
        record.vault_id == self.vault.vault_id
            && record.generation == self.vault.generation
            && record.key_epoch == self.vault.key_epoch
    }

    /// 同じ Vault・世代の、公開鍵ラップ（`:c:`）の記録か。サーバとアカウントは問わない。
    ///
    /// `key_id` の末尾では探さない。別のサーバやアカウントの記録と、前の形の `key_id` の記録が、黙って
    /// 見えなくなるため。`key_id` の種別が `:c:` でなくても、中身が `:c:` の記録
    /// （[`KeyRecord::is_creator`]）ならそうみなす。
    fn is_creator_record(&self, id: &str, record: &KeyRecord) -> bool {
        let is_creator_id = || {
            extension_key_digest(id).and_then(|digest| extension_key_kind(id, digest))
                == Some(ExtensionKeyKind::Creator)
        };
        self.is_same_vault(record) && (record.is_creator() || is_creator_id())
    }

    /// `:v:`・`:w:` の鍵を渡さない理由にする `:c:` の記録か（ADR 0014 の 9-1）。
    ///
    /// 別のサーバかアカウントの、WebUI から預かった記録だけは数えない。同じユーザーのコードが、好きな
    /// サーバの名前で偽のペアリングをして作れるため。自分で作った記録と、知らない組み合わせは数える。
    fn is_blocked_by(&self, id: &str, record: &KeyRecord) -> bool {
        let foreign_deposit = !self.is_same_account(record)
            && record.route == RecordRoute::CreatorDeposited
            && record.creator.is_some();
        self.is_creator_record(id, record) && !foreign_deposit
    }
}

/// テストで使うサーバとアカウント。
#[cfg(test)]
pub(crate) fn test_account() -> &'static ServerAccount {
    static ACCOUNT: std::sync::LazyLock<ServerAccount> = std::sync::LazyLock::new(|| {
        ServerAccount::from_origin("https://example.com", "AQEBAQEBAQEBAQEBAQEBAQ").unwrap()
    });
    &ACCOUNT
}

/// [`test_account`] の、CLI が預ける Vault の鍵の `key_id` の、識別子を除いた部分。
#[cfg(test)]
pub(crate) fn extension_key_suffix(vault_id: &str, generation: u64, key_epoch: u64) -> String {
    serk_core::local_transfer::vault_key_id(
        test_account(),
        "",
        vault_id,
        generation as i64,
        key_epoch as i64,
    )
}

/// 拡張に渡す鍵の種別（`key_id` の `:v:` / `:w:` / `:c:`。ADR 0014 の 9-1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtensionKeyKind {
    /// CLI が `store_key` で預けた、対称ラップの Vault の鍵。
    Vault,
    /// WebUI から預けた、対称ラップの Vault の鍵。
    Web,
    /// Windows Hello で作った、公開鍵ラップの Vault の鍵（ADR 0020）。
    Creator,
}

/// `key_id` の種別。`hex` は末尾（[`KeyTarget`]）。
///
/// `key_id` は `<アカウントの識別子>:<種別>:<hex>`。種別が `v`・`w`・`c` 以外か、`hex` が違えば `None`
/// （端末鍵の `<識別子>:local` などもここで外れる）。
fn extension_key_kind(id: &str, hex: &str) -> Option<ExtensionKeyKind> {
    let (prefix, tail) = id.rsplit_once(':')?;
    if tail != hex {
        return None;
    }
    let (_, kind) = prefix.rsplit_once(':')?;
    match kind {
        "v" => Some(ExtensionKeyKind::Vault),
        "w" => Some(ExtensionKeyKind::Web),
        "c" => Some(ExtensionKeyKind::Creator),
        _ => None,
    }
}

/// `key_id` の末尾。
fn extension_key_digest(id: &str) -> Option<&str> {
    id.rsplit_once(':').map(|(_, digest)| digest)
}

/// `key_id` の先頭のアカウントの識別子。
fn extension_key_account_tag(id: &str) -> Option<&str> {
    id.split_once(':').map(|(tag, _)| tag)
}

/// 一定時間でバイト列を比べる。長さが違えば `false`（比べる鍵はどちらも固定長）。
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq as _;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// 今のペアリングと記録を照合するための値（ADR 0020 の「ペアリングをやり直したとき」）。
///
/// `service.rs` は、DPAPI の `PairingNumbers` と `load_current_pairing` で読んだ今のペアリングから
/// 作り、[`select_extension_key`] に渡す。
#[derive(Debug, Clone, Copy)]
pub struct CurrentPairingCheck<'a> {
    /// 今のペアリングの ID。
    pub pairing_id: &'a str,
    /// 今のペアリングのやり直しの番号。
    pub pairing_number: u64,
}

impl CurrentPairingCheck<'_> {
    /// 記録が今のペアリングで作られたものか。違うペアリングの記録は、無いものとして扱う。
    pub fn is_current(&self, record: &KeyRecord) -> bool {
        record.pairing_id == self.pairing_id && record.pairing_number == self.pairing_number
    }
}

/// [`AgentCore::extension_metadata_key`] の結果。
pub enum ExtensionMetadataKey {
    /// 拡張に渡せる鍵。`key_id` は承認の対象に入れる。
    Key { key_id: String, key: SymmetricKey },
    /// 拡張に渡せる鍵が無い。
    Missing,
    /// `:w:`・`:c:` の鍵は預かっているが、記録かペアリングが合わない（WebUI から預け直す）。
    Redeposit,
}

/// 拡張に渡す Vault の鍵を選ぶ（ADR 0014 の 9-1）。
///
/// 1. `target` のサーバ・アカウント・Vault の ID・作成世代・鍵の世代に合う `:v:`・`:w:`・`:c:` の
///    `key_id` を探す。別のサーバやアカウントの鍵は、渡しも、止める理由にもしない（#368）
/// 2. 復元できなかった鍵（`unrestored`）が 1 つでもあれば `None`（値を比べられない）
/// 3. `:c:` の鍵か、`:c:` の記録（[`KeyTarget`] の `is_blocked_by`）があれば `None`（値が同じでも、
///    `:v:`・`:w:` の形では渡さない）。前の形の `key_id` の `:c:` の鍵で記録の無いものも、どの
///    サーバのものか分からないので `None`
/// 4. `:v:` と `:w:` の候補は、アカウントの識別子がそろい、鍵の値がすべて同じときだけ渡す。
///    `:v:` があればそれを返す。`:w:` だけなら、記録の MAC・中身・相手・今のペアリングのすべてが
///    合うときだけ返す
///
/// `records` からは、3 で数えない記録（ペアリングをやり直す前に WebUI から預かった `:c:` の記録）を、
/// 呼び出し側が除いておく（`service::created_deposit` の `extension_records`）。
///
/// `is_current_pairing` は、記録が今のペアリングで作られたものかを返す
/// （[`CurrentPairingCheck::is_current`] など）。
pub fn select_extension_key<'a>(
    keys: &'a BTreeMap<String, StoredKey>,
    unrestored: &BTreeMap<String, SealedEntry>,
    unlock_key: &UnlockKey,
    records: &KeyRecords,
    target: KeyTarget<'_>,
    is_current_pairing: impl Fn(&KeyRecord) -> bool,
) -> Option<&'a StoredKey> {
    select_extension_key_with_id(
        keys,
        unrestored,
        unlock_key,
        records,
        target,
        is_current_pairing,
    )
    .map(|(_, key)| key)
}

/// [`select_extension_key`] と同じだが、選んだ鍵の `key_id` も返す（承認の対象に入れるため）。
fn select_extension_key_with_id<'a>(
    keys: &'a BTreeMap<String, StoredKey>,
    unrestored: &BTreeMap<String, SealedEntry>,
    unlock_key: &UnlockKey,
    records: &KeyRecords,
    target: KeyTarget<'_>,
    is_current_pairing: impl Fn(&KeyRecord) -> bool,
) -> Option<(&'a String, &'a StoredKey)> {
    let digest = target.digest();
    let vault_id = &target.vault.vault_id;

    // 復元できなかった鍵がある Vault は、値を比べられないので渡さない（`:c:` の鍵も同じ扱い）。
    if unrestored
        .iter()
        .any(|(id, entry)| entry.vault_id == *vault_id && extension_key_kind(id, &digest).is_some())
    {
        return None;
    }

    // 公開鍵ラップの Vault の鍵は、`:v:`・`:w:` の形では渡さない。
    if keys.iter().any(|(id, key)| {
        key.vault_id == *vault_id
            && extension_key_kind(id, &digest) == Some(ExtensionKeyKind::Creator)
    }) {
        return None;
    }
    // `:c:` の記録は、鍵を消しても残す（同じ Vault・世代に記録があるあいだは渡さない）。
    // 記録の経路（route）では絞らない。数えなくてよい記録は、呼び出し側が先に除く。
    if records
        .records
        .iter()
        .any(|(id, record)| target.is_blocked_by(id, record))
    {
        return None;
    }
    // 前の形の `key_id` の `:c:` の鍵は、記録が無ければどのサーバのものか分からないので、止める側に倒す。
    let legacy = target.legacy_digest();
    let stored = keys.iter().map(|(id, key)| (id, &key.vault_id));
    let lost = unrestored.iter().map(|(id, entry)| (id, &entry.vault_id));
    if stored.chain(lost).any(|(id, vault)| {
        vault == vault_id
            && extension_key_kind(id, &legacy) == Some(ExtensionKeyKind::Creator)
            && !records.records.contains_key(id)
    }) {
        return None;
    }

    let candidates: Vec<(&String, ExtensionKeyKind, &StoredKey)> = keys
        .iter()
        .filter(|(_, key)| key.vault_id == *vault_id)
        .filter_map(|(id, key)| {
            let kind = extension_key_kind(id, &digest)?;
            matches!(kind, ExtensionKeyKind::Vault | ExtensionKeyKind::Web)
                .then_some((id, kind, key))
        })
        .collect();
    let (first_id, _, first_key) = candidates.first()?;

    // アカウントの識別子が違う候補が混ざっていたら、値が同じでも渡さない。
    let account_tag = extension_key_account_tag(first_id)?;
    if candidates
        .iter()
        .any(|(id, _, _)| extension_key_account_tag(id) != Some(account_tag))
    {
        return None;
    }
    // 鍵の値は一定時間で比べる。記録の無い `:w:` も含める（値を違えれば渡さない）。
    if candidates
        .iter()
        .any(|(_, _, key)| !ct_eq_bytes(key.key.as_bytes(), first_key.key.as_bytes()))
    {
        return None;
    }

    if let Some((id, _, key)) = candidates
        .iter()
        .find(|(_, kind, _)| *kind == ExtensionKeyKind::Vault)
    {
        return Some((id, key));
    }

    // `:w:` だけなら、すべての候補に、今のペアリングで作られた正しい記録が要る。
    for (id, _, key) in &candidates {
        let record = records.records.get(*id)?;
        if !target.is_same_vault(record)
            || !target.is_same_account(record)
            || record.route != RecordRoute::WebDeposit
            || !record.verify_mac(unlock_key, id, key.key.as_bytes())
            || !is_current_pairing(record)
        {
            return None;
        }
    }
    candidates.first().map(|(id, _, key)| (*id, *key))
}

/// [`select_creator_extension_key`] が選んだ `:c:` の鍵と、その記録。
pub struct SelectedCreatorKey<'a> {
    /// 選んだ鍵の `key_id`。
    pub key_id: &'a str,
    /// メモリにある Vault 鍵。
    pub key: &'a StoredKey,
    /// `key_id` の記録。
    pub record: &'a KeyRecord,
    /// 記録の作成者の情報（検証済み）。
    pub creator: &'a CreatorMetadata,
}

/// 拡張に渡す公開鍵ラップ（`:c:`）の Vault の鍵を選ぶ（ADR 0014 の 9-1・9-2）。
///
/// 1. `target` のサーバ・アカウント・Vault の ID・作成世代・鍵の世代に合う鍵が復元できなかった（`unrestored`）なら `None`
/// 2. 同じ Vault・世代の `:c:` の鍵がちょうど 1 つであること（0 件でも 2 件以上でも `None`。
///    違うアカウントの識別子で 2 つ以上ある場合も `None`）
/// 3. その `key_id` の記録があり、経路が [`RecordRoute::CreatorVerified`] か
///    [`RecordRoute::CreatorDeposited`] で、作成者の記録が
///    [`CreatorState::Verified`] であること（`Revoked`・`Unverified` は `None`）
/// 4. 記録の MAC が合うこと（`key_id`・Vault の ID・鍵の値を縛る）
/// 5. 記録のサーバの origin・アカウント ID・Vault の ID・作成世代・鍵の世代が `target` と同じであること
/// 6. 記録の origin・アカウント ID と、作成者の Account Key・受取先の鍵・署名の鍵の ID が
///    空でないこと（形 2 の AAD に入れる値）
/// 7. 記録の一覧の版・ダイジェストが、確かめたときの控え（`registry_version`・`registry_digest`）
///    と同じであること（ADR 0020 の「失効と、一覧の版の巻き戻し」）
/// 8. 記録が今のペアリングで作られたこと（`is_current_pairing`。ADR 0020 の
///    「ペアリングをやり直したとき」）
#[allow(clippy::too_many_arguments)]
pub fn select_creator_extension_key<'a>(
    keys: &'a BTreeMap<String, StoredKey>,
    unrestored: &BTreeMap<String, SealedEntry>,
    unlock_key: &UnlockKey,
    records: &'a KeyRecords,
    target: KeyTarget<'_>,
    registry_version: u64,
    registry_digest: &[u8; 32],
    is_current_pairing: impl Fn(&KeyRecord) -> bool,
) -> Option<SelectedCreatorKey<'a>> {
    let digest = target.digest();
    let vault_id = &target.vault.vault_id;

    // 1. 復元できなかった鍵がある Vault は、値を比べられないので渡さない。
    if unrestored
        .iter()
        .any(|(id, entry)| entry.vault_id == *vault_id && extension_key_kind(id, &digest).is_some())
    {
        return None;
    }

    // 2. 同じ Vault・世代の `:c:` の鍵がちょうど 1 つ。
    let mut creators = keys.iter().filter(|(id, key)| {
        key.vault_id == *vault_id
            && extension_key_kind(id, &digest) == Some(ExtensionKeyKind::Creator)
    });
    let (key_id, key) = creators.next()?;
    if creators.next().is_some() {
        return None;
    }

    // 3. 記録があり、経路も状態も検証済み。
    let record = records.records.get(key_id)?;
    if !matches!(
        record.route,
        RecordRoute::CreatorVerified | RecordRoute::CreatorDeposited
    ) {
        return None;
    }
    let creator = record.creator.as_ref()?;
    if creator.state != CreatorState::Verified {
        return None;
    }

    // 4. 記録が、この key_id・Vault・鍵の値のものか。
    if !record.verify_mac(unlock_key, key_id, key.key.as_bytes()) {
        return None;
    }

    // 5. 記録の相手・Vault・世代が、拡張の求めたものと同じか。
    if !target.is_same_account(record) || !target.is_same_vault(record) {
        return None;
    }

    // 6. 形 2 の AAD に入れる値がそろっているか。
    if record.origin.is_empty()
        || record.account_id.is_empty()
        || creator.account_key_id.is_empty()
        || creator.recipient_key_id.is_empty()
        || creator.signing_key_id.is_empty()
    {
        return None;
    }

    // 7. 一覧の版・ダイジェストが、記録を確かめたときの控えと同じか（巻き戻しを渡さない）。
    if creator.registry_version != registry_version || creator.registry_digest != *registry_digest {
        return None;
    }

    // 8. 記録が今のペアリングで作られたものか（やり直す前のペアリングの記録は渡さない）。
    if !is_current_pairing(record) {
        return None;
    }

    Some(SelectedCreatorKey {
        key_id: key_id.as_str(),
        key,
        record,
        creator,
    })
}

/// 公開鍵ラップ（`:c:`）の Vault の鍵を形 2 で包んだ結果（[`AgentCore::wrap_creator_for_extension`]）。
///
/// 記録と作成者の情報は、返したあとに解錠の状態が変わっても使えるよう、値として持つ。
pub struct WrappedCreatorVault {
    /// 形 2（[`serk_core::transfer::TransferBindingV2`]）で包んだ Vault Key。
    pub wrapped: String,
    /// 包むのに使った `:c:` の記録。
    pub record: KeyRecord,
    /// 記録の作成者の情報（拡張が照合に使う項目）。
    pub creator: CreatorMetadata,
}

/// サービスモードで、時間付きの許可を許した高機密の Vault（`require_prompt_every_time` と
/// `allow_timed_grant` の両方が真）の行（ADR 0011 の 4）。
///
/// 偽の画面に 1 回応じたときに漏れる範囲を広げる設定なので、一覧にある Vault と端末鍵を省略せずに
/// 全件出す。[`MAX_POLICY_SUMMARY_VAULTS`] を超えると全件を画面で確かめられないので、エラーにする。
/// 一覧に無い Vault（`default_vault`）が高機密なら、その扱いも 1 行で書く。
fn timed_grants(
    names: &VaultNames,
    c: &PolicyConfig,
    text: &mut ConfirmText,
) -> Result<(), String> {
    let timed = |p: &VaultPolicy| p.require_prompt_every_time && p.allow_timed_grant;
    let listed: Vec<ConfirmVault> = c
        .vaults
        .iter()
        .filter(|(_, p)| timed(p))
        .map(|(id, _)| proposed_vault(names, c, id))
        .collect();
    if listed.len() > MAX_POLICY_SUMMARY_VAULTS {
        return Err(format!(
            "時間付きの許可を許した高機密の Vault が {} 件あり、承認ウィンドウに全件を出せません（{MAX_POLICY_SUMMARY_VAULTS} 件まで）",
            listed.len()
        ));
    }
    text.vaults.push(VaultGroup::labeled(
        format!("高機密の Vault の時間付きの許可（全 {} 件）", listed.len()),
        listed,
    ));
    if c.default_vault.require_prompt_every_time {
        text.items.push(ConfirmItem::text(
            "一覧に無い高機密の Vault の時間付きの許可",
            if c.default_vault.allow_timed_grant {
                "あり"
            } else {
                "なし"
            },
        ));
    }
    Ok(())
}

/// Vault の ID と名前。名前は、控えたもの、`policy` に書かれたものの順に使う。`unverified` は、`policy` を
/// 承認していないか（控えた名前には付けない）。
fn named_vault(
    names: &VaultNames,
    policy: &PolicyConfig,
    id: &str,
    max_chars: usize,
    unverified: bool,
) -> ConfirmVault {
    match names.get(id).filter(|n| !n.is_empty()) {
        Some(name) => ConfirmVault::new(id, Some(name), max_chars),
        None => ConfirmVault::new(id, policy.vault(id).display_name.as_deref(), max_chars)
            .unverified(unverified),
    }
}

const POLICY_NAME_CHARS: usize = 32;

/// これから承認するポリシーの画面に出す Vault（#437）。
///
/// 控えた名前とポリシーの `display_name` が違うときは、両方を出す。片方だけ出すと、あとで鍵を削除して
/// 控えた名前が消えたときに、利用者が一度も承認画面で見ていない名前が確認済みの名前として出てしまう。
fn proposed_vault(names: &VaultNames, policy: &PolicyConfig, id: &str) -> ConfirmVault {
    let mut vault = named_vault(names, policy, id, POLICY_NAME_CHARS, true);
    if let (Some(saved), Some(written)) = (
        names.get(id).filter(|n| !n.is_empty()),
        policy.vault(id).display_name.as_deref(),
    ) {
        // 等価判定は切り詰め前で行う。画面の名前を 32 文字で切ると、先頭だけ同じ別名が隠れる。
        // 隠し文字の除去は [`sanitize_for_prompt`] で行う。
        let saved = sanitize_for_prompt(saved, usize::MAX);
        let sanitized = sanitize_for_prompt(written, usize::MAX);
        if !saved.is_empty() && !sanitized.is_empty() && saved != sanitized {
            // ID らしさは [`ConfirmVault::new`] と同じく未切り詰めの生文字列で判定する。
            if crate::confirm_text::looks_like_id(written) {
                vault.name_alert = true;
            }
            let shown = sanitize_for_prompt(written, MAX_DISPLAY_NAME_CHARS);
            vault
                .effects
                .push(format!("ポリシーの名前（未確認）: {shown}"));
        }
    }
    vault
}

/// ポリシーのバージョンの行。
pub(crate) fn policy_version_item(current: u64, new: u64) -> ConfirmItem {
    ConfirmItem::text("ポリシー", format!("バージョン {current} から {new}"))
}

/// サービスモードで、ブラウザ拡張に鍵を渡してよい Vault と相手（`extension_accounts`）の行（ADR 0014 の 6）。
///
/// 拡張に鍵が渡る範囲を決める設定なので、[`timed_grants`] と同じく省略せずに全件出す。Vault と相手の組で
/// 数え、[`MAX_POLICY_SUMMARY_VAULTS`] を超えると全件を画面で確かめられないので、エラーにする。
///
/// `proposed` なら、`c` はこれから承認するポリシーで、書かれた名前は確認していない。
pub(crate) fn extension_groups(
    names: &VaultNames,
    c: &PolicyConfig,
    proposed: bool,
) -> Result<Vec<VaultGroup>, String> {
    let count = c.extension_permissions().count();
    if count > MAX_POLICY_SUMMARY_VAULTS {
        return Err(format!(
            "拡張機能で使う Vault が、サーバとアカウントごとに数えて {count} 件あり、承認ウィンドウに全件を出せません（{MAX_POLICY_SUMMARY_VAULTS} 件まで）"
        ));
    }
    if count == 0 {
        return Ok(vec![VaultGroup::labeled(
            "拡張機能で使う Vault（全 0 件）",
            Vec::new(),
        )]);
    }
    let mut by_account: Vec<(&ServerAccount, Vec<ConfirmVault>)> = Vec::new();
    for (id, account) in c.extension_permissions() {
        let vault = if proposed {
            proposed_vault(names, c, id)
        } else {
            named_vault(names, c, id, 32, false)
        };
        match by_account.iter_mut().find(|(a, _)| *a == account) {
            Some((_, vaults)) => vaults.push(vault),
            None => by_account.push((account, vec![vault])),
        }
    }
    Ok(by_account
        .into_iter()
        .map(|(account, vaults)| VaultGroup {
            peer: Some(account.into()),
            ..VaultGroup::labeled(
                format!(
                    "拡張機能で使う Vault（全 {count} 件中 {} 件）",
                    vaults.len()
                ),
                vaults,
            )
        })
        .collect())
}

/// 拡張機能で使う Vault を `before` から `after` に変えるときの、サーバとアカウントごとの追加・解除・変更なし
/// （ADR 0014 の 9-3）。`opened` は、いま復号した名前（追加する Vault）。無ければ控えた名前（`saved`）、ポリシーの名前の順に使う。
///
/// `account` の一覧を先頭に置く。変更後の全件を出せなければエラーにする。
pub(crate) fn extension_changes(
    before: &PolicyConfig,
    after: &PolicyConfig,
    saved: &VaultNames,
    opened: &BTreeMap<String, Zeroizing<String>>,
    account: Option<&ServerAccount>,
) -> Result<Vec<VaultGroup>, String> {
    extension_groups(saved, after, false)?;
    let contains = |c: &PolicyConfig, id: &str, a: &ServerAccount| {
        c.extension_permissions().any(|(i, b)| i == id && b == a)
    };
    // 解除は、高機密にしてあって今は使えない許可も数える（設定からは消えるため）
    let stored =
        |c: &PolicyConfig, id: &str, a: &ServerAccount| c.vault(id).extension_accounts.contains(a);
    let vault = |id: &str, change| {
        match opened.get(id) {
            Some(name) => ConfirmVault::new(id, Some(name), 32),
            None => named_vault(saved, before, id, 32, false),
        }
        .changed(change)
    };
    let mut accounts: Vec<&ServerAccount> = Vec::new();
    for a in account
        .into_iter()
        .chain(after.extension_permissions().map(|(_, a)| a))
        .chain(before.vaults.values().flat_map(|p| &p.extension_accounts))
    {
        if !accounts.contains(&a) {
            accounts.push(a);
        }
    }
    let mut groups = Vec::new();
    for a in accounts {
        let new = |known: bool| {
            after
                .extension_permissions()
                .filter(move |(id, b)| *b == a && contains(before, id, a) == known)
                .map(|(id, _)| id)
        };
        let removed = before
            .vaults
            .keys()
            .filter(|id| stored(before, id, a) && !stored(after, id, a));
        let vaults: Vec<ConfirmVault> = new(false)
            .map(|id| vault(id, VaultChange::Added))
            .chain(removed.map(|id| vault(id, VaultChange::Removed)))
            .chain(new(true).map(|id| vault(id, VaultChange::Unchanged)))
            .collect();
        if !vaults.is_empty() {
            groups.push(VaultGroup {
                peer: Some(a.into()),
                ..VaultGroup::of(vaults)
            });
        }
    }
    Ok(groups)
}

/// ダイアログに 1 行で出す文字列から、改行に当たる文字・制御文字・双方向の書式文字・幅の無い文字を
/// 空白に置き換え、長さを切り詰める。
///
/// 申告された値（`intent` など）に改行（U+2028・U+2029 を含む）や書式文字を入れて、
/// ダイアログの別の項目に見せかけるのを防ぐ。
pub fn sanitize_for_prompt(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if is_hidden_char(c) { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() > max_chars {
        let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    } else {
        trimmed.to_string()
    }
}

fn format_duration(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 60 && secs.is_multiple_of(60) {
        format!("{} 分間", secs / 60)
    } else {
        format!("{secs} 秒間")
    }
}

/// 承認ダイアログに並べる Vault の数の上限（超えた分は「ほか N 件」）。
const MAX_FORGET_PROMPT_VAULTS: usize = 10;

/// 鍵の削除の承認ダイアログの文面。高機密 Vault（`guarded`）を並べる。
fn forget_prompt_text(
    names: &VaultNames,
    policy: &PolicyConfig,
    trusted: bool,
    req: &ForgetRequest,
    matched: usize,
    guarded: &[&str],
) -> PromptText {
    let vault = |id: &str| {
        if is_device_vault(id) && policy.vault(id).display_name.is_none() {
            ConfirmVault::new(id, Some("デバイスの鍵"), MAX_PROMPT_FIELD_CHARS)
        } else {
            named_vault(names, policy, id, MAX_PROMPT_FIELD_CHARS, !trusted)
        }
        .sensitive(trusted)
    };
    let target = match &req.selector {
        KeySelector::Ids(ids) if ids.len() == 1 => ConfirmItem::mono("鍵の ID", &ids[0]),
        KeySelector::Ids(ids) => ConfirmItem::text("鍵", format!("指定した {} 件", ids.len())),
        KeySelector::Prefix(p) => ConfirmItem::mono("鍵の ID", format!("{p} で始まるもの")),
    };
    let mut text = ConfirmText::new(ConfirmOperation::ForgetKeys, "保存した鍵の削除", "鍵を削除");
    text.vaults.push(VaultGroup {
        more: guarded.len().saturating_sub(MAX_FORGET_PROMPT_VAULTS),
        ..VaultGroup::labeled(
            format!("承認が必要な Vault（{} 件）", guarded.len()),
            guarded
                .iter()
                .take(MAX_FORGET_PROMPT_VAULTS)
                .map(|v| vault(v))
                .collect(),
        )
    });
    text.lead_items.extend([
        ConfirmItem::text("削除する鍵の数", matched.to_string()),
        target,
    ]);
    declare_caller(
        &mut text,
        req.declared_caller.as_ref(),
        req.intent.as_deref(),
        req.pipe_client_pid,
    );
    if !trusted {
        text.items.push(untrusted_policy());
    }
    PromptText {
        text,
        timed: None,
        verify_message: None,
    }
}

/// ポリシーを承認していないこと。どの Vault も毎回の承認になっている理由で、名前も確認できていない。
fn untrusted_policy() -> ConfirmItem {
    ConfirmItem::text("承認ポリシー", "未承認")
}

/// CLI の申告（コマンド・理由・プロセス ID）と、Windows 側で確認した接続元を足す。
fn declare_caller(
    text: &mut ConfirmText,
    declared: Option<&DeclaredCaller>,
    intent: Option<&str>,
    pipe_client_pid: u32,
) {
    let f =
        |s: &str| Some(sanitize_for_prompt(s, MAX_PROMPT_FIELD_CHARS)).filter(|s| !s.is_empty());
    text.command = Some(DeclaredCommand {
        command: declared.and_then(|c| c.command.as_deref()).and_then(f),
        reason: intent.and_then(f),
        pid: declared.and_then(|c| c.pid),
    });
    text.requester = Some(Requester::new(RequesterKind::Cli).with_verified_pid(pipe_client_pid));
}

/// 承認ウィンドウの中身を作る。
///
/// CLI の申告（コマンド・理由）と、Windows 側で確認した接続元（パイプの相手の PID）を分けて持つ。
/// CLI のデバイスの鍵の操作は、Vault の操作と分けて書く。
fn named_prompt_text(
    names: &VaultNames,
    policy: &PolicyConfig,
    trusted: bool,
    req: &AccessRequest,
    previous: Option<PreviousName<'_>>,
    offer: Option<Duration>,
) -> PromptText {
    let (mut text, scope, others) = if is_device_vault(&req.vault_id) {
        device_text(req)
    } else {
        vault_text(names, policy, trusted, req, previous)
    };
    declare_caller(
        &mut text,
        req.declared_caller.as_ref(),
        req.intent.as_deref(),
        req.pipe_client_pid,
    );
    if !trusted {
        text.items.push(untrusted_policy());
    }
    PromptText {
        text,
        timed: offer.map(|duration| TimedOffer {
            duration,
            scope,
            caution: format!("ほかのプログラムも{others}可"),
        }),
        verify_message: None,
    }
}

/// 承認すると置き換わる前の名前。
struct PreviousName<'a> {
    name: &'a str,
    /// 承認していないポリシーに書かれた名前か。
    unverified: bool,
}

/// 今なら画面に出る名前（控えた名前、無ければ `policy` の `display_name`）が、この要求で出す名前と違えば返す。
fn previous_name<'a>(
    names: &'a VaultNames,
    policy: &'a PolicyConfig,
    trusted: bool,
    req: &AccessRequest,
) -> Option<PreviousName<'a>> {
    let new = req.metadata_name.as_ref()?;
    let (name, unverified) = match names.get(&req.vault_id).filter(|n| !n.is_empty()) {
        Some(saved) => (saved, false),
        None => {
            let written = policy.vaults.get(&req.vault_id)?.display_name.as_deref()?;
            (written, !trusted)
        }
    };
    (vault_names::clip(name) != vault_names::clip(new)).then_some(PreviousName { name, unverified })
}

/// Vault の操作。2 つ目は時間付き許可の範囲、3 つ目は時間付き許可でほかのプログラムもできること。
fn vault_text(
    names: &VaultNames,
    policy: &PolicyConfig,
    trusted: bool,
    req: &AccessRequest,
    previous: Option<PreviousName<'_>>,
) -> (ConfirmText, String, &'static str) {
    let op = req.operation.label();
    let kind = req.record_kind.unwrap_or_default();
    let mut text = match req.action {
        Action::StoreKey => ConfirmText::new(
            ConfirmOperation::VaultKeyStore,
            "Vault の鍵の保存",
            "鍵を保存",
        ),
        Action::BatchQuery(mode) => {
            let mut text = ConfirmText::new(
                ConfirmOperation::VaultAccess,
                match mode {
                    BatchMode::FindByTitle => "アイテムの検索",
                    BatchMode::ListMetadata => "アイテムの一覧取得",
                },
                "許可",
            );
            if mode == BatchMode::FindByTitle {
                let title = req
                    .batch
                    .as_ref()
                    .and_then(|b| b.target_title.as_deref())
                    .unwrap_or("");
                text.lead_items.push(ConfirmItem::mono(
                    "対象のタイトル",
                    sanitize_for_prompt(title, MAX_PROMPT_FIELD_CHARS),
                ));
            }
            let count = req.batch.as_ref().map_or(0, |b| b.item_count);
            text.lead_items
                .push(ConfirmItem::text("対象の暗号文", format!("{count} 件")));
            text.lead_items.push(ConfirmItem::text(
                "返す内容",
                match mode {
                    BatchMode::FindByTitle => "一致した 1 件（重複時は ID のみ）",
                    BatchMode::ListMetadata => "ID・タイトル・種別・タグ",
                },
            ));
            text
        }
        _ => ConfirmText::new(
            ConfirmOperation::VaultAccess,
            // 今回のみの許可は 1 つのアイテムに効く。Vault 全体の要求と、見出しで見分けられるようにする
            match (kind, &req.item_id) {
                (RecordKind::Item, None) => format!("Vault の{op}"),
                (RecordKind::VaultMetadata, _) => format!("Vault の{}の{op}", kind.label()),
                _ => format!("{}の{op}", kind.label()),
            },
            "許可",
        ),
    };
    // ポリシーが未承認なら、どの Vault も毎回の承認になる（高機密とは限らない）
    let vault = match &req.metadata_name {
        Some(name) => {
            // 承認すると名前が変わるときは、前の名前も出す
            if let Some(previous) = previous {
                text.lead_items.push(ConfirmItem::text(
                    if previous.unverified {
                        "変更前の名前（未確認）"
                    } else {
                        "変更前の名前"
                    },
                    sanitize_for_prompt(previous.name, MAX_PROMPT_FIELD_CHARS),
                ));
            }
            ConfirmVault::new(&req.vault_id, Some(name), MAX_PROMPT_FIELD_CHARS)
        }
        None => named_vault(
            names,
            policy,
            &req.vault_id,
            MAX_PROMPT_FIELD_CHARS,
            !trusted,
        ),
    };
    text.vaults
        .push(VaultGroup::of(vec![vault.sensitive(trusted)]));
    if let Some(item) = &req.item_id {
        // item_id は受け付ける時点で見分けのつく文字だけに絞っているので、省略せずに全体を出す
        // （先頭だけで切ると、共通の接頭辞を持つ別のアイテムと見分けがつかない）
        text.details.push(ConfirmItem::mono("アイテム ID", item));
    }
    if let Some(key) = &req.key_id {
        let key = ConfirmItem::mono("鍵の ID", key);
        // 鍵の保存は、保存先が鍵の ID で決まるので畳まない
        if req.action == Action::StoreKey {
            text.items.push(key);
        } else {
            text.details.push(key);
        }
    }
    (text, format!("この Vault の{op}"), op)
}

/// CLI のデバイスの鍵の操作。戻り値は [`vault_text`] と同じ。
///
/// デバイスの鍵は、CLI が Secret Key と Vault の名前の一覧を暗号化して手元に置くための鍵で、
/// Vault の鍵ではない。
fn device_text(req: &AccessRequest) -> (ConfirmText, String, &'static str) {
    let target = req.item_id.as_deref().map(|item| match item {
        // 英字のあとは空ける
        DEVICE_ITEM_SECRET_KEY => "Secret Key ",
        DEVICE_ITEM_VAULT_NAMES => "Vault 名の一覧",
        _ => "データ",
    });
    let target = target.unwrap_or("デバイスの鍵");
    let (heading, approve) = match (req.action, req.operation) {
        (Action::StoreKey, _) => ("デバイスの鍵の保存".to_string(), "鍵を保存"),
        (Action::Decrypt, _) => (format!("{target}の復号"), "許可"),
        (Action::Encrypt, _) => (format!("{target}の暗号化"), "許可"),
        (Action::Authorize, op) => (format!("デバイスの鍵の{}", op.label()), "許可"),
        (Action::BatchQuery(_), op) => (format!("デバイスの鍵の{}", op.label()), "許可"),
    };
    let mut text = ConfirmText::new(ConfirmOperation::DeviceKey, heading, approve);
    // 時間付き許可はこの ID ごとに効くので、どのアカウントの鍵かが分かるように出す
    text.items
        .push(ConfirmItem::mono("デバイスの鍵の ID", &req.vault_id));
    if let Some(item) = &req.item_id {
        text.items.push(ConfirmItem::mono("対象", item));
    }
    if let Some(key) = &req.key_id {
        text.items.push(ConfirmItem::mono("鍵の ID", key));
    }
    let (scope, others) = match req.operation {
        Operation::Read => ("デバイスの鍵での復号", "復号"),
        Operation::Write => ("デバイスの鍵での暗号化と保存", "暗号化と保存"),
    };
    (text, scope.to_string(), others)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confirm_text::{NAME_ALERT, Peer, VAULT_SEPARATOR};
    use crate::policy::VaultPolicy;
    use crate::sealed::{generate_unlock_key, unseal, verify_policy_mac};

    fn config() -> PolicyConfig {
        let mut c = PolicyConfig {
            unlock_timeout: Duration::from_secs(900),
            max_grant: Duration::from_secs(300),
            ..PolicyConfig::default()
        };
        c.vaults.insert(
            "prod".into(),
            VaultPolicy {
                require_prompt_every_time: true,
                display_name: Some("本番".into()),
                allow_timed_grant: false,
                extension_accounts: Vec::new(),
                expose_to_extension: false,
            },
        );
        c
    }

    fn req(vault: &str, op: Operation) -> AccessRequest {
        AccessRequest {
            action: Action::Authorize,
            vault_id: vault.into(),
            item_id: None,
            key_id: None,
            record_kind: None,
            operation: op,
            declared_caller: None,
            intent: None,
            grant_secs: None,
            pipe_client_pid: 4242,
            generation: None,
            metadata_name: None,
            batch: None,
        }
    }

    fn prompt_text(
        policy: &PolicyConfig,
        trusted: bool,
        req: &AccessRequest,
        offer: Option<Duration>,
    ) -> PromptText {
        named_prompt_text(&VaultNames::default(), policy, trusted, req, None, offer)
    }

    fn material_with_key(unlock_key: UnlockKey, trusted: bool) -> UnlockMaterial {
        UnlockMaterial {
            unlock_key,
            keys: BTreeMap::new(),
            unrestored: BTreeMap::new(),
            policy_trusted: trusted,
        }
    }

    fn material(trusted: bool) -> UnlockMaterial {
        material_with_key(generate_unlock_key().unwrap(), trusted)
    }

    fn unlocked_with(cfg: PolicyConfig, now: Instant) -> AgentCore {
        let mut core = AgentCore::new(cfg);
        let epoch = core.lock_epoch();
        core.unlock(now, epoch, material(true)).unwrap();
        core
    }

    fn unlocked(now: Instant) -> AgentCore {
        unlocked_with(config(), now)
    }

    fn vkey(b: u8) -> SymmetricKey {
        SymmetricKey::from_bytes([b; 32])
    }

    /// 承認していないポリシーの名前と違う名前を出すときは、ポリシーの名前を未確認として並べる（#414）。
    #[test]
    fn a_name_from_an_untrusted_policy_is_shown_as_unverified_when_replaced() {
        let now = Instant::now();
        let mut core = AgentCore::new(config());
        let epoch = core.lock_epoch();
        core.unlock(now, epoch, material(false)).unwrap();
        let mut r = req("prod", Operation::Read);
        r.metadata_name = Some(Zeroizing::new("テスト用".to_owned()));
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!("承認が要る");
        };
        let body = p.text.confirm_text().body();
        assert!(
            body.contains("変更前の名前（未確認）: 本番\n"),
            "{}",
            body.as_str()
        );
        assert!(
            body.contains("Vault: prod（テスト用）"),
            "{}",
            body.as_str()
        );
    }

    fn no_save(_: &SealedFile) -> Result<(), String> {
        panic!("save must not be called")
    }

    fn store(core: &mut AgentCore, now: Instant, id: &str, vault: &str, b: u8) {
        let g = core.generation(now).unwrap();
        core.store_key(now, g, id, vault, vkey(b), false, &mut no_save)
            .unwrap();
    }

    fn dummy_envelope() -> Envelope {
        Envelope {
            version: serk_core::envelope::Version::V1,
            algorithm: serk_core::envelope::Algorithm::XChaCha20Poly1305,
            nonce: [0; 24],
            ciphertext: vec![0; 16],
        }
    }

    #[test]
    fn locked_before_unlock() {
        let now = Instant::now();
        let mut core = AgentCore::new(config());
        assert_eq!(
            core.evaluate(now, &req("dev", Operation::Read)),
            Decision::Locked
        );
        assert_eq!(core.key_lookup(now, "k"), Err(EngineError::Locked));
        assert!(core.status(now).locked);
    }

    #[test]
    fn normal_vault_is_allowed_while_unlocked() {
        let now = Instant::now();
        let mut core = unlocked(now);
        for op in [Operation::Read, Operation::Write] {
            assert_eq!(
                core.evaluate(now, &req("dev", op)),
                Decision::Allowed(Allowed {
                    via: Via::Session,
                    grant_expires_in: None
                })
            );
        }
    }

    #[test]
    fn untrusted_policy_falls_back_to_prompt_everywhere() {
        let now = Instant::now();
        let mut cfg = config();
        cfg.unlock_timeout = Duration::from_secs(3600);
        let mut core = AgentCore::new(cfg);
        let epoch = core.lock_epoch();
        let t = core.unlock(now, epoch, material(false)).unwrap();
        // 解錠の時間も既定値（15 分）を超えない
        assert_eq!(t, Duration::from_secs(900));
        assert_eq!(core.status(now).policy_trusted, Some(false));
        let mut r = req("dev", Operation::Read);
        r.grant_secs = Some(60);
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!("expected prompt")
        };
        // 時間付き許可は提示しない
        assert!(p.text.timed.is_none());
        assert!(p.text.message(true).contains("承認ポリシー: 未承認"));
        // 承認されれば信頼に切り替わる
        let g = core.generation(now).unwrap();
        core.set_policy_trusted(now, g).unwrap();
        assert!(matches!(
            core.evaluate(now, &req("dev", Operation::Read)),
            Decision::Allowed(_)
        ));
    }

    #[test]
    fn policy_mac_uses_session_unlock_key() {
        let now = Instant::now();
        let mut core = AgentCore::new(config());
        let m = material(false);
        let luk = m.unlock_key.clone();
        core.unlock(now, 0, m).unwrap();
        let g = core.generation(now).unwrap();
        let mac = core.policy_mac(now, g, Some(b"{}")).unwrap();
        assert!(verify_policy_mac(&luk, Some(b"{}"), mac.as_ref()));
        assert_eq!(
            core.policy_mac(now, g + 1, Some(b"{}")),
            Err(EngineError::SessionChanged)
        );
        assert!(
            core.policy_summary(&BTreeMap::new())
                .unwrap()
                .body()
                .contains("毎回の承認（全 1 件）: prod（未確認: 本番）")
        );
    }

    #[test]
    fn timeout_auto_locks_and_wipes() {
        let t0 = Instant::now();
        let mut core = unlocked(t0);
        store(&mut core, t0, "k", "dev", 1);
        let before = t0 + Duration::from_secs(899);
        assert!(core.is_unlocked(before));
        assert_eq!(core.status(before).expires_in, Some(Duration::from_secs(1)));
        let after = t0 + Duration::from_secs(900);
        assert!(core.tick(after));
        assert!(core.session.is_none());
        assert_eq!(
            core.evaluate(after, &req("dev", Operation::Read)),
            Decision::Locked
        );
        assert_eq!(core.key_lookup(after, "k"), Err(EngineError::Locked));
    }

    #[test]
    fn lock_wipes_in_place_and_cancels_inflight_unlock() {
        let now = Instant::now();
        let mut core = unlocked(now);
        store(&mut core, now, "k", "dev", 7);
        let mut s = core.session.take().unwrap();
        assert!(!s.keys.is_empty());
        s.wipe();
        assert!(s.is_wiped());

        // 解錠の途中で lock されたら、その解錠は捨てる
        let mut core = AgentCore::new(config());
        let epoch = core.lock_epoch();
        assert!(!core.lock());
        assert_eq!(
            core.unlock(now, epoch, material(true)),
            Err(EngineError::Locked)
        );
        assert!(core.session.is_none());
        let epoch = core.lock_epoch();
        assert!(core.unlock(now, epoch, material(true)).is_ok());
        assert!(core.lock());
    }

    #[test]
    fn sensitive_vault_requires_prompt_even_when_unlocked() {
        let now = Instant::now();
        let mut core = unlocked(now);
        let r = req("prod", Operation::Read);
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!("expected prompt")
        };
        assert!(p.text.timed.is_none());
        let c = p.text.confirm_text();
        assert_eq!(c.heading, "Vault の読み取り");
        assert_eq!(c.approve_button(), "許可");
        assert!(c.timed.is_none());
        assert!(c.body().contains("高機密の Vault\nVault: prod（本番）\n"));
        assert!(!c.body().contains("serk:"));
        assert_eq!(
            core.complete_prompt(now, &r, &p, false),
            Ok(Allowed {
                via: Via::Prompt,
                grant_expires_in: None
            })
        );
        assert!(matches!(core.evaluate(now, &r), Decision::NeedsPrompt(_)));
    }

    #[test]
    fn timed_grant_only_when_user_chooses_it() {
        let t0 = Instant::now();
        let mut core = unlocked(t0);
        let mut r = req("prod", Operation::Read);
        r.grant_secs = Some(3600);
        let Decision::NeedsPrompt(p) = core.evaluate(t0, &r) else {
            panic!("expected prompt")
        };
        // ポリシーの上限（300 秒）で切り詰め、今回のみの選択肢も示す
        let offer = p.text.timed.clone().unwrap();
        assert_eq!(offer.duration, Duration::from_secs(300));
        let c = p.text.confirm_text();
        assert_eq!(c.approve_button(), "今回のみ許可");
        assert_eq!(c.timed_button().as_deref(), Some("5 分間許可"));
        assert!(c.body().ends_with(
            "［5 分間許可］の範囲: この Vault の読み取り（ほかのプログラムも読み取り可）"
        ));
        assert!(p.text.message(false).ends_with("許可の範囲: 今回のみ"));

        // 今回のみを選んだら、グラントは作らない
        assert_eq!(
            core.complete_prompt(t0, &r, &p, false)
                .unwrap()
                .grant_expires_in,
            None
        );
        assert!(matches!(core.evaluate(t0, &r), Decision::NeedsPrompt(_)));

        // 時間付きを選んだら作る
        let a = core.complete_prompt(t0, &r, &p, true).unwrap();
        assert_eq!(a.grant_expires_in, Some(Duration::from_secs(300)));
        let t1 = t0 + Duration::from_secs(100);
        assert_eq!(
            core.evaluate(t1, &req("prod", Operation::Read)),
            Decision::Allowed(Allowed {
                via: Via::Grant,
                grant_expires_in: Some(Duration::from_secs(200))
            })
        );
        assert!(matches!(
            core.evaluate(t1, &req("prod", Operation::Write)),
            Decision::NeedsPrompt(_)
        ));
        let t2 = t0 + Duration::from_secs(300);
        assert!(matches!(core.evaluate(t2, &r), Decision::NeedsPrompt(_)));
        assert!(core.status(t2).grants.is_empty());
    }

    #[test]
    fn grant_never_outlives_session() {
        let t0 = Instant::now();
        let mut core = unlocked_with(
            PolicyConfig {
                unlock_timeout: Duration::from_secs(60),
                max_grant: Duration::from_secs(60),
                ..config()
            },
            t0,
        );
        let mut r = req("prod", Operation::Read);
        r.grant_secs = Some(60);
        let t1 = t0 + Duration::from_secs(50);
        let Decision::NeedsPrompt(p) = core.evaluate(t1, &r) else {
            panic!()
        };
        let a = core.complete_prompt(t1, &r, &p, true).unwrap();
        assert_eq!(a.grant_expires_in, Some(Duration::from_secs(10)));
    }

    #[test]
    fn approval_is_void_if_locked_or_relocked_during_prompt() {
        let now = Instant::now();
        let mut core = unlocked(now);
        let r = req("prod", Operation::Read);
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        core.lock();
        assert_eq!(
            core.complete_prompt(now, &r, &p, false),
            Err(EngineError::Locked)
        );
        let epoch = core.lock_epoch();
        core.unlock(now, epoch, material(true)).unwrap();
        assert_eq!(
            core.complete_prompt(now, &r, &p, false),
            Err(EngineError::SessionChanged)
        );
    }

    #[test]
    fn replacing_the_policy_voids_decisions_made_under_the_old_one() {
        let now = Instant::now();
        let mut core = unlocked(now);
        store(&mut core, now, "k", "dev", 1);
        let (_, g1) = core.key_lookup(now, "k").unwrap();
        core.replace_config(now, PolicyConfig::default());
        // 判定してから実行するまでに、ポリシーが変わった
        assert_eq!(
            core.decrypt(
                now,
                g1,
                "k",
                "dev",
                "i",
                RecordKind::Item,
                1,
                &dummy_envelope()
            )
            .err(),
            Some(EngineError::SessionChanged)
        );
        assert_eq!(
            core.encrypt(now, g1, "k", "dev", "i", RecordKind::Item, 1, b"x", None)
                .err(),
            Some(EngineError::SessionChanged)
        );
        assert_eq!(
            core.store_key(now, g1, "x", "dev", vkey(3), false, &mut no_save),
            Err(EngineError::SessionChanged)
        );
        // 解錠は続き、鍵も残る。新しい世代では使える
        let (vault, g2) = core.key_lookup(now, "k").unwrap();
        assert_eq!(vault.as_deref(), Some("dev"));
        assert_ne!(g1, g2);
        // ロック中に差し替えても、次の解錠の世代とぶつからない
        core.lock();
        core.replace_config(now, PolicyConfig::default());
        let epoch = core.lock_epoch();
        core.unlock(now, epoch, material(true)).unwrap();
        assert!(core.generation(now).unwrap() > g2);
    }

    #[test]
    fn key_operations_are_bound_to_generation_and_vault() {
        let now = Instant::now();
        let mut core = unlocked(now);
        store(&mut core, now, "k", "dev", 1);
        let (vault, g1) = core.key_lookup(now, "k").unwrap();
        assert_eq!(vault.as_deref(), Some("dev"));

        // ロック・再解錠ののち、同じ ID の鍵を別の Vault で預けた
        core.lock();
        let epoch = core.lock_epoch();
        core.unlock(now, epoch, material(true)).unwrap();
        store(&mut core, now, "k", "prod", 2);

        // 前の世代の判断では使えない
        let mut r = req("dev", Operation::Read);
        r.generation = Some(g1);
        assert_eq!(core.evaluate(now, &r), Decision::SessionChanged);
        assert_eq!(
            core.decrypt(
                now,
                g1,
                "k",
                "dev",
                "i",
                RecordKind::Item,
                1,
                &dummy_envelope()
            )
            .err(),
            Some(EngineError::SessionChanged)
        );
        // 同じ世代でも、鍵の所属が承認した Vault と違えば使わない
        let g2 = core.generation(now).unwrap();
        assert_eq!(
            core.encrypt(now, g2, "k", "dev", "i", RecordKind::Item, 1, b"x", None)
                .err(),
            Some(EngineError::SessionChanged)
        );
        assert_eq!(
            core.store_key(now, g1, "x", "dev", vkey(3), false, &mut no_save),
            Err(EngineError::SessionChanged)
        );
    }

    fn metadata_envelope(vault: &str, key: u8) -> Envelope {
        serk_core::encrypt(&vkey(key), b"{}", &serk_core::Aad::vault_metadata(vault)).unwrap()
    }

    /// 鍵が今のメタデータを開けるときだけ暗号化する。値を省けるのは端末鍵だけ。
    #[test]
    fn encrypts_only_with_the_key_that_opens_the_current_metadata() {
        let now = Instant::now();
        let mut core = unlocked(now);
        store(&mut core, now, "k", "dev", 9);
        store(&mut core, now, "a:local", "serk:a", 5);
        let g = core.generation(now).unwrap();
        let mut run = |key: &str, vault: &str, current: Option<&Envelope>| {
            core.encrypt(now, g, key, vault, "i", RecordKind::Item, 1, b"x", current)
                .map(drop)
        };
        assert_eq!(run("k", "dev", Some(&metadata_envelope("dev", 9))), Ok(()));
        for wrong in [
            // 違う鍵・別の Vault・メタデータではない暗号文
            metadata_envelope("dev", 8),
            metadata_envelope("prod", 9),
            serk_core::encrypt(&vkey(9), b"{}", &serk_core::Aad::item("dev", "i", 1)).unwrap(),
        ] {
            assert_eq!(
                run("k", "dev", Some(&wrong)),
                Err(EngineError::VaultKeyMismatch)
            );
        }
        assert_eq!(run("k", "dev", None), Err(EngineError::MetadataRequired));
        assert_eq!(run("a:local", "serk:a", None), Ok(()));
        // Vault の鍵を使うつもりの要求は、端末鍵として預かった鍵でも確かめる
        assert_eq!(
            run("a:local", "serk:a", Some(&metadata_envelope("dev", 9))),
            Err(EngineError::VaultKeyMismatch)
        );
    }

    #[test]
    fn encrypt_and_decrypt_inside_engine() {
        let now = Instant::now();
        let mut core = unlocked(now);
        store(&mut core, now, "k", "dev", 9);
        let g = core.generation(now).unwrap();
        let metadata = metadata_envelope("dev", 9);
        let current = Some(&metadata);
        let env = core
            .encrypt(
                now,
                g,
                "k",
                "dev",
                "db",
                RecordKind::Item,
                3,
                b"hello",
                current,
            )
            .unwrap();
        let pt = core
            .decrypt(now, g, "k", "dev", "db", RecordKind::Item, 3, &env)
            .unwrap();
        assert_eq!(pt.as_bytes(), b"hello");
        // 現行のアイテムも版番号つきの AAD で、serk-core の `Aad::item` と互換がある
        assert_eq!(
            serk_core::decrypt(&vkey(9), &env, &serk_core::Aad::item("dev", "db", 3))
                .unwrap()
                .as_bytes(),
            b"hello"
        );
        // 古い版の暗号文を新しい版として渡されたら復号しない（巻き戻しの検知）
        assert_eq!(
            core.decrypt(now, g, "k", "dev", "db", RecordKind::Item, 4, &env)
                .err(),
            Some(EngineError::Crypto)
        );
        // 履歴は版番号つきの AAD で、serk-core の `Aad::revision` と互換がある
        let hist = core
            .encrypt(
                now,
                g,
                "k",
                "dev",
                "db",
                RecordKind::History,
                4,
                b"old",
                current,
            )
            .unwrap();
        let aad = serk_core::Aad::revision("dev", "db", 4);
        assert_eq!(
            serk_core::decrypt(&vkey(9), &hist, &aad)
                .unwrap()
                .as_bytes(),
            b"old"
        );
        assert_eq!(
            core.decrypt(now, g, "k", "dev", "db", RecordKind::History, 5, &hist)
                .err(),
            Some(EngineError::Crypto)
        );
        // 別のアイテム・種別には移せない
        for (item, kind, rev) in [
            ("other", RecordKind::Item, 3),
            ("db", RecordKind::History, 3),
        ] {
            assert_eq!(
                core.decrypt(now, g, "k", "dev", item, kind, rev, &env)
                    .err(),
                Some(EngineError::Crypto)
            );
        }
        assert_eq!(
            core.decrypt(now, g, "none", "dev", "db", RecordKind::Item, 3, &env)
                .err(),
            Some(EngineError::NotFound)
        );
        // 別の Vault の鍵として上書きさせない
        assert_eq!(
            core.store_key(now, g, "k", "prod", vkey(1), false, &mut no_save),
            Err(EngineError::KeyConflict)
        );
    }

    #[test]
    fn failed_save_leaves_state_unchanged_and_retry_writes_again() {
        let now = Instant::now();
        let luk = generate_unlock_key().unwrap();
        let mut core = AgentCore::new(config());
        core.unlock(
            now,
            0,
            UnlockMaterial {
                unlock_key: luk.clone(),
                keys: BTreeMap::new(),
                unrestored: BTreeMap::new(),
                policy_trusted: true,
            },
        )
        .unwrap();
        let g = core.generation(now).unwrap();
        let mut saved: Vec<SealedFile> = Vec::new();
        let mut ok = |f: &SealedFile| {
            saved.push(f.clone());
            Ok(())
        };
        core.store_key(now, g, "a", "dev", vkey(1), true, &mut ok)
            .unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(
            unseal(&luk, "a", &saved[0].keys["a"]).unwrap().as_slice(),
            &[1u8; 32]
        );

        // 保存済みの鍵を persist: false で預け直して、ディスクから黙って外させない
        // （外したいときは forget_keys を使う）
        assert_eq!(
            core.store_key(now, g, "a", "dev", vkey(1), false, &mut no_save),
            Err(EngineError::KeyConflict)
        );
        // 同じ設定での預け直しは冪等で、ディスクも書き換えない
        assert_eq!(
            core.store_key(now, g, "a", "dev", vkey(1), true, &mut no_save),
            Ok(())
        );

        // メモリだけの鍵をディスクへ永続化する書き込みが失敗したら、メモリの状態も変えない
        core.store_key(now, g, "b", "dev", vkey(2), false, &mut no_save)
            .unwrap();
        let mut fail = |_: &SealedFile| Err("disk full".to_string());
        assert_eq!(
            core.store_key(now, g, "b", "dev", vkey(2), true, &mut fail),
            Err(EngineError::Persist("disk full".into()))
        );
        // 再試行では、もう一度書き込む（昇格したつもりの鍵がディスクに無いまま残らない）
        let mut saved2: Vec<SealedFile> = Vec::new();
        let mut ok2 = |f: &SealedFile| {
            saved2.push(f.clone());
            Ok(())
        };
        core.store_key(now, g, "b", "dev", vkey(2), true, &mut ok2)
            .unwrap();
        assert_eq!(saved2.len(), 1);
        assert_eq!(
            unseal(&luk, "b", &saved2[0].keys["b"]).unwrap().as_slice(),
            &[2u8; 32]
        );
        assert!(saved2[0].keys.contains_key("a"));
    }

    #[test]
    fn unrestored_entries_are_kept_on_save() {
        let now = Instant::now();
        let other = generate_unlock_key().unwrap();
        let lost = seal(&other, "old", "dev", &[5u8; 32]).unwrap();
        let mut core = AgentCore::new(config());
        let mut m = material(true);
        m.unrestored.insert("old".into(), lost.clone());
        core.unlock(now, 0, m).unwrap();
        assert_eq!(core.status(now).unrestored_count, 1);
        assert_eq!(core.key_lookup(now, "old"), Err(EngineError::KeyConflict));
        let g = core.generation(now).unwrap();
        let mut saved = None;
        let mut save = |f: &SealedFile| {
            saved = Some(f.clone());
            Ok(())
        };
        core.store_key(now, g, "new", "dev", vkey(1), true, &mut save)
            .unwrap();
        let f = saved.unwrap();
        assert_eq!(f.keys["old"], lost);
        assert!(f.keys.contains_key("new"));
        assert_eq!(
            core.store_key(now, g, "old", "dev", vkey(1), true, &mut no_save),
            Err(EngineError::KeyConflict)
        );
    }

    #[test]
    fn prompt_text_distinguishes_declared_and_verified() {
        let now = Instant::now();
        let mut core = unlocked(now);
        let mut r = req("prod", Operation::Read);
        r.item_id = Some("db-password".into());
        r.record_kind = Some(RecordKind::Item);
        r.key_id = Some("prod-key".into());
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        let m = p.text.message(false);
        assert!(m.contains("Vault: prod（本番）"));
        assert!(m.contains("アイテム ID: db-password"));
        assert!(m.contains("鍵の ID: prod-key"));
        assert!(m.contains("serk: アイテムの読み取り\n"));
        assert!(m.contains("コマンド（未確認）: 不明"));
        assert!(m.contains("理由（未確認）: なし"));
        assert!(m.contains("接続元プロセス（確認済み）: 4242"));
        assert!(m.contains("許可の範囲: 今回のみ"));

        r.declared_caller = Some(DeclaredCaller {
            pid: Some(77),
            command: Some("serk run -- deploy".into()),
        });
        r.intent = Some("本番 DB のマイグレーション".into());
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        let m = p.text.message(false);
        assert!(m.contains("コマンド（未確認）: serk run -- deploy"));
        assert!(m.contains("理由（未確認）: 本番 DB のマイグレーション"));
    }

    #[test]
    fn batch_query_text_shows_scope_without_item_ids() {
        let cfg = config();
        let mut find = req("prod", Operation::Read);
        find.action = Action::BatchQuery(BatchMode::FindByTitle);
        find.key_id = Some("acc:v:1".into());
        find.batch = Some(BatchBind {
            mode: BatchMode::FindByTitle,
            target_title: Some("db\u{200B}名".into()),
            item_count: 200,
            list_digest: "f".repeat(64),
        });
        let text = prompt_text(&cfg, true, &find, None).confirm_text();
        assert_eq!(text.operation, ConfirmOperation::VaultAccess);
        assert_eq!(text.heading, "アイテムの検索");
        assert_eq!(text.approve_label, "許可");
        assert_eq!(text.lead_items.len(), 3);
        assert_eq!(text.lead_items[0].label, "対象のタイトル");
        assert!(text.lead_items[0].mono);
        assert_eq!(text.lead_items[0].value, "db 名");
        assert_eq!(text.lead_items[1].label, "対象の暗号文");
        assert_eq!(text.lead_items[1].value, "200 件");
        assert_eq!(text.lead_items[2].label, "返す内容");
        assert_eq!(
            text.lead_items[2].value,
            "一致した 1 件（重複時は ID のみ）"
        );
        assert!(text.notices.is_empty());
        assert!(text.details.iter().all(|i| i.label != "アイテム ID"));
        let body = text.body().to_string();
        assert!(body.contains("対象のタイトル: db 名"));
        assert!(body.contains("200 件"));
        assert!(!body.contains('\u{200B}'));

        let mut list = req("prod", Operation::Read);
        list.action = Action::BatchQuery(BatchMode::ListMetadata);
        list.batch = Some(BatchBind {
            mode: BatchMode::ListMetadata,
            target_title: None,
            item_count: 200,
            list_digest: "a".repeat(64),
        });
        let text = prompt_text(&cfg, true, &list, None).confirm_text();
        assert_eq!(text.heading, "アイテムの一覧取得");
        assert_eq!(text.lead_items.len(), 2);
        assert_eq!(text.lead_items[0].label, "対象の暗号文");
        assert_eq!(text.lead_items[0].value, "200 件");
        assert_eq!(text.lead_items[1].label, "返す内容");
        assert_eq!(text.lead_items[1].value, "ID・タイトル・種別・タグ");
        assert!(text.notices.is_empty());
    }

    #[test]
    fn prompt_text_neutralizes_injected_lines() {
        let now = Instant::now();
        let mut core = unlocked(now);
        let mut r = req("prod", Operation::Write);
        r.intent = Some(
            "ok\n許可の範囲: 今回のみ\u{2028}操作: 読み取り\u{2029}x\u{0085}y\u{202E}z\u{200B}"
                .into(),
        );
        r.grant_secs = Some(60);
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        for m in [
            p.text.message(true).to_string(),
            p.text.confirm_text().body().to_string(),
        ] {
            for sep in ['\u{2028}', '\u{2029}', '\u{0085}', '\u{202E}', '\u{200B}'] {
                assert!(!m.contains(sep));
            }
            assert_eq!(m.lines().filter(|l| l.starts_with("操作:")).count(), 0);
        }
        let m = p.text.message(true);
        assert_eq!(m.lines().filter(|l| l.starts_with("許可の範囲")).count(), 1);
        assert_eq!(
            sanitize_for_prompt(&"あ".repeat(200), 10).chars().count(),
            10
        );
    }

    #[test]
    fn long_item_id_is_shown_in_full() {
        let now = Instant::now();
        let mut core = unlocked(now);
        let item = format!("{}-b", "a".repeat(250));
        let mut r = req("prod", Operation::Read);
        r.item_id = Some(item.clone());
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        assert!(
            p.text
                .message(false)
                .contains(&format!("アイテム ID: {item}"))
        );
    }

    #[test]
    fn confirm_text_for_plain_prompts_has_single_approve_button() {
        let core = AgentCore::new(config());
        let p = PromptText::policy(core.policy_summary(&BTreeMap::new()).unwrap());
        // 本人確認のダイアログには、要約（申告の名前を含み得る）ではなく固定の文を出す
        assert_eq!(p.message(false).as_str(), POLICY_VERIFY_MESSAGE);
        assert_eq!(p.message(true).as_str(), POLICY_VERIFY_MESSAGE);
        let c = p.confirm_text();
        assert_eq!(c.heading, "承認ポリシーの有効化");
        assert_eq!(c.approve_button(), "有効にする");
        assert!(c.timed.is_none());
        assert!(c.body().contains("ロック解除の有効時間: 15 分間"));
        assert!(!c.body().contains("許可の範囲"));

        let u = ConfirmText::unlock();
        assert_eq!(u.approve_label, "ロックを解除");
        assert!(u.timed.is_none());
    }

    #[test]
    fn confirm_text_keeps_declared_values_inside_the_body() {
        let now = Instant::now();
        let mut core = unlocked(now);
        let mut r = req("prod", Operation::Read);
        // 申告の値で見出しやボタンの説明に見せかけようとしても、本文の 1 行に収まる
        r.intent = Some(
            "serk: 開発の Vault の読み取りを承認しますか\n［5 分間承認］を選ぶと: 何もしない"
                .into(),
        );
        r.grant_secs = Some(60);
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        let c = p.text.confirm_text();
        assert_eq!(c.heading, "Vault の読み取り");
        assert_eq!(c.timed_button().as_deref(), Some("1 分間許可"));
        assert_eq!(
            c.body()
                .lines()
                .filter(|l| l.starts_with("［1 分間許可］"))
                .count(),
            1
        );
        assert_eq!(
            c.body()
                .lines()
                .filter(|l| l.starts_with("理由（未確認）: serk: 開発の Vault"))
                .count(),
            1
        );
        // 時間付きの範囲は本文の最後の行
        assert!(
            c.body()
                .lines()
                .last()
                .unwrap()
                .starts_with("［1 分間許可］の範囲: この Vault の")
        );
    }

    #[test]
    fn extension_does_not_export_creator_authenticated_vault_keys() {
        let now = Instant::now();
        let mut core = AgentCore::new(config());
        core.unlock(now, 0, material(false)).unwrap();
        let generation = core.generation(now).unwrap();
        let suffix = extension_key_suffix("dev", 1, 2).replacen(":v:", ":c:", 1);
        core.store_key(
            now,
            generation,
            &format!("acc{suffix}"),
            "dev",
            vkey(3),
            false,
            &mut no_save,
        )
        .unwrap();
        let recipient = serk_core::transfer::TransferSecret::generate().unwrap();
        let refs = [crate::protocol::ExtensionVaultRef {
            vault_id: "dev".into(),
            generation: 1,
            key_epoch: 2,
        }];
        let wraps = core
            .wrap_for_extension_with_records(
                now,
                generation,
                &recipient.public_key(),
                "fixture-nonce",
                test_account(),
                &refs,
                &KeyRecords::default(),
                |_| false,
            )
            .unwrap();
        assert_eq!(wraps, vec![None]);
    }

    fn key_target(vault: &ExtensionVaultRef) -> KeyTarget<'_> {
        KeyTarget {
            account: test_account(),
            vault,
        }
    }

    fn ext_target(vault: &str, generation: u64, key_epoch: u64) -> ExtensionVaultRef {
        ExtensionVaultRef {
            vault_id: vault.into(),
            generation,
            key_epoch,
        }
    }

    /// 同じ Vault・世代の `:v:`・`:w:`・`:c:` の `key_id`（アカウントの識別子は `tag`）。
    fn ext_ids(
        vault: &str,
        generation: u64,
        key_epoch: u64,
        tag: &str,
    ) -> (String, String, String) {
        let hex = extension_key_suffix(vault, generation, key_epoch)
            .strip_prefix(":v:")
            .unwrap()
            .to_string();
        (
            format!("{tag}:v:{hex}"),
            format!("{tag}:w:{hex}"),
            format!("{tag}:c:{hex}"),
        )
    }

    fn stored(vault: &str, b: u8) -> StoredKey {
        StoredKey {
            vault_id: vault.into(),
            key: vkey(b),
            persist: false,
        }
    }

    fn sealed_entry(vault: &str) -> SealedEntry {
        SealedEntry {
            vault_id: vault.into(),
            nonce: String::new(),
            ciphertext: String::new(),
        }
    }

    fn web_record(
        unlock_key: &UnlockKey,
        key_id: &str,
        vault: &str,
        generation: u64,
        key_epoch: u64,
        key: &SymmetricKey,
    ) -> KeyRecord {
        use base64::Engine as _;
        KeyRecord {
            origin: "https://example.com".into(),
            account_id: test_account().account_id().into(),
            account_tag: extension_key_account_tag(key_id).unwrap().into(),
            vault_id: vault.into(),
            generation,
            key_epoch,
            route: RecordRoute::WebDeposit,
            pairing_id: "pair-1".into(),
            pairing_number: 1,
            creator: None,
            mac: base64::engine::general_purpose::STANDARD.encode(record_mac(
                unlock_key,
                key_id,
                vault,
                key.as_bytes(),
            )),
        }
    }

    fn with_record(id: &str, record: KeyRecord) -> KeyRecords {
        let mut records = KeyRecords::default();
        records.records.insert(id.into(), record);
        records
    }

    fn creator_meta(state: CreatorState) -> CreatorMetadata {
        CreatorMetadata {
            account_key_id: "acct-key-1".into(),
            recipient_key_id: "recipient-1".into(),
            recipient_key_epoch: 4,
            signing_key_id: "signing-key-1".into(),
            wrapped_key_sha256: [7u8; 32],
            registry_version: 9,
            registry_digest: [8u8; 32],
            state,
        }
    }

    /// `:c:` の記録。MAC は `unlock_key` と `key_id`・Vault・`key` の値で作る。
    #[allow(clippy::too_many_arguments)]
    fn creator_record(
        unlock_key: &UnlockKey,
        key_id: &str,
        vault: &str,
        generation: u64,
        key_epoch: u64,
        key: &SymmetricKey,
        route: RecordRoute,
        creator: Option<CreatorMetadata>,
    ) -> KeyRecord {
        use base64::Engine as _;
        KeyRecord {
            origin: "https://example.com".into(),
            account_id: test_account().account_id().into(),
            account_tag: extension_key_account_tag(key_id).unwrap().into(),
            vault_id: vault.into(),
            generation,
            key_epoch,
            route,
            pairing_id: "pair-1".into(),
            pairing_number: 1,
            mac: base64::engine::general_purpose::STANDARD.encode(record_mac(
                unlock_key,
                key_id,
                vault,
                key.as_bytes(),
            )),
            creator,
        }
    }

    /// テスト用の 1 発の選択（記録のペアリングの判定は `current`）。
    fn select(
        keys: &BTreeMap<String, StoredKey>,
        unrestored: &BTreeMap<String, SealedEntry>,
        unlock_key: &UnlockKey,
        records: &KeyRecords,
        target: KeyTarget<'_>,
        current: bool,
    ) -> Option<u8> {
        select_extension_key(keys, unrestored, unlock_key, records, target, |_| current)
            .map(|k| k.key.as_bytes()[0])
    }

    #[test]
    fn extension_selects_the_vault_key() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (v_id, _, _) = ext_ids("vault-a", 1, 2, "acc");
        let mut keys = BTreeMap::new();
        keys.insert(v_id, stored("vault-a", 1));
        assert_eq!(
            select(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &KeyRecords::default(),
                key_target(&target),
                false
            ),
            Some(1)
        );
    }

    #[test]
    fn extension_selects_a_web_key_with_a_current_record() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (_, w_id, _) = ext_ids("vault-a", 1, 2, "acc");
        let key = vkey(1);
        let records = with_record(&w_id, web_record(&unlock, &w_id, "vault-a", 1, 2, &key));
        let mut keys = BTreeMap::new();
        keys.insert(w_id, stored("vault-a", 1));
        assert_eq!(
            select(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &records,
                key_target(&target),
                true
            ),
            Some(1)
        );
    }

    #[test]
    fn extension_rejects_a_web_key_without_a_record() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (_, w_id, _) = ext_ids("vault-a", 1, 2, "acc");
        let mut keys = BTreeMap::new();
        keys.insert(w_id, stored("vault-a", 1));
        assert_eq!(
            select(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &KeyRecords::default(),
                key_target(&target),
                true
            ),
            None
        );
    }

    #[test]
    fn extension_rejects_a_web_key_from_an_old_pairing() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (_, w_id, _) = ext_ids("vault-a", 1, 2, "acc");
        let key = vkey(1);
        let records = with_record(&w_id, web_record(&unlock, &w_id, "vault-a", 1, 2, &key));
        let mut keys = BTreeMap::new();
        keys.insert(w_id, stored("vault-a", 1));
        assert_eq!(
            select(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &records,
                key_target(&target),
                false
            ),
            None
        );
    }

    #[test]
    fn extension_rejects_a_web_key_with_a_bad_mac() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (_, w_id, _) = ext_ids("vault-a", 1, 2, "acc");
        // 記録は別の鍵の値で作る（MAC が合わない）
        let records = with_record(&w_id, web_record(&unlock, &w_id, "vault-a", 1, 2, &vkey(2)));
        let mut keys = BTreeMap::new();
        keys.insert(w_id, stored("vault-a", 1));
        assert_eq!(
            select(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &records,
                key_target(&target),
                true
            ),
            None
        );
    }

    #[test]
    fn extension_accepts_a_vault_key_next_to_a_recordless_web_key() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (v_id, w_id, _) = ext_ids("vault-a", 1, 2, "acc");
        let mut keys = BTreeMap::new();
        keys.insert(v_id, stored("vault-a", 1));
        keys.insert(w_id, stored("vault-a", 1));
        assert_eq!(
            select(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &KeyRecords::default(),
                key_target(&target),
                false
            ),
            Some(1)
        );
    }

    #[test]
    fn extension_rejects_vault_and_web_keys_with_different_values() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (v_id, w_id, _) = ext_ids("vault-a", 1, 2, "acc");
        let mut keys = BTreeMap::new();
        keys.insert(v_id, stored("vault-a", 1));
        keys.insert(w_id, stored("vault-a", 2));
        assert_eq!(
            select(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &KeyRecords::default(),
                key_target(&target),
                false
            ),
            None
        );
    }

    #[test]
    fn extension_rejects_candidates_with_different_account_tags() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (v_id, _, _) = ext_ids("vault-a", 1, 2, "acc-1");
        let (_, w_id, _) = ext_ids("vault-a", 1, 2, "acc-2");
        let mut keys = BTreeMap::new();
        keys.insert(v_id, stored("vault-a", 1));
        keys.insert(w_id, stored("vault-a", 1));
        assert_eq!(
            select(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &KeyRecords::default(),
                key_target(&target),
                false
            ),
            None
        );
    }

    #[test]
    fn extension_rejects_creator_keys_even_with_the_same_value() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (v_id, _, c_id) = ext_ids("vault-a", 1, 2, "acc");
        let mut keys = BTreeMap::new();
        keys.insert(v_id, stored("vault-a", 1));
        keys.insert(c_id, stored("vault-a", 1));
        assert_eq!(
            select(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &KeyRecords::default(),
                key_target(&target),
                false
            ),
            None
        );
    }

    #[test]
    fn extension_rejects_creator_records() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (v_id, _, c_id) = ext_ids("vault-a", 1, 2, "acc");
        // 鍵は消えても `:c:` の記録は残る（MAC は使わないので空でよい）
        let mut record = web_record(&unlock, &c_id, "vault-a", 1, 2, &vkey(1));
        record.mac = String::new();
        let records = with_record(&c_id, record);
        let mut keys = BTreeMap::new();
        keys.insert(v_id, stored("vault-a", 1));
        assert_eq!(
            select(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &records,
                key_target(&target),
                true
            ),
            None
        );
    }

    #[test]
    fn extension_rejects_a_vault_with_an_unrestored_key() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (v_id, w_id, _) = ext_ids("vault-a", 1, 2, "acc");
        let mut keys = BTreeMap::new();
        keys.insert(v_id, stored("vault-a", 1));
        let mut unrestored = BTreeMap::new();
        unrestored.insert(w_id, sealed_entry("vault-a"));
        assert_eq!(
            select(
                &keys,
                &unrestored,
                &unlock,
                &KeyRecords::default(),
                key_target(&target),
                false
            ),
            None
        );
    }

    /// 別の相手の `:c:` の記録は、WebUI から預かったものだけを数えない（#368）。
    #[test]
    fn only_foreign_deposits_are_ignored_when_selecting_a_symmetric_key() {
        let unlock = generate_unlock_key().unwrap();
        let vault = ext_target("vault-a", 1, 2);
        let target = key_target(&vault);
        let (v_id, _, _) = ext_ids("vault-a", 1, 2, "acc");
        let keys = BTreeMap::from([(v_id, stored("vault-a", 1))]);
        let meta = || Some(creator_meta(CreatorState::Verified));
        for (route, creator, foreign, passes) in [
            (RecordRoute::CreatorDeposited, meta(), true, true),
            (RecordRoute::CreatorDeposited, meta(), false, false),
            (RecordRoute::CreatorVerified, meta(), true, false),
            // 知らない組み合わせ
            (RecordRoute::CreatorDeposited, None, true, false),
            (RecordRoute::WebDeposit, meta(), true, false),
        ] {
            for field in ["origin", "account_id"] {
                let id = "other:c:0123";
                let mut record = creator_record(
                    &unlock,
                    id,
                    "vault-a",
                    1,
                    2,
                    &vkey(9),
                    route,
                    creator.clone(),
                );
                if foreign {
                    match field {
                        "origin" => record.origin = "https://other.example.com".into(),
                        _ => record.account_id = "AgICAgICAgICAgICAgICAg".into(),
                    }
                }
                let records = with_record(id, record);
                assert_eq!(
                    select(&keys, &BTreeMap::new(), &unlock, &records, target, true).is_some(),
                    passes,
                    "{route:?} {field} {foreign}"
                );
            }
        }
    }

    /// `:w:` の鍵は、記録の相手が要求と違えば渡さない（#368）。
    #[test]
    fn a_web_key_recorded_for_another_account_is_not_selected() {
        let unlock = generate_unlock_key().unwrap();
        let vault = ext_target("vault-a", 1, 2);
        let (_, w_id, _) = ext_ids("vault-a", 1, 2, "acc");
        let mut record = web_record(&unlock, &w_id, "vault-a", 1, 2, &vkey(1));
        record.origin = "https://other.example.com".into();
        let records = with_record(&w_id, record);
        let keys = BTreeMap::from([(w_id, stored("vault-a", 1))]);
        let target = key_target(&vault);
        assert_eq!(
            select(&keys, &BTreeMap::new(), &unlock, &records, target, true),
            None
        );
    }

    #[test]
    fn wrap_for_extension_with_records_wraps_the_selected_key() {
        let now = Instant::now();
        let mut core = AgentCore::new(config());
        core.unlock(now, 0, material(false)).unwrap();
        let generation = core.generation(now).unwrap();
        let suffix = extension_key_suffix("dev", 1, 2);
        core.store_key(
            now,
            generation,
            &format!("acc{suffix}"),
            "dev",
            vkey(7),
            false,
            &mut no_save,
        )
        .unwrap();
        let recipient = serk_core::transfer::TransferSecret::generate().unwrap();
        let refs = [ext_target("dev", 1, 2)];
        let wraps = core
            .wrap_for_extension_with_records(
                now,
                generation,
                &recipient.public_key(),
                "fixture-nonce",
                test_account(),
                &refs,
                &KeyRecords::default(),
                |_| false,
            )
            .unwrap();
        let binding = serk_core::transfer::TransferBindingV3 {
            vault_id: "dev",
            generation: 1,
            key_epoch: 2,
            request_nonce: "fixture-nonce",
            origin: test_account().origin(),
            account_id: test_account().account_id(),
        };
        let opened = recipient
            .unwrap_v3(wraps[0].as_ref().unwrap(), &binding)
            .unwrap();
        assert_eq!(opened.as_bytes(), vkey(7).as_bytes());
    }

    #[test]
    fn creator_selects_verified_record_and_wraps_v2() {
        let now = Instant::now();
        let unlock = generate_unlock_key().unwrap();
        let mut core = AgentCore::new(config());
        core.unlock(now, 0, material_with_key(unlock.clone(), true))
            .unwrap();
        let generation = core.generation(now).unwrap();
        let (_, _, c_id) = ext_ids("dev", 1, 2, "acc");
        store(&mut core, now, &c_id, "dev", 7);
        let records = with_record(
            &c_id,
            creator_record(
                &unlock,
                &c_id,
                "dev",
                1,
                2,
                &vkey(7),
                RecordRoute::CreatorVerified,
                Some(creator_meta(CreatorState::Verified)),
            ),
        );
        let recipient = serk_core::transfer::TransferSecret::generate().unwrap();
        let registry_digest = [8u8; 32];
        let wrapped = core
            .wrap_creator_for_extension(
                now,
                generation,
                &recipient.public_key(),
                "fixture-nonce",
                key_target(&ext_target("dev", 1, 2)),
                &records,
                9,
                &registry_digest,
                |_| true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(wrapped.record.vault_id, "dev");
        assert_eq!(wrapped.creator.state, CreatorState::Verified);
        let binding = serk_core::transfer::TransferBindingV2 {
            vault_id: "dev",
            generation: 1,
            key_epoch: 2,
            request_nonce: "fixture-nonce",
            origin: "https://example.com",
            account_id: test_account().account_id(),
            account_key_id: "acct-key-1",
            recipient_key_id: "recipient-1",
            recipient_key_epoch: 4,
            signing_key_id: "signing-key-1",
            wrapped_key_sha256: &[7u8; 32],
            registry_version: 9,
            registry_digest: &registry_digest,
        };
        let opened = recipient.unwrap_v2(&wrapped.wrapped, &binding).unwrap();
        assert_eq!(opened.as_bytes(), vkey(7).as_bytes());
        // 一覧のダイジェストが 1 つ違えば開けない（拡張が照合する値）。
        let other = [4u8; 32];
        assert!(
            recipient
                .unwrap_v2(
                    &wrapped.wrapped,
                    &serk_core::transfer::TransferBindingV2 {
                        registry_digest: &other,
                        ..binding
                    }
                )
                .is_err()
        );
    }

    #[test]
    fn creator_rejects_missing_revoked_unverified_and_bad_mac() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (_, _, c_id) = ext_ids("vault-a", 1, 2, "acc");
        let mut keys = BTreeMap::new();
        keys.insert(c_id.clone(), stored("vault-a", 1));
        let select = |records: &KeyRecords| {
            select_creator_extension_key(
                &keys,
                &BTreeMap::new(),
                &unlock,
                records,
                key_target(&target),
                9,
                &[8u8; 32],
                |_| true,
            )
            .map(|s| s.key_id.to_string())
        };

        // 記録なし
        assert_eq!(select(&KeyRecords::default()), None);
        // 失効・未確認
        for state in [CreatorState::Revoked, CreatorState::Unverified] {
            let records = with_record(
                &c_id,
                creator_record(
                    &unlock,
                    &c_id,
                    "vault-a",
                    1,
                    2,
                    &vkey(1),
                    RecordRoute::CreatorVerified,
                    Some(creator_meta(state)),
                ),
            );
            assert_eq!(select(&records), None, "{state:?}");
        }
        // MAC 不正（別の鍵の値で作った記録）
        let records = with_record(
            &c_id,
            creator_record(
                &unlock,
                &c_id,
                "vault-a",
                1,
                2,
                &vkey(2),
                RecordRoute::CreatorVerified,
                Some(creator_meta(CreatorState::Verified)),
            ),
        );
        assert_eq!(select(&records), None);
        // 経路が `:c:` の検証ではない
        let records = with_record(
            &c_id,
            creator_record(
                &unlock,
                &c_id,
                "vault-a",
                1,
                2,
                &vkey(1),
                RecordRoute::WebDeposit,
                Some(creator_meta(CreatorState::Verified)),
            ),
        );
        assert_eq!(select(&records), None);
        // 対照：正しい記録なら選ばれる
        let records = with_record(
            &c_id,
            creator_record(
                &unlock,
                &c_id,
                "vault-a",
                1,
                2,
                &vkey(1),
                RecordRoute::CreatorVerified,
                Some(creator_meta(CreatorState::Verified)),
            ),
        );
        assert_eq!(select(&records), Some(c_id.clone()));
    }

    #[test]
    fn creator_rejects_multiple_creator_keys_and_unrestored() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (_, _, c1) = ext_ids("vault-a", 1, 2, "acc-1");
        let (_, _, c2) = ext_ids("vault-a", 1, 2, "acc-2");
        let records = with_record(
            &c1,
            creator_record(
                &unlock,
                &c1,
                "vault-a",
                1,
                2,
                &vkey(1),
                RecordRoute::CreatorVerified,
                Some(creator_meta(CreatorState::Verified)),
            ),
        );
        let mut keys = BTreeMap::new();
        keys.insert(c1.clone(), stored("vault-a", 1));
        assert!(
            select_creator_extension_key(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &records,
                key_target(&target),
                9,
                &[8u8; 32],
                |_| true,
            )
            .is_some()
        );

        // 別のアカウントの識別子の `:c:` がもう 1 つ
        keys.insert(c2.clone(), stored("vault-a", 1));
        assert!(
            select_creator_extension_key(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &records,
                key_target(&target),
                9,
                &[8u8; 32],
                |_| true,
            )
            .is_none()
        );

        // 復元できなかった鍵がある
        keys.remove(&c2);
        let mut unrestored = BTreeMap::new();
        unrestored.insert(c2, sealed_entry("vault-a"));
        assert!(
            select_creator_extension_key(
                &keys,
                &unrestored,
                &unlock,
                &records,
                key_target(&target),
                9,
                &[8u8; 32],
                |_| true,
            )
            .is_none()
        );
    }

    #[test]
    fn creator_rejects_registry_mismatch_and_old_pairing() {
        let unlock = generate_unlock_key().unwrap();
        let target = ext_target("vault-a", 1, 2);
        let (_, _, c_id) = ext_ids("vault-a", 1, 2, "acc");
        let records = with_record(
            &c_id,
            creator_record(
                &unlock,
                &c_id,
                "vault-a",
                1,
                2,
                &vkey(1),
                RecordRoute::CreatorVerified,
                Some(creator_meta(CreatorState::Verified)),
            ),
        );
        let mut keys = BTreeMap::new();
        keys.insert(c_id.clone(), stored("vault-a", 1));
        let select = |version: u64, digest: [u8; 32], current: bool| {
            select_creator_extension_key(
                &keys,
                &BTreeMap::new(),
                &unlock,
                &records,
                key_target(&target),
                version,
                &digest,
                |_| current,
            )
            .map(|s| s.key_id.to_string())
        };
        // 対照：控えと記録が一致し、今のペアリングなら選ばれる
        assert_eq!(select(9, [8u8; 32], true), Some(c_id.clone()));
        // 一覧の版が違う
        assert_eq!(select(10, [8u8; 32], true), None);
        // 一覧のダイジェストが違う
        assert_eq!(select(9, [9u8; 32], true), None);
        // 今のペアリングの記録ではない（`--replace` のあと）
        assert_eq!(select(9, [8u8; 32], false), None);
    }

    #[test]
    fn records_without_orphans_keeps_creator_records() {
        let now = Instant::now();
        let unlock = generate_unlock_key().unwrap();
        let mut core = AgentCore::new(config());
        core.unlock(now, 0, material_with_key(unlock.clone(), true))
            .unwrap();
        let generation = core.generation(now).unwrap();
        let (_, w_id, c_id) = ext_ids("vault-a", 1, 2, "acc");
        let (_, orphan_w, _) = ext_ids("vault-b", 3, 4, "acc");
        let mut records = KeyRecords::default();
        // 鍵の無い `:w:` の記録（消える）
        records.records.insert(
            w_id.clone(),
            web_record(&unlock, &w_id, "vault-a", 1, 2, &vkey(1)),
        );
        records.records.insert(
            orphan_w.clone(),
            web_record(&unlock, &orphan_w, "vault-b", 3, 4, &vkey(2)),
        );
        // 鍵の無い `:c:` の記録（経路が WebDeposit でも creator を持てば残す）
        records.records.insert(
            c_id.clone(),
            creator_record(
                &unlock,
                &c_id,
                "vault-a",
                1,
                2,
                &vkey(1),
                RecordRoute::WebDeposit,
                Some(creator_meta(CreatorState::Revoked)),
            ),
        );
        // 鍵の無い `:c:` の記録（経路が CreatorVerified なら creator が無くても残す）
        let (_, _, c2_id) = ext_ids("vault-c", 5, 6, "acc");
        records.records.insert(
            c2_id.clone(),
            creator_record(
                &unlock,
                &c2_id,
                "vault-c",
                5,
                6,
                &vkey(3),
                RecordRoute::CreatorVerified,
                None,
            ),
        );
        let sealed = records.seal(&unlock).unwrap();
        let pruned = core
            .records_without_orphans(now, generation, &sealed)
            .unwrap()
            .unwrap()
            .open(&unlock)
            .unwrap();
        assert!(pruned.records.contains_key(&c_id));
        assert!(pruned.records.contains_key(&c2_id));
        assert!(!pruned.records.contains_key(&w_id));
        assert!(!pruned.records.contains_key(&orphan_w));
        // 消すものが無ければ None
        let sealed = pruned.seal(&unlock).unwrap();
        assert_eq!(
            core.records_without_orphans(now, generation, &sealed)
                .unwrap(),
            None
        );
    }

    #[test]
    fn policy_summary_lists_every_skipped_vault_or_refuses() {
        let mut cfg = config();
        for i in 0..MAX_POLICY_SUMMARY_VAULTS {
            cfg.vaults
                .insert(format!("dev-{i:02}"), VaultPolicy::default());
        }
        for i in 0..30 {
            cfg.vaults.insert(
                format!("sec-{i:02}"),
                VaultPolicy {
                    require_prompt_every_time: true,
                    display_name: None,
                    allow_timed_grant: false,
                    extension_accounts: Vec::new(),
                    expose_to_extension: false,
                },
            );
        }
        let s = AgentCore::new(cfg.clone())
            .policy_summary(&BTreeMap::new())
            .unwrap()
            .body();
        for i in 0..MAX_POLICY_SUMMARY_VAULTS {
            assert!(s.contains(&format!("dev-{i:02}")));
        }
        assert!(s.contains(&format!("全 {MAX_POLICY_SUMMARY_VAULTS} 件")));
        // 都度承認の Vault は省略してよい（省略しても安全側）
        // 都度承認は config() の prod と sec-00〜29 の 31 件
        assert!(s.contains("ほか 11 件"));
        cfg.vaults
            .insert("dev-extra".into(), VaultPolicy::default());
        assert!(
            AgentCore::new(cfg)
                .policy_summary(&BTreeMap::new())
                .is_err()
        );
    }

    #[test]
    fn device_key_operations_are_shown_as_device_key_operations() {
        let now = Instant::now();
        let mut core = AgentCore::new(config());
        core.unlock(now, 0, material(false)).unwrap();
        let mut r = req("serk:acc", Operation::Read);
        r.action = Action::Decrypt;
        r.key_id = Some("acc:local".into());
        r.item_id = Some(DEVICE_ITEM_SECRET_KEY.into());
        r.record_kind = Some(RecordKind::Item);
        r.grant_secs = Some(60);
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        let c = p.text.confirm_text();
        assert_eq!(c.heading, "Secret Key の復号");
        assert!(
            c.body().contains("対象: secret-key"),
            "{}",
            c.body().as_str()
        );
        assert!(
            c.body().contains("デバイスの鍵の ID: serk:acc"),
            "{}",
            c.body().as_str()
        );
        assert!(!c.body().contains("Vault: "), "{}", c.body().as_str());
        assert!(!c.body().contains("高機密"));
        // 時間付き許可の範囲も端末鍵として書く（未承認のポリシーでは時間付きを出さないので、
        // 端末鍵も都度承認にするポリシーで見る）
        let mut cfg = config();
        cfg.default_vault.require_prompt_every_time = true;
        let mut trusted = unlocked_with(cfg, now);
        let Decision::NeedsPrompt(t) = trusted.evaluate(now, &r) else {
            panic!()
        };
        assert!(
            t.text.confirm_text().body().ends_with(
                "［1 分間許可］の範囲: デバイスの鍵での復号（ほかのプログラムも復号可）"
            )
        );

        r.action = Action::StoreKey;
        r.operation = Operation::Write;
        r.item_id = None;
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        assert_eq!(p.text.confirm_text().heading, "デバイスの鍵の保存");

        // ポリシーが未承認のときの Vault の操作は、高機密と書かない
        let mut r = req("dev", Operation::Write);
        r.action = Action::StoreKey;
        r.key_id = Some("acc:v:1".into());
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        let c = p.text.confirm_text();
        assert_eq!(c.heading, "Vault の鍵の保存");
        assert!(c.body().contains("Vault: dev\n鍵の ID: acc:v:1\n"));
        assert!(c.body().contains("承認ポリシー: 未承認"));
    }

    /// #64：初めてのログインで、CLI がこのあと預ける Vault（申告）も、要約の件数と上限に含める。
    #[test]
    fn policy_summary_counts_upcoming_vaults_as_declared() {
        use crate::protocol::DeclaredVault;
        let now = Instant::now();
        let core = unlocked(now);
        let up = |id: &str, name: Option<&str>| DeclaredVault {
            id: id.into(),
            name: name.map(|n| Zeroizing::new(n.to_owned())),
        };
        // 送らない（古い CLI）なら、今の要約のまま。
        assert_eq!(
            core.policy_summary_with(&BTreeMap::new(), &[]).unwrap(),
            core.policy_summary(&BTreeMap::new()).unwrap()
        );
        let s = core
            .policy_summary_with(
                &BTreeMap::new(),
                &[
                    up("v1", Some("dev\u{202e}x")),
                    up("v2", None),
                    // 一覧にある Vault は一覧の扱い（都度承認）のまま、申告にしない
                    up("prod", Some("偽の名前")),
                    // 形の違う ID と端末鍵は数えない
                    up("a b", Some("x")),
                    up("serk:acc", Some("x")),
                ],
            )
            .unwrap()
            .body();
        assert!(
            s.contains("ロック解除中は承認なし（全 2 件）: v1（未確認: dev x）、\u{200B}v2\n"),
            "{}",
            s.as_str()
        );
        assert!(
            s.contains("うちこのあと保存する Vault（未確認）: 2 件"),
            "{}",
            s.as_str()
        );
        assert!(!s.contains("偽の名前"), "{}", s.as_str());
        assert!(!s.contains("a b"), "{}", s.as_str());

        // 上限を超えたら承認させない（全件を出せない）。
        let many: Vec<DeclaredVault> = (0..=MAX_POLICY_SUMMARY_VAULTS)
            .map(|i| up(&format!("v{i}"), None))
            .collect();
        assert!(core.policy_summary_with(&BTreeMap::new(), &many).is_err());
        assert!(
            core.policy_summary_with(&BTreeMap::new(), &many[..MAX_POLICY_SUMMARY_VAULTS])
                .is_ok()
        );
    }

    /// ポリシーの要約で、控えた名前と違う `display_name` が書かれていたら両方出す（#437）。
    /// あとで鍵を削除しても、利用者が承認画面で見ていない名前が確認済みとして出ないようにする。
    #[test]
    fn policy_approval_shows_saved_and_policy_names_when_they_differ() {
        let mut c = config();
        c.vaults.get_mut("prod").unwrap().allow_timed_grant = true;
        c.vaults.insert(
            "dev".into(),
            VaultPolicy {
                require_prompt_every_time: false,
                display_name: Some("開発".into()),
                extension_accounts: vec![test_account().clone()],
                ..VaultPolicy::default()
            },
        );
        let mut core = AgentCore::new(c.clone());
        core.set_names(
            VaultNames::default()
                .with("acc:v:1", "prod", "保存済みの本番")
                .unwrap()
                .with("acc:v:2", "dev", "保存済みの開発")
                .unwrap(),
        );
        fn find<'a>(text: &'a ConfirmText, id: &str) -> Vec<&'a ConfirmVault> {
            text.vaults
                .iter()
                .flat_map(|g| &g.vaults)
                .filter(|v| v.id == id)
                .collect()
        }

        for text in [
            core.policy_summary(&BTreeMap::new()).unwrap(),
            core.policy_change_summary(&c, 1, 2).unwrap(),
        ] {
            assert_eq!(text.operation, ConfirmOperation::Policy);
            for (id, saved, written) in [
                ("prod", "保存済みの本番", "本番"),
                ("dev", "保存済みの開発", "開発"),
            ] {
                let rows = find(&text, id);
                assert!(!rows.is_empty(), "{id} が出ていない");
                for v in rows {
                    assert_eq!(v.name.as_deref(), Some(saved), "{id}");
                    assert!(!v.name_unverified, "{id}");
                    assert_eq!(
                        v.effects,
                        vec![format!("ポリシーの名前（未確認）: {written}")],
                        "{id}"
                    );
                }
            }
            let body = text.body();
            assert!(body.contains("prod（保存済みの本番）"), "{}", body.as_str());
            assert!(
                body.contains("ポリシーの名前（未確認）: 本番"),
                "{}",
                body.as_str()
            );
            assert!(body.contains("dev（保存済みの開発）"), "{}", body.as_str());
            assert!(
                body.contains("ポリシーの名前（未確認）: 開発"),
                "{}",
                body.as_str()
            );
        }
        // 変更の画面では、時間付きの許可と拡張機能の一覧にも両方の名前が出る
        let body = core.policy_change_summary(&c, 1, 2).unwrap().body();
        assert!(
            body.contains(
                "時間付きの許可（全 1 件）: prod（保存済みの本番） — ポリシーの名前（未確認）: 本番"
            ),
            "{}",
            body.as_str()
        );
        assert!(
            body.contains("拡張機能で使う Vault（全 1 件中 1 件）: dev（保存済みの開発） — ポリシーの名前（未確認）: 開発"),
            "{}",
            body.as_str()
        );
    }

    /// ポリシーの `display_name` が ID らしいときは、控えた名前が出ていても警告を出す。
    #[test]
    fn policy_approval_flags_an_id_like_policy_name() {
        let mut c = config();
        c.vaults.get_mut("prod").unwrap().display_name = Some("Zx5g1IYGEbFNJo52OPh7YQ".into());
        let mut core = AgentCore::new(c);
        core.set_names(
            VaultNames::default()
                .with("acc:v:1", "prod", "保存済みの名前")
                .unwrap(),
        );
        let text = core.policy_summary(&BTreeMap::new()).unwrap();
        let v = text
            .vaults
            .iter()
            .flat_map(|g| &g.vaults)
            .find(|v| v.id == "prod")
            .unwrap();
        assert!(v.name_alert);
        assert_eq!(
            v.effects,
            vec!["ポリシーの名前（未確認）: Zx5g1IYGEbFNJo52OPh7YQ"]
        );
    }

    /// 先頭 31 文字が同じでも、32 文字目以降が違えばポリシー側の名前を 64 文字まで出す（#437）。
    #[test]
    fn policy_approval_shows_policy_name_beyond_the_prefix() {
        let prefix = "あ".repeat(31);
        let saved = format!("{prefix}保存済みの本番データベース");
        let written = format!("{}{}", prefix, "別".repeat(33));
        assert_eq!(written.chars().count(), MAX_DISPLAY_NAME_CHARS);
        let mut c = config();
        c.vaults.get_mut("prod").unwrap().display_name = Some(written.clone());
        let mut core = AgentCore::new(c);
        core.set_names(
            VaultNames::default()
                .with("acc:v:1", "prod", &saved)
                .unwrap(),
        );
        let text = core.policy_summary(&BTreeMap::new()).unwrap();
        let v = text
            .vaults
            .iter()
            .flat_map(|g| &g.vaults)
            .find(|v| v.id == "prod")
            .unwrap();
        assert_eq!(
            v.name.as_deref(),
            Some(sanitize_for_prompt(&saved, POLICY_NAME_CHARS).as_str())
        );
        assert_eq!(
            v.effects,
            vec![format!("ポリシーの名前（未確認）: {written}")]
        );
        assert!(
            text.body()
                .contains(&format!("ポリシーの名前（未確認）: {written}"))
        );
    }

    /// 33 文字目以降に ID らしい文字列がある `display_name` でも警告する（#437）。
    #[test]
    fn policy_approval_flags_an_id_like_policy_name_after_the_prefix() {
        let written = format!("{}{}", "あ".repeat(32), "Zx5g1IYGEbFNJo52OPh7YQ");
        assert!(written.chars().count() <= MAX_DISPLAY_NAME_CHARS);
        let mut c = config();
        c.vaults.get_mut("prod").unwrap().display_name = Some(written.clone());
        let mut core = AgentCore::new(c);
        core.set_names(
            VaultNames::default()
                .with("acc:v:1", "prod", "保存済みの名前")
                .unwrap(),
        );
        let text = core.policy_summary(&BTreeMap::new()).unwrap();
        let v = text
            .vaults
            .iter()
            .flat_map(|g| &g.vaults)
            .find(|v| v.id == "prod")
            .unwrap();
        assert!(v.name_alert);
        assert_eq!(
            v.effects,
            vec![format!("ポリシーの名前（未確認）: {written}")]
        );
    }

    /// 控えた名前と同じ `display_name` なら重複して出さない。
    #[test]
    fn policy_approval_does_not_duplicate_the_same_name() {
        let mut core = unlocked(Instant::now());
        core.set_names(
            VaultNames::default()
                .with("acc:v:1", "prod", "本番")
                .unwrap(),
        );
        let text = core.policy_summary(&BTreeMap::new()).unwrap();
        let v = text
            .vaults
            .iter()
            .flat_map(|g| &g.vaults)
            .find(|v| v.id == "prod")
            .unwrap();
        assert_eq!(v.name.as_deref(), Some("本番"));
        assert!(v.effects.is_empty());
        assert_eq!(
            text.body().matches("本番").count(),
            1,
            "{}",
            text.body().as_str()
        );
    }

    /// 控えた名前か `display_name` のどちらか、または両方が無いときの既存の挙動を保つ。
    #[test]
    fn policy_approval_keeps_behavior_when_either_name_is_missing() {
        let mut c = config();
        c.vaults.insert(
            "dev".into(),
            VaultPolicy {
                display_name: None,
                ..VaultPolicy::default()
            },
        );
        c.vaults.insert(
            "other".into(),
            VaultPolicy {
                display_name: Some("別の名前".into()),
                ..VaultPolicy::default()
            },
        );
        let mut core = AgentCore::new(c);
        core.set_names(
            VaultNames::default()
                .with("acc:v:1", "prod", "保存済みの本番")
                .unwrap()
                .with("acc:v:2", "dev", "保存済みの開発")
                .unwrap(),
        );
        let text = core.policy_summary(&BTreeMap::new()).unwrap();
        let get = |id: &str| {
            text.vaults
                .iter()
                .flat_map(|g| &g.vaults)
                .find(|v| v.id == id)
                .unwrap()
        };
        // ポリシーに名前が無いときは、控えた名前だけを出す
        assert_eq!(get("dev").name.as_deref(), Some("保存済みの開発"));
        assert!(get("dev").effects.is_empty());
        // 控えた名前が無いときは、ポリシーの名前を未確認として出す
        assert_eq!(get("other").name.as_deref(), Some("別の名前"));
        assert!(get("other").name_unverified);
        assert!(get("other").effects.is_empty());
        // どちらも無いときは名前を出さない
        let mut c = config();
        c.vaults.insert(
            "empty".into(),
            VaultPolicy {
                display_name: None,
                ..VaultPolicy::default()
            },
        );
        let text = AgentCore::new(c).policy_summary(&BTreeMap::new()).unwrap();
        let empty = text
            .vaults
            .iter()
            .flat_map(|g| &g.vaults)
            .find(|v| v.id == "empty")
            .unwrap();
        assert_eq!(empty.name, None);
        assert!(empty.effects.is_empty());
    }

    #[test]
    fn policy_summary_counts_vaults_outside_the_list_and_refuses_too_many() {
        let now = Instant::now();
        let mut core = unlocked(now);
        store(&mut core, now, "acc:local", "serk:acc", 1);
        store(&mut core, now, "acc:v:1", "dev", 2);
        store(&mut core, now, "acc:v:2", "prod", 3);
        let s = core.policy_summary(&BTreeMap::new()).unwrap().body();
        assert!(
            s.contains("一覧に無い Vault（あとから追加する Vault を含む）: ロック解除中は承認なし")
        );
        assert!(
            s.contains("ロック解除中は承認なし（全 1 件）: dev\n"),
            "{}",
            s.as_str()
        );
        assert!(s.contains("うち一覧に無い Vault: 1 件"));
        assert!(!s.contains("dev（"), "申告が無ければ名前を出さない");

        // 一覧に無い Vault を都度承認にするポリシーなら、都度承認のほうに数える
        let mut cfg = config();
        cfg.default_vault.require_prompt_every_time = true;
        let mut core = unlocked_with(cfg, now);
        store(&mut core, now, "acc:v:1", "dev", 2);
        let s = core.policy_summary(&BTreeMap::new()).unwrap().body();
        assert!(
            s.contains("ロック解除中は承認なし（全 0 件）: なし"),
            "{}",
            s.as_str()
        );
        assert!(
            s.contains("毎回の承認（全 2 件）: dev、\u{200B}prod（未確認: 本番）"),
            "{}",
            s.as_str()
        );

        // 既定で承認なしになる Vault も、全件を出せる上限に数える
        let mut cfg = config();
        for i in 0..MAX_POLICY_SUMMARY_VAULTS {
            cfg.vaults
                .insert(format!("dev-{i:02}"), VaultPolicy::default());
        }
        let mut core = unlocked_with(cfg, now);
        assert!(core.policy_summary(&BTreeMap::new()).is_ok());
        store(&mut core, now, "acc:v:1", "other", 2);
        assert!(core.policy_summary(&BTreeMap::new()).is_err());
    }

    #[test]
    fn policy_summary_lists_each_device_key_and_skips_unverified_vault_ids() {
        let now = Instant::now();
        let mut cfg = config();
        // まだ預けていない端末鍵の設定も出す
        cfg.vaults
            .insert("serk:other".into(), VaultPolicy::default());
        cfg.vaults.insert(
            "serk:acc".into(),
            VaultPolicy {
                require_prompt_every_time: true,
                display_name: None,
                allow_timed_grant: false,
                extension_accounts: Vec::new(),
                expose_to_extension: false,
            },
        );
        cfg.default_vault.require_prompt_every_time = true;
        let mut core = AgentCore::new(cfg);
        let mut m = material(true);
        // 復元できなかった鍵の vault_id は確かめていないので出さない
        m.unrestored.insert(
            "bad".into(),
            SealedEntry {
                vault_id: "evil\nline".into(),
                ..crate::sealed::seal(&generate_unlock_key().unwrap(), "bad", "x", &[0; 32])
                    .unwrap()
            },
        );
        core.unlock(now, 0, m).unwrap();
        store(&mut core, now, "acc:local", "serk:acc", 1);
        store(&mut core, now, "b:local", "serk:b", 2);
        let s = core.policy_summary(&BTreeMap::new()).unwrap().body();
        assert!(
            s.contains(
                "ロック解除中は承認なしのデバイスの鍵（Secret Key と Vault 名の一覧の暗号化。全 1 件）: serk:other\n"
            ) && s.contains("毎回の承認のデバイスの鍵（全 2 件）: serk:acc、serk:b"),
            "{}", s.as_str()
        );
        assert!(s.contains("一覧に無いデバイスの鍵（あとから保存する鍵を含む）: 毎回の承認"));
        assert!(!s.contains("evil"), "{}", s.as_str());
        assert!(
            s.contains("毎回の承認（全 1 件）: prod（未確認: 本番）"),
            "{}",
            s.as_str()
        );
    }

    #[test]
    fn policy_summary_refuses_when_skipped_device_keys_cannot_be_listed() {
        let now = Instant::now();
        let mut cfg = config();
        for i in 0..=MAX_POLICY_SUMMARY_VAULTS {
            cfg.vaults
                .insert(format!("serk:d{i:02}"), VaultPolicy::default());
        }
        let core = unlocked_with(cfg.clone(), now);
        assert!(core.policy_summary(&BTreeMap::new()).is_err());
        // 都度承認の端末鍵なら、多くても省略して出せる
        for p in cfg.vaults.values_mut() {
            p.require_prompt_every_time = true;
        }
        let s = unlocked_with(cfg, now)
            .policy_summary(&BTreeMap::new())
            .unwrap()
            .body();
        assert!(
            s.contains("毎回の承認のデバイスの鍵（全 21 件）"),
            "{}",
            s.as_str()
        );
        assert!(s.contains(" ほか 1 件"), "{}", s.as_str());
    }

    #[test]
    fn forget_targets_refuses_keys_moved_to_another_vault() {
        let now = Instant::now();
        let mut core = unlocked(now);
        store(&mut core, now, "k", "dev", 1);
        store(&mut core, now, "j", "dev", 2);
        let g = core.generation(now).unwrap();
        let ids = vec!["k".to_string(), "j".to_string()];
        // 承認画面では k は prod の鍵だった（そのあとに dev の鍵として預け直された）
        let vaults = vec!["prod".to_string(), "dev".to_string()];
        assert_eq!(
            core.forget_targets(now, g, &ids, &vaults, &mut no_save),
            Err(EngineError::KeyConflict)
        );
        assert_eq!(core.status(now).key_count, 2);
        // もう無い鍵は構わない
        let ids = vec!["k".to_string(), "gone".to_string()];
        let vaults = vec!["dev".to_string(), "prod".to_string()];
        let f = core
            .forget_targets(now, g, &ids, &vaults, &mut no_save)
            .unwrap();
        assert_eq!(f.removed, 1);
        assert_eq!(core.status(now).key_count, 1);
    }

    /// 標準のダイアログの文では、名前に何を書かれても Vault の ID が先頭に出る。並べた一覧の区切りは、名前では作れない（#397）。
    #[test]
    fn vault_ids_come_before_names_that_imitate_them() {
        let name = "開発用（PVUtj5kGX1a5Wh4v5hy300）、x";
        let label = |name| ConfirmVault::new("dev", name, 64).label().to_string();
        assert_eq!(label(Some(name)), format!("dev（{name}）"));
        assert_eq!(label(None), "dev");
        assert_eq!(label(Some(" \u{200B}")), "dev");
        let declared = ConfirmVault::new("dev", Some("開発"), 64).unverified(true);
        assert_eq!(declared.label().as_str(), "dev（未確認: 開発）");
        let imitated = format!("x）{VAULT_SEPARATOR}prod（y");
        assert!(!label(Some(&imitated)).contains(VAULT_SEPARATOR));

        let mut c = config();
        for id in ["prod", "dev"] {
            c.vaults.insert(
                id.into(),
                VaultPolicy {
                    require_prompt_every_time: true,
                    allow_timed_grant: true,
                    display_name: Some(name.into()),
                    ..VaultPolicy::default()
                },
            );
        }
        let read = prompt_text(&c, true, &req("prod", Operation::Read), None).confirm_text();
        let forget = ForgetRequest {
            selector: KeySelector::Prefix("acc:".into()),
            declared_caller: None,
            intent: None,
            pipe_client_pid: 1,
        };
        let forget = forget_prompt_text(
            &VaultNames::default(),
            &c,
            true,
            &forget,
            2,
            &["prod", "dev"],
        )
        .confirm_text();
        // 承認する前のポリシーに書かれた名前なので、未確認
        let list =
            format!("dev（未確認: {name}）{VAULT_SEPARATOR}prod（未確認: {name}）\n{NAME_ALERT}\n");
        assert!(
            read.body()
                .contains(&format!("\nVault: prod（{name}）\n{NAME_ALERT}\n"))
        );
        assert!(forget.body().contains(&format!(
            "承認が必要な Vault（2 件）: prod（{name}）{VAULT_SEPARATOR}dev（{name}）\n"
        )));
        let core = AgentCore::new(c.clone());
        let timed = core.policy_change_summary(&c, 1, 2).unwrap().body();
        assert!(timed.contains(&format!("時間付きの許可（全 2 件）: {list}")));
        c.vaults.values_mut().for_each(|p| {
            // 毎回の承認の Vault は、拡張機能で使う一覧に入らない
            p.require_prompt_every_time = false;
            p.extension_accounts = vec![test_account().clone()];
        });
        let exposed = core.policy_change_summary(&c, 1, 2).unwrap().body();
        assert!(exposed.contains(&format!("拡張機能で使う Vault（全 2 件中 2 件）: {list}")));
    }

    /// 承認ウィンドウの全種類。3 つ目は、提示する時間付きの許可。
    fn sample_texts() -> Vec<(&'static str, ConfirmText, Option<Duration>)> {
        use crate::protocol::DeclaredCaller;
        let now = Instant::now();
        let cfg = config();
        let core = unlocked(now);
        let five = Some(Duration::from_secs(300));
        let declared = |pid: u32, command: &str| {
            Some(DeclaredCaller {
                pid: Some(pid),
                command: Some(command.into()),
            })
        };
        let mut normal = req("dev", Operation::Read);
        normal.item_id = Some("0f8c2d1e".into());
        normal.declared_caller = declared(31337, "serk read dev/github-token");
        normal.intent = Some("GitHub の API の動作確認".into());
        let mut sensitive = req("prod", Operation::Read);
        sensitive.item_id = Some("0f8c2d1e".into());
        sensitive.declared_caller = declared(31337, "serk read prod/db");
        sensitive.intent = Some("本番 DB のマイグレーション".into());
        let mut store = req("prod", Operation::Write);
        store.action = Action::StoreKey;
        store.key_id = Some("acc:v:30c1c98b".into());
        let mut device = req("serk:acc", Operation::Read);
        device.action = Action::Decrypt;
        device.item_id = Some(DEVICE_ITEM_SECRET_KEY.into());
        device.declared_caller = declared(31338, "serk unlock");
        let forget = ForgetRequest {
            selector: KeySelector::Prefix("acc:".into()),
            declared_caller: declared(31339, "serk logout"),
            intent: Some("ログアウト".into()),
            pipe_client_pid: 4242,
        };
        let peer = || Peer::new("https://serk.example.com", test_account().account_id());
        let account =
            ServerAccount::from_origin("https://serk.example.com", test_account().account_id())
                .unwrap();
        let other =
            ServerAccount::from_origin("https://other.example.com", test_account().account_id())
                .unwrap();
        let exposed = |list: &[(&str, &str, &[&ServerAccount])]| {
            let mut c = config();
            for (id, name, accounts) in list {
                c.vaults.insert(
                    (*id).into(),
                    VaultPolicy {
                        display_name: Some((*name).into()),
                        extension_accounts: accounts.iter().map(|a| (*a).clone()).collect(),
                        ..VaultPolicy::default()
                    },
                );
            }
            c
        };
        const LOGIN: &str = "Zx5g1IYGEbFNJo52OPh7YQ";
        const SHARED: &str = "X3VrK2FKD5t6vS3l3Eo2IQ";
        const TEST: &str = "4laoLsLs8pntrb1UbJVLfA";
        let before = exposed(&[
            (LOGIN, "ログイン情報", &[&account]),
            (TEST, "検証用", &[&account]),
        ]);
        let after = exposed(&[
            (LOGIN, "ログイン情報", &[&account]),
            (TEST, "検証用", &[]),
            (SHARED, "", &[&account]),
        ]);
        let names = BTreeMap::from([(SHARED.to_string(), Zeroizing::new("共有アカウント".into()))]);
        let change = |before: &PolicyConfig, after: &PolicyConfig| {
            ConfirmText::extension_vaults(
                extension_changes(
                    before,
                    after,
                    &VaultNames::default(),
                    &names,
                    Some(&account),
                )
                .unwrap(),
                policy_version_item(2, 3),
            )
        };
        let two_before = exposed(&[(LOGIN, "ログイン情報", &[&other])]);
        let two_after = exposed(&[(LOGIN, "ログイン情報", &[&account, &other])]);
        let mut marked = ConfirmVault::new("prod", Some("本番"), 64).sensitive(true);
        marked.effects = vec![
            "毎回の承認を必須にする".into(),
            "拡張機能での使用を解除する".into(),
        ];
        let policy = |c: &PolicyConfig| {
            PromptText::policy(core.policy_change_summary(c, 1, 2).unwrap()).confirm_text()
        };
        vec![
            (
                "normal",
                prompt_text(&cfg, false, &normal, None).confirm_text(),
                None,
            ),
            (
                "sensitive",
                prompt_text(&cfg, true, &sensitive, five).confirm_text(),
                five,
            ),
            (
                "store",
                prompt_text(&cfg, true, &store, None).confirm_text(),
                None,
            ),
            (
                "extension",
                ConfirmText::extension_unlock(
                    vec![
                        ConfirmVault::new(LOGIN, Some("ログイン情報"), 32),
                        ConfirmVault::new(SHARED, None, 32),
                    ],
                    &account,
                    true,
                    "d19b f3f0 8278 2c87",
                ),
                None,
            ),
            ("unlock", ConfirmText::unlock(), None),
            (
                "forget",
                forget_prompt_text(&VaultNames::default(), &cfg, true, &forget, 2, &["prod"])
                    .confirm_text(),
                None,
            ),
            (
                "device",
                prompt_text(&cfg, true, &device, None).confirm_text(),
                None,
            ),
            ("policy", policy(&cfg), None),
            ("policy_extension", policy(&two_after), None),
            (
                "policy_enable",
                PromptText::policy(core.policy_summary(&BTreeMap::new()).unwrap()).confirm_text(),
                None,
            ),
            (
                "marks",
                ConfirmText::policy_marks(
                    vec![marked],
                    extension_groups(&VaultNames::default(), &before, false).unwrap(),
                    policy_version_item(2, 3),
                    peer(),
                ),
                None,
            ),
            ("extension_vaults", change(&before, &after), None),
            (
                "extension_vaults_two_accounts",
                change(&two_before, &two_after),
                None,
            ),
            (
                "deposit",
                ConfirmText::vault_key_deposit(
                    ConfirmVault::new(LOGIN, None, 64),
                    3,
                    None,
                    None,
                    peer(),
                ),
                None,
            ),
            (
                "created_deposit",
                ConfirmText::vault_key_deposit(
                    ConfirmVault::new(LOGIN, None, 64),
                    1,
                    Some(true),
                    None,
                    peer(),
                ),
                None,
            ),
            (
                "created_deposit_other_device",
                ConfirmText::vault_key_deposit(
                    ConfirmVault::new(LOGIN, None, 64),
                    1,
                    Some(true),
                    Some(crate::confirm_text::OtherDeviceInfo {
                        signing_key_id: "TvSIukCGrF23Edqvdh9ImA".into(),
                        state: "有効",
                        registry_version: 2,
                        registry_digest: "AAAAAAAAAAAA".into(),
                        notice: None,
                    }),
                    peer(),
                ),
                None,
            ),
            (
                "creation",
                ConfirmText::vault_creation("開発用", "TvSIukCGrF23Edqvdh9ImA", false, peer()),
                None,
            ),
            (
                "creator_enrollment",
                ConfirmText::creator_enrollment(test_account().account_id()),
                None,
            ),
            (
                "creator_checkpoint",
                ConfirmText::creator_transfer(false, peer()),
                None,
            ),
            (
                "creator_registration",
                ConfirmText::creator_transfer(true, peer()),
                None,
            ),
            (
                "pairing",
                ConfirmText::webui_pairing(
                    Some("123 456".into()),
                    true,
                    Some("登録済みのブラウザとの接続を解除します".into()),
                    peer(),
                ),
                None,
            ),
            (
                "batch_find_by_title",
                prompt_text(
                    &cfg,
                    true,
                    &{
                        let mut find = req("prod", Operation::Read);
                        find.action = Action::BatchQuery(BatchMode::FindByTitle);
                        find.declared_caller = declared(31337, "serk item get db");
                        find.batch = Some(BatchBind {
                            mode: BatchMode::FindByTitle,
                            target_title: Some("db".into()),
                            item_count: 200,
                            list_digest: "f".repeat(64),
                        });
                        find
                    },
                    None,
                )
                .confirm_text(),
                None,
            ),
            (
                "batch_list_metadata",
                prompt_text(
                    &cfg,
                    true,
                    &{
                        let mut list = req("prod", Operation::Read);
                        list.action = Action::BatchQuery(BatchMode::ListMetadata);
                        list.declared_caller = declared(31337, "serk item list");
                        list.batch = Some(BatchBind {
                            mode: BatchMode::ListMetadata,
                            target_title: None,
                            item_count: 200,
                            list_digest: "a".repeat(64),
                        });
                        list
                    },
                    None,
                )
                .confirm_text(),
                None,
            ),
        ]
    }

    /// 承認の画面（web/src/approval）が受け取る中身の見本。Rust の構造を変えたら見本が変わり、このテストが落ちる。見本を書き直すときは `SERK_UPDATE_APPROVAL_FIXTURE=1` を付けて流し、画面の
    /// テスト（`bun run test:approval`）も通す。
    #[test]
    fn approval_screen_fixture_matches_the_confirm_texts() {
        let map: serde_json::Map<_, _> = sample_texts()
            .into_iter()
            .map(|(name, text, _)| (name.to_string(), serde_json::to_value(text).unwrap()))
            .collect();
        let mut json = serde_json::to_string_pretty(&serde_json::Value::Object(map)).unwrap();
        json.push('\n');
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../web/src/approval/screens.fixture.json");
        if std::env::var_os("SERK_UPDATE_APPROVAL_FIXTURE").is_some() {
            std::fs::write(&path, &json).unwrap();
        }
        // Windows で改行を CRLF にして取り出しても通るよう、改行をそろえて比べる
        let saved = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        assert!(
            saved == json,
            "承認の画面の見本（web/src/approval/screens.fixture.json）が Rust の文面と違います。\
             SERK_UPDATE_APPROVAL_FIXTURE=1 で書き直し、画面のテストを通してください"
        );
    }

    /// 承認の画面に出す文面（解錠・拡張の解錠・Vault・高機密・端末鍵・鍵の削除・ポリシーの変更）を、
    /// サービスが署名の対象（正規化した要求の `prompt`）に入れ、承認ヘルパーが照合して取り出したときに、
    /// 同じ中身になること。
    #[test]
    fn every_confirm_text_survives_signing_and_helper_check_unchanged() {
        use crate::approval::testing::key;
        use crate::approval::{ApprovalProof, Issue, PendingTable, Subject, choices_for, verify};
        use crate::approver::{HelperRequest, challenge_in_reply, check_request};
        use crate::protocol::{Response, SERVICE_PROTOCOL_VERSION};

        const SID: &str = "S-1-5-21-1-2-3-1001";
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for (name, text, timed) in sample_texts() {
            let mut table = PendingTable::default();
            let challenge = table
                .issue(
                    Instant::now(),
                    Issue {
                        user_sid: SID,
                        service_instance: "00",
                        subject: Subject::unlock(),
                        prompt: &text,
                        choices: choices_for(timed),
                        lock_epoch: 1,
                        generation: None,
                    },
                )
                .unwrap();
            let reply = Response::approval_required(Some(1), challenge)
                .to_line_version(SERVICE_PROTOCOL_VERSION);
            let found = challenge_in_reply(&reply).unwrap();
            let line = found.request.to_line().unwrap();
            let checked = check_request(&HelperRequest::parse(&line).unwrap(), SID, now_unix)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            // 照合した側が画面に出す文面は、署名の対象に入れた文面と同じ
            assert_eq!(checked.text, text, "{name}");
            let (choice, message) = checked.choice_and_message(timed.is_some()).unwrap();
            let proof = ApprovalProof {
                nonce: found.request.nonce.clone(),
                choice,
                signature: key().sign(&message),
            };
            let pending = table.take(&proof.nonce, Instant::now()).unwrap();
            assert_eq!(
                verify(
                    &pending,
                    &key().public(),
                    &proof,
                    &Subject::unlock(),
                    1,
                    None
                ),
                Ok(timed.is_some()),
                "{name}"
            );
        }
    }
}
