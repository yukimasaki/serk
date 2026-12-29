//! 承認ウィンドウの中身（#414）。文字列ではなく、項目ごとの構造データで持つ。
//!
//! 常駐サービスが作り、正規化した承認の要求（[`crate::approval`]）に丸ごと入れて署名の対象にする。承認ヘルパーは
//! 受け取った構造データをそのまま画面（web/src/approval）に渡す。画面は文を読み取らない。
//!
//! WebView2 を使えないときの標準のダイアログ（TaskDialog）と、user モードの Windows Hello には、同じ構造データから
//! [`ConfirmText::body`] で作った文を出す。枠を付けられないので、Vault は `<Vault ID>（名前）` の形で ID を先に出す。

use serde::{Deserialize, Serialize};
use serk_core::local_transfer::ServerAccount;
use zeroize::{Zeroize, Zeroizing};

use crate::engine::sanitize_for_prompt;
use crate::protocol::{is_hidden_char, is_valid_id};

/// 1 行に並べる [`vault_label`] の区切り。
///
/// 名前には「）、<別の ID>（」も書ける。幅の無い文字は [`sanitize_for_prompt`] が名前から除くので、
/// 「、」のあとに置くと、名前の中の「、」と取り違えない。
pub(crate) const VAULT_SEPARATOR: &str = "、\u{200B}";
/// 確認コードを見比べたあとの操作。
pub const CODE_MISMATCH: &str = "一致しない場合は拒否";
/// 名前に Vault ID らしい文字列があるときの警告。
pub const NAME_ALERT: &str = "名前に ID のような文字列があります";
/// 名前に ID らしい文字列があるとみなす長さ。Vault ID は 22 文字。途中で切られても気づけるよう、短めにする。
const ID_LIKE_CHARS: usize = 16;

/// 操作の種類。画面の組み方を決める。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmOperation {
    /// Windows サービスのロック解除。
    #[default]
    Unlock,
    /// 拡張機能のロック解除。
    ExtensionUnlock,
    /// Vault の読み取りと書き込み。
    VaultAccess,
    /// Vault の鍵の保存。
    VaultKeyStore,
    /// デバイスの鍵の操作。
    DeviceKey,
    /// 保存した鍵の削除。
    ForgetKeys,
    /// 承認ポリシー全体の変更と有効化。
    Policy,
    /// 高機密の設定の反映。
    PolicyMarks,
    /// 拡張機能で使う Vault の変更。
    ExtensionVaults,
    /// 署名鍵とチェックポイントと公開鍵の登録。
    CreatorKey,
    /// Vault の作成。
    VaultCreation,
    /// WebUI の登録。
    WebuiPairing,
    /// 動作確認（開発用）。
    SelfCheck,
}

/// 要求元。操作の種類から決まる名前で、本物かは確認していない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequesterKind {
    Cli,
    Extension,
}

impl RequesterKind {
    pub fn label(self) -> &'static str {
        match self {
            RequesterKind::Cli => "CLI（WSL）",
            RequesterKind::Extension => "Chrome 拡張機能",
        }
    }
}

/// サーバとアカウント。要求元の申告で、確認していない。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub origin: Option<String>,
    pub account_id: String,
}

impl Peer {
    pub fn new(origin: &str, account_id: &str) -> Self {
        Self {
            origin: Some(origin.to_owned()),
            account_id: account_id.to_owned(),
        }
    }
}

impl From<&ServerAccount> for Peer {
    fn from(a: &ServerAccount) -> Self {
        Self::new(a.origin(), a.account_id())
    }
}

/// 要求元の帯。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requester {
    pub kind: RequesterKind,
    /// 画面に出す名前（[`RequesterKind::label`]）。
    pub label: String,
    pub peer: Option<Peer>,
    /// パイプの相手のプロセス ID。Windows 側で確認した値。
    pub verified_pid: Option<u32>,
}

impl Requester {
    pub fn new(kind: RequesterKind) -> Self {
        Self {
            kind,
            label: kind.label().to_owned(),
            peer: None,
            verified_pid: None,
        }
    }

    pub fn with_peer(mut self, peer: Peer) -> Self {
        self.peer = Some(peer);
        self
    }

    pub fn with_verified_pid(mut self, pid: u32) -> Self {
        self.verified_pid = Some(pid);
        self
    }
}

/// CLI が自分で書いて送ったコマンドと理由。確認していない。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredCommand {
    /// `None` なら、CLI がコマンドを送らなかった。
    pub command: Option<String>,
    pub reason: Option<String>,
    pub pid: Option<u32>,
}

impl Drop for DeclaredCommand {
    fn drop(&mut self) {
        self.command.zeroize();
        self.reason.zeroize();
    }
}

/// 承認すると Vault に起きる変更。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultChange {
    Added,
    Removed,
    Unchanged,
}

impl VaultChange {
    pub fn label(self) -> &'static str {
        match self {
            VaultChange::Added => "追加",
            VaultChange::Removed => "解除",
            VaultChange::Unchanged => "変更なし",
        }
    }
}

/// Vault 1 件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmVault {
    /// Vault ID。[`is_valid_id`] の文字だけを使う。
    pub id: String,
    /// 名前。復号した平文が入り得るので、破棄するときにゼロ化する。
    pub name: Option<String>,
    /// 名前が CLI の申告か、承認していないポリシーのもの。
    pub name_unverified: bool,
    /// 名前に ID らしい長い英数字がある（[`looks_like_id`]）。
    pub name_alert: bool,
    pub change: Option<VaultChange>,
    pub sensitive: bool,
    /// この Vault に起きる、[`VaultChange`] で表せない変更。
    pub effects: Vec<String>,
}

impl Drop for ConfirmVault {
    fn drop(&mut self) {
        self.name.zeroize();
        for e in &mut self.effects {
            e.zeroize();
        }
    }
}

impl ConfirmVault {
    /// `name` は、見えない文字を除いて `max_chars` で切り詰める。
    pub fn new(id: &str, name: Option<&str>, max_chars: usize) -> Self {
        let name = name
            .map(|n| (sanitize_for_prompt(n, max_chars), looks_like_id(n)))
            .filter(|(n, _)| !n.is_empty());
        let name_alert = name.as_ref().is_some_and(|(_, alert)| *alert);
        Self {
            id: id.to_owned(),
            name: name.map(|(n, _)| n),
            name_unverified: false,
            name_alert,
            change: None,
            sensitive: false,
            effects: Vec::new(),
        }
    }

    pub fn unverified(mut self, unverified: bool) -> Self {
        self.name_unverified = unverified && self.name.is_some();
        self
    }

    pub fn changed(mut self, change: VaultChange) -> Self {
        self.change = Some(change);
        self
    }

    pub fn sensitive(mut self, sensitive: bool) -> Self {
        self.sensitive = sensitive;
        self
    }

    /// `<Vault ID>（名前）`。名前に別の Vault ID を書けるので、枠の無い文では ID を必ず先に出す（#397）。
    pub fn label(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(self.id.clone());
        if let Some(name) = &self.name {
            out.push('（');
            if self.name_unverified {
                out.push_str("未確認: ");
            }
            out.push_str(name);
            out.push('）');
        }
        out
    }
}

/// 名前に、Vault ID と見間違える長い英数字があるか。
///
/// 画面では ID を 4 文字ずつ離して出すので、空白で区切った形も数える。全角の英数字は半角とみなす。
/// ハイフンでつないだ普通の名前（`prod-database-2026`）では警告しない。
pub fn looks_like_id(name: &str) -> bool {
    let ascii: Zeroizing<String> = Zeroizing::new(
        name.chars()
            // 見えない文字は、挟んでも利用者には続いて見える
            .filter(|c| !is_invisible(*c))
            .map(|c| match c {
                '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
                '\u{3000}' => ' ',
                c => c,
            })
            .collect(),
    );
    let id_char = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let count = |s: &str, f: fn(&char) -> bool| s.chars().filter(f).count();
    let mixed = |s: &str| {
        let upper = count(s, char::is_ascii_uppercase);
        let lower = count(s, char::is_ascii_lowercase);
        let digit = count(s, char::is_ascii_digit);
        let separated = s.contains(['-', '_']);
        (upper >= 2 && lower >= 2 && (digit > 0 || upper >= 4))
            || (digit > 0 && upper + lower > 0 && !separated)
    };
    ascii.split(|c: char| !id_char(c) && c != ' ').any(|run| {
        let long = run.split(' ').any(|w| w.len() >= ID_LIKE_CHARS && mixed(w));
        // 「Zx5g 1IYG EbFN Jo52 OPh7 YQ」のように、短く区切った ID
        let words: Vec<&str> = run.split(' ').filter(|w| !w.is_empty()).collect();
        let spaced = words.windows(4).any(|w| {
            let joined: Zeroizing<String> = Zeroizing::new(w.concat());
            w.iter().all(|p| p.len() <= 6)
                && joined.len() >= ID_LIKE_CHARS
                && count(&joined, char::is_ascii_digit) > 0
                && count(&joined, char::is_ascii_uppercase) > 1
                && count(&joined, char::is_ascii_lowercase) > 1
        });
        // 2〜3 個に分けただけの ID。普通の単語と取り違えないよう、どれも大文字・小文字・数字を含むときだけ
        let split = (2..=3).any(|n| {
            words.windows(n).any(|w| {
                w.iter().map(|p| p.len()).sum::<usize>() >= ID_LIKE_CHARS
                    && w.iter().all(|p| {
                        count(p, char::is_ascii_digit) > 0
                            && count(p, char::is_ascii_uppercase) > 0
                            && count(p, char::is_ascii_lowercase) > 0
                    })
            })
        });
        long || spaced || split
    })
}

/// 画面に出ない文字か、空白に見える文字か（半角と全角の空白を除く）。
///
/// Unicode の Default_Ignorable_Code_Point と、制御文字、幅の違う空白、中身の無い点字と字母。
fn is_invisible(c: char) -> bool {
    is_hidden_char(c) && c != '\u{3000}'
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{2060}'..='\u{206F}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFF8}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// Vault の一覧。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultGroup {
    /// 一覧の見出し。見出しと件数だけで何の一覧か分かるときに付ける。
    pub label: Option<String>,
    /// この一覧だけのサーバとアカウント。
    pub peer: Option<Peer>,
    pub vaults: Vec<ConfirmVault>,
    /// 省略した件数。承認で広がる許可の一覧では使わない（全件を出せなければ承認させない）。
    pub more: usize,
    /// ［詳細］に入れるか。
    pub folded: bool,
}

impl VaultGroup {
    pub fn of(vaults: Vec<ConfirmVault>) -> Self {
        Self {
            vaults,
            ..Self::default()
        }
    }

    pub fn labeled(label: impl Into<String>, vaults: Vec<ConfirmVault>) -> Self {
        Self {
            label: Some(label.into()),
            vaults,
            ..Self::default()
        }
    }

    fn write_lines(&self, out: &mut Zeroizing<String>) {
        if let Some(peer) = &self.peer {
            write_peer(peer, out);
        }
        let changes = [
            Some(VaultChange::Added),
            Some(VaultChange::Removed),
            Some(VaultChange::Unchanged),
            None,
        ];
        let mut wrote = false;
        for change in changes {
            let list: Vec<&ConfirmVault> =
                self.vaults.iter().filter(|v| v.change == change).collect();
            if list.is_empty() {
                continue;
            }
            let label = match (change, &self.label) {
                (Some(c), _) => format!("{}（{} 件）", c.label(), list.len()),
                (None, Some(l)) => l.clone(),
                (None, None) if list.len() + self.more > 1 => {
                    format!("Vault（{} 件）", list.len() + self.more)
                }
                (None, None) => "Vault".to_owned(),
            };
            out.push_str(&label);
            out.push_str(": ");
            for (i, v) in list.iter().enumerate() {
                if i > 0 {
                    out.push_str(VAULT_SEPARATOR);
                }
                out.push_str(&v.label());
                for e in &v.effects {
                    out.push_str(" — ");
                    out.push_str(e);
                }
            }
            if self.more > 0 {
                out.push_str(&format!("{VAULT_SEPARATOR}ほか {} 件", self.more));
            }
            out.push('\n');
            wrote = true;
        }
        if !wrote {
            let label = self.label.as_deref().unwrap_or("Vault");
            out.push_str(&format!("{label}: なし\n"));
        }
        if self.vaults.iter().any(|v| v.name_alert) {
            out.push_str(NAME_ALERT);
            out.push('\n');
        }
    }
}

fn write_peer(peer: &Peer, out: &mut Zeroizing<String>) {
    if let Some(origin) = &peer.origin {
        out.push_str(&format!("サーバ（未確認）: {origin}\n"));
    }
    out.push_str(&format!("アカウント ID（未確認）: {}\n", peer.account_id));
}

/// 名前と値の 1 行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmItem {
    pub label: String,
    pub value: String,
    /// 等幅で出す値（ID、版番号など）。
    pub mono: bool,
}

impl Drop for ConfirmItem {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl ConfirmItem {
    pub fn text(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            mono: false,
        }
    }

    pub fn mono(label: impl Into<String>, value: impl Into<String>) -> Self {
        let mut item = Self::text(label, value);
        item.mono = true;
        item
    }

    fn write_line(&self, out: &mut Zeroizing<String>) {
        out.push_str(&self.label);
        out.push_str(": ");
        out.push_str(&self.value);
        out.push('\n');
    }
}

/// 時間付きの許可の提示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedText {
    /// 「5 分間」。
    pub label: String,
    /// 許可の範囲（「この Vault の読み取り」）。
    pub scope: String,
    /// 時間付きを選んだときの注意（「ほかのプログラムも読み取り可」）。
    pub caution: String,
}

/// 承認ウィンドウの中身。フィールドの順は、署名する JSON の順になる。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmText {
    pub operation: ConfirmOperation,
    /// 見出し。利用者が付けた名前や申告の値を入れない。
    pub heading: String,
    /// Vault の一覧より上に出す項目（件数や、一覧の外まで及ぶ許可）。一覧が長くても隠れない。
    pub lead_items: Vec<ConfirmItem>,
    pub vaults: Vec<VaultGroup>,
    /// ほかの画面と見比べる確認コード。
    pub code: Option<String>,
    /// CLI のコマンドと理由（未確認）。`None` は、コマンドを出さない操作。
    pub command: Option<DeclaredCommand>,
    pub requester: Option<Requester>,
    /// 畳まずに出す項目。
    pub items: Vec<ConfirmItem>,
    /// 畳まずに出す、取り違えると困る結果。
    pub notices: Vec<String>,
    /// ［詳細］の項目。
    pub details: Vec<ConfirmItem>,
    /// 承認のボタン。
    pub approve_label: String,
    /// 時間付きの許可。`None` なら出さない。
    pub timed: Option<TimedText>,
}

/// 別のデバイスの署名鍵で作った Vault について、承認の画面に出す確認値（[`ConfirmText`] の項目に展開する）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherDeviceInfo {
    pub signing_key_id: String,
    pub state: &'static str,
    pub registry_version: u64,
    /// ダイジェストの先頭（等幅で出す）。
    pub registry_digest: String,
    pub notice: Option<String>,
}

impl ConfirmText {
    pub fn new(
        operation: ConfirmOperation,
        heading: impl Into<String>,
        approve_label: impl Into<String>,
    ) -> Self {
        Self {
            operation,
            heading: heading.into(),
            approve_label: approve_label.into(),
            ..Self::default()
        }
    }

    /// Windows サービスのロック解除。
    pub fn unlock() -> Self {
        Self {
            requester: Some(Requester::new(RequesterKind::Cli)),
            ..Self::new(ConfirmOperation::Unlock, "CLI のロック解除", "ロックを解除")
        }
    }

    /// 拡張機能に鍵を渡すときの中身（ADR 0014 の 6）。`unlock_agent` なら、Windows サービスのロックも解除する。
    ///
    /// `peer` は拡張機能が申告した相手で、確認した値ではない（#368）。`fingerprint` は受取先（拡張機能の使い捨ての
    /// 公開鍵）の指紋（`serk_core::transfer::recipient_fingerprint`）。拡張機能のポップアップにも同じ値を出し、
    /// 利用者が見比べる（#135）。
    pub fn extension_unlock(
        vaults: Vec<ConfirmVault>,
        peer: &ServerAccount,
        unlock_agent: bool,
        fingerprint: &str,
    ) -> Self {
        Self {
            vaults: vec![VaultGroup::of(vaults)],
            code: Some(fingerprint.to_owned()),
            requester: Some(Requester::new(RequesterKind::Extension).with_peer(peer.into())),
            ..Self::new(
                ConfirmOperation::ExtensionUnlock,
                if unlock_agent {
                    "拡張機能と CLI のロック解除"
                } else {
                    "拡張機能のロック解除"
                },
                "ロックを解除",
            )
        }
    }

    fn requested_by_cli(mut self, peer: Peer) -> Self {
        self.requester = Some(Requester::new(RequesterKind::Cli).with_peer(peer));
        self
    }

    /// 高機密の設定を承認ポリシーに反映する。`extension` は、変更後の拡張機能で使う Vault の全件。
    pub fn policy_marks(
        vaults: Vec<ConfirmVault>,
        extension: Vec<VaultGroup>,
        version: ConfirmItem,
        peer: Peer,
    ) -> Self {
        let mut text = Self::new(ConfirmOperation::PolicyMarks, "高機密の設定の反映", "変更")
            .requested_by_cli(peer);
        text.vaults.push(VaultGroup::of(vaults));
        text.vaults.extend(
            extension
                .into_iter()
                .map(|g| VaultGroup { folded: true, ..g }),
        );
        text.details.push(version);
        text
    }

    /// 拡張機能で使う Vault を変える（ADR 0014 の 9-3）。相手は一覧ごとに持つ。
    pub fn extension_vaults(groups: Vec<VaultGroup>, version: ConfirmItem) -> Self {
        let mut text = Self::new(
            ConfirmOperation::ExtensionVaults,
            "拡張機能で使う Vault の変更",
            "変更",
        );
        text.requester = Some(Requester::new(RequesterKind::Cli));
        text.vaults = groups;
        text.details.push(version);
        text
    }

    /// WebUI から受け取った Vault の鍵の保存。`extension` は、拡張機能で使えるか（分かるとき）。
    /// `other_device` は、別のデバイスの署名鍵で作られた Vault の確認値（ADR 0014 の 9-2）。
    pub fn vault_key_deposit(
        vault: ConfirmVault,
        key_epoch: u64,
        extension: Option<bool>,
        other_device: Option<OtherDeviceInfo>,
        peer: Peer,
    ) -> Self {
        let mut text = Self::new(
            ConfirmOperation::VaultKeyStore,
            "Vault の鍵の保存",
            "鍵を保存",
        )
        .requested_by_cli(peer);
        text.vaults.push(VaultGroup::of(vec![vault]));
        if let Some(other) = other_device {
            text.lead_items.push(ConfirmItem::text(
                "作成元",
                "別のデバイスの署名鍵で作成した Vault",
            ));
            text.items
                .push(ConfirmItem::mono("署名鍵 ID", other.signing_key_id));
            text.items
                .push(ConfirmItem::text("署名鍵の状態", other.state));
            text.items.push(ConfirmItem::mono(
                "一覧の版とダイジェスト",
                format!("v{} {}", other.registry_version, other.registry_digest),
            ));
            text.notices.extend(other.notice);
        }
        if let Some(usable) = extension {
            text.items.push(ConfirmItem::text(
                "拡張機能での使用",
                if usable { "可" } else { "不可" },
            ));
        }
        text.details
            .push(ConfirmItem::text("鍵の世代", key_epoch.to_string()));
        text
    }

    /// Vault の作成。Vault ID は承認のあとに作る（送り直しのたびに変わる）ので、名前だけを出す。
    pub fn vault_creation(name: &str, key_id: &str, resume: bool, peer: Peer) -> Self {
        let (heading, approve) = if resume {
            ("Vault の作成の再開", "再開")
        } else {
            ("Vault の作成", "作成")
        };
        let mut text =
            Self::new(ConfirmOperation::VaultCreation, heading, approve).requested_by_cli(peer);
        text.items.push(ConfirmItem::text(
            "Vault の名前",
            sanitize_for_prompt(name, crate::engine::MAX_PROMPT_FIELD_CHARS),
        ));
        text.items.push(ConfirmItem::mono("公開鍵の ID", key_id));
        text
    }

    /// 署名鍵の作成。サーバは要求に無いので、アカウント ID だけを出す。
    pub fn creator_enrollment(account_id: &str) -> Self {
        Self::new(ConfirmOperation::CreatorKey, "署名鍵の作成", "作成").requested_by_cli(Peer {
            origin: None,
            account_id: account_id.to_owned(),
        })
    }

    /// 署名鍵のチェックポイントか、Vault の作成に使う公開鍵（`registration`）の登録。
    pub fn creator_transfer(registration: bool, peer: Peer) -> Self {
        let heading = if registration {
            "Vault の作成に使う公開鍵の登録"
        } else {
            "署名鍵のチェックポイントの登録"
        };
        Self::new(ConfirmOperation::CreatorKey, heading, "登録").requested_by_cli(peer)
    }

    /// WebUI の登録（#277）。`code` は、ブラウザと見比べる 6 桁の確認コード。
    pub fn webui_pairing(
        code: Option<String>,
        replace: bool,
        notice: Option<String>,
        peer: Peer,
    ) -> Self {
        let (heading, approve) = if replace {
            ("WebUI の登録の更新", "更新")
        } else {
            ("WebUI の登録", "登録")
        };
        let mut text =
            Self::new(ConfirmOperation::WebuiPairing, heading, approve).requested_by_cli(peer);
        text.code = code;
        text.notices.extend(notice);
        text
    }

    /// 高機密の Vault を扱うか。
    pub fn is_sensitive(&self) -> bool {
        self.vaults
            .iter()
            .any(|g| !g.folded && g.vaults.iter().any(|v| v.sensitive))
    }

    /// 1 つの Vault だけを大きく出す画面か（`web/src/approval/ApprovalApp.tsx` の `singleVault` と同じ条件）。
    pub fn is_single_vault(&self) -> bool {
        let mut shown = self.vaults.iter().filter(|g| !g.folded);
        matches!(
            self.operation,
            ConfirmOperation::VaultAccess | ConfirmOperation::VaultKeyStore
        ) && shown.next().is_some_and(|g| g.vaults.len() == 1)
            && shown.next().is_none()
    }

    /// 標準のダイアログの、承認のボタン。
    pub fn approve_button(&self) -> String {
        if self.timed.is_some() {
            format!("今回のみ{}", self.approve_label)
        } else {
            self.approve_label.clone()
        }
    }

    /// 標準のダイアログの、時間付きのボタン。
    pub fn timed_button(&self) -> Option<String> {
        self.timed
            .as_ref()
            .map(|t| format!("{}{}", t.label, self.approve_label))
    }

    /// 標準のダイアログの本文。画面に出す項目を、畳むものも含めて全部並べる。
    ///
    /// 名前には「サーバ: …」とも書ける。枠で分けられないので、相手の行を Vault より先に出す（ADR 0014 の 9-3）。
    pub fn body(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::new());
        if let Some(code) = &self.code {
            out.push_str(&format!("確認コード: {code}\n{CODE_MISMATCH}\n\n"));
        }
        if let Some(r) = &self.requester {
            out.push_str(&format!("要求元（未確認）: {}\n", r.label));
            if let Some(peer) = &r.peer {
                write_peer(peer, &mut out);
            }
        }
        if self.is_sensitive() {
            out.push_str("高機密の Vault\n");
        }
        for i in &self.lead_items {
            i.write_line(&mut out);
        }
        for g in self.vaults.iter().filter(|g| !g.folded) {
            g.write_lines(&mut out);
        }
        for i in &self.items {
            i.write_line(&mut out);
        }
        for n in &self.notices {
            out.push_str(n);
            out.push('\n');
        }
        if let Some(c) = &self.command {
            out.push_str("コマンド（未確認）: ");
            out.push_str(c.command.as_deref().unwrap_or("不明"));
            out.push_str("\n理由（未確認）: ");
            out.push_str(c.reason.as_deref().unwrap_or("なし"));
            out.push('\n');
            if let Some(pid) = c.pid {
                out.push_str(&format!("CLI のプロセス ID（未確認）: {pid}\n"));
            }
        }
        if let Some(pid) = self.requester.as_ref().and_then(|r| r.verified_pid) {
            out.push_str(&format!("接続元プロセス（確認済み）: {pid}\n"));
        }
        for g in self.vaults.iter().filter(|g| g.folded) {
            g.write_lines(&mut out);
        }
        for i in &self.details {
            i.write_line(&mut out);
        }
        if let (Some(t), Some(button)) = (&self.timed, self.timed_button()) {
            out.push_str(&format!(
                "\n［{button}］の範囲: {}（{}）\n",
                t.scope, t.caution
            ));
        }
        out.pop();
        out
    }

    /// 承認ヘルパーが画面に出してよい形か。
    pub fn check(&self) -> Result<(), String> {
        if self.heading.trim().is_empty() || self.approve_label.trim().is_empty() {
            return Err("承認の要求に、見出しかボタンの文がありません".into());
        }
        if self
            .vaults
            .iter()
            .flat_map(|g| &g.vaults)
            .any(|v| !is_valid_id(&v.id))
        {
            return Err("承認の要求の Vault ID の形が違います".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_look_like_ids_are_flagged() {
        for name in [
            "Zx5g1IYGEbFNJo52OPh7YQ",
            "開発用（PVUtj5kGX1a5Wh4v5hy300）",
            "Zx5g 1IYG EbFN Jo52 OPh7 YQ",
            "Ｚｘ５ｇ１ＩＹＧＥｂＦＮＪｏ５２ＯＰｈ７ＹＱ",
            "Zx5g1IYG\u{200B}EbFNJo52OPh7YQ",
            "0f8c2d1e0f8c2d1e",
            "Zx5g1IYG EbFNJo52OPh7YQ",
        ] {
            assert!(looks_like_id(name), "{name}");
        }
        // 表示されない文字と、空白に見える文字を挟んでも見つける
        for hidden in [
            '\u{00AD}',
            '\u{034F}',
            '\u{115F}',
            '\u{17B4}',
            '\u{180E}',
            '\u{2009}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{FE0F}',
            '\u{FFA0}',
            '\u{FFF0}',
            '\u{1D173}',
            '\u{E0020}',
            '\u{E0100}',
        ] {
            let name = format!("Zx5g1IYG{hidden}EbFNJo52OPh7YQ");
            assert!(looks_like_id(&name), "U+{:04X}", hidden as u32);
            let name: String = "Zx5g1IYGEbFNJo52OPh7YQ"
                .chars()
                .flat_map(|c| [c, hidden])
                .collect();
            assert!(
                looks_like_id(&name),
                "U+{:04X}（1 文字ごと）",
                hidden as u32
            );
        }
        for name in [
            "本番データベース",
            "production-database",
            "prod-database-2026",
            "My Production Database",
            "CI/CD",
            "web app 2026",
            "Example Shop 2025 backup",
        ] {
            assert!(!looks_like_id(name), "{name}");
        }
    }

    /// 切り詰めて見えなくなる所に ID があっても、警告は元の名前で決める。
    #[test]
    fn a_vault_id_stays_separate_from_the_name() {
        let v = ConfirmVault::new("dev", Some("Zx5g1IYGEbFNJo52OPh7YQ"), 8);
        assert!(v.name_alert);
        assert_eq!(v.id, "dev");
        assert_eq!(v.label().as_str(), "dev（Zx5g1IY…）");
        let v = ConfirmVault::new("dev", Some(" \u{200B}"), 8);
        assert_eq!(v.name, None);
    }

    #[test]
    fn unknown_fields_are_refused() {
        let mut v = serde_json::to_value(ConfirmText::unlock()).unwrap();
        assert!(serde_json::from_value::<ConfirmText>(v.clone()).is_ok());
        v["extra"] = serde_json::json!("x");
        assert!(serde_json::from_value::<ConfirmText>(v).is_err());
    }

    #[test]
    fn a_vault_id_with_other_characters_is_refused() {
        let mut t = ConfirmText::unlock();
        t.vaults = vec![VaultGroup::of(vec![ConfirmVault::new("dev", None, 8)])];
        assert!(t.check().is_ok());
        t.vaults[0].vaults[0].id = "dev（本番）".into();
        assert!(t.check().is_err());
    }

    #[test]
    fn other_device_deposit_shows_the_signer_and_the_registry_in_the_signed_prompt() {
        let peer = Peer::new("https://serk.example.com", "AQEBAQEBAQEBAQEBAQEBAQ");
        let text = ConfirmText::vault_key_deposit(
            ConfirmVault::new("Zx5g1IYGEbFNJo52OPh7YQ", Some("開発用"), 64),
            1,
            Some(true),
            Some(OtherDeviceInfo {
                signing_key_id: "TvSIukCGrF23Edqvdh9ImA".into(),
                state: "有効",
                registry_version: 2,
                registry_digest: "AAAAAAAAAAAA".into(),
                notice: None,
            }),
            peer,
        );
        assert!(text.check().is_ok());
        assert_eq!(
            text.lead_items,
            vec![ConfirmItem::text(
                "作成元",
                "別のデバイスの署名鍵で作成した Vault"
            )]
        );
        assert!(
            text.items
                .contains(&ConfirmItem::mono("署名鍵 ID", "TvSIukCGrF23Edqvdh9ImA"))
        );
        assert!(
            text.items
                .contains(&ConfirmItem::text("署名鍵の状態", "有効"))
        );
        assert!(text.items.contains(&ConfirmItem::mono(
            "一覧の版とダイジェスト",
            "v2 AAAAAAAAAAAA"
        )));
        assert!(
            text.items
                .contains(&ConfirmItem::text("拡張機能での使用", "可"))
        );
        let body = text.body();
        assert!(body.contains("別のデバイスの署名鍵で作成した Vault"));
        assert!(body.contains("TvSIukCGrF23Edqvdh9ImA"));
        assert!(body.contains("v2 AAAAAAAAAAAA"));
        assert!(body.contains("https://serk.example.com"));
        // 構造データに足した値が、署名する JSON にも入る
        let json = serde_json::to_string(&text).unwrap();
        assert!(json.contains("TvSIukCGrF23Edqvdh9ImA"));
        assert!(json.contains("別のデバイスの署名鍵で作成した Vault"));
    }

    #[test]
    fn other_device_deposit_notices_an_unusable_signer_state() {
        let peer = Peer::new("https://serk.example.com", "AQEBAQEBAQEBAQEBAQEBAQ");
        let text = ConfirmText::vault_key_deposit(
            ConfirmVault::new("Zx5g1IYGEbFNJo52OPh7YQ", None, 64),
            1,
            Some(false),
            Some(OtherDeviceInfo {
                signing_key_id: "TvSIukCGrF23Edqvdh9ImA".into(),
                state: "失効",
                registry_version: 2,
                registry_digest: "AAAAAAAAAAAA".into(),
                notice: Some("別のデバイスの署名鍵が失効しています。".into()),
            }),
            peer,
        );
        assert_eq!(text.notices, ["別のデバイスの署名鍵が失効しています。"]);
        assert!(
            text.items
                .contains(&ConfirmItem::text("拡張機能での使用", "不可"))
        );
        assert!(
            text.body()
                .contains("別のデバイスの署名鍵が失効しています。")
        );
    }
}
