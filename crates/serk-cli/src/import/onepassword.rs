//! `serk import 1password`：1Password のアイテムを、保管庫を選んでまとめて取り込む（#169）。
//!
//! 読み元は 2 つ。
//!
//! - 1Password CLI（`op`）：サインイン済みの `op` を子プロセスで呼び（`op vault list`・`op item list`・
//!   `op item get --format json`）、標準出力をゼロ化する領域へ読む。値をコマンドの引数や一時ファイルに
//!   出さない。呼ぶのは `--op` で指定したプログラム。指定が無ければ `op`、無ければ `op.exe`。WSL では、
//!   Windows の 1Password アプリと連携できる（Windows Hello でサインインできる）`op.exe` を先に呼ぶ
//! - 1Password の書き出し（1PUX）：zip の中の `export.data` だけを、ゼロ化する領域へ展開して読む
//!
//! 作り方・タイトルの決め方・重複を作らない仕組み・上限の検査は、Bitwarden の取り込み（#151）と同じ
//! （[`super::run`]）。
//!
//! ## 保管庫の選び方
//!
//! `--list` で保管庫ごとのアイテム数と、取り込めない種類の数を出す（値は読まない。`op` では
//! `op vault list` と保管庫ごとの `op item list` を呼び、`op item get` は呼ばない）。取り込むときは `--map <1Password の保管庫>=<serk の Vault>` で
//! 保管庫を 1 つずつ選ぶ。選ばなかった保管庫は取り込まない。保管庫の名前はタグとして付ける。
//!
//! ## 取り込む内容
//!
//! | 1Password | serk |
//! |---|---|
//! | ログイン | 種類 `login`。`username`（text）・`password`（hidden）・`url`・`url-2`…（url）。ワンタイムパスワードは totp |
//! | パスワード | 種類 `secret_bundle`。`password`（hidden） |
//! | API 認証情報 | 種類 `api_credential` |
//! | セキュアメモ | 種類 `secret_bundle`。本文はメモ |
//! | SSH 鍵 | 種類 `ssh_key`。`private_key`（ssh_key、OpenSSH の形式）・`public_key`・`fingerprint`・`key_type`（text） |
//! | データベース・サーバー | 種類 `secret_bundle` |
//! | クレジットカード | 種類 `card`。`cardholder`・`brand`・`exp_month`・`exp_year`（text）・`number`・`security_code`（hidden）。有効期限（`monthYear`）は年と月に分ける |
//! | ほかの種類（個人情報など） | 取り込まない（serk に種類が無い） |
//! | セクション | セクション（名前は参照に使える形にする） |
//! | フィールド | 秘密（concealed）は hidden、ワンタイムパスワードは totp、SSH 鍵は ssh_key、ほかは text |
//! | タグ | タグ |
//!
//! フィールドの名前はアイテムの中で重ならないようにする（`password-2` など）。このため、
//! `serk://<Vault>/<アイテム>/<フィールド>` でセクションを書かずに指せる。
//!
//! アーカイブしたアイテム（1PUX だけに入る）、添付ファイル、パスキー、パスワードの履歴、
//! ほかのアイテムへのリンクは取り込まない。
//!
//! ## 参照の対応表
//!
//! `--ref-map <ファイル>` を付けると、`op://保管庫/アイテム/[セクション/]フィールド` と、取り込んだ先の
//! `serk://…` の対応表（1 行に 1 組、タブ区切り）を、所有者だけが読める権限で書き出す。`op` から
//! 読んだときは `op` が返す参照を、1PUX のときは名前から組み立てた参照を使う。
//!
//! - 1Password の参照に名前のまま書けない名前（英数字・空白・`-`・`_`・`.` 以外を含む、前後に空白が
//!   ある、名前が無い）は、1PUX からは参照を組み立てず、載せなかった数と理由を結果に出す（1Password
//!   ではそうした参照を ID で書くので、名前から組み立てた参照は `.env` の参照と合わない）
//! - SSH 鍵は、`?ssh-format=openssh` を付けた参照と付けない参照の両方を、OpenSSH の形式で保存した
//!   フィールドに対応させる
//! - 対応表は `serk import rewrite-refs`（[`super::rewrite`]）が読む

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use anyhow::Context as _;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny};
use serde_json::value::RawValue;
use serk_core::{FieldType, ItemPayload, Section};
use zeroize::Zeroizing;

use super::{
    C, DefaultMatch, MAX_EXPORT, Namer, Note, Outcome, Plan, Planned, RefDrop, RefTable, S, Secret,
    opt_secret,
};
use crate::items::KIND_LOGIN;
use crate::session::Ctx;

/// 文字列なら読み、それ以外（数・オブジェクトなど）は値を読まずに `None` にする。
///
/// 1Password の書き出しは、フィールドによって値の型が違うことがあるので、型の違いで全体を断らない。
fn lenient_secret<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Secret>, D::Error> {
    match Option::<&'de RawValue>::deserialize(d)? {
        Some(raw) if raw.get().starts_with('"') => {
            Ok(serk_core::json::secret_zeroizing_string(raw).ok())
        }
        _ => Ok(None),
    }
}

/// 整数なら読み、それ以外は `None` にする。
fn lenient_i64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    match Option::<&'de RawValue>::deserialize(d)? {
        Some(raw) if !raw.get().starts_with('"') => Ok(raw.get().parse().ok()),
        _ => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// 種類

/// 1Password のアイテムの種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Category {
    Login,
    CreditCard,
    Password,
    ApiCredential,
    SecureNote,
    SshKey,
    Database,
    Server,
    /// serk に種類が無いもの（`op` での名前の位置）。
    Unsupported(usize),
    Unknown,
}

/// `op` での名前、1PUX の categoryUuid、種類。
const CATEGORIES: &[(&str, &str, Category)] = &[
    ("LOGIN", "001", Category::Login),
    ("CREDIT_CARD", "002", Category::CreditCard),
    ("SECURE_NOTE", "003", Category::SecureNote),
    ("PASSWORD", "005", Category::Password),
    ("DATABASE", "102", Category::Database),
    ("SERVER", "110", Category::Server),
    ("API_CREDENTIAL", "112", Category::ApiCredential),
    ("SSH_KEY", "114", Category::SshKey),
];

/// serk に種類が無いもの（`op` での名前、1PUX の categoryUuid、1Password の画面での呼び方）。
const UNSUPPORTED: &[(&str, &str, &str)] = &[
    ("IDENTITY", "004", "個人情報"),
    ("DOCUMENT", "006", "ドキュメント"),
    ("SOFTWARE_LICENSE", "100", "ソフトウェアライセンス"),
    ("BANK_ACCOUNT", "101", "銀行口座"),
    ("DRIVER_LICENSE", "103", "運転免許証"),
    ("OUTDOOR_LICENSE", "104", "アウトドアライセンス"),
    ("MEMBERSHIP", "105", "メンバーシップ"),
    ("PASSPORT", "106", "パスポート"),
    ("REWARD_PROGRAM", "107", "リワードプログラム"),
    ("SOCIAL_SECURITY_NUMBER", "108", "社会保障番号"),
    ("WIRELESS_ROUTER", "109", "ワイヤレスルーター"),
    ("EMAIL_ACCOUNT", "111", "メールアカウント"),
    ("MEDICAL_RECORD", "113", "医療記録"),
    ("CRYPTO_WALLET", "115", "暗号資産ウォレット"),
];

impl Category {
    fn from_op(name: &str) -> Self {
        Self::find(|op, _| op == name)
    }

    fn from_uuid(uuid: &str) -> Self {
        Self::find(|_, u| u == uuid)
    }

    fn find(hit: impl Fn(&str, &str) -> bool) -> Self {
        if let Some((_, _, c)) = CATEGORIES.iter().find(|(op, u, _)| hit(op, u)) {
            return *c;
        }
        UNSUPPORTED
            .iter()
            .position(|(op, u, _)| hit(op, u))
            .map_or(Self::Unknown, Self::Unsupported)
    }

    /// serk の種類。取り込まない種類なら `None`。
    fn kind(self) -> Option<&'static str> {
        Some(match self {
            Self::Login => KIND_LOGIN,
            Self::CreditCard => "card",
            Self::ApiCredential => "api_credential",
            Self::SshKey => "ssh_key",
            Self::Password | Self::SecureNote | Self::Database | Self::Server => "secret_bundle",
            Self::Unsupported(_) | Self::Unknown => return None,
        })
    }

    /// 一覧に出す、取り込まない種類の `op` での名前と呼び方。
    fn unsupported(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Unsupported(i) => UNSUPPORTED.get(i).map(|(op, _, label)| (*op, *label)),
            Self::Unknown => Some(("UNKNOWN", "不明な種類")),
            _ => None,
        }
    }

    /// 種類の既定のフィールドの名前（値が無くても空けておく）。
    fn reserved(self) -> &'static [&'static str] {
        match self {
            Self::Login => &["username", "password", "url"],
            Self::CreditCard => &[
                "cardholder",
                "brand",
                "number",
                "exp_month",
                "exp_year",
                "security_code",
            ],
            Self::Password => &["password"],
            Self::SshKey => &["private_key", "public_key", "fingerprint", "key_type"],
            _ => &[],
        }
    }
}

// ---------------------------------------------------------------------------
// 読み元に依らない形

/// 1 つのフィールド。
struct OpField {
    /// セクションの名前（既定のセクションなら `None`）。
    section: Option<Secret>,
    label: Secret,
    /// 種類が決めている名前（`username`・`private_key` など）。
    fixed: Option<&'static str>,
    value: Secret,
    field_type: FieldType,
    /// このフィールドを指す `op://…` の参照（SSH 鍵は、形式を指定したものとしないものの 2 つ）。
    references: Vec<Secret>,
    /// 参照を組み立てられなかった理由（1PUX）。
    ref_dropped: Option<RefDrop>,
}

/// 読み元に依らない、1 件のアイテム。
struct OpItem {
    name: Secret,
    category: Category,
    archived: bool,
    tags: Vec<Secret>,
    notes: Option<Secret>,
    /// URL と、ドメインで照合するか。
    urls: Vec<(Secret, bool)>,
    fields: Vec<OpField>,
    /// アイテムごとの注意（取り込まなかったフィールドなど）。
    warnings: Vec<String>,
    /// 中身を読めなかった理由（`op item get` の失敗）。読めなくても、タイトルの割り当ては残す。
    unread: Option<String>,
}

impl OpItem {
    fn new(name: Option<Secret>, category: Category) -> Self {
        Self {
            name: display_name(name),
            category,
            archived: false,
            tags: Vec::new(),
            notes: None,
            urls: Vec::new(),
            fields: Vec::new(),
            warnings: Vec::new(),
            unread: None,
        }
    }
}

fn display_name(name: Option<Secret>) -> Secret {
    let trimmed = name
        .as_deref()
        .map(|n| n.trim())
        .filter(|n| !n.is_empty())
        .unwrap_or("（名前なし）");
    Zeroizing::new(trimmed.to_owned())
}

/// 1Password の保管庫と、その中のアイテム。
struct SourceVault {
    id: String,
    name: Secret,
    /// アイテムの名前と種類と、アーカイブしたか（一覧用）。
    heads: Vec<Head>,
    /// 中身（1PUX は読んだときに、`op` は取り込むときに入る）。
    items: Vec<OpItem>,
}

struct Head {
    /// `op item get` に渡す ID（1PUX では使わない）。
    id: String,
    name: Secret,
    category: Category,
    archived: bool,
}

// ---------------------------------------------------------------------------
// 計画

/// 読み元に依らないアイテムを、取り込むアイテムに変える。
fn plan_item(item: OpItem, folder: usize, plan: &mut Plan) {
    let OpItem {
        name,
        category,
        archived,
        tags,
        notes,
        urls,
        fields: source_fields,
        warnings,
        unread,
    } = item;
    if archived {
        plan.skipped.push(Note {
            name,
            reason: "アーカイブしたアイテムです".to_owned(),
        });
        return;
    }
    let Some(kind) = category.kind() else {
        let reason = match category.unsupported() {
            Some((_, label)) if category != Category::Unknown => {
                format!("{label}は serk のアイテムの種類にありません")
            }
            _ => "対応していない種類です".to_owned(),
        };
        plan.skipped.push(Note { name, reason });
        return;
    };
    if let Some(reason) = unread {
        // 読めたときと同じタイトルを割り当てるため、位置を取っておく（流し直したときに、後ろの
        // 同じ名前のアイテムの枝番が変わって重複を作らないように）。
        plan.reserved.push((plan.items.len(), name.clone()));
        plan.skipped.push(Note { name, reason });
        return;
    }
    let mut namer = Namer::default();
    for n in category.reserved() {
        namer.reserve(n);
    }
    let mut used_fixed: Vec<&str> = Vec::new();
    let mut default_fields = Vec::new();
    let mut sections: Vec<(String, Vec<serk_core::Field>)> = Vec::new();
    let mut refs = Vec::new();
    let mut ref_dropped = Vec::new();

    if !urls.is_empty() {
        // カスタムフィールドに、ウェブサイトの URL と同じ名前を付けない。
        namer.reserve("url");
    }
    let mut narrowed = false;
    for (i, (url, domain)) in urls.iter().enumerate() {
        let n = if i == 0 {
            "url".to_owned()
        } else {
            namer.pick(&format!("url-{}", i + 1))
        };
        // serk の拡張はドメインで照合する。1Password で狭い照合方式にしていた URL は text にして、
        // 自動入力の候補に使わない。
        let field_type = if *domain {
            FieldType::Url
        } else {
            narrowed = true;
            FieldType::Text
        };
        default_fields.push(super::field(&n, url, field_type));
    }
    let mut item_warnings: Vec<String> = warnings;
    if narrowed {
        item_warnings.push(
            "URL の照合方式がドメイン以外か、分からないので、その URL は text のフィールドで取り込みました（自動入力の候補に使いません）"
                .to_owned(),
        );
    }
    for f in source_fields {
        let OpField {
            section,
            label,
            fixed,
            value,
            mut field_type,
            references,
            ref_dropped: dropped,
        } = f;
        let name = match fixed {
            Some(n) if !used_fixed.contains(&n) => {
                used_fixed.push(n);
                n.to_owned()
            }
            Some(n) => namer.pick(n),
            None => {
                let base = Zeroizing::new(super::sanitize(&label, "field"));
                namer.pick(&base)
            }
        };
        // ログインのカスタムフィールドの URL は、自動入力の候補に使わない。
        if field_type == FieldType::Url && category == Category::Login {
            field_type = FieldType::Text;
        }
        if field_type == FieldType::Totp && serk_core::Totp::parse(&value).is_err() {
            field_type = FieldType::Hidden;
            item_warnings.push(format!(
                "ワンタイムパスワードの形式を読めないので、hidden のフィールド {name} で取り込みました"
            ));
        }
        let field = super::field(&name, &value, field_type);
        for r in references {
            refs.push((r, Zeroizing::new(field.name.clone())));
        }
        ref_dropped.extend(dropped);
        let section_name = match (&section, fixed) {
            (Some(s), None) => super::sanitize(s, "section"),
            _ => String::new(),
        };
        if section_name.is_empty() {
            default_fields.push(field);
        } else if let Some((_, list)) = sections.iter_mut().find(|(n, _)| *n == section_name) {
            list.push(field);
        } else {
            sections.push((section_name, vec![field]));
        }
    }

    let mut payload = ItemPayload::new(kind, String::new());
    if let Some(n) = &notes {
        payload.notes = n.as_str().to_owned();
    }
    payload.tags = tags
        .iter()
        .map(|tag| tag.as_str())
        .filter(|tag| super::tag_fits(tag))
        .map(str::to_owned)
        .collect();
    let omitted_tags = tags.len() - payload.tags.len();
    if omitted_tags != 0 {
        item_warnings.push(super::tag_limit_warning(omitted_tags));
    }
    if !default_fields.is_empty() {
        payload.sections.push(Section {
            name: String::new(),
            fields: default_fields,
            extra: Default::default(),
        });
    }
    for (section_name, fields) in sections {
        payload.sections.push(Section {
            name: section_name,
            fields,
            extra: Default::default(),
        });
    }
    for reason in item_warnings {
        plan.warnings.push(Note {
            name: name.clone(),
            reason,
        });
    }
    plan.items.push(Planned {
        name,
        folder: Some(folder),
        payload,
        refs,
        ref_dropped,
    });
}

// ---------------------------------------------------------------------------
// 1Password CLI（op）

/// `op` を呼ぶ口（テストではダミーに差し替える）。
pub(crate) trait Op {
    /// `op <args>` を実行し、標準出力を返す。
    fn run(&self, args: &[&str]) -> Result<Zeroizing<Vec<u8>>, OpError>;

    /// 直前に呼んだプログラムの種類（止まるときの文を選ぶのに使う）。何も起動できていなければ、
    /// WSL では [`OpFlavor::WslLinux`]。
    fn flavor(&self) -> OpFlavor {
        OpFlavor::Plain
    }

    /// `--op` で指定したプログラム。
    fn specified(&self) -> Option<&Path> {
        None
    }
}

/// 呼んだ `op` の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpFlavor {
    /// WSL ではない。
    Plain,
    /// WSL で Linux の `op` を呼んだ。
    WslLinux,
    /// WSL で Windows の `op.exe` を呼んだ。
    WslWindows,
}

impl OpFlavor {
    fn of(program: &Path, wsl: bool) -> Self {
        if !wsl {
            Self::Plain
        } else if is_exe(program) {
            Self::WslWindows
        } else {
            Self::WslLinux
        }
    }
}

#[derive(Debug)]
pub(crate) enum OpError {
    /// `op` が見つからない。
    Missing,
    /// `--op` で指定したプログラムが見つからない。
    MissingAt(PathBuf),
    /// `op` が 0 以外で終わった。
    Failed(Option<i32>),
    /// 出力が上限を超えた。
    TooLarge,
    Io(std::io::Error),
}

/// 実際の `op`。
pub(crate) struct OpCli {
    /// `--op` で指定したプログラム。指定したら、ほかは呼ばない。
    program: Option<PathBuf>,
    wsl: bool,
    flavor: Cell<OpFlavor>,
}

impl OpCli {
    pub(crate) fn new(program: Option<&Path>, wsl: bool) -> Self {
        Self {
            // 区切りの無い値は、`Command` が PATH から探してしまうので、今のフォルダのパスにする。
            program: program.map(|p| {
                if p.parent().is_some_and(|d| d.as_os_str().is_empty()) {
                    Path::new(".").join(p)
                } else {
                    p.to_path_buf()
                }
            }),
            wsl,
            flavor: Cell::new(OpFlavor::of(Path::new("op"), wsl)),
        }
    }

    /// 呼ぶプログラムの候補。先にあるものから試す。
    fn candidates(&self) -> Vec<&Path> {
        match &self.program {
            Some(p) => vec![p],
            // WSL では、Windows の 1Password アプリと連携できる `op.exe` を先にする。
            None if self.wsl => vec![Path::new("op.exe"), Path::new("op")],
            None => vec![Path::new("op"), Path::new("op.exe")],
        }
    }
}

impl Op for OpCli {
    fn flavor(&self) -> OpFlavor {
        self.flavor.get()
    }

    fn specified(&self) -> Option<&Path> {
        self.program.as_deref()
    }

    fn run(&self, args: &[&str]) -> Result<Zeroizing<Vec<u8>>, OpError> {
        let (mut child, program) = match spawn_first(&self.candidates(), args) {
            Ok(found) => found,
            Err(OpError::Missing) => {
                return Err(match &self.program {
                    Some(p) => OpError::MissingAt(p.clone()),
                    None => OpError::Missing,
                });
            }
            Err(e) => return Err(e),
        };
        self.flavor.set(OpFlavor::of(program, self.wsl));
        let read = match child.stdout.take() {
            Some(mut out) => read_limited(&mut out, MAX_EXPORT),
            None => Err(OpError::Io(std::io::Error::other("標準出力を読めません"))),
        };
        if read.is_err() {
            let _ = child.kill();
        }
        let status = child.wait().map_err(OpError::Io)?;
        let out = read?;
        if !status.success() {
            return Err(OpError::Failed(status.code()));
        }
        Ok(out)
    }
}

/// 候補を順に起動し、起動できたものを返す。
///
/// 次の候補へ進むのは、見つからないときと、後ろに候補がある `.exe` の起動が拒否されたとき
/// （Windows のドライブが `noexec`、interop が無効など。この場合も Linux の `op` は使える）。
fn spawn_first<'a>(candidates: &[&'a Path], args: &[&str]) -> Result<(Child, &'a Path), OpError> {
    let mut refused = None;
    for (i, &program) in candidates.iter().enumerate() {
        match Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            // `op` の診断は出さない（何をすればよいかは serk が出す）。
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => return Ok((child, program)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) if i + 1 < candidates.len() && is_exe(program) => refused = Some(e),
            Err(e) => return Err(OpError::Io(e)),
        }
    }
    Err(refused.map_or(OpError::Missing, OpError::Io))
}

fn is_exe(program: &Path) -> bool {
    program
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
}

/// 大きさの分からない入力を、ゼロ化する領域へ読む。領域を広げるときは、新しい領域へ写してから
/// 古い領域をゼロ化して捨てる（確保し直しで平文を残さない）。
fn read_limited(r: &mut impl std::io::Read, max: u64) -> Result<Zeroizing<Vec<u8>>, OpError> {
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut len = 0;
    loop {
        if len == buf.len() {
            if buf.len() > max {
                return Err(OpError::TooLarge);
            }
            let mut bigger = Zeroizing::new(vec![0u8; (buf.len() * 2).min(max + 1)]);
            bigger[..len].copy_from_slice(&buf[..len]);
            buf = bigger;
        }
        match r.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(OpError::Io(e)),
        }
    }
    if len > max {
        return Err(OpError::TooLarge);
    }
    buf.truncate(len);
    Ok(buf)
}

const OP_MISSING: &str = "1Password CLI（op）が見つかりません。1Password CLI をインストールしてから、もう一度実行してください";
/// 流しているシェルと、利用者がサインインするシェルは違うことがある（エージェントは bash、利用者は fish など）ので、
/// シェルを見て出し分けず、両方の書き方を出す。
const OP_SIGNIN: &str = "1Password CLI（op）にサインインしてから、もう一度実行してください（bash・zsh：`eval $(op signin)`、fish：`eval (op signin)`）";
/// WSL で Linux の `op` がサインインしていないときに、[`OP_SIGNIN`] に添える。
const OP_WSL_HELLO: &str = "。Windows Hello（Windows の 1Password アプリとの連携）でサインインするなら、`--op` に Windows の op.exe のパスを渡してください（例：`--op '/mnt/c/Users/<ユーザー名>/AppData/Local/Microsoft/WinGet/Packages/AgileBits.1Password.CLI_<…>/op.exe'`）";
/// WSL から呼んだ `op.exe` が失敗したとき。`op signin` を案内しても `op.exe` には効かないことがある。
const OP_WINDOWS: &str = "op.exe（Windows の 1Password CLI）で保管庫を読めません。1Password アプリの 設定 → 開発者 で「1Password CLI と連携」をオンにし、承認の画面で承認してから、もう一度実行してください。WSL の `op` に手でサインインして使うなら、`--op \"$(command -v op)\"`（fish は `--op (command -v op)`）を付けてください";

/// 保管庫の一覧を読めなかったとき（多くはサインインしていない）の文。
fn signin_message(flavor: OpFlavor, specified: Option<&Path>) -> String {
    // `--op` で指定したプログラムは PATH に無いことがあるので、そのパスでサインインしてもらう。
    let signin = match specified {
        Some(path) => {
            let quoted = format!("'{}'", path.display().to_string().replace('\'', "'\\''"));
            format!(
                "{} にサインインしてから、もう一度実行してください（bash・zsh：`eval $({quoted} signin)`、fish：`eval ({quoted} signin)`）",
                path.display()
            )
        }
        None => OP_SIGNIN.to_owned(),
    };
    match flavor {
        OpFlavor::Plain => signin,
        OpFlavor::WslLinux => format!("{signin}{OP_WSL_HELLO}"),
        OpFlavor::WslWindows => OP_WINDOWS.to_owned(),
    }
}

fn missing_at(path: &Path) -> anyhow::Error {
    anyhow::anyhow!("--op で指定した {} がありません", path.display())
}

fn op_json<'a, T: Deserialize<'a>>(out: &'a [u8], what: &str) -> anyhow::Result<T> {
    serde_json::from_slice(out).map_err(|e| {
        anyhow::anyhow!(
            "{what} の出力を読めません（{} 行 {} 列）",
            e.line(),
            e.column()
        )
    })
}

#[derive(Deserialize)]
struct CliVault {
    #[serde(default, deserialize_with = "opt_secret")]
    id: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    name: Option<Secret>,
}

#[derive(Deserialize)]
struct CliHead {
    #[serde(default, deserialize_with = "opt_secret")]
    id: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    title: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    category: Option<Secret>,
}

#[derive(Deserialize)]
struct CliItem<'a> {
    #[serde(default, deserialize_with = "opt_secret")]
    title: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    category: Option<Secret>,
    #[serde(default)]
    tags: Option<C<Vec<S>>>,
    #[serde(default)]
    urls: Option<C<Vec<C<CliUrl>>>>,
    #[serde(default, borrow)]
    fields: Option<C<Vec<C<CliField<'a>>>>>,
    #[serde(default)]
    files: Option<C<Vec<IgnoredAny>>>,
}

#[derive(Deserialize)]
struct CliUrl {
    #[serde(default, deserialize_with = "lenient_secret")]
    href: Option<Secret>,
}

#[derive(Deserialize)]
struct CliField<'a> {
    #[serde(default, deserialize_with = "opt_secret")]
    id: Option<Secret>,
    #[serde(rename = "type", default, deserialize_with = "opt_secret")]
    kind: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    purpose: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    label: Option<Secret>,
    // 値は MONTH_YEAR のときだけ整数で来ることがあるので、生の JSON のまま受け取り、
    // 種類を見てから読む（cli_value）。
    #[serde(default, borrow)]
    value: Option<&'a RawValue>,
    #[serde(default, deserialize_with = "opt_secret")]
    reference: Option<Secret>,
    #[serde(default)]
    section: Option<C<CliSection>>,
    #[serde(default)]
    ssh_formats: Option<C<CliSshFormats>>,
}

#[derive(Deserialize)]
struct CliSection {
    #[serde(default, deserialize_with = "opt_secret")]
    label: Option<Secret>,
}

#[derive(Deserialize)]
struct CliSshFormats {
    #[serde(default)]
    openssh: Option<C<CliSshFormat>>,
}

#[derive(Deserialize)]
struct CliSshFormat {
    #[serde(default, deserialize_with = "lenient_secret")]
    value: Option<Secret>,
}

fn non_empty(v: Option<Secret>) -> Option<Secret> {
    v.filter(|s| !s.is_empty())
}

/// `op item get --format json` の出力を、読み元に依らない形にする。
///
/// `default_match` は、URL ごとの照合方式を持たない `op` の URL を、ドメインで照合するか
/// （利用者が 1Password の既定の照合方式を変えていないと確かめたときだけ）。
fn from_cli<'a>(item: CliItem<'a>, default_match: DefaultMatch) -> OpItem {
    let category = item
        .category
        .as_deref()
        .map_or(Category::Unknown, |c| Category::from_op(c));
    let mut out = OpItem::new(item.title, category);
    out.tags = item
        .tags
        .map(|C(t)| t)
        .unwrap_or_default()
        .into_iter()
        .map(|S(t)| t)
        .filter(|t| !t.is_empty())
        .collect();
    out.urls = item
        .urls
        .map(|C(u)| u)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|C(u)| non_empty(u.href))
        // `op` の出力には URL ごとの照合方式が無い。既定がドメインのままなら候補にし、変えていた
        // （か分からない）なら候補にしない（1Password で狭めていた URL を、ほかのホストに出さないため）。
        .map(|u| (u, default_match == DefaultMatch::Domain))
        .collect();
    if item.files.as_ref().is_some_and(|C(f)| !f.is_empty()) {
        out.warnings
            .push("添付ファイルは取り込んでいません".to_owned());
    }
    for C(f) in item.fields.map(|C(f)| f).unwrap_or_default() {
        let kind = f.kind.as_deref().map_or("", |k| k.as_str());
        let purpose = f.purpose.as_deref().map_or("", |p| p.as_str());
        let id = f.id.as_deref().map_or("", |i| i.as_str());
        let label = f.label.clone().or_else(|| f.id.clone()).unwrap_or_default();
        let value = cli_value(f.value, kind);
        if purpose == "NOTES" {
            out.notes = non_empty(value);
            continue;
        }
        let card = (category == Category::CreditCard)
            .then(|| card_slot_op(id, kind))
            .flatten();
        // カードの有効期限は、月と年の欄に分ける。
        if card == Some(CardSlot::Expiry) {
            if let Some(v) = value {
                let section = f.section.and_then(|C(s)| non_empty(s.label));
                push_month_year(
                    &mut out,
                    &v,
                    &label,
                    f.reference.into_iter().collect(),
                    section,
                );
            }
            continue;
        }
        // SSH 鍵は OpenSSH の形式を選ぶ（`value` は PKCS #8 のことがある）。
        let openssh = if kind == "SSHKEY" {
            f.ssh_formats
                .and_then(|C(s)| s.openssh)
                .and_then(|C(o)| non_empty(o.value))
        } else {
            None
        };
        // 対応表には、保存した値と同じ形式を指定した参照と、形式を指定しない元の参照の両方を載せる
        // （`.env` に `?ssh-format=openssh` を付けずに書いていることがあるため）。
        let references = match f.reference {
            Some(r) if openssh.is_some() => {
                let o = openssh_ref(r.clone());
                if o.as_str() == r.as_str() {
                    vec![r]
                } else {
                    vec![o, r]
                }
            }
            Some(r) => vec![r],
            None => Vec::new(),
        };
        let Some(value) = openssh.or_else(|| non_empty(value)) else {
            continue;
        };
        let mut field_type = match kind {
            "CONCEALED" | "CREDIT_CARD_NUMBER" => FieldType::Hidden,
            "OTP" => FieldType::Totp,
            "SSHKEY" => FieldType::SshKey,
            "URL" => FieldType::Url,
            "REFERENCE" => {
                out.warnings.push(format!(
                    "ほかのアイテムへのリンク {} は取り込んでいません",
                    super::shown(&label)
                ));
                continue;
            }
            _ if value.contains('\n') => FieldType::Multiline,
            _ => FieldType::Text,
        };
        // カードの番号とセキュリティコードは、値の型が text でも hidden にする。
        if card.is_some_and(CardSlot::secret) {
            field_type = FieldType::Hidden;
        }
        let section = f.section.and_then(|C(s)| non_empty(s.label));
        let fixed = match (purpose, category) {
            ("USERNAME", _) => Some("username"),
            ("PASSWORD", _) => Some("password"),
            (_, Category::CreditCard) => card.map(CardSlot::name),
            (_, Category::SshKey) if section.is_none() => {
                ["private_key", "public_key", "fingerprint", "key_type"]
                    .into_iter()
                    .find(|n| *n == id)
            }
            _ => None,
        };
        out.fields.push(OpField {
            section,
            label,
            fixed,
            value,
            field_type,
            references,
            ref_dropped: None,
        });
    }
    out
}

/// `op` のフィールドの値を読む。文字列はゼロ化する型へ展開する。`MONTH_YEAR` は整数でも来るので、
/// そのときだけ整数も読む（ほかの種類の整数の値は、今までどおり読まない）。
fn cli_value(raw: Option<&RawValue>, kind: &str) -> Option<Secret> {
    let raw = raw?;
    if raw.get().starts_with('"') {
        return serk_core::json::secret_zeroizing_string(raw).ok();
    }
    if kind == "MONTH_YEAR"
        && !raw.get().is_empty()
        && raw.get().bytes().all(|b| b.is_ascii_digit())
    {
        return Some(Zeroizing::new(raw.get().to_owned()));
    }
    None
}

// ---------------------------------------------------------------------------
// カード

/// カードの既定の欄（1Password の欄を、serk のカードの欄に対応させる）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CardSlot {
    Cardholder,
    Brand,
    Number,
    /// 有効期限。月と年の 2 つの欄にする。
    Expiry,
    SecurityCode,
}

impl CardSlot {
    /// serk の欄の名前（有効期限は月と年に分けるので、ここでは使わない）。
    fn name(self) -> &'static str {
        match self {
            Self::Cardholder => "cardholder",
            Self::Brand => "brand",
            Self::Number => "number",
            Self::Expiry => "expiry",
            Self::SecurityCode => "security_code",
        }
    }

    /// 値の型に関わらず hidden にする欄（カード番号とセキュリティコード）。
    fn secret(self) -> bool {
        matches!(self, Self::Number | Self::SecurityCode)
    }
}

/// `op` のカードの欄を、serk のカードの欄に割り当てる。id を先に見て、id が無いときだけ型で見る。
fn card_slot_op(id: &str, kind: &str) -> Option<CardSlot> {
    match id {
        "cardholder" | "ccname" => Some(CardSlot::Cardholder),
        "type" => Some(CardSlot::Brand),
        "ccnum" => Some(CardSlot::Number),
        "cvv" => Some(CardSlot::SecurityCode),
        "expiry" => Some(CardSlot::Expiry),
        "" => match kind {
            "CREDIT_CARD_NUMBER" => Some(CardSlot::Number),
            "CREDIT_CARD_TYPE" => Some(CardSlot::Brand),
            "MONTH_YEAR" => Some(CardSlot::Expiry),
            _ => None,
        },
        _ => None,
    }
}

/// 1PUX のカードの欄を、serk のカードの欄に割り当てる。id を先に見て、id が無いときだけ値の形で見る。
fn card_slot_pux(id: &str, v: &PuxValue) -> Option<CardSlot> {
    match id {
        "cardholder" | "ccname" => Some(CardSlot::Cardholder),
        "type" => Some(CardSlot::Brand),
        "ccnum" => Some(CardSlot::Number),
        "cvv" => Some(CardSlot::SecurityCode),
        "expiry" => Some(CardSlot::Expiry),
        "" if v.credit_card_number.is_some() => Some(CardSlot::Number),
        "" if v.credit_card_type.is_some() => Some(CardSlot::Brand),
        "" if v.month_year.is_some() => Some(CardSlot::Expiry),
        _ => None,
    }
}

/// 1Password の有効期限（`monthYear`）を年と月に分ける。`202904`・`2029/04`・`04/2029` を読む。
///
/// 月が 1〜12 でないときは分けない（値を変えない）。
fn parse_month_year(value: &str) -> Option<(i64, u32)> {
    let value = value.trim();
    if let Some((a, b)) = value.split_once('/') {
        let (a, b): (i64, i64) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
        // 4 桁のほうを年にする（`YYYY/MM` と `MM/YYYY` の両方）。
        return if a >= 1000 {
            join_month_year(a, b).and_then(split_month_year)
        } else if b >= 1000 {
            join_month_year(b, a).and_then(split_month_year)
        } else {
            None
        };
    }
    split_month_year(value.parse().ok()?)
}

/// 年と月を `YYYYMM` の数にする。i64 の範囲を超えるなら `None`（掛けてから確かめない）。
fn join_month_year(year: i64, month: i64) -> Option<i64> {
    year.checked_mul(100)?.checked_add(month)
}

/// `YYYYMM` を (年, 月) に分ける。月が 1〜12 でなければ `None`。
fn split_month_year(ym: i64) -> Option<(i64, u32)> {
    let (year, month) = (ym / 100, ym % 100);
    (year > 0 && (1..=12).contains(&month)).then_some((year, month as u32))
}

/// 有効期限を月と年の欄に分けて足す（`from_cli` と `from_pux` で使う）。
///
/// 分けられない値は、値を変えずに元の欄の名前で 1 つの欄にして、注意を出す。参照は、
/// 分けたときは両方の欄に付ける（1 つの元の欄が 2 つになるので、対応表では曖昧として外れる）。
fn push_month_year(
    out: &mut OpItem,
    value: &str,
    label: &str,
    references: Vec<Secret>,
    section: Option<Secret>,
) {
    if value.is_empty() {
        return;
    }
    let Some((year, month)) = parse_month_year(value) else {
        out.warnings
            .push("有効期限を年と月に分けられないので、1 つの欄として取り込みました".to_owned());
        out.fields.push(OpField {
            section,
            label: Zeroizing::new(label.to_owned()),
            fixed: None,
            value: Zeroizing::new(value.to_owned()),
            field_type: FieldType::Text,
            references,
            ref_dropped: None,
        });
        return;
    };
    for (name, value) in [
        ("exp_month", format!("{month:02}")),
        ("exp_year", format!("{year:04}")),
    ] {
        out.fields.push(OpField {
            section: None,
            label: Zeroizing::new(name.to_owned()),
            fixed: Some(name),
            value: Zeroizing::new(value),
            field_type: FieldType::Text,
            references: references.to_vec(),
            ref_dropped: None,
        });
    }
}

/// OpenSSH の形式を指す参照にする（`?ssh-format=openssh`）。
fn openssh_ref(r: Secret) -> Secret {
    if r.contains('?') {
        return r;
    }
    let mut out = Zeroizing::new(String::with_capacity(r.len() + 19));
    out.push_str(&r);
    out.push_str("?ssh-format=openssh");
    out
}

/// `op` から保管庫とアイテムの一覧を読む（値は読まない）。
fn op_vaults(op: &dyn Op) -> anyhow::Result<Vec<SourceVault>> {
    let out = op
        .run(&["vault", "list", "--format", "json"])
        .map_err(|e| match e {
            // WinGet で入れた `op.exe` は PATH に無いことがある。
            OpError::Missing if op.flavor() == OpFlavor::WslLinux => {
                anyhow::anyhow!("{OP_MISSING}{OP_WSL_HELLO}")
            }
            OpError::Failed(_) => anyhow::anyhow!(signin_message(op.flavor(), op.specified())),
            other => op_error("op vault list", other),
        })?;
    let C(list): C<Vec<C<CliVault>>> = op_json(&out, "op vault list")?;
    let mut vaults = Vec::new();
    for C(v) in list {
        let Some(id) = v.id else { continue };
        let id = id.as_str().to_owned();
        let out = op
            .run(&["item", "list", "--vault", &id, "--format", "json"])
            .map_err(|e| op_error("op item list", e))?;
        let C(heads): C<Vec<C<CliHead>>> = op_json(&out, "op item list")?;
        let heads = heads
            .into_iter()
            .filter_map(|C(h)| {
                Some(Head {
                    id: h.id?.as_str().to_owned(),
                    name: display_name(h.title),
                    category: h
                        .category
                        .as_deref()
                        .map_or(Category::Unknown, |c| Category::from_op(c)),
                    archived: false,
                })
            })
            .collect();
        vaults.push(SourceVault {
            name: display_name(v.name),
            id,
            heads,
            items: Vec::new(),
        });
    }
    Ok(vaults)
}

fn op_error(what: &str, e: OpError) -> anyhow::Error {
    match e {
        OpError::Missing => anyhow::anyhow!(OP_MISSING),
        OpError::MissingAt(path) => missing_at(&path),
        OpError::Failed(code) => match code {
            Some(c) => anyhow::anyhow!("{what} が失敗しました（終了コード {c}）"),
            None => anyhow::anyhow!("{what} が失敗しました"),
        },
        OpError::TooLarge => anyhow::anyhow!(
            "{what} の出力が大きすぎます（{} MiB まで）",
            MAX_EXPORT / 1024 / 1024
        ),
        OpError::Io(e) => anyhow::Error::new(e).context(format!("{what} を実行できません")),
    }
}

/// 選んだ保管庫のアイテムの中身を `op item get` で読む。取り込まない種類は読まない。
fn op_fill(op: &dyn Op, vault: &mut SourceVault, progress: bool, default_match: DefaultMatch) {
    let total = vault.heads.len();
    for (i, head) in vault.heads.iter().enumerate() {
        if head.category.kind().is_none() {
            // 中身を読まずに、取り込めなかったアイテムに出す。
            vault
                .items
                .push(OpItem::new(Some(head.name.clone()), head.category));
            continue;
        }
        if progress {
            eprint!(
                "\r{} を読んでいます: {}/{total}",
                super::shown(&vault.name),
                i + 1
            );
        }
        let read = op
            .run(&[
                "item", "get", &head.id, "--vault", &vault.id, "--format", "json",
            ])
            .map_err(|e| op_error("op item get", e))
            .and_then(|out| {
                let C(item): C<CliItem> = op_json(&out, "op item get")?;
                Ok(from_cli(item, default_match))
            });
        match read {
            Ok(item) => vault.items.push(item),
            Err(e) => {
                let mut item = OpItem::new(Some(head.name.clone()), head.category);
                item.unread = Some(format!("{e:#}"));
                vault.items.push(item);
            }
        }
    }
    if progress && total > 0 {
        eprintln!();
    }
}

// ---------------------------------------------------------------------------
// 1PUX

#[derive(Deserialize)]
struct PuxExport<'a> {
    #[serde(default, borrow)]
    accounts: Option<C<Vec<C<PuxAccount<'a>>>>>,
}

#[derive(Deserialize)]
struct PuxAccount<'a> {
    #[serde(default, borrow)]
    vaults: Option<C<Vec<C<PuxVault<'a>>>>>,
}

/// アイテムは、選んだ保管庫の分だけ中身を読む（一覧では種類と状態だけを読む）。
#[derive(Deserialize)]
struct PuxVault<'a> {
    #[serde(default)]
    attrs: Option<C<PuxVaultAttrs>>,
    #[serde(default, borrow)]
    items: Option<C<Vec<&'a RawValue>>>,
}

/// 一覧に要る分だけのアイテム（名前・種類・状態）。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PuxHead {
    #[serde(default, deserialize_with = "lenient_secret")]
    state: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    category_uuid: Option<Secret>,
    #[serde(default)]
    overview: Option<C<PuxHeadOverview>>,
}

#[derive(Deserialize)]
struct PuxHeadOverview {
    #[serde(default, deserialize_with = "lenient_secret")]
    title: Option<Secret>,
}

fn pux_head(raw: &RawValue) -> Head {
    let head = serde_json::from_str::<C<PuxHead>>(raw.get())
        .ok()
        .map(|C(h)| h);
    let category = head
        .as_ref()
        .and_then(|h| h.category_uuid.as_deref())
        .map_or(Category::Unknown, |c| Category::from_uuid(c));
    let archived = head
        .as_ref()
        .and_then(|h| h.state.as_deref())
        .is_some_and(|s| s == "archived");
    let title = head.and_then(|h| h.overview).and_then(|C(o)| o.title);
    Head {
        id: String::new(),
        name: display_name(title),
        category,
        archived,
    }
}

#[derive(Deserialize)]
struct PuxVaultAttrs {
    #[serde(default, deserialize_with = "lenient_secret")]
    uuid: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    name: Option<Secret>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PuxItem {
    #[serde(default, deserialize_with = "lenient_secret")]
    state: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    category_uuid: Option<Secret>,
    #[serde(default)]
    details: Option<C<PuxDetails>>,
    #[serde(default)]
    overview: Option<C<PuxOverview>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PuxDetails {
    #[serde(default)]
    login_fields: Option<C<Vec<C<PuxLoginField>>>>,
    #[serde(default, deserialize_with = "lenient_secret")]
    notes_plain: Option<Secret>,
    #[serde(default)]
    sections: Option<C<Vec<C<PuxSection>>>>,
    #[serde(default, deserialize_with = "lenient_secret")]
    password: Option<Secret>,
    #[serde(default)]
    passkey: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PuxLoginField {
    #[serde(default, deserialize_with = "lenient_secret")]
    value: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    name: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    field_type: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    designation: Option<Secret>,
}

#[derive(Deserialize)]
struct PuxSection {
    #[serde(default, deserialize_with = "lenient_secret")]
    title: Option<Secret>,
    #[serde(default)]
    fields: Option<C<Vec<C<PuxField>>>>,
}

#[derive(Deserialize)]
struct PuxField {
    #[serde(default, deserialize_with = "lenient_secret")]
    title: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    id: Option<Secret>,
    #[serde(default)]
    value: Option<C<PuxValue>>,
}

/// フィールドの値。1PUX では、値の形式の名前をキーにしたオブジェクトで持つ。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PuxValue {
    #[serde(default, deserialize_with = "lenient_secret")]
    string: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    concealed: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    totp: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    url: Option<Secret>,
    #[serde(default, deserialize_with = "email")]
    email: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    phone: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    menu: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    credit_card_type: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    credit_card_number: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    gender: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_i64")]
    date: Option<i64>,
    #[serde(default, deserialize_with = "lenient_i64")]
    month_year: Option<i64>,
    #[serde(default)]
    ssh_key: Option<C<PuxSshKey>>,
    #[serde(default)]
    reference: Option<IgnoredAny>,
    #[serde(default)]
    file: Option<IgnoredAny>,
}

/// メールアドレスは、文字列か `{"email_address": …}` で入る。
fn email<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Secret>, D::Error> {
    #[derive(Deserialize)]
    struct Email {
        #[serde(default, deserialize_with = "lenient_secret")]
        email_address: Option<Secret>,
    }
    match Option::<&'de RawValue>::deserialize(d)? {
        None => Ok(None),
        Some(raw) if raw.get().starts_with('"') => {
            Ok(serk_core::json::secret_zeroizing_string(raw).ok())
        }
        Some(raw) if raw.get().starts_with('{') => Ok(serde_json::from_str::<Email>(raw.get())
            .ok()
            .and_then(|e| e.email_address)),
        Some(_) => Ok(None),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PuxSshKey {
    #[serde(default, deserialize_with = "lenient_secret")]
    private_key: Option<Secret>,
    #[serde(default)]
    metadata: Option<C<PuxSshMeta>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PuxSshMeta {
    #[serde(default, deserialize_with = "lenient_secret")]
    private_key: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    public_key: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    fingerprint: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    key_type: Option<Secret>,
}

#[derive(Deserialize)]
struct PuxOverview {
    #[serde(default, deserialize_with = "lenient_secret")]
    title: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    url: Option<Secret>,
    #[serde(default)]
    urls: Option<C<Vec<C<PuxUrl>>>>,
    #[serde(default)]
    tags: Option<C<Vec<S>>>,
}

#[derive(Deserialize)]
struct PuxUrl {
    #[serde(default, deserialize_with = "lenient_secret")]
    url: Option<Secret>,
    #[serde(default, deserialize_with = "lenient_secret")]
    mode: Option<Secret>,
}

/// グレゴリオ暦の日付（1970-01-01 からの日数から。H. Hinnant の civil_from_days）。
fn ymd(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// 1Password の参照に名前のまま書けるか（英数字・`-`・`_`・`.`・空白。1Password CLI の文書の
/// 「Secret reference syntax」）。書けない名前は、1Password では ID で指すので、1PUX の名前からは組み立てない。
fn op_segment(name: Option<&str>) -> Result<&str, RefDrop> {
    let name = name.filter(|n| !n.is_empty()).ok_or(RefDrop::PuxUnnamed)?;
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
    {
        return Err(RefDrop::PuxCharacters);
    }
    // 前後の空白を 1Password がどう読むかは確かめていないので、組み立てない。
    if name.starts_with(' ') || name.ends_with(' ') {
        return Err(RefDrop::PuxSpaces);
    }
    Ok(name)
}

/// `op://保管庫/アイテム/[セクション/]フィールド` を名前（書き出しにあるままの名前）から組み立てる。
fn pux_ref(
    vault: Option<&str>,
    item: Option<&str>,
    section: Option<&str>,
    field: &str,
) -> Result<Secret, RefDrop> {
    let vault = op_segment(vault)?;
    let item = op_segment(item)?;
    let section = section.map(|s| op_segment(Some(s))).transpose()?;
    let field = op_segment(Some(field))?;
    let mut r = Zeroizing::new(String::with_capacity(
        vault.len() + item.len() + field.len() + 16 + section.map_or(0, str::len),
    ));
    r.push_str("op://");
    r.push_str(vault);
    r.push('/');
    r.push_str(item);
    r.push('/');
    if let Some(s) = section {
        r.push_str(s);
        r.push('/');
    }
    r.push_str(field);
    Ok(r)
}

/// 組み立てた参照を、フィールドの参照の一覧と、載せなかった理由にする。
fn ref_parts(r: Result<Secret, RefDrop>) -> (Vec<Secret>, Option<RefDrop>) {
    match r {
        Ok(r) => (vec![r], None),
        Err(d) => (Vec::new(), Some(d)),
    }
}

/// 1PUX の 1 件を、読み元に依らない形にする。
///
/// `default_match` は、URL ごとの照合方式が無い URL（mode が無い・空・`default`）と、`overview.url`
/// だけの URL を、ドメインで照合するかどうか（[`DefaultMatch`]）。
fn from_pux(item: PuxItem, vault_name: Option<&str>, default_match: DefaultMatch) -> OpItem {
    let category = item
        .category_uuid
        .as_deref()
        .map_or(Category::Unknown, |c| Category::from_uuid(c));
    let overview = item.overview.map(|C(o)| o);
    let (title, url, urls, tags) = match overview {
        Some(o) => (o.title, o.url, o.urls, o.tags),
        None => (None, None, None, None),
    };
    let raw_title = title.clone();
    let mut out = OpItem::new(title, category);
    out.archived = item.state.as_deref().is_some_and(|s| s == "archived");
    out.tags = tags
        .map(|C(t)| t)
        .unwrap_or_default()
        .into_iter()
        .map(|S(t)| t)
        .filter(|t| !t.is_empty())
        .collect();
    let list: Vec<(Secret, bool)> = urls
        .map(|C(u)| u)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|C(u)| {
            // URL ごとの照合方式が無い（または既定の）URL は、取り込み元の既定で決める。
            // 明示された既定以外の方式（exact など）は、ドメインより狭いので text にする。
            let domain = match u.mode.as_deref() {
                Some(m) if !m.is_empty() && m != "default" => false,
                _ => default_match == DefaultMatch::Domain,
            };
            Some((non_empty(u.url)?, domain))
        })
        .collect();
    out.urls = if list.is_empty() {
        // `overview.url` には照合方式が無いので、既定で決める。
        non_empty(url)
            .map(|u| vec![(u, default_match == DefaultMatch::Domain)])
            .unwrap_or_default()
    } else {
        list
    };
    let Some(C(details)) = item.details else {
        return out;
    };
    // 取り込まない種類は、値を写さない。
    if category.kind().is_none() || out.archived {
        return out;
    }
    let item_name = raw_title;
    let reference = |section: Option<&str>, field: &str| {
        pux_ref(
            vault_name,
            item_name.as_deref().map(|n| n.as_str()),
            section,
            field,
        )
    };
    out.notes = non_empty(details.notes_plain);
    if details.passkey.is_some() {
        out.warnings.push("パスキーは取り込んでいません".to_owned());
    }
    for C(f) in details.login_fields.map(|C(f)| f).unwrap_or_default() {
        let Some(value) = non_empty(f.value) else {
            continue;
        };
        let designation = f.designation.as_deref().map_or("", |d| d.as_str());
        let field_type = f.field_type.as_deref().map_or("", |t| t.as_str());
        let (fixed, field_type) = match (designation, field_type) {
            ("username", _) => (Some("username"), FieldType::Text),
            ("password", _) => (Some("password"), FieldType::Hidden),
            (_, "P") => (None, FieldType::Hidden),
            (_, "T" | "E" | "U" | "N" | "") => (None, FieldType::Text),
            // チェックボックス・ボタンなど、フォームの操作だけのフィールド。
            _ => continue,
        };
        let (references, ref_dropped) =
            fixed.map_or((Vec::new(), None), |n| ref_parts(reference(None, n)));
        out.fields.push(OpField {
            section: None,
            label: f.name.unwrap_or_default(),
            fixed,
            value,
            field_type,
            references,
            ref_dropped,
        });
    }
    if let Some(p) = non_empty(details.password) {
        let (references, ref_dropped) = ref_parts(reference(None, "password"));
        out.fields.push(OpField {
            section: None,
            label: Zeroizing::new("password".to_owned()),
            fixed: Some("password"),
            value: p,
            field_type: FieldType::Hidden,
            references,
            ref_dropped,
        });
    }
    for C(section) in details.sections.map(|C(s)| s).unwrap_or_default() {
        let section_title = non_empty(section.title);
        for C(f) in section.fields.map(|C(f)| f).unwrap_or_default() {
            let id = f.id.as_deref().map_or("", |i| i.as_str());
            let label = non_empty(f.title)
                .or_else(|| f.id.clone())
                .unwrap_or_default();
            let Some(C(v)) = f.value else { continue };
            let field_ref = reference(section_title.as_deref().map(|s| s.as_str()), &label);
            let card = (category == Category::CreditCard)
                .then(|| card_slot_pux(id, &v))
                .flatten();
            let push = |out: &mut OpItem,
                        value: Secret,
                        field_type: FieldType,
                        fixed: Option<&'static str>,
                        reference: Result<Secret, RefDrop>| {
                if value.is_empty() {
                    return;
                }
                let (references, ref_dropped) = ref_parts(reference);
                out.fields.push(OpField {
                    section: if fixed.is_some() {
                        None
                    } else {
                        section_title.clone()
                    },
                    label: label.clone(),
                    fixed,
                    value,
                    field_type,
                    references,
                    ref_dropped,
                });
            };
            if let Some(C(key)) = v.ssh_key {
                let meta = key.metadata.map(|C(m)| m);
                // OpenSSH の形式の秘密鍵を選ぶ（無ければ書き出しのまま）。
                let candidates = [
                    key.private_key,
                    meta.as_ref().and_then(|m| m.private_key.clone()),
                ];
                let private = candidates
                    .iter()
                    .flatten()
                    .find(|k| k.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"))
                    .or_else(|| candidates.iter().flatten().next())
                    .cloned();
                let fixed = (category == Category::SshKey && section_title.is_none())
                    .then_some("private_key");
                if let Some(k) = private {
                    let openssh = k.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----");
                    let before = out.fields.len();
                    push(&mut out, k, FieldType::SshKey, fixed, field_ref.clone());
                    // 形式を指定した参照も載せる（形式を指定しない参照は上で載せた）。
                    if let (true, Ok(r), Some(last)) = (
                        openssh && out.fields.len() > before,
                        &field_ref,
                        out.fields.last_mut(),
                    ) {
                        last.references.insert(0, openssh_ref(r.clone()));
                    }
                }
                if let (Some(m), Some(_)) = (meta, fixed) {
                    for (n, v) in [
                        ("public_key", m.public_key),
                        ("fingerprint", m.fingerprint),
                        ("key_type", m.key_type),
                    ] {
                        if let Some(v) = non_empty(v) {
                            let (references, ref_dropped) = ref_parts(reference(None, n));
                            out.fields.push(OpField {
                                section: None,
                                label: Zeroizing::new(n.to_owned()),
                                fixed: Some(n),
                                value: v,
                                field_type: FieldType::Text,
                                references,
                                ref_dropped,
                            });
                        }
                    }
                }
                continue;
            }
            // カードの有効期限は、月と年の欄に分ける。
            if card == Some(CardSlot::Expiry) {
                if let Some(ym) = v.month_year {
                    match split_month_year(ym) {
                        Some((year, month)) => {
                            push(
                                &mut out,
                                Zeroizing::new(format!("{month:02}")),
                                FieldType::Text,
                                Some("exp_month"),
                                field_ref.clone(),
                            );
                            push(
                                &mut out,
                                Zeroizing::new(format!("{year:04}")),
                                FieldType::Text,
                                Some("exp_year"),
                                field_ref,
                            );
                        }
                        None => {
                            push(
                                &mut out,
                                Zeroizing::new(ym.to_string()),
                                FieldType::Text,
                                None,
                                field_ref,
                            );
                            out.warnings.push(
                                "有効期限を年と月に分けられないので、1 つの欄として取り込みました"
                                    .to_owned(),
                            );
                        }
                    }
                    continue;
                }
            }
            let plain = |v: Option<Secret>| {
                v.map(|v| {
                    let t = if v.contains('\n') {
                        FieldType::Multiline
                    } else {
                        FieldType::Text
                    };
                    (v, t)
                })
            };
            let found = v
                .concealed
                .map(|s| (s, FieldType::Hidden))
                .or_else(|| v.credit_card_number.map(|s| (s, FieldType::Hidden)))
                .or_else(|| v.totp.map(|s| (s, FieldType::Totp)))
                .or_else(|| v.url.map(|s| (s, FieldType::Url)))
                .or_else(|| plain(v.string))
                .or_else(|| plain(v.email))
                .or_else(|| plain(v.phone))
                .or_else(|| plain(v.menu))
                .or_else(|| plain(v.credit_card_type))
                .or_else(|| plain(v.gender))
                .or_else(|| {
                    v.date.map(|secs| {
                        let (y, m, d) = ymd(secs.div_euclid(86_400));
                        (
                            Zeroizing::new(format!("{y:04}-{m:02}-{d:02}")),
                            FieldType::Text,
                        )
                    })
                })
                .or_else(|| {
                    v.month_year.map(|ym| {
                        let (y, m) = (ym / 100, ym % 100);
                        (Zeroizing::new(format!("{y:04}-{m:02}")), FieldType::Text)
                    })
                });
            match found {
                Some((value, field_type)) => {
                    // カードの番号とセキュリティコードは、値の型が text でも hidden にする。
                    let field_type = if card.is_some_and(CardSlot::secret) {
                        FieldType::Hidden
                    } else {
                        field_type
                    };
                    push(
                        &mut out,
                        value,
                        field_type,
                        card.map(CardSlot::name),
                        field_ref,
                    )
                }
                None if v.file.is_some() => {
                    out.warnings
                        .push("添付ファイルは取り込んでいません".to_owned());
                }
                None if v.reference.is_some() => out.warnings.push(format!(
                    "ほかのアイテムへのリンク {} は取り込んでいません",
                    super::shown(&label)
                )),
                None => out.warnings.push(format!(
                    "値の形式に対応していないフィールド {} は取り込んでいません",
                    super::shown(&label)
                )),
            }
        }
    }
    out.warnings.dedup();
    out
}

/// 1PUX の `export.data` を読む（サーバには触れない）。
/// `export.data` から保管庫を読む。アイテムの中身は `full` が真を返す保管庫（位置）の分だけ読む。
/// `default_match` は、URL ごとの照合方式が無い URL の扱い（[`from_pux`]）。
fn pux_vaults(
    data: &[u8],
    full: &dyn Fn(usize) -> bool,
    default_match: DefaultMatch,
) -> anyhow::Result<Vec<SourceVault>> {
    let C(export): C<PuxExport<'_>> = serde_json::from_slice(data).map_err(|e| {
        anyhow::anyhow!(
            "1PUX の export.data として読めません（{} 行 {} 列）",
            e.line(),
            e.column()
        )
    })?;
    let accounts = export
        .accounts
        .context("1PUX の export.data ではありません（accounts がありません）")?;
    let mut vaults = Vec::new();
    for C(account) in accounts.0 {
        for C(vault) in account.vaults.map(|C(v)| v).unwrap_or_default() {
            let (id, raw_name) = match vault.attrs {
                Some(C(a)) => (a.uuid, a.name),
                None => (None, None),
            };
            let name = display_name(raw_name.clone());
            let raws = vault.items.map(|C(i)| i).unwrap_or_default();
            let heads: Vec<Head> = raws.iter().map(|r| pux_head(r)).collect();
            let items = if full(vaults.len()) {
                raws.iter()
                    .zip(&heads)
                    .map(|(r, h)| match serde_json::from_str::<C<PuxItem>>(r.get()) {
                        Ok(C(i)) => {
                            from_pux(i, raw_name.as_deref().map(|n| n.as_str()), default_match)
                        }
                        // 誤りの文は値を含みうるので出さない。
                        Err(_) => {
                            let mut item = OpItem::new(Some(h.name.clone()), h.category);
                            item.archived = h.archived;
                            item.unread = Some(
                                "1PUX のこのアイテムを読めません（値の形式が違います）".to_owned(),
                            );
                            item
                        }
                    })
                    .collect()
            } else {
                Vec::new()
            };
            vaults.push(SourceVault {
                id: id
                    .as_deref()
                    .map(|i| i.as_str().to_owned())
                    .unwrap_or_default(),
                name,
                heads,
                items,
            });
        }
    }
    Ok(vaults)
}

/// 1PUX のファイルから `export.data` を読む。
fn read_1pux(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    super::zip::read_entry(path, "export.data", MAX_EXPORT)?
        .context("1PUX のファイルではありません（export.data がありません）")
}

// ---------------------------------------------------------------------------
// 保管庫の一覧と選択

/// `--map <1Password の保管庫>=<serk の Vault>`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultMap {
    /// 1Password の保管庫（名前か ID）。
    pub from: String,
    /// serk の Vault（名前か ID）。
    pub to: String,
}

impl std::str::FromStr for VaultMap {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // 1Password の保管庫の名前には `=` を含められるので、最後の `=` で分ける。
        let (from, to) = s
            .rsplit_once('=')
            .ok_or("`<1Password の保管庫>=<serk の Vault>` の形で指定してください")?;
        let (from, to) = (from.trim(), to.trim());
        if from.is_empty() || to.is_empty() {
            return Err("`<1Password の保管庫>=<serk の Vault>` の形で指定してください".to_owned());
        }
        Ok(Self {
            from: from.to_owned(),
            to: to.to_owned(),
        })
    }
}

/// 一覧の 1 行（保管庫ごと）。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct VaultSummary {
    pub id: String,
    pub name: String,
    pub items: usize,
    pub importable: usize,
    /// アーカイブしたアイテムの数（`op` では分からないので `None`）。
    pub archived: Option<usize>,
    /// 取り込まない種類（`op` での名前、呼び方、数）。
    pub unsupported: Vec<(&'static str, &'static str, usize)>,
}

fn summarize(vaults: &[SourceVault], from_op: bool) -> Vec<VaultSummary> {
    vaults
        .iter()
        .map(|v| {
            let mut unsupported: Vec<(&'static str, &'static str, usize)> = Vec::new();
            let mut archived = 0;
            let mut importable = 0;
            for h in &v.heads {
                if let Some((op, label)) = h.category.unsupported() {
                    match unsupported.iter_mut().find(|(o, _, _)| *o == op) {
                        Some((_, _, n)) => *n += 1,
                        None => unsupported.push((op, label, 1)),
                    }
                } else if h.archived {
                    archived += 1;
                } else {
                    importable += 1;
                }
            }
            unsupported.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(b.0)));
            VaultSummary {
                id: v.id.clone(),
                name: v.name.as_str().to_owned(),
                items: v.heads.len(),
                importable,
                archived: (!from_op).then_some(archived),
                unsupported,
            }
        })
        .collect()
}

fn summary_json(source: &str, list: &[VaultSummary]) -> serde_json::Value {
    serde_json::json!({
        "source": source,
        "vaults": list.iter().map(|v| serde_json::json!({
            "id": v.id,
            "name": v.name,
            "items": v.items,
            "importable": v.importable,
            "archived": v.archived,
            "unsupported": v.unsupported.iter().map(|(op, label, n)| serde_json::json!({
                "category": op,
                "label": label,
                "count": n,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

fn print_summary(list: &[VaultSummary]) {
    for v in list {
        println!("{}（ID {}）", super::shown(&v.name), v.id);
        println!(
            "  アイテム: {} 件、取り込める: {} 件",
            v.items, v.importable
        );
        let mut rest: Vec<String> = v
            .unsupported
            .iter()
            .map(|(_, label, n)| format!("{label} {n} 件"))
            .collect();
        if let Some(n) = v.archived.filter(|n| *n > 0) {
            rest.push(format!("アーカイブ済み {n} 件"));
        }
        if !rest.is_empty() {
            println!("  取り込めない: {}", rest.join("、"));
        }
    }
}

/// `--map` の 1Password の保管庫を探す（ID か名前。名前が重なるときは ID を求める）。
fn select(vaults: &[SourceVault], maps: &[VaultMap]) -> anyhow::Result<Vec<usize>> {
    let mut picked: Vec<usize> = Vec::new();
    for m in maps {
        let by_id: Vec<usize> = (0..vaults.len())
            .filter(|&i| !vaults[i].id.is_empty() && vaults[i].id == m.from)
            .collect();
        let found = if by_id.is_empty() {
            (0..vaults.len())
                .filter(|&i| vaults[i].name.as_str() == m.from)
                .collect()
        } else {
            by_id
        };
        let i = match found.as_slice() {
            [i] => *i,
            [] => anyhow::bail!(
                "1Password の保管庫 {} が見つかりません（`--list` で確認してください）",
                super::shown(&m.from)
            ),
            _ => anyhow::bail!(
                "1Password の保管庫 {} が複数あります。`--list` の ID で指定してください",
                super::shown(&m.from)
            ),
        };
        anyhow::ensure!(
            !picked.contains(&i),
            "1Password の保管庫 {} を 2 回指定しています",
            super::shown(&m.from)
        );
        picked.push(i);
    }
    Ok(picked)
}

// ---------------------------------------------------------------------------
// 取り込み

/// 読み元。
pub(crate) enum Source<'a> {
    Op(&'a dyn Op),
    File(&'a Path),
}

/// 1 つの serk の Vault への取り込みの結果。
pub(crate) struct GroupResult {
    /// 入れた先（`--map` の右辺）。
    pub to: String,
    /// 取り込んだ 1Password の保管庫の名前。
    pub from: Vec<String>,
    /// 中身を読めなかったアイテムの数（`op item get` の失敗、読めない 1PUX のアイテム）。
    pub unread: usize,
    pub outcome: Outcome,
}

/// 取り込み全体の結果。
pub(crate) struct Report {
    pub groups: Vec<GroupResult>,
    /// 書き出した対応表の件数。
    pub ref_count: Option<usize>,
    /// 2 つ以上のアイテムを指すので、対応表から外した `op://` の参照の数。
    pub ref_ambiguous: usize,
    /// ほかの理由で対応表に載せなかった参照の理由と数。
    pub ref_dropped: Vec<(RefDrop, usize)>,
    /// `serk://` の参照に ID を使った Vault（名前、理由）。
    pub ref_vault_ids: Vec<(String, &'static str)>,
    /// SSH 鍵の、形式を指定しない参照を対応表に載せた数。
    pub ref_ssh_plain: usize,
    /// 対応表を書き出せなかった誤り（取り込みの結果は残す）。
    pub ref_failure: Option<anyhow::Error>,
}

/// 保管庫の一覧を出す（取り込まない）。
pub(crate) fn list(source: &Source<'_>) -> anyhow::Result<(serde_json::Value, Vec<VaultSummary>)> {
    let (vaults, from_op, name) = match source {
        // 一覧ではアイテムの中身を読まないので、URL の既定は関係ない。
        Source::Op(op) => (op_vaults(*op)?, true, "op"),
        Source::File(path) => (
            pux_vaults(&read_1pux(path)?, &|_| false, DefaultMatch::Other)?,
            false,
            "1pux",
        ),
    };
    let summary = summarize(&vaults, from_op);
    Ok((summary_json(name, &summary), summary))
}

/// 選んだ保管庫を、指定した Vault へ取り込む。取り込みを始めてから止まったら、それまでの結果を
/// 返したうえで、誤りを `Report` の最後のグループに持たせる（後ろのグループは取り込まない）。
pub(crate) fn import(
    ctx: &Ctx,
    source: &Source<'_>,
    maps: &[VaultMap],
    ref_map: Option<&Path>,
    progress: bool,
    default_match: DefaultMatch,
) -> anyhow::Result<Report> {
    anyhow::ensure!(
        !maps.is_empty(),
        "取り込む保管庫を `--map <1Password の保管庫>=<serk の Vault>` で指定してください（保管庫の一覧は `--list`）"
    );
    if let Some(path) = ref_map {
        // 対応表のフォルダは、取り込みのあいだロックする。状態のフォルダだと、キャッシュなどを書けずに止まる。
        anyhow::ensure!(
            !crate::output::is_placed_in(path, ctx.home.dir()),
            "対応表の出力先に、serk の設定のフォルダは使えません。別のフォルダを指定してください: {}",
            path.display()
        );
    }
    let (data, mut vaults) = match source {
        Source::File(path) => {
            let data = read_1pux(path)?;
            let vaults = pux_vaults(&data, &|_| false, default_match)?;
            (Some(data), vaults)
        }
        Source::Op(op) => (None, op_vaults(*op)?),
    };
    let picked = select(&vaults, maps)?;
    // 1PUX は、選んだ保管庫の分だけアイテムの中身を読む。
    if let Some(data) = &data {
        vaults = pux_vaults(data, &|i| picked.contains(&i), default_match)?;
    }
    // 書き込む前に、入れる先の Vault がすべてあるかを確かめ、ID に揃える（名前と ID で同じ Vault を
    // 指していても、1 つにまとめるため）。
    let mut targets = Vec::new();
    {
        let mut vaults = Vec::new();
        let (_, store) = crate::items::open_for_write(ctx)?;
        for m in maps {
            let v = store
                .vault(Some(&m.to))
                .with_context(|| format!("serk の Vault {} がありません", m.to))?;
            targets.push(v.id.clone());
            vaults.push(v);
        }
        // 途中の Vault で止まらないように、ここで全部を確かめる。
        crate::policy_marks::ensure_protected_for_import(ctx, &store, &vaults)?;
    }
    // 対応表の出力先は、書き込む前に空のファイルとして作って押さえる。既にあるファイルは
    // 上書きしない（取り込み元の 1PUX や、前の回の対応表を消さないため）。
    let ref_file = match ref_map {
        Some(path) => {
            let fail = |e: crate::output::OutputError| {
                anyhow::Error::new(e).context(format!("対応表を書き出せません: {}", path.display()))
            };
            anyhow::ensure!(
                std::fs::symlink_metadata(path).is_err(),
                "対応表の出力先が既にあります。別のファイル名を指定してください: {}",
                path.display()
            );
            let file = crate::output::SecretFile::lock(path).map_err(fail)?;
            file.replace(b"", 0o600, crate::output::Expect::Absent)
                .map_err(fail)?;
            Some((path, file))
        }
        None => None,
    };

    // 入れる先ごとにまとめる（同じ Vault に入れる保管庫どうしで、タイトルを重ねない）。
    let mut groups: Vec<(String, String, Vec<usize>)> = Vec::new();
    for ((m, id), &i) in maps.iter().zip(targets).zip(&picked) {
        match groups.iter_mut().find(|(g, _, _)| *g == id) {
            Some((_, _, list)) => list.push(i),
            None => groups.push((id, m.to.clone(), vec![i])),
        }
    }
    let mut table = ref_map.map(|_| RefTable::default());
    let mut results = Vec::new();
    for (vault_id, to, members) in groups {
        let mut plan = Plan {
            items: Vec::new(),
            folders: Vec::new(),
            skipped: Vec::new(),
            warnings: Vec::new(),
            reserved: Vec::new(),
        };
        let mut from = Vec::new();
        for i in members {
            if let Source::Op(op) = source {
                op_fill(*op, &mut vaults[i], progress, default_match);
            }
            let vault = &mut vaults[i];
            let folder = plan.folders.len();
            plan.folders.push(vault.name.clone());
            from.push(vault.name.as_str().to_owned());
            for item in std::mem::take(&mut vault.items) {
                plan_item(item, folder, &mut plan);
            }
        }
        let unread = plan.reserved.len();
        // Vault を開けないなど、送る前に止まったときも、それまでの結果と対応表は出す。
        let outcome =
            super::run(ctx, plan, Some(&vault_id), table.as_mut()).unwrap_or_else(|e| Outcome {
                label: to.clone(),
                created: 0,
                renamed: Vec::new(),
                skipped: Vec::new(),
                warnings: Vec::new(),
                failure: Some(e),
            });
        let stop = outcome.failure.is_some();
        results.push(GroupResult {
            to,
            from,
            unread,
            outcome,
        });
        if stop {
            break;
        }
    }
    let mut report = Report {
        groups: results,
        ref_count: None,
        ref_ambiguous: 0,
        ref_dropped: Vec::new(),
        ref_vault_ids: Vec::new(),
        ref_ssh_plain: 0,
        ref_failure: None,
    };
    if let (Some((path, file)), Some(mut table)) = (ref_file, table) {
        report.ref_ambiguous = table.drop_ambiguous();
        report.ref_dropped = std::mem::take(&mut table.dropped);
        report.ref_vault_ids = std::mem::take(&mut table.vault_ids);
        report.ref_ssh_plain = table.ssh_plain();
        match file.replace(
            table.text.as_bytes(),
            0o600,
            crate::output::Expect::Content(b""),
        ) {
            Ok(()) => report.ref_count = Some(table.count),
            Err(e) => {
                report.ref_failure = Some(
                    anyhow::Error::new(e)
                        .context(format!("対応表を書き出せません: {}", path.display())),
                );
            }
        }
    }
    Ok(report)
}

fn notes_json(list: &[Note]) -> Vec<serde_json::Value> {
    list.iter()
        .map(|n| serde_json::json!({"name": n.name.as_str(), "reason": n.reason}))
        .collect()
}

pub(crate) fn report_json(report: &Report, ref_map: Option<&Path>) -> serde_json::Value {
    serde_json::json!({
        "vaults": report.groups.iter().map(|g| serde_json::json!({
            "to": g.to,
            "vault": g.outcome.label,
            "from": g.from,
            "unread": g.unread,
            "created": g.outcome.created,
            "renamed": g.outcome.renamed.iter().map(|(a, b)| serde_json::json!({
                "from": a.as_str(), "to": b.as_str(),
            })).collect::<Vec<_>>(),
            "skipped": notes_json(&g.outcome.skipped),
            "warnings": notes_json(&g.outcome.warnings),
            "error": g.outcome.failure.as_ref().map(|e| format!("{e:#}")),
        })).collect::<Vec<_>>(),
        "ref_map": ref_map.map(|p| serde_json::json!({
            "path": p.display().to_string(),
            "count": report.ref_count,
            "ambiguous": report.ref_ambiguous,
            "dropped": report.ref_dropped.iter().map(|(r, n)| serde_json::json!({
                "reason": r.reason(), "count": n,
            })).collect::<Vec<_>>(),
            "vault_ids": report.ref_vault_ids.iter().map(|(v, r)| serde_json::json!({
                "vault": v, "reason": r,
            })).collect::<Vec<_>>(),
            "ssh_plain": report.ref_ssh_plain,
            "error": report.ref_failure.as_ref().map(|e| format!("{e:#}")),
        })),
    })
}

/// `op` から読む URL の照合方式。指定が無ければ `other`（今までの動きを変えない）。
fn op_match(default_match: Option<DefaultMatch>) -> DefaultMatch {
    default_match.unwrap_or(DefaultMatch::Other)
}

/// `serk import 1password [<1PUX>] (--list | --map <保管庫>=<Vault>…) [--ref-map <ファイル>] [--default-match <domain|other>] [--json]`。
#[allow(clippy::too_many_arguments)]
pub fn onepassword(
    ctx: &Ctx,
    file: Option<&Path>,
    op_program: Option<&Path>,
    list_only: bool,
    maps: &[VaultMap],
    ref_map: Option<&Path>,
    default_match: Option<DefaultMatch>,
    json: bool,
) -> anyhow::Result<()> {
    let op = OpCli::new(op_program, crate::agent::is_wsl());
    let source = match file {
        Some(path) => Source::File(path),
        None => Source::Op(&op),
    };
    if list_only {
        let (value, summary) = list(&source)?;
        if json {
            println!("{value}");
        } else {
            print_summary(&summary);
        }
        return Ok(());
    }
    let mut report = import(ctx, &source, maps, ref_map, !json, op_match(default_match))?;
    if json {
        println!("{}", report_json(&report, ref_map));
    } else {
        for g in &report.groups {
            let from: Vec<String> = g.from.iter().map(|n| super::shown(n)).collect();
            println!("{} → {}", from.join("、"), super::shown(&g.to));
            g.outcome.print();
        }
        if let (Some(path), Some(n)) = (ref_map, report.ref_count) {
            println!("参照の対応表: {n} 件（{}）", path.display());
        }
        if report.ref_ambiguous > 0 {
            println!(
                "同じ op:// の参照が 2 つ以上のアイテムを指すので、{} 件を対応表に載せていません",
                report.ref_ambiguous
            );
        }
        for (reason, n) in &report.ref_dropped {
            println!("対応表に載せていない参照: {n} 件（{}）", reason.reason());
        }
        for (vault, reason) in &report.ref_vault_ids {
            println!("Vault {}: {reason}", super::shown(vault));
        }
        if report.ref_ssh_plain > 0 {
            println!(
                "SSH 鍵の、形式を指定しない op:// の参照 {} 件も、OpenSSH の形式で保存したフィールドに対応させました",
                report.ref_ssh_plain
            );
        }
    }
    let clean = report.groups.iter().all(|g| g.outcome.clean());
    if let Some(e) = report
        .groups
        .iter_mut()
        .find_map(|g| g.outcome.failure.take())
    {
        return Err(e);
    }
    if let Some(e) = report.ref_failure.take() {
        return Err(e);
    }
    let unread: usize = report.groups.iter().map(|g| g.unread).sum();
    anyhow::ensure!(
        unread == 0,
        "{unread} 件のアイテムを読めなかったので、取り込んでいません（取り込めなかったアイテムの一覧を見てください）。原因を直してから再実行すると、取り込んだアイテムはスキップして残りを取り込みます"
    );
    if let Some(path) = file {
        super::after_file(path, clean);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// テスト用のダミー（値はすべて作ったもの）

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::collections::HashMap;

    /// 引数を空白でつないだ文字列ごとに、決まった出力を返す `op`。
    #[derive(Default)]
    pub(crate) struct FakeOp {
        pub outputs: HashMap<String, Result<String, i32>>,
        pub missing: bool,
        pub flavor: Option<OpFlavor>,
        pub specified: Option<std::path::PathBuf>,
        pub calls: std::cell::RefCell<Vec<String>>,
    }

    impl Op for FakeOp {
        fn flavor(&self) -> OpFlavor {
            self.flavor.unwrap_or(OpFlavor::Plain)
        }

        fn specified(&self) -> Option<&Path> {
            self.specified.as_deref()
        }

        fn run(&self, args: &[&str]) -> Result<Zeroizing<Vec<u8>>, OpError> {
            if self.missing {
                return Err(OpError::Missing);
            }
            let key = args.join(" ");
            self.calls.borrow_mut().push(key.clone());
            match self.outputs.get(&key) {
                Some(Ok(s)) => Ok(Zeroizing::new(s.as_bytes().to_vec())),
                Some(Err(code)) => Err(OpError::Failed(Some(*code))),
                None => Err(OpError::Failed(Some(1))),
            }
        }
    }

    /// 保管庫 2 つ（Private・Work）のダミーの `op`。
    pub(crate) fn sample() -> FakeOp {
        let mut op = FakeOp::default();
        let mut put = |k: &str, v: &str| {
            op.outputs.insert(k.to_owned(), Ok(v.to_owned()));
        };
        put(
            "vault list --format json",
            r#"[{"id":"vp1","name":"Private","content_version":3},{"id":"vw1","name":"Work"}]"#,
        );
        put(
            "item list --vault vp1 --format json",
            r#"[{"id":"i-login","title":"Example Site","category":"LOGIN","vault":{"id":"vp1","name":"Private"}},
                {"id":"i-ssh","title":"deploy key","category":"SSH_KEY"},
                {"id":"i-broken","title":"Broken","category":"PASSWORD"}]"#,
        );
        put(
            "item list --vault vw1 --format json",
            r#"[{"id":"i-api","title":"Example API","category":"API_CREDENTIAL"},
                {"id":"i-db","title":"Main DB","category":"DATABASE"},
                {"id":"i-note","title":"Example Site","category":"SECURE_NOTE"},
                {"id":"i-card","title":"My Card","category":"CREDIT_CARD"}]"#,
        );
        put(
            "item get i-login --vault vp1 --format json",
            r#"{"id":"i-login","title":"Example Site","category":"LOGIN","tags":["web","dev/ops"],
                "vault":{"id":"vp1","name":"Private"},
                "sections":[{"id":"add more"},{"id":"s1","label":"Recovery"}],
                "fields":[
                  {"id":"username","type":"STRING","purpose":"USERNAME","label":"username","value":"alice@example.com","reference":"op://Private/Example Site/username"},
                  {"id":"password","type":"CONCEALED","purpose":"PASSWORD","label":"password","value":"dummy-pass-1","reference":"op://Private/Example Site/password"},
                  {"id":"notesPlain","type":"STRING","purpose":"NOTES","label":"notesPlain","value":"memo\nline2","reference":"op://Private/Example Site/notesPlain"},
                  {"id":"f1","section":{"id":"add more"},"type":"OTP","label":"one-time password","value":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP","totp":"123456","reference":"op://Private/Example Site/one-time password"},
                  {"id":"f2","section":{"id":"s1","label":"Recovery"},"type":"CONCEALED","label":"PIN code","value":"dummy-pin-0000","reference":"op://Private/Example Site/Recovery/PIN code"},
                  {"id":"f3","section":{"id":"s1","label":"Recovery"},"type":"STRING","label":"password","value":"dummy-extra","reference":"op://Private/Example Site/Recovery/password"},
                  {"id":"f4","section":{"id":"s1","label":"Recovery"},"type":"URL","label":"help","value":"https://help.example.com","reference":"op://Private/Example Site/Recovery/help"},
                  {"id":"f5","type":"REFERENCE","label":"linked","value":"abcdef"},
                  {"id":"f6","type":"STRING","label":"empty","value":""}
                ],
                "urls":[{"label":"website","primary":true,"href":"https://example.com/login"},{"href":"https://app.example.com"}],
                "files":[{"id":"x","name":"a.txt","size":3}]}"#,
        );
        put(
            "item get i-ssh --vault vp1 --format json",
            r#"{"id":"i-ssh","title":"deploy key","category":"SSH_KEY","fields":[
                  {"id":"private_key","type":"SSHKEY","label":"private key","value":"-----BEGIN PRIVATE KEY-----\ndummy-pkcs8\n-----END PRIVATE KEY-----\n",
                   "reference":"op://Private/deploy key/private key",
                   "ssh_formats":{"openssh":{"reference":"op://Private/deploy key/private key?ssh-format=openssh","value":"-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n-----END OPENSSH PRIVATE KEY-----\n"}}},
                  {"id":"public_key","type":"STRING","label":"public key","value":"ssh-ed25519 AAAA dummy","reference":"op://Private/deploy key/public key"},
                  {"id":"fingerprint","type":"STRING","label":"fingerprint","value":"SHA256:dummy","reference":"op://Private/deploy key/fingerprint"},
                  {"id":"key_type","type":"STRING","label":"key type","value":"ed25519","reference":"op://Private/deploy key/key type"}]}"#,
        );
        put(
            "item get i-api --vault vw1 --format json",
            r#"{"id":"i-api","title":"Example API","category":"API_CREDENTIAL","fields":[
                  {"id":"username","type":"STRING","label":"username","value":"svc","reference":"op://Work/Example API/username"},
                  {"id":"credential","type":"CONCEALED","label":"credential","value":"dummy-token-1","reference":"op://Work/Example API/credential"},
                  {"id":"type","type":"MENU","label":"type","value":"bearer"},
                  {"id":"expires","type":"DATE","label":"expires","value":"2030-01-01"}]}"#,
        );
        put(
            "item get i-db --vault vw1 --format json",
            r#"{"id":"i-db","title":"Main DB","category":"DATABASE","fields":[
                  {"id":"hostname","type":"STRING","label":"server","value":"db.example.com","reference":"op://Work/Main DB/server"},
                  {"id":"port","type":"STRING","label":"port","value":"5432","reference":"op://Work/Main DB/port"},
                  {"id":"password","type":"CONCEALED","label":"password","value":"dummy-db-pass","reference":"op://Work/Main DB/password"}]}"#,
        );
        put(
            "item get i-note --vault vw1 --format json",
            r#"{"id":"i-note","title":"Example Site","category":"SECURE_NOTE","fields":[
                  {"id":"notesPlain","type":"STRING","purpose":"NOTES","label":"notesPlain","value":"work note"}]}"#,
        );
        put(
            "item get i-card --vault vw1 --format json",
            r#"{"id":"i-card","title":"My Card","category":"CREDIT_CARD","tags":["bank"],
                "fields":[
                  {"id":"cardholder","type":"STRING","label":"cardholder name","value":"Alice Example","reference":"op://Work/My Card/cardholder name"},
                  {"id":"type","type":"MENU","label":"type","value":"visa","reference":"op://Work/My Card/type"},
                  {"id":"ccnum","type":"CREDIT_CARD_NUMBER","label":"number","value":"4111111111111111","reference":"op://Work/My Card/number"},
                  {"id":"cvv","type":"CONCEALED","label":"verification number","value":"123","reference":"op://Work/My Card/verification number"},
                  {"id":"expiry","type":"MONTH_YEAR","label":"expiry date","value":202904,"reference":"op://Work/My Card/expiry date"},
                  {"id":"validFrom","type":"MONTH_YEAR","label":"valid from","value":202001,"reference":"op://Work/My Card/valid from"},
                  {"id":"pin","type":"CONCEALED","label":"PIN","value":"9999"}
                ]}"#,
        );
        op.outputs.insert(
            "item get i-broken --vault vp1 --format json".to_owned(),
            Err(1),
        );
        op
    }

    /// 1PUX の export.data のダミー。
    pub(crate) const PUX: &str = r#"{"accounts":[{"attrs":{"accountName":"Example","name":"Example","email":"user@example.com","uuid":"acc1","domain":"https://example.com/"},
      "vaults":[
        {"attrs":{"uuid":"pv1","desc":"","avatar":"","name":"Personal","type":"P"},
         "items":[
           {"uuid":"a1","favIndex":0,"createdAt":1,"updatedAt":2,"state":"active","categoryUuid":"001",
            "details":{"loginFields":[
                {"value":"alice@example.com","id":"","name":"email","fieldType":"E","designation":"username"},
                {"value":"dummy-pass-1","id":"","name":"password","fieldType":"P","designation":"password"},
                {"value":"✓","id":"","name":"remember","fieldType":"C"}],
              "notesPlain":"memo",
              "sections":[{"title":"","name":"","fields":[
                  {"title":"one-time password","id":"TOTP_x","value":{"totp":"JBSWY3DPEHPK3PXP"},"indexAtSource":0,"guarded":false,"multiline":false}]},
                {"title":"Extra","name":"s2","fields":[
                  {"title":"since","id":"d1","value":{"date":1700000000}},
                  {"title":"until","id":"d2","value":{"monthYear":203012}},
                  {"title":"contact","id":"e1","value":{"email":{"email_address":"ops@example.com","provider":null}}},
                  {"title":"addr","id":"ad","value":{"address":{"street":"x"}}},
                  {"title":"file","id":"fl","value":{"file":{"fileName":"a.txt"}}}]}],
              "passwordHistory":[{"value":"old-dummy","time":1}]},
            "overview":{"subtitle":"alice","title":"Example Site","url":"https://example.com",
              "urls":[{"label":"","url":"https://example.com/login","mode":"default"},{"label":"","url":"https://b.example.com/only","mode":"exact"}],
              "tags":["web"]}},
           {"uuid":"a2","state":"archived","categoryUuid":"005","details":{"password":"dummy-old"},"overview":{"title":"Old"}},
           {"uuid":"a3","state":"active","categoryUuid":"002","details":{"sections":[{"fields":[
               {"title":"cardholder name","id":"cardholder","value":{"string":"Alice Example"}},
               {"title":"type","id":"type","value":{"creditCardType":"discover"}},
               {"title":"number","id":"ccnum","value":{"creditCardNumber":"4111111111111111"}},
               {"title":"verification number","id":"cvv","value":{"concealed":"1312"}},
               {"title":"expiry date","id":"expiry","value":{"monthYear":209912}},
               {"title":"valid from","id":"validFrom","value":{"monthYear":200101}}]}]},"overview":{"title":"My Card"}},
           {"uuid":"a4","state":"active","categoryUuid":"114","details":{"sections":[{"title":"","fields":[
               {"title":"private key","id":"private_key","value":{"sshKey":{"privateKey":"-----BEGIN PRIVATE KEY-----\ndummy\n-----END PRIVATE KEY-----\n",
                 "metadata":{"privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n-----END OPENSSH PRIVATE KEY-----\n","publicKey":"ssh-ed25519 AAAA dummy","fingerprint":"SHA256:dummy","keyType":"ed25519"}}}}]}]},
            "overview":{"title":"deploy key"}},
           {"uuid":"a5","state":"active","categoryUuid":"005","details":{"password":"dummy-pass-5","notesPlain":""},"overview":{"title":"Wi-Fi pass"}}
         ]},
        {"attrs":{"uuid":"sv1","name":"Shared","type":"U"},
         "items":[{"uuid":"b1","state":"active","categoryUuid":"003","details":{"notesPlain":"shared note"},"overview":{"title":"Note"}}]}
      ]}]}"#;
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;

    fn get<'a>(p: &'a ItemPayload, name: &str) -> &'a serk_core::Field {
        crate::store::find_field(p, name).unwrap_or_else(|| panic!("{name}"))
    }

    fn plan_of(vaults: Vec<SourceVault>) -> Plan {
        let mut plan = Plan {
            items: Vec::new(),
            folders: Vec::new(),
            skipped: Vec::new(),
            warnings: Vec::new(),
            reserved: Vec::new(),
        };
        for mut v in vaults {
            let folder = plan.folders.len();
            plan.folders.push(v.name.clone());
            for item in std::mem::take(&mut v.items) {
                plan_item(item, folder, &mut plan);
            }
        }
        plan
    }

    #[test]
    fn wsl_prefers_op_exe() {
        let (wsl, other) = (OpCli::new(None, true), OpCli::new(None, false));
        assert_eq!(wsl.candidates(), [Path::new("op.exe"), Path::new("op")]);
        assert_eq!(other.candidates(), [Path::new("op"), Path::new("op.exe")]);
    }

    #[test]
    fn op_option_calls_only_that_program() {
        let path = Path::new("/opt/example/op.exe");
        for wsl in [true, false] {
            assert_eq!(OpCli::new(Some(path), wsl).candidates(), [path]);
        }
    }

    #[test]
    fn op_option_without_separator_is_not_searched_in_path() {
        let program = |p: &str| {
            let op = OpCli::new(Some(Path::new(p)), false);
            op.specified().unwrap().as_os_str().to_owned()
        };
        assert_eq!(program("op"), "./op");
        assert_eq!(program("./op"), "./op");
        assert_eq!(program("bin/op"), "bin/op");
        assert_eq!(program("/usr/bin/op"), "/usr/bin/op");
    }

    #[test]
    fn missing_op_in_wsl_mentions_the_op_option() {
        let message = |flavor| {
            let op = FakeOp {
                missing: true,
                flavor: Some(flavor),
                ..FakeOp::default()
            };
            list(&Source::Op(&op)).unwrap_err().to_string()
        };
        assert!(!message(OpFlavor::Plain).contains("--op"));
        let wsl = message(OpFlavor::WslLinux);
        assert!(wsl.contains("インストール"), "{wsl}");
        assert!(wsl.contains("--op"), "{wsl}");
        assert!(wsl.contains("op.exe"), "{wsl}");
    }

    #[test]
    fn missing_op_option_names_the_path() {
        let dir = crate::testing::TempDir::new();
        let path = dir.path().join("no-such-op");
        let op = OpCli::new(Some(&path), false);
        let err = list(&Source::Op(&op)).unwrap_err().to_string();
        assert!(err.contains(&path.display().to_string()), "{err}");
        assert!(err.contains("--op"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn op_option_runs_that_program() {
        // 書き出した直後のスクリプトは、並列のテストでは実行できないことがある（ETXTBSY）ので、
        // 引数をそのまま出す既存のプログラムを呼ぶ。
        let op = OpCli::new(Some(Path::new("/bin/echo")), true);
        let out = op.run(&["vault", "list"]).unwrap();
        assert_eq!(out.as_slice(), b"vault list\n");
        assert_eq!(op.flavor(), OpFlavor::WslLinux);
    }

    #[cfg(unix)]
    #[test]
    fn refused_op_exe_falls_back_to_the_next() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testing::TempDir::new();
        let refused = dir.path().join("op.exe");
        std::fs::write(&refused, "").unwrap();
        std::fs::set_permissions(&refused, std::fs::Permissions::from_mode(0o600)).unwrap();
        let echo = Path::new("/bin/echo");

        let (mut child, program) = spawn_first(&[&refused, echo], &[]).unwrap();
        child.wait().unwrap();
        assert_eq!(program, echo);

        // 後ろに候補が無ければ（`--op` で指定したときを含む）、起動できない理由を返す。
        let denied = |c: &[&Path]| {
            matches!(spawn_first(c, &[]),
                Err(OpError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied)
        };
        assert!(denied(&[&refused]));
        assert!(denied(&[&refused, &dir.path().join("no-such-op")]));
    }

    #[test]
    fn signin_stop_message_names_the_specified_op() {
        let op = FakeOp {
            specified: Some("/opt/example dir/op".into()),
            ..FakeOp::default()
        };
        let message = list(&Source::Op(&op)).unwrap_err().to_string();
        assert!(
            message.contains("eval $('/opt/example dir/op' signin)"),
            "{message}"
        );
        assert!(
            message.contains("eval ('/opt/example dir/op' signin)"),
            "{message}"
        );
        assert!(!message.contains("$(op signin)"), "{message}");
    }

    #[test]
    fn flavor_follows_wsl_and_extension() {
        let of = |p: &str, wsl| OpFlavor::of(Path::new(p), wsl);
        assert_eq!(of("op", false), OpFlavor::Plain);
        assert_eq!(of("op.exe", false), OpFlavor::Plain);
        assert_eq!(of("op", true), OpFlavor::WslLinux);
        assert_eq!(of("/mnt/c/example/OP.EXE", true), OpFlavor::WslWindows);
    }

    #[test]
    fn signin_stop_message_depends_on_the_op() {
        let message = |flavor| {
            let op = FakeOp {
                flavor: Some(flavor),
                ..FakeOp::default()
            };
            list(&Source::Op(&op)).unwrap_err().to_string()
        };
        let plain = message(OpFlavor::Plain);
        assert!(plain.contains("eval $(op signin)"), "{plain}");
        assert!(!plain.contains("--op"), "{plain}");
        let linux = message(OpFlavor::WslLinux);
        assert!(linux.contains("eval (op signin)"), "{linux}");
        assert!(linux.contains("Windows Hello"), "{linux}");
        assert!(linux.contains("--op"), "{linux}");
        let windows = message(OpFlavor::WslWindows);
        assert!(windows.contains("1Password CLI と連携"), "{windows}");
        assert!(!windows.contains("eval"), "{windows}");
    }

    #[test]
    fn op_list_reads_only_item_lists() {
        let op = sample();
        let (value, summary) = list(&Source::Op(&op)).unwrap();
        assert_eq!(summary.len(), 2);
        assert_eq!(summary[0].name, "Private");
        assert_eq!(summary[0].items, 3);
        assert_eq!(summary[0].importable, 3);
        assert!(summary[0].unsupported.is_empty());
        assert_eq!(summary[0].archived, None);
        // カードも取り込める種類になった。
        assert_eq!(summary[1].items, 4);
        assert_eq!(summary[1].importable, 4);
        assert!(summary[1].unsupported.is_empty());
        assert_eq!(value["source"], "op");
        assert_eq!(value["vaults"][1]["name"], "Work");
        // 一覧では、アイテムの中身を読まない。
        assert!(op.calls.borrow().iter().all(|c| !c.starts_with("item get")));
        let text = value.to_string();
        assert!(!text.contains("dummy"), "{text}");
    }

    #[test]
    fn op_items_map_to_serk_items() {
        let op = sample();
        let mut vaults = op_vaults(&op).unwrap();
        let mut plan = Plan {
            items: Vec::new(),
            folders: Vec::new(),
            skipped: Vec::new(),
            warnings: Vec::new(),
            reserved: Vec::new(),
        };
        for v in &mut vaults {
            op_fill(&op, v, false, DefaultMatch::Other);
        }
        // クレジットカードも中身を読む。
        assert!(op.calls.borrow().iter().any(|c| c.contains("i-card")));
        let mut plan2 = plan_of(vaults);
        plan.items.append(&mut plan2.items);
        plan.skipped.append(&mut plan2.skipped);
        plan.warnings.append(&mut plan2.warnings);
        plan.folders = plan2.folders;
        super::super::assign_titles(&mut plan.items);
        let titles: Vec<&str> = plan
            .items
            .iter()
            .map(|i| i.payload.title.as_str())
            .collect();
        assert_eq!(
            titles,
            [
                "Example-Site",
                "deploy-key",
                "Example-API",
                "Main-DB",
                "Example-Site-2",
                "My-Card"
            ]
        );

        let login = &plan.items[0].payload;
        assert_eq!(login.kind, "login");
        assert_eq!(login.notes, "memo\nline2");
        assert_eq!(login.tags, ["web", "dev/ops"]);
        assert_eq!(
            plan.folders[plan.items[0].folder.unwrap()].as_str(),
            "Private"
        );
        assert_eq!(get(login, "username").value, "alice@example.com");
        assert_eq!(get(login, "password").value, "dummy-pass-1");
        assert_eq!(get(login, "password").field_type, FieldType::Hidden);
        // `op` の出力には照合方式が無いので、URL は自動入力の候補にしない。
        assert_eq!(get(login, "url").field_type, FieldType::Text);
        assert_eq!(get(login, "url-2").value, "https://app.example.com");
        assert_eq!(get(login, "one-time-password").field_type, FieldType::Totp);
        assert_eq!(
            login.field("Recovery", "PIN-code").unwrap().value,
            "dummy-pin-0000"
        );
        // セクションのフィールドが既定のフィールドと同じ名前なら、番号を付ける。
        assert_eq!(
            login.field("Recovery", "password-2").unwrap().value,
            "dummy-extra"
        );
        // ログインのカスタムフィールドの URL は、自動入力の候補にしない。
        assert_eq!(get(login, "help").field_type, FieldType::Text);
        assert!(crate::store::find_field(login, "linked").is_none());
        assert!(crate::store::find_field(login, "empty").is_none());
        let otp = crate::items::otp_code(login, None, 59).unwrap();
        assert_eq!(otp.code().len(), 6);
        let refs: Vec<(&str, &str)> = plan.items[0]
            .refs
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        assert!(refs.contains(&("op://Private/Example Site/Recovery/password", "password-2")));
        assert!(refs.contains(&("op://Private/Example Site/username", "username")));

        let ssh = &plan.items[1].payload;
        assert_eq!(ssh.kind, "ssh_key");
        assert!(
            get(ssh, "private_key")
                .value
                .starts_with("-----BEGIN OPENSSH")
        );
        assert_eq!(get(ssh, "private_key").field_type, FieldType::SshKey);
        assert_eq!(get(ssh, "key_type").value, "ed25519");

        let api = &plan.items[2].payload;
        assert_eq!(api.kind, "api_credential");
        assert_eq!(get(api, "credential").field_type, FieldType::Hidden);
        assert_eq!(get(api, "expires").value, "2030-01-01");
        assert_eq!(plan.items[3].payload.kind, "secret_bundle");
        assert_eq!(plan.items[4].payload.notes, "work note");

        // カードは、serk のカードの欄に取り込む。番号とセキュリティコードは hidden。
        let card_plan = &plan.items[5];
        let card = &card_plan.payload;
        assert_eq!(card.kind, "card");
        assert_eq!(card.tags, ["bank"]);
        assert_eq!(get(card, "cardholder").value, "Alice Example");
        assert_eq!(get(card, "brand").value, "visa");
        assert_eq!(get(card, "number").value, "4111111111111111");
        assert_eq!(get(card, "number").field_type, FieldType::Hidden);
        assert_eq!(get(card, "security_code").field_type, FieldType::Hidden);
        assert_eq!(get(card, "exp_month").value, "04");
        assert_eq!(get(card, "exp_year").value, "2029");
        // 有効期限でない monthYear（valid from）は、今までどおり 1 つの text の欄にする。
        assert_eq!(get(card, "valid-from").value, "202001");
        assert_eq!(get(card, "PIN").field_type, FieldType::Hidden);
        // 1 つの元の欄を 2 つに分けた参照は、両方の欄に付ける（対応表では曖昧として外れる）。
        let card_refs: Vec<(&str, &str)> = card_plan
            .refs
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        for field in ["exp_month", "exp_year"] {
            assert!(
                card_refs.contains(&("op://Work/My Card/expiry date", field)),
                "{card_refs:?}"
            );
        }
        assert!(card_refs.contains(&("op://Work/My Card/number", "number")));

        let skipped: Vec<(&str, &str)> = plan
            .skipped
            .iter()
            .map(|n| (n.name.as_str(), n.reason.as_str()))
            .collect();
        assert!(!skipped.iter().any(|(n, _)| *n == "My Card"), "{skipped:?}");
        assert!(
            skipped
                .iter()
                .any(|(n, r)| *n == "Broken" && r.contains("op item get"))
        );
        let warnings: Vec<&str> = plan.warnings.iter().map(|n| n.reason.as_str()).collect();
        assert!(
            warnings.iter().any(|w| w.contains("添付ファイル")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("リンク")),
            "{warnings:?}"
        );
        // 値は、取り込めなかった理由や注意に出ない。
        let shown = format!("{:?}{:?}", plan.skipped, plan.warnings);
        assert!(!shown.contains("dummy"), "{shown}");
    }

    /// #272：`op` から読むログインの URL は、`--default-match` で決める。既定（指定しない）と
    /// other は text にして自動入力の候補に使わない（注意を出す）。domain は url にする。
    /// ログインのカスタムフィールドの URL は、どちらでも text のまま。
    #[test]
    fn op_urls_follow_default_match() {
        let item = || -> CliItem {
            serde_json::from_str(
                r#"{"title":"Site","category":"LOGIN","urls":[{"href":"https://example.com/login"}],
                   "fields":[{"id":"u","purpose":"USERNAME","label":"username","value":"alice"},
                             {"id":"web","type":"URL","label":"help","value":"https://help.example.com"}]}"#,
            )
            .unwrap()
        };
        let run = |m: Option<DefaultMatch>| {
            let mut plan = plan_of(Vec::new());
            plan_item(from_cli(item(), op_match(m)), 0, &mut plan);
            let p = &plan.items[0].payload;
            (
                get(p, "url").field_type.clone(),
                get(p, "help").field_type.clone(),
                plan.warnings.iter().any(|w| w.reason.contains("照合方式")),
            )
        };
        // 既定（指定しない）と other は、今までの動きのまま。
        assert_eq!(run(None), (FieldType::Text, FieldType::Text, true));
        assert_eq!(
            run(Some(DefaultMatch::Other)),
            (FieldType::Text, FieldType::Text, true)
        );
        assert_eq!(
            run(Some(DefaultMatch::Domain)),
            (FieldType::Url, FieldType::Text, false)
        );
    }

    /// #313（#156 の監査 P2）：1PUX の URL は、URL ごとの mode を優先し、mode が無い・空・`default` の
    /// URL と `overview.url` だけの URL は `--default-match` で決める。既定（other）は text にして
    /// 自動入力の候補に使わない。`domain` を明示したときだけ url にする。
    #[test]
    fn pux_urls_follow_default_match() {
        let json = r#"{"accounts":[{"vaults":[{"attrs":{"name":"V"},"items":[
          {"categoryUuid":"001","overview":{"title":"Site",
            "urls":[{"url":"https://default.example.com","mode":"default"},
                    {"url":"https://empty.example.com","mode":""},
                    {"url":"https://no-mode.example.com"},
                    {"url":"https://exact.example.com","mode":"exact"}]}},
          {"categoryUuid":"001","overview":{"title":"Only","url":"https://only.example.com"}}
        ]}]}]}"#;
        let run = |m: DefaultMatch| {
            let plan = plan_of(pux_vaults(json.as_bytes(), &|_| true, m).unwrap());
            let site = &plan.items[0].payload;
            let types = ["url", "url-2", "url-3", "url-4"].map(|n| get(site, n).field_type.clone());
            (types, get(&plan.items[1].payload, "url").field_type.clone())
        };
        use serk_core::FieldType::{Text, Url};
        assert_eq!(run(DefaultMatch::Other), ([Text, Text, Text, Text], Text));
        assert_eq!(run(DefaultMatch::Domain), ([Url, Url, Url, Text], Url));
    }

    #[test]
    fn op_missing_or_signed_out_says_what_to_do() {
        let op = FakeOp {
            missing: true,
            ..Default::default()
        };
        let err = list(&Source::Op(&op)).err().unwrap();
        assert!(format!("{err:#}").contains("見つかりません"), "{err:#}");
        let op = FakeOp::default();
        let err = list(&Source::Op(&op)).err().unwrap();
        let msg = format!("{err:#}");
        assert!(msg.contains("eval $(op signin)"), "{msg}");
        assert!(msg.contains("eval (op signin)"), "{msg}");
        // 壊れた出力は、値を出さずに位置だけを出す。
        let mut op = FakeOp::default();
        op.outputs.insert(
            "vault list --format json".to_owned(),
            Ok(r#"[{"id": "SECRETVALUE"#.to_owned()),
        );
        let err = list(&Source::Op(&op)).err().unwrap();
        assert!(!format!("{err:#}").contains("SECRET"), "{err:#}");
    }

    #[test]
    fn pux_items_map_to_serk_items() {
        let vaults = pux_vaults(PUX.as_bytes(), &|_| true, DefaultMatch::Other).unwrap();
        let summary = summarize(&vaults, false);
        assert_eq!(summary[0].name, "Personal");
        assert_eq!(summary[0].id, "pv1");
        assert_eq!(summary[0].items, 5);
        assert_eq!(summary[0].importable, 4);
        assert_eq!(summary[0].archived, Some(1));
        assert!(summary[0].unsupported.is_empty());
        assert_eq!(summary[1].name, "Shared");

        let mut plan = plan_of(vaults);
        super::super::assign_titles(&mut plan.items);
        let titles: Vec<&str> = plan
            .items
            .iter()
            .map(|i| i.payload.title.as_str())
            .collect();
        assert_eq!(
            titles,
            [
                "Example-Site",
                "My-Card",
                "deploy-key",
                "Wi-Fi-pass",
                "Note"
            ]
        );
        let login = &plan.items[0].payload;
        assert_eq!(get(login, "username").value, "alice@example.com");
        assert_eq!(get(login, "password").field_type, FieldType::Hidden);
        // mode が default の URL は、既定（other）では text にして自動入力の候補に使わない。
        assert_eq!(get(login, "url").field_type, FieldType::Text);
        assert_eq!(get(login, "url-2").field_type, FieldType::Text);
        assert_eq!(get(login, "one-time-password").field_type, FieldType::Totp);
        assert_eq!(login.field("Extra", "since").unwrap().value, "2023-11-14");
        assert_eq!(login.field("Extra", "until").unwrap().value, "2030-12");
        assert_eq!(
            login.field("Extra", "contact").unwrap().value,
            "ops@example.com"
        );
        assert!(crate::store::find_field(login, "remember").is_none());
        assert_eq!(login.tags, ["web"]);
        let json =
            String::from_utf8(serk_core::json::to_vec_zeroizing(login).unwrap().to_vec()).unwrap();
        assert!(!json.contains("old-dummy"));
        let refs: Vec<&str> = plan.items[0].refs.iter().map(|(a, _)| a.as_str()).collect();
        assert!(
            refs.contains(&"op://Personal/Example Site/username"),
            "{refs:?}"
        );
        assert!(
            refs.contains(&"op://Personal/Example Site/Extra/since"),
            "{refs:?}"
        );
        assert!(
            refs.contains(&"op://Personal/Example Site/one-time password"),
            "{refs:?}"
        );

        // カードは、serk のカードの欄に取り込む。番号とセキュリティコードは hidden。
        let card = &plan.items[1].payload;
        assert_eq!(card.kind, "card");
        assert_eq!(get(card, "cardholder").value, "Alice Example");
        assert_eq!(get(card, "brand").value, "discover");
        assert_eq!(get(card, "number").value, "4111111111111111");
        assert_eq!(get(card, "number").field_type, FieldType::Hidden);
        assert_eq!(get(card, "security_code").field_type, FieldType::Hidden);
        assert_eq!(get(card, "exp_month").value, "12");
        assert_eq!(get(card, "exp_year").value, "2099");
        // 有効期限でない monthYear（valid from）は、今までどおり 1 つの text の欄にする。
        assert_eq!(get(card, "valid-from").value, "2001-01");

        let ssh = &plan.items[2].payload;
        assert!(
            get(ssh, "private_key")
                .value
                .starts_with("-----BEGIN OPENSSH")
        );
        assert_eq!(get(ssh, "public_key").value, "ssh-ed25519 AAAA dummy");
        assert_eq!(
            get(&plan.items[3].payload, "password").value,
            "dummy-pass-5"
        );
        assert_eq!(plan.items[4].payload.notes, "shared note");
        assert_eq!(
            plan.folders[plan.items[4].folder.unwrap()].as_str(),
            "Shared"
        );

        let skipped: Vec<&str> = plan.skipped.iter().map(|n| n.reason.as_str()).collect();
        assert!(
            skipped.iter().any(|r| r.contains("アーカイブ")),
            "{skipped:?}"
        );
        let warnings: Vec<&str> = plan.warnings.iter().map(|n| n.reason.as_str()).collect();
        assert!(
            warnings.iter().any(|w| w.contains("照合方式")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("添付ファイル")),
            "{warnings:?}"
        );
        assert!(warnings.iter().any(|w| w.contains("addr")), "{warnings:?}");
        let shown = format!("{:?}{:?}", plan.skipped, plan.warnings);
        assert!(
            !shown.contains("4111") && !shown.contains("dummy"),
            "{shown}"
        );
    }

    /// #297：カードの有効期限（`monthYear`）は、月と年の欄に分ける。分けられない値は、値を変えずに
    /// 1 つの欄にする。番号は hidden で、値は理由や注意に出ない。
    #[test]
    fn card_expiry_is_split_or_kept() {
        let cli = |json: &str| {
            let mut plan = plan_of(Vec::new());
            plan_item(
                from_cli(serde_json::from_str(json).unwrap(), DefaultMatch::Other),
                0,
                &mut plan,
            );
            plan
        };
        let pux = |json: &str| {
            plan_of(pux_vaults(json.as_bytes(), &|_| true, DefaultMatch::Other).unwrap())
        };

        // 分けられる値（`op` の整数と文字列、1PUX の monthYear）。
        for plan in [
            cli(
                r#"{"title":"Card","category":"CREDIT_CARD","fields":[{"id":"expiry","type":"MONTH_YEAR","label":"expiry date","value":202904}]}"#,
            ),
            cli(
                r#"{"title":"Card","category":"CREDIT_CARD","fields":[{"id":"expiry","type":"MONTH_YEAR","label":"expiry date","value":"2029/04"}]}"#,
            ),
            pux(
                r#"{"accounts":[{"vaults":[{"attrs":{"name":"V"},"items":[{"categoryUuid":"002","details":{"sections":[{"fields":[{"title":"expiry date","id":"expiry","value":{"monthYear":202904}}]}]},"overview":{"title":"Card"}}]}]}]}"#,
            ),
        ] {
            let p = &plan.items[0].payload;
            assert_eq!(p.kind, "card");
            assert_eq!(get(p, "exp_month").value, "04");
            assert_eq!(get(p, "exp_year").value, "2029");
            assert!(crate::store::find_field(p, "expiry-date").is_none());
            assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
        }

        // 月が 13 などの値は、分けずに元の値のまま 1 つの欄にして、注意を出す（値は出さない）。
        for plan in [
            cli(
                r#"{"title":"Card","category":"CREDIT_CARD","fields":[{"id":"expiry","type":"MONTH_YEAR","label":"expiry date","value":202913}]}"#,
            ),
            pux(
                r#"{"accounts":[{"vaults":[{"attrs":{"name":"V"},"items":[{"categoryUuid":"002","details":{"sections":[{"fields":[{"title":"expiry date","id":"expiry","value":{"monthYear":202913}}]}]},"overview":{"title":"Card"}}]}]}]}"#,
            ),
        ] {
            let p = &plan.items[0].payload;
            assert_eq!(get(p, "expiry-date").value, "202913");
            assert!(crate::store::find_field(p, "exp_month").is_none());
            assert!(plan.warnings.iter().any(|w| w.reason.contains("有効期限")));
            let shown = format!("{:?}{:?}", plan.skipped, plan.warnings);
            assert!(!shown.contains("2029"), "{shown}");
        }

        // 有効期限が無ければ、月と年の欄は作らない。番号は hidden で、値は理由や注意に出ない。
        let plan = cli(
            r#"{"title":"Card","category":"CREDIT_CARD","fields":[{"id":"ccnum","type":"CREDIT_CARD_NUMBER","label":"number","value":"4111111111111111"}]}"#,
        );
        let p = &plan.items[0].payload;
        assert!(crate::store::find_field(p, "exp_month").is_none());
        assert!(crate::store::find_field(p, "exp_year").is_none());
        assert_eq!(get(p, "number").field_type, FieldType::Hidden);
        let shown = format!("{:?}{:?}", plan.skipped, plan.warnings);
        assert!(!shown.contains("4111"), "{shown}");

        // 有効期限の形。
        assert_eq!(parse_month_year("202904"), Some((2029, 4)));
        assert_eq!(parse_month_year("2029/04"), Some((2029, 4)));
        assert_eq!(parse_month_year("04/2029"), Some((2029, 4)));
        assert_eq!(parse_month_year("202913"), None);
        assert_eq!(parse_month_year("abc"), None);
        assert_eq!(parse_month_year(""), None);
    }

    /// #297 のレビュー（P3-1）：`YYYY/MM` を組み立てる掛け算が i64 の範囲を超えても、panic せずに
    /// 分けない（デバッグビルドでも確かめる）。
    #[test]
    fn month_year_boundaries_do_not_overflow() {
        let max = i64::MAX;
        for value in [
            format!("{max}/01"),
            format!("01/{max}"),
            format!("2029/{max}"),
        ] {
            assert_eq!(parse_month_year(&value), None, "{value}");
        }
        // 範囲の中の境目は読む。
        assert_eq!(parse_month_year("9999/12"), Some((9999, 12)));
        assert_eq!(parse_month_year("999912"), Some((9999, 12)));
    }

    #[test]
    fn pux_errors_do_not_echo_values() {
        for bad in [
            r#"{"accounts": [{"vaults": "SECRET\nVALUE"}]}"#,
            r#"{"accounts": [{"vaults": [{"items": ["SECRET\nVALUE"]}]}]}"#,
            r#"{"accounts": [{"vaults": [{"items": [{"details": "SECRETVALUE"}]}]}]}"#,
            r#"{"accounts": [{"vaults": [{"items": [{"name": "SECRETVALUE"#,
        ] {
            // 外側の形が違えば止まり、アイテムの形が違えばそのアイテムを「読めなかった」にする。
            let text = match pux_vaults(bad.as_bytes(), &|_| true, DefaultMatch::Other) {
                Err(err) => format!("{err:#} {err:?}"),
                Ok(vaults) => {
                    let plan = plan_of(vaults);
                    assert_eq!(plan.skipped.len(), 1, "{bad}");
                    format!("{:?}", plan.skipped)
                }
            };
            assert!(!text.contains("SECRET"), "{bad}: {text}");
        }
        let err = pux_vaults(br#"{"items": []}"#, &|_| true, DefaultMatch::Other)
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("accounts"), "{err:#}");
    }

    #[test]
    fn reads_1pux_files() {
        let dir = crate::testing::TempDir::new();
        let path = dir.path().join("export.1pux");
        let zip = super::super::zip::build(
            &[
                ("export.attributes", b"{}"),
                ("export.data", PUX.as_bytes()),
            ],
            true,
        );
        std::fs::write(&path, zip).unwrap();
        let (value, _) = list(&Source::File(&path)).unwrap();
        assert_eq!(value["source"], "1pux");
        assert_eq!(value["vaults"][0]["archived"], 1);
        let zip = super::super::zip::build(&[("export.attributes", b"{}")], false);
        std::fs::write(&path, zip).unwrap();
        let err = list(&Source::File(&path)).err().unwrap();
        assert!(format!("{err:#}").contains("export.data"), "{err:#}");
    }

    #[test]
    fn vault_maps_and_selection() {
        let m: VaultMap = "Team = A=B=dev".parse().unwrap();
        assert_eq!(
            m,
            VaultMap {
                from: "Team = A=B".to_owned(),
                to: "dev".to_owned()
            }
        );
        assert!("nothing".parse::<VaultMap>().is_err());
        assert!("=dev".parse::<VaultMap>().is_err());

        let op = sample();
        let vaults = op_vaults(&op).unwrap();
        let pick = |from: &str| {
            select(
                &vaults,
                &[VaultMap {
                    from: from.to_owned(),
                    to: "x".to_owned(),
                }],
            )
        };
        assert_eq!(pick("Work").unwrap(), [1]);
        assert_eq!(pick("vp1").unwrap(), [0]);
        assert!(format!("{:#}", pick("None").unwrap_err()).contains("--list"));
        let twice = select(
            &vaults,
            &[
                VaultMap {
                    from: "Work".to_owned(),
                    to: "a".to_owned(),
                },
                VaultMap {
                    from: "vw1".to_owned(),
                    to: "b".to_owned(),
                },
            ],
        );
        assert!(twice.is_err());
    }

    #[test]
    fn url_names_do_not_collide_and_labels_are_escaped() {
        let mut item = OpItem::new(Some(Zeroizing::new("Box".to_owned())), Category::Server);
        item.urls
            .push((Zeroizing::new("https://a.example.com".to_owned()), true));
        item.urls
            .push((Zeroizing::new("https://b.example.com".to_owned()), true));
        item.fields.push(OpField {
            section: None,
            label: Zeroizing::new("url".to_owned()),
            fixed: None,
            value: Zeroizing::new("custom".to_owned()),
            field_type: FieldType::Text,
            references: vec![Zeroizing::new("op://V/Box/url".to_owned())],
            ref_dropped: None,
        });
        let mut plan = plan_of(Vec::new());
        plan_item(item, 0, &mut plan);
        let p = &plan.items[0].payload;
        assert_eq!(get(p, "url").value, "https://a.example.com");
        assert_eq!(get(p, "url-2").value, "https://b.example.com");
        assert_eq!(get(p, "url-3").value, "custom");
        assert_eq!(plan.items[0].refs[0].1.as_str(), "url-3");

        // 取り込み元のラベルの制御文字は、理由に生のまま入れない。
        let json = r#"{"accounts":[{"vaults":[{"attrs":{"name":"V"},"items":[{"categoryUuid":"003",
          "details":{"sections":[{"fields":[{"title":"x\u001b]52;c;AAAA\u0007","value":{"address":{"street":"s"}}}]}]},
          "overview":{"title":"N"}}]}]}]}"#;
        let plan = plan_of(pux_vaults(json.as_bytes(), &|_| true, DefaultMatch::Other).unwrap());
        let reason = &plan.warnings[0].reason;
        assert!(!reason.chars().any(char::is_control), "{reason:?}");
    }

    #[test]
    fn dates_are_gregorian() {
        assert_eq!(ymd(0), (1970, 1, 1));
        assert_eq!(ymd(19_675), (2023, 11, 14));
        assert_eq!(ymd(-1), (1969, 12, 31));
        assert_eq!(ymd(11_016), (2000, 2, 29));
    }

    /// `op item get` に失敗したアイテムがあっても、読めたときと同じタイトルを割り当てる
    /// （流し直したときに、後ろの同じ名前のアイテムが二重に作られないように）。
    #[test]
    fn unread_items_keep_their_title_slot() {
        let item = |name: &str| {
            let mut i = OpItem::new(Some(Zeroizing::new(name.to_owned())), Category::Password);
            i.fields.push(OpField {
                section: None,
                label: Zeroizing::new("password".to_owned()),
                fixed: Some("password"),
                value: Zeroizing::new("dummy".to_owned()),
                field_type: FieldType::Hidden,
                references: Vec::new(),
                ref_dropped: None,
            });
            i
        };
        let titles = |first_unread: bool| {
            let mut plan = Plan {
                items: Vec::new(),
                folders: vec![Zeroizing::new("V".to_owned())],
                skipped: Vec::new(),
                warnings: Vec::new(),
                reserved: Vec::new(),
            };
            let mut first = item("Same");
            if first_unread {
                first.unread = Some("読めません".to_owned());
            }
            for i in [first, item("Same"), item("Other")] {
                plan_item(i, 0, &mut plan);
            }
            super::super::assign_titles_with(&mut plan.items, &plan.reserved);
            plan.items
                .iter()
                .map(|i| i.payload.title.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(titles(false), ["Same", "Same-2", "Other"]);
        assert_eq!(titles(true), ["Same-2", "Other"]);
    }

    /// 1PUX の一覧ではアイテムの中身を読まない。中身を読めないアイテムは、選んだときだけ
    /// 「読めなかった」に出る。
    #[test]
    fn pux_list_reads_only_heads() {
        let json = r#"{"accounts":[{"vaults":[{"attrs":{"uuid":"v1","name":"V"},"items":[
            {"state":"active","categoryUuid":"005","overview":{"title":"Odd"},
             "details":{"loginFields":"not-a-list","password":"dummy-odd"}},
            {"state":"active","categoryUuid":"005","overview":{"title":"Fine"},
             "details":{"password":"dummy-fine"}}]}]}]}"#;
        let heads = pux_vaults(json.as_bytes(), &|_| false, DefaultMatch::Other).unwrap();
        assert_eq!(heads[0].heads.len(), 2);
        assert!(heads[0].items.is_empty());
        assert_eq!(summarize(&heads, false)[0].importable, 2);

        let full = pux_vaults(json.as_bytes(), &|_| true, DefaultMatch::Other).unwrap();
        let plan = plan_of(full);
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.reserved.len(), 1);
        assert_eq!(plan.skipped[0].name.as_str(), "Odd");
        assert!(!plan.skipped[0].reason.contains("dummy"));
    }

    /// OpenSSH の形式で保存した鍵は、対応表に OpenSSH の形式の参照を載せる。
    #[test]
    fn openssh_keys_map_the_openssh_reference() {
        let op = sample();
        let mut vaults = op_vaults(&op).unwrap();
        for v in &mut vaults {
            op_fill(&op, v, false, DefaultMatch::Other);
        }
        let plan = plan_of(vaults);
        let ssh = plan
            .items
            .iter()
            .find(|i| i.payload.kind == "ssh_key")
            .unwrap();
        let refs: Vec<&str> = ssh.refs.iter().map(|(a, _)| a.as_str()).collect();
        assert!(
            refs.contains(&"op://Private/deploy key/private key?ssh-format=openssh"),
            "{refs:?}"
        );
        assert!(refs.contains(&"op://Private/deploy key/public key"));

        let vaults = pux_vaults(PUX.as_bytes(), &|_| true, DefaultMatch::Other).unwrap();
        let plan = plan_of(vaults);
        let ssh = plan
            .items
            .iter()
            .find(|i| i.payload.kind == "ssh_key")
            .unwrap();
        let key = ssh.refs.iter().find(|(_, f)| f.as_str() == "private_key");
        let (r, _) = key.unwrap();
        // 1PUX の鍵が OpenSSH の形式でなければ、既定の参照のまま。
        let stored = get(&ssh.payload, "private_key").value.as_str();
        assert_eq!(
            r.ends_with("?ssh-format=openssh"),
            stored.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
    }

    /// SSH 鍵は、形式を指定した参照と指定しない参照の両方を同じフィールドに対応させる（op から）。
    #[test]
    fn openssh_keys_also_map_the_plain_reference() {
        let op = sample();
        let mut vaults = op_vaults(&op).unwrap();
        for v in &mut vaults {
            op_fill(&op, v, false, DefaultMatch::Other);
        }
        let plan = plan_of(vaults);
        let ssh = plan
            .items
            .iter()
            .find(|i| i.payload.kind == "ssh_key")
            .unwrap();
        let fields: Vec<(&str, &str)> = ssh
            .refs
            .iter()
            .map(|(a, f)| (a.as_str(), f.as_str()))
            .collect();
        for r in [
            "op://Private/deploy key/private key?ssh-format=openssh",
            "op://Private/deploy key/private key",
        ] {
            assert!(fields.contains(&(r, "private_key")), "{fields:?}");
        }
    }

    /// 1PUX の名前が 1Password の参照に書けない形なら、参照を組み立てずに理由を残す。
    #[test]
    fn pux_names_that_references_cannot_spell_are_dropped() {
        let item = |vault: &str, title: &str, field: &str| {
            format!(
                r#"{{"attrs":{{"name":"{vault}"}},"items":[{{"categoryUuid":"005",
                  "details":{{"password":"dummy-pw","sections":[{{"title":"S","fields":[
                    {{"title":"{field}","value":{{"concealed":"dummy-c"}}}}]}}]}},
                  "overview":{{"title":"{title}"}}}}]}}"#
            )
        };
        let cases = [
            ("Dev", "a/b", "token", RefDrop::PuxCharacters, false),
            ("開発", "Api", "token", RefDrop::PuxCharacters, false),
            ("Dev", " Api", "token", RefDrop::PuxSpaces, false),
            ("Dev", "Api", "to/ken", RefDrop::PuxCharacters, true),
        ];
        // 間の空白は書ける。
        let json = format!(
            r#"{{"accounts":[{{"vaults":[{}]}}]}}"#,
            item("My Dev", "Api key", "token key")
        );
        let plan = plan_of(pux_vaults(json.as_bytes(), &|_| true, DefaultMatch::Other).unwrap());
        let refs: Vec<&str> = plan.items[0].refs.iter().map(|(a, _)| a.as_str()).collect();
        assert_eq!(
            refs,
            [
                "op://My Dev/Api key/password",
                "op://My Dev/Api key/S/token key"
            ]
        );
        assert!(plan.items[0].ref_dropped.is_empty());
        for (vault, title, field, reason, password_ok) in cases {
            let json = format!(
                r#"{{"accounts":[{{"vaults":[{}]}}]}}"#,
                item(vault, title, field)
            );
            let plan =
                plan_of(pux_vaults(json.as_bytes(), &|_| true, DefaultMatch::Other).unwrap());
            let p = &plan.items[0];
            let refs: Vec<&str> = p.refs.iter().map(|(a, _)| a.as_str()).collect();
            if password_ok {
                assert_eq!(refs, [format!("op://{vault}/{title}/password")], "{title}");
                assert_eq!(p.ref_dropped, [reason], "{field}");
            } else {
                assert!(refs.is_empty(), "{refs:?}");
                assert_eq!(p.ref_dropped, [reason, reason], "{title}");
            }
        }
    }

    /// 同じ op:// の参照が 2 つ以上のアイテムを指すときは、対応表に載せない。
    #[test]
    fn ambiguous_references_are_dropped() {
        let mut table = crate::import::RefTable {
            sources: [
                "op://V/A/password",
                "op://V/B/password",
                "op://V/A/password",
                "op://V/C/password",
            ]
            .into_iter()
            .map(|r| Zeroizing::new(r.to_owned()))
            .collect(),
            text: Zeroizing::new(
                "op://V/A/password\tserk://one/A/password\n\
                 op://V/B/password\tserk://one/B/password\n\
                 op://V/A/password\tserk://two/A/password\n"
                    .to_owned(),
            ),
            count: 3,
            ..Default::default()
        };
        assert_eq!(table.drop_ambiguous(), 2);
        assert_eq!(table.count, 1);
        assert_eq!(
            table.text.as_str(),
            "op://V/B/password\tserk://one/B/password\n"
        );
    }

    #[test]
    fn read_limited_grows_and_stops() {
        let data = vec![7u8; 200_000];
        let got = read_limited(&mut data.as_slice(), 1 << 20).unwrap();
        assert_eq!(got.as_slice(), data.as_slice());
        assert!(matches!(
            read_limited(&mut data.as_slice(), 100_000),
            Err(OpError::TooLarge)
        ));
    }
}
