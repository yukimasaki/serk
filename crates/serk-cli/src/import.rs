//! `serk import bitwarden`：Bitwarden のクライアントが書き出す、暗号化していない JSON から
//! アイテムをまとめて作る（#151）。
//!
//! 作り方は `serk item create` と同じ（アイテムごとに Vault Key で暗号化して送る）。暗号の形式・AAD・
//! サーバの API は変えない。
//!
//! ## 取り込む内容
//!
//! | Bitwarden | serk |
//! |---|---|
//! | ログイン（type 1） | 種類 `login`。`username`（text）・`password`（hidden）・`url`・`url-2`…（照合方式がドメインなら url、それ以外は text）・`otp`（totp） |
//! | セキュアメモ（type 2） | 種類 `secret_bundle`。本文はメモ |
//! | カード（type 3） | 種類 `card`。`cardholder`・`brand`・`exp_month`・`exp_year`（text）・`number`・`security_code`（hidden） |
//! | ID（type 4） | 取り込まない（serk に種類が無い） |
//! | SSH 鍵（type 5） | 種類 `ssh_key`。`private_key`（ssh_key）・`public_key`・`fingerprint`（text） |
//! | カスタムフィールド | text・hidden はそのまま、boolean は text（`true`・`false`）。linked は値が無いので取り込まない |
//! | メモ | メモ |
//! | フォルダ | タグ（フォルダの名前） |
//!
//! URL のフィールドは、ドメイン（ベースドメイン）で照合するものだけを型 url にし、それ以外（ホスト・
//! 前方一致・完全一致・正規表現・一致させない）は text にする。serk の拡張はドメインで照合するので、
//! url にすると Bitwarden では出さなかったページにも候補を出すため。照合方式を指定していない URL
//! （Bitwarden の既定に従う）は、既定（`--default-match` を指定しない）では text にして候補に使わず、
//! `--default-match domain` を明示したときだけ url にする（Bitwarden の既定の照合方式がドメインのままの
//! とき）。
//!
//! マスターパスワードの再確認（`reprompt`）は引き継がず、そのアイテムを「注意」に出す。
//!
//! パスワードの履歴、パスキー、添付ファイル（JSON に入らない）は取り込まない。
//!
//! ## タイトル
//!
//! serk のタイトルは `serk://` の参照に使うので、文字・数字・`-`・`_`・`.` だけにする。使えない文字は
//! `-` に置き換え、ファイルの中で重なれば `-2`・`-3` を付ける。Vault に同じタイトルのアイテムが
//! あれば作らずに「取り込めなかった」に出す。このため、同じファイルを 2 回流しても重複は作らない
//! （途中で止まったときは、流し直せば残りだけを作る）。
//!
//! ## 秘密の値の扱い
//!
//! ファイルはゼロ化するバッファへ読み、文字列は入力から借用したまま、ゼロ化される型へ展開する
//! （`serk_core::json`）。JSON の誤りは位置だけを出し、値を含む `serde_json` のメッセージは出さない。

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::Path;

use anyhow::Context as _;
use serde::Deserialize;
use serde::de::{Deserializer, Error as _, IgnoredAny};
use serde_json::value::RawValue;
use serk_core::{Field, FieldType, ItemPayload, Section};
use zeroize::{Zeroize as _, Zeroizing};

use crate::api::ItemDto;
use crate::items::{self, KIND_LOGIN};
use crate::session::{self, Ctx};

pub mod onepassword;
pub mod rewrite;
mod zip;

/// 確認済みの版番号を、まとめて保存する件数。
const VERIFIED_BATCH: usize = 100;

/// 読む書き出しのファイルの大きさの上限（バイト）。
pub const MAX_EXPORT: u64 = 64 * 1024 * 1024;

type Secret = Zeroizing<String>;

/// 省略・`null` を `None` にし、文字列はゼロ化される型へ展開する。
fn opt_secret<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Secret>, D::Error> {
    match Option::<&'de RawValue>::deserialize(d)? {
        None => Ok(None),
        Some(raw) => serk_core::json::secret_zeroizing_string(raw)
            .map(Some)
            .map_err(|_| D::Error::custom("文字列ではありません")),
    }
}

/// 文字列を、ゼロ化される型へ展開して読む（配列の要素など）。
pub(crate) struct S(pub Secret);

impl<'de> Deserialize<'de> for S {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = <&'de RawValue>::deserialize(d)?;
        serk_core::json::secret_zeroizing_string(raw)
            .map(S)
            .map_err(|_| D::Error::custom("文字列ではありません"))
    }
}

/// 文字列でない値（数・真偽値・配列・オブジェクト）を、生の JSON のまま型を確かめてから読む。
///
/// 文字列が来た位置で型の誤りを `serde_json` に作らせると、エラーのためにその文字列をゼロ化されない
/// 作業用バッファへ展開する。文字列はここで値を読まずに断る。
struct C<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for C<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = <&'de RawValue>::deserialize(d)?;
        let bad = || D::Error::custom("値の型が違います");
        if raw.get().starts_with('"') {
            return Err(bad());
        }
        serde_json::from_str(raw.get()).map(C).map_err(|_| bad())
    }
}

#[derive(Deserialize)]
struct Export {
    #[serde(default)]
    encrypted: Option<C<bool>>,
    #[serde(default)]
    folders: Option<C<Vec<C<Folder>>>>,
    #[serde(default)]
    items: Option<C<Vec<C<BwItem>>>>,
}

#[derive(Deserialize)]
struct Folder {
    #[serde(default, deserialize_with = "opt_secret")]
    id: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    name: Option<Secret>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwItem {
    #[serde(rename = "type")]
    kind: C<u8>,
    #[serde(default, deserialize_with = "opt_secret")]
    name: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    notes: Option<Secret>,
    /// マスターパスワードの再確認（0 なし・1 あり）。
    #[serde(default)]
    reprompt: Option<C<u8>>,
    #[serde(default, deserialize_with = "opt_secret")]
    folder_id: Option<Secret>,
    #[serde(default)]
    fields: Option<C<Vec<C<BwField>>>>,
    #[serde(default)]
    login: Option<C<Login>>,
    #[serde(default)]
    card: Option<C<Card>>,
    #[serde(default)]
    ssh_key: Option<C<SshKey>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Login {
    #[serde(default, deserialize_with = "opt_secret")]
    username: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    password: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    totp: Option<Secret>,
    #[serde(default)]
    uris: Option<C<Vec<C<Uri>>>>,
    #[serde(default)]
    fido2_credentials: Option<C<Vec<IgnoredAny>>>,
}

#[derive(Deserialize)]
struct Uri {
    #[serde(default, deserialize_with = "opt_secret")]
    uri: Option<Secret>,
    /// 照合方式。`null`（既定）・0（ドメイン）・1（ホスト）・2（前方一致）・3（完全一致）・
    /// 4（正規表現）・5（一致させない）。
    #[serde(rename = "match", default)]
    match_kind: Option<C<u8>>,
}

#[derive(Deserialize)]
struct BwField {
    #[serde(default, deserialize_with = "opt_secret")]
    name: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    value: Option<Secret>,
    #[serde(rename = "type", default)]
    kind: Option<C<u8>>,
}

/// カードの欄（Bitwarden の `card`）。番号とセキュリティコードは秘密の値。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Card {
    #[serde(default, deserialize_with = "opt_secret")]
    cardholder_name: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    brand: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    number: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    exp_month: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    exp_year: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    code: Option<Secret>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshKey {
    #[serde(default, deserialize_with = "opt_secret")]
    private_key: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    public_key: Option<Secret>,
    #[serde(default, deserialize_with = "opt_secret")]
    key_fingerprint: Option<Secret>,
}

/// 照合方式を指定していない URL の扱い（取り込み元の既定の照合方式）。
///
/// 既定は安全側の [`DefaultMatch::Other`]（text にし、自動入力の候補に使わない）。取り込み元の
/// 既定の照合方式がドメインのままなら、`--default-match domain` を明示する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum DefaultMatch {
    /// 取り込み元の既定の照合方式がドメイン（ベースドメイン）のまま。型 url にする
    Domain,
    /// 既定の照合方式をドメイン以外に変えていた（か、分からない）。text にし、自動入力の候補に使わない
    #[default]
    Other,
}

/// 取り込むアイテム（タイトルはまだ決めていない）。
pub(crate) struct Planned {
    /// 取り込み元での名前（表示用。ドロップ時にゼロ化する）。
    pub name: Secret,
    /// フォルダ・保管庫（[`Plan::folders`] の位置）。タグは送る直前に付ける（名前を全件に写さないため）。
    pub folder: Option<usize>,
    pub payload: ItemPayload,
    /// 取り込み元の参照（`op://…`）と、それが指すフィールドの名前。
    pub refs: Vec<(Secret, Secret)>,
    /// 参照を組み立てられなかったフィールドの理由。
    pub ref_dropped: Vec<RefDrop>,
}

/// 対応表に載せなかった参照の理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefDrop {
    /// 1PUX の名前に、1Password の参照に書けない文字がある（1Password では ID で指す）。
    PuxCharacters,
    /// 1PUX の名前の前後に空白がある。
    PuxSpaces,
    /// 1PUX の名前が無い。
    PuxUnnamed,
    /// フィールドの名前が `serk://` の参照に使えない。
    Field,
    /// 元の参照にタブか改行がある（対応表の 1 行に書けない）。
    Control,
}

impl RefDrop {
    pub fn reason(self) -> &'static str {
        match self {
            Self::PuxCharacters => {
                "1Password の参照に書けない文字（英数字・空白・`-`・`_`・`.` 以外）が名前にあります。1Password ではこの参照を ID で書くので、1PUX の名前からは作れません"
            }
            Self::PuxSpaces => "名前の前後に空白があります",
            Self::PuxUnnamed => "名前の無い保管庫・アイテム・フィールドです",
            Self::Field => "フィールドの名前が serk:// の参照に使えない形です",
            Self::Control => "元の参照にタブか改行があります",
        }
    }
}

/// アイテムごとの「取り込めなかった」「注意」の 1 行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Note {
    pub name: Secret,
    pub reason: String,
}

/// 書き出しを読んだ結果。
pub(crate) struct Plan {
    pub items: Vec<Planned>,
    /// フォルダの名前。
    pub folders: Vec<Secret>,
    pub skipped: Vec<Note>,
    pub warnings: Vec<Note>,
    /// 読めなかったアイテムの名前と、`items` の中で入るはずだった位置。タイトルの割り当てだけに使う。
    pub reserved: Vec<(usize, Secret)>,
}

// WebUI のタグ入力（MAX_TAG_LENGTH）と同じく、UTF-8 のバイト数でなく Unicode スカラー値を数える。
pub(crate) const MAX_TAG_LENGTH: usize = 80;

fn tag_fits(tag: &str) -> bool {
    tag.chars().nth(MAX_TAG_LENGTH).is_none()
}

fn tag_limit_warning(omitted: usize) -> String {
    format!("{MAX_TAG_LENGTH} 文字を超えるタグ {omitted} 件を取り込みませんでした")
}

/// 書き出しのファイルを、ゼロ化するバッファへ読む。
pub(crate) fn read_file(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    // 開く前に種類を確かめる（書き込み側の無い名前付きパイプは、開くところで止まるため）。
    let before = std::fs::metadata(path)
        .with_context(|| format!("ファイルを開けません: {}", path.display()))?;
    anyhow::ensure!(before.is_file(), "通常のファイルを指定してください");
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("ファイルを開けません: {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("ファイルを読めません: {}", path.display()))?;
    // 大きさの分からない入力（パイプなど）は読まない。確保し直すと、古い領域に平文が残るため。
    anyhow::ensure!(meta.is_file(), "通常のファイルを指定してください");
    anyhow::ensure!(
        meta.len() <= MAX_EXPORT,
        "ファイルが大きすぎます（{} MiB まで）",
        MAX_EXPORT / 1024 / 1024
    );
    let len = usize::try_from(meta.len()).context("ファイルが大きすぎます")?;
    // 大きさより 1 バイト多い固定の領域へ読み、伸びていれば断る（領域は確保し直さない）。
    let mut buf = Zeroizing::new(vec![0u8; len + 1]);
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                return Err(anyhow::Error::new(e)
                    .context(format!("ファイルを読めません: {}", path.display())));
            }
        }
    }
    anyhow::ensure!(
        filled <= len,
        "読み込みのあいだにファイルが変わりました。もう一度実行してください"
    );
    buf.truncate(filled);
    Ok(buf)
}

const ENCRYPTED: &str = "暗号化された書き出しは読めません。Bitwarden の「保管庫をエクスポート」で、\
形式に「.json」（暗号化なし）を選んで書き出し直してください（CLI では `bw export --format json`）";

/// 書き出しの JSON を読み、取り込むアイテムに変える（サーバには触れない）。
pub(crate) fn plan(json: &[u8], default_match: DefaultMatch) -> anyhow::Result<Plan> {
    let C(export): C<Export> = serde_json::from_slice(json).map_err(|e| {
        // serde_json のメッセージは値を含むことがあるので、位置だけを出す。
        anyhow::anyhow!(
            "Bitwarden の書き出し（JSON）として読めません（{} 行 {} 列）",
            e.line(),
            e.column()
        )
    })?;
    anyhow::ensure!(!export.encrypted.is_some_and(|C(e)| e), ENCRYPTED);
    let C(items) = export
        .items
        .context("Bitwarden の書き出し（JSON）ではありません（items がありません）")?;
    let folder_list: Vec<(Secret, Secret)> = export
        .folders
        .map(|C(f)| f)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|C(f)| Some((f.id?, f.name?)))
        .collect();

    // フォルダ ID からフォルダの位置を引く索引（アイテムごとに一覧を先頭から探さない）。
    let folder_index: HashMap<&str, usize> = folder_list
        .iter()
        .enumerate()
        .map(|(i, (id, _))| (id.as_str(), i))
        .collect();
    let mut out = Plan {
        items: Vec::new(),
        folders: Vec::new(),
        skipped: Vec::new(),
        warnings: Vec::new(),
        reserved: Vec::new(),
    };
    for C(item) in items {
        let name = item
            .name
            .as_deref()
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "（名前なし）".to_owned());
        let name = Zeroizing::new(name);
        let skip = |reason: &str| Note {
            name: name.clone(),
            reason: reason.to_owned(),
        };
        let (kind, mut fields, reserved): (_, _, &[&str]) = match item.kind.0 {
            1 => (
                KIND_LOGIN,
                login_fields(&item, &name, default_match, &mut out.warnings),
                &["username", "password", "url", "otp"],
            ),
            2 => ("secret_bundle", Vec::new(), &[]),
            3 => (
                "card",
                card_fields(&item),
                &[
                    "cardholder",
                    "brand",
                    "number",
                    "exp_month",
                    "exp_year",
                    "security_code",
                ],
            ),
            4 => {
                out.skipped
                    .push(skip("ID は serk のアイテムの種類にありません"));
                continue;
            }
            5 => (
                "ssh_key",
                ssh_fields(&item),
                &["private_key", "public_key", "fingerprint"],
            ),
            n => {
                out.skipped
                    .push(skip(&format!("対応していない種類です（type {n}）")));
                continue;
            }
        };
        // 種類の既定のフィールドの名前は、値が無くても空けておく（拡張は名前で username・password を
        // 選ぶので、カスタムフィールドの値をログインのパスワードとして入れないため）。
        let mut namer = Namer::default();
        for n in reserved
            .iter()
            .copied()
            .chain(fields.iter().map(|f| f.name.as_str()))
        {
            namer.reserve(n);
        }
        if item.reprompt.as_ref().is_some_and(|C(r)| *r != 0) {
            out.warnings.push(Note {
                name: name.clone(),
                reason: "マスターパスワードの再確認は引き継げません".to_owned(),
            });
        }
        for C(f) in item.fields.iter().flat_map(|C(v)| v) {
            let field_type = match f.kind.as_ref().map_or(0, |C(k)| *k) {
                0 | 2 => FieldType::Text,
                1 => FieldType::Hidden,
                // linked（3）はほかのフィールドを指すだけで、値を持たない。
                _ => continue,
            };
            let raw_name = f.name.as_deref().map(String::as_str).unwrap_or_default();
            let mut custom = field(
                raw_name,
                f.value.as_deref().map(String::as_str).unwrap_or_default(),
                field_type,
            );
            let picked = namer.pick(&custom.name);
            custom.name.zeroize();
            custom.name = picked;
            fields.push(custom);
        }

        let mut payload = ItemPayload::new(kind, String::new());
        if let Some(notes) = &item.notes {
            payload.notes = notes.as_str().to_owned();
        }
        let folder = item
            .folder_id
            .as_ref()
            .and_then(|fid| folder_index.get(fid.as_str()).copied());
        if !fields.is_empty() {
            payload.sections.push(Section {
                name: String::new(),
                fields,
                extra: Default::default(),
            });
        }
        out.items.push(Planned {
            name,
            folder,
            payload,
            refs: Vec::new(),
            ref_dropped: Vec::new(),
        });
    }
    out.folders = folder_list.into_iter().map(|(_, n)| n).collect();
    Ok(out)
}

pub(crate) fn field(name: &str, value: &str, field_type: FieldType) -> Field {
    Field {
        name: sanitize(name, "field"),
        value: value.to_owned(),
        field_type,
        protected: false,
        extra: Default::default(),
    }
}

fn non_empty(v: &Option<Secret>) -> Option<&str> {
    v.as_deref().map(String::as_str).filter(|s| !s.is_empty())
}

fn login_fields(
    item: &BwItem,
    name: &str,
    default_match: DefaultMatch,
    warnings: &mut Vec<Note>,
) -> Vec<Field> {
    let mut fields = Vec::new();
    let Some(C(login)) = &item.login else {
        return fields;
    };
    if let Some(u) = non_empty(&login.username) {
        fields.push(field("username", u, FieldType::Text));
    }
    if let Some(p) = non_empty(&login.password) {
        fields.push(field("password", p, FieldType::Hidden));
    }
    let uris = login
        .uris
        .iter()
        .flat_map(|C(v)| v)
        .filter_map(|C(u)| Some((non_empty(&u.uri)?, u.match_kind.as_ref().map(|C(m)| *m))));
    let mut narrowed = false;
    for (i, (uri, match_kind)) in uris.enumerate() {
        let n = if i == 0 {
            "url".to_owned()
        } else {
            format!("url-{}", i + 1)
        };
        // serk の拡張はドメイン（登録可能ドメイン）で照合する。それより狭い照合方式の URL を
        // 型 url にすると、Bitwarden では出さなかったページにも候補を出すので、text にして
        // 候補に使わない。
        let domain = match match_kind {
            None => default_match == DefaultMatch::Domain,
            Some(m) => m == 0,
        };
        let field_type = if domain {
            FieldType::Url
        } else {
            narrowed = true;
            FieldType::Text
        };
        fields.push(field(&n, uri, field_type));
    }
    if narrowed {
        warnings.push(Note {
            name: Zeroizing::new(name.to_owned()),
            reason: "URL の照合方式がドメイン以外なので、その URL は text のフィールドで取り込みました（自動入力の候補に使いません）"
                .to_owned(),
        });
    }
    if let Some(totp) = non_empty(&login.totp) {
        if serk_core::Totp::parse(totp).is_ok() {
            fields.push(field("otp", totp, FieldType::Totp));
        } else {
            // Steam のコードなど、serk でコードを作れない値。値は失わずに隠して持つ。
            fields.push(field("otp", totp, FieldType::Hidden));
            warnings.push(Note {
                name: Zeroizing::new(name.to_owned()),
                reason: "ワンタイムパスワードの形式を読めないので、hidden のフィールド otp で取り込みました"
                    .to_owned(),
            });
        }
    }
    if login
        .fido2_credentials
        .as_ref()
        .is_some_and(|C(c)| !c.is_empty())
    {
        warnings.push(Note {
            name: Zeroizing::new(name.to_owned()),
            reason: "パスキーは取り込んでいません".to_owned(),
        });
    }
    fields
}

/// カードの欄を serk のフィールドにする。カード番号とセキュリティコードは hidden（WebUI で伏せ字）。
/// 空の欄は作らない。有効期限は月と年を別の欄にして、値を変えない（`exp_month`・`exp_year`）。
fn card_fields(item: &BwItem) -> Vec<Field> {
    let mut fields = Vec::new();
    let Some(C(card)) = &item.card else {
        return fields;
    };
    for (name, value, field_type) in [
        ("cardholder", &card.cardholder_name, FieldType::Text),
        ("brand", &card.brand, FieldType::Text),
        ("number", &card.number, FieldType::Hidden),
        ("exp_month", &card.exp_month, FieldType::Text),
        ("exp_year", &card.exp_year, FieldType::Text),
        ("security_code", &card.code, FieldType::Hidden),
    ] {
        if let Some(v) = non_empty(value) {
            fields.push(field(name, v, field_type));
        }
    }
    fields
}

fn ssh_fields(item: &BwItem) -> Vec<Field> {
    let mut fields = Vec::new();
    let Some(C(key)) = &item.ssh_key else {
        return fields;
    };
    if let Some(v) = non_empty(&key.private_key) {
        fields.push(field("private_key", v, FieldType::SshKey));
    }
    if let Some(v) = non_empty(&key.public_key) {
        fields.push(field("public_key", v, FieldType::Text));
    }
    if let Some(v) = non_empty(&key.key_fingerprint) {
        fields.push(field("fingerprint", v, FieldType::Text));
    }
    fields
}

/// 名前を `serk://` の参照に使える形にする（使えない文字は `-`、続く `-` は 1 つ、両端の `-` は除く）。
pub(crate) fn sanitize(name: &str, fallback: &str) -> String {
    let allowed = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '.');
    // 置き換えた `-` は 1 バイトなので、元の長さを超えない（作業用の領域は確保し直さない）。
    let mut out = Zeroizing::new(String::with_capacity(name.len()));
    for c in name.trim().chars() {
        let c = if allowed(c) { c } else { '-' };
        if c == '-' && out.ends_with('-') {
            continue;
        }
        out.push(c);
    }
    let out = out.trim_matches('-');
    if out.is_empty() || out == "." || out == ".." {
        fallback.to_owned()
    } else {
        out.to_owned()
    }
}

/// 端末に出す名前。制御文字（改行やエスケープシーケンス）はエスケープして出す。
pub(crate) fn shown(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// 重ならない名前を `base`、`base-2`、`base-3`… の順に選ぶ。名前ごとに次に試す番号を覚え、
/// 同じ名前が多くても毎回 2 から探し直さない。
///
/// 索引の名前（タイトルやフィールド名の写し）は、ドロップ時にゼロ化する。
#[derive(Default)]
struct Namer {
    taken: HashSet<Key>,
    next: HashMap<Key, u64>,
}

/// ドロップ時にゼロ化する、索引のキーの文字列。
#[derive(PartialEq, Eq, Hash)]
struct Key(String);

impl std::borrow::Borrow<str> for Key {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Namer {
    /// 選ばずに使用済みにする（種類の既定のフィールドの名前など）。
    fn reserve(&mut self, name: &str) {
        self.taken.insert(Key(name.to_owned()));
    }

    fn pick(&mut self, base: &str) -> String {
        // 連番の分まで先に確保し、ゼロ化する領域へ直接書く（確保し直さない）。
        let candidate = |n: u64| {
            let mut out = Zeroizing::new(String::with_capacity(base.len() + 21));
            out.push_str(base);
            if n != 1 {
                use std::fmt::Write as _;
                let _ = write!(out, "-{n}");
            }
            out
        };
        let mut n = self.next.get(base).copied().unwrap_or(1);
        while self.taken.contains(candidate(n).as_str()) {
            n += 1;
        }
        match self.next.get_mut(base) {
            Some(next) => *next = n + 1,
            None => {
                self.next.insert(Key(base.to_owned()), n + 1);
            }
        }
        let name = candidate(n).as_str().to_owned();
        self.taken.insert(Key(name.clone()));
        name
    }
}

/// アイテムごとに、ファイルの中で重ならないタイトルを決める。
///
/// Vault にあるタイトルは見ない（見ると、Vault の中身によって同じアイテムに付くタイトルが変わり、
/// 流し直したときに重複を作る）。
#[cfg(test)]
pub(crate) fn assign_titles(items: &mut [Planned]) -> Vec<(Secret, Secret)> {
    assign_titles_with(items, &[])
}

/// `reserved` の名前を、その位置にあるものとしてタイトルを割り当てる（作らないが、名前は取る）。
/// 読めなかったアイテムがあっても、読めたときと同じタイトルが付く。
pub(crate) fn assign_titles_with(
    items: &mut [Planned],
    reserved: &[(usize, Secret)],
) -> Vec<(Secret, Secret)> {
    let mut namer = Namer::default();
    let mut renamed = Vec::new();
    let mut pending = reserved.iter().peekable();
    for (i, item) in items.iter_mut().enumerate() {
        while let Some((_, name)) = pending.next_if(|(at, _)| *at <= i) {
            drop(Zeroizing::new(
                namer.pick(&Zeroizing::new(sanitize(name, "item"))),
            ));
        }
        let base = Zeroizing::new(sanitize(&item.name, "item"));
        let title = namer.pick(&base);
        if title != item.name.as_str() {
            renamed.push((item.name.clone(), Zeroizing::new(title.clone())));
        }
        item.payload.title = title;
    }
    renamed
}

/// 1 件を暗号化して作り、応答の版番号を確かめる（確認済みの版番号の保存は呼び出し側）。
fn send_one(
    ctx: &Ctx,
    store: &crate::store::Store,
    client: &crate::api::Client,
    v: &crate::state::CachedVault,
    payload: &ItemPayload,
) -> anyhow::Result<crate::state::Verified> {
    // 暗号文がサーバとエージェントの上限を超えるアイテムは、送る前に断る（サーバは上限を超える
    // 本文で接続を切ることがあり、413 を受け取れないため）。
    let size = serk_core::json::to_vec_zeroizing(payload).map_or(usize::MAX, |b| b.len());
    if size > crate::agent::MAX_PLAINTEXT {
        return Err(crate::agent::AgentError::TooLarge.into());
    }
    let id = items::new_id()?;
    let env = store.keys().encrypt_item(v, &id, 1, payload)?;
    let done: ItemDto = session::with_api_client(&ctx.home, client, |api| {
        api.create_item(&v.id, &id, &env, v.generation, v.key_epoch)
    })?;
    items::check_revision(1, &done)
}

/// アイテムが大きすぎて保存できないエラーか（サーバの 413、エージェントの上限。古いエージェントは
/// 1 行の上限で断る）。
fn too_large(e: &anyhow::Error) -> bool {
    use crate::agent::AgentError;
    e.chain().any(|c| {
        matches!(
            c.downcast_ref::<crate::api::ApiError>(),
            Some(crate::api::ApiError::Status { status: 413, .. })
        ) || matches!(
            c.downcast_ref::<AgentError>(),
            Some(AgentError::TooLarge | AgentError::LineTooLong)
        )
    })
}

/// サーバが `code` の 409 で断ったか。
fn refused_with(e: &anyhow::Error, code: &str) -> bool {
    e.chain().any(|c| {
        matches!(
            c.downcast_ref::<crate::api::ApiError>(),
            Some(crate::api::ApiError::Status { status: 409, code: got, .. }) if got == code
        )
    })
}

/// アカウントの保存の上限（アイテム数・容量）で断られたか。空きを作るまで続きを取り込めない。
fn quota_exceeded(e: &anyhow::Error) -> bool {
    refused_with(e, "item_limit_exceeded") || refused_with(e, "storage_limit_exceeded")
}

/// `serk import bitwarden <ファイル> [--vault <Vault>]`。
pub fn bitwarden(
    ctx: &Ctx,
    path: &Path,
    vault: Option<&str>,
    default_match: DefaultMatch,
) -> anyhow::Result<()> {
    let json = read_file(path)?;
    let plan = plan(&json, default_match)?;
    drop(json);
    let outcome = run(ctx, plan, vault, None)?;
    outcome.print();
    let clean = outcome.clean();
    outcome.into_result()?;
    after_file(path, clean);
    Ok(())
}

/// 書き出したファイルを消すよう案内する。
pub(crate) fn after_file(path: &Path, clean: bool) {
    if clean {
        eprintln!("書き出したファイルを削除してください: {}", path.display());
    } else {
        eprintln!(
            "取り込めなかったアイテムと注意を確認してから、書き出したファイルを削除してください: {}",
            path.display()
        );
    }
}

/// 取り込みの結果（1 つの Vault の分）。
pub(crate) struct Outcome {
    /// 取り込んだ先の Vault の名前。
    pub label: String,
    pub created: usize,
    /// タイトルを変えたアイテム（元の名前、タイトル）。
    pub renamed: Vec<(Secret, Secret)>,
    pub skipped: Vec<Note>,
    pub warnings: Vec<Note>,
    /// 途中で止まったときの誤り（それまでの分は作ってある）。
    pub failure: Option<anyhow::Error>,
}

impl Outcome {
    /// 取り込めなかったアイテムも注意も無いか。
    pub fn clean(&self) -> bool {
        self.skipped.is_empty() && self.warnings.is_empty() && self.failure.is_none()
    }

    /// 結果を端末に出す。
    pub fn print(&self) {
        println!(
            "取り込みました: {} 件（Vault {}）",
            self.created,
            shown(&self.label)
        );
        if !self.renamed.is_empty() {
            println!("タイトルを変えたアイテム: {} 件", self.renamed.len());
            for (from, to) in &self.renamed {
                println!("  {} → {}", shown(from), to.as_str());
            }
        }
        if !self.skipped.is_empty() {
            println!("取り込めなかったアイテム: {} 件", self.skipped.len());
            for n in &self.skipped {
                println!("  {}: {}", shown(&n.name), shown(&n.reason));
            }
        }
        if !self.warnings.is_empty() {
            println!("注意: {} 件", self.warnings.len());
            for n in &self.warnings {
                println!("  {}: {}", shown(&n.name), shown(&n.reason));
            }
        }
    }

    /// 途中で止まっていれば、その誤りを返す。
    pub fn into_result(self) -> anyhow::Result<()> {
        match self.failure {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// 取り込み元の参照と serk の参照の対応表（1 行に `<元の参照>\t<serk の参照>`）。
#[derive(Default)]
pub(crate) struct RefTable {
    pub text: Secret,
    pub count: usize,
    /// 取り込もうとしたアイテムの元の参照のすべて（作らなかったアイテムの分も含む）。参照が 1 つの
    /// アイテムに決まるかを、作った結果と関係なく確かめるため。
    pub sources: Vec<Secret>,
    /// 作ったアイテムのうち、対応表に載せなかった参照の理由と数。
    pub dropped: Vec<(RefDrop, usize)>,
    /// `serk://` の参照に、名前ではなく ID を使った Vault（Vault の名前、理由）。
    pub vault_ids: Vec<(String, &'static str)>,
}

impl RefTable {
    /// 対応表に残った行のうち、SSH 鍵の形式を指定しない参照で、形式を指定した参照と同じフィールドに
    /// 対応させた数。
    pub fn ssh_plain(&self) -> usize {
        let lines: HashMap<&str, &str> = self
            .text
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .collect();
        lines
            .iter()
            .filter(|(from, to)| {
                !from.contains('?')
                    && lines
                        .get(format!("{from}?ssh-format=openssh").as_str())
                        .is_some_and(|t| t == *to)
            })
            .count()
    }

    fn drop_one(&mut self, reason: RefDrop) {
        match self.dropped.iter_mut().find(|(r, _)| *r == reason) {
            Some((_, n)) => *n += 1,
            None => self.dropped.push((reason, 1)),
        }
    }

    /// 同じ `op://` の参照が 2 つ以上のアイテム（作らなかったものを含む）を指していれば、その行を
    /// 外し、外した行の数を返す（同じ名前の保管庫やアイテムがあると、参照から取り込み先が 1 つに
    /// 決まらないため）。
    pub fn drop_ambiguous(&mut self) -> usize {
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for source in &self.sources {
            *seen.entry(source.as_str()).or_default() += 1;
        }
        let unique = |line: &str| {
            let source = line.split('\t').next().unwrap_or("");
            seen.get(source).is_none_or(|n| *n == 1)
        };
        let mut kept = Zeroizing::new(String::with_capacity(self.text.len()));
        let mut count = 0;
        let mut dropped = 0;
        for line in self.text.lines() {
            if unique(line) {
                kept.push_str(line);
                kept.push('\n');
                count += 1;
            } else {
                dropped += 1;
            }
        }
        drop(seen);
        self.text = kept;
        self.count = count;
        dropped
    }
}

/// 計画したアイテムを Vault に作る（結果は出さずに返す）。
///
/// `refs` を渡すと、作ったアイテムの参照を足す。
pub(crate) fn run(
    ctx: &Ctx,
    mut plan: Plan,
    vault: Option<&str>,
    refs: Option<&mut RefTable>,
) -> anyhow::Result<Outcome> {
    let renamed = assign_titles_with(&mut plan.items, &plan.reserved);

    let (account, store) = items::open_for_write(ctx)?;
    let v = store.vault(vault)?;
    crate::policy_marks::ensure_protected_for_import(ctx, &store, std::slice::from_ref(&v))?;
    let label = store.vault_label(&v)?;
    // 対応表に Vault の名前を使うのは、その名前で同じ Vault が 1 つに決まるときだけ。
    let unique_label = store
        .vault(Some(&label))
        .is_ok_and(|found| found.id == v.id);
    // Vault にあるタイトルのうち、取り込むアイテムと重なるものだけを控える（復号したほかの
    // タイトルの平文を、ゼロ化されない場所へ写さないため）。
    // 確認済みの版番号は、まとめて保存する（1 件ごとに全件を書き直さないため）。保存は同期とは
    // 別に行い、途中で止まっても、それまでの分は残す（ADR 0006 の 2.1）。
    let mut verified = Vec::new();
    let flush = |verified: &mut Vec<crate::state::Verified>| {
        let r = ctx.home.note_verified(verified);
        verified.clear();
        r
    };
    let mut existing = vec![false; plan.items.len()];
    {
        let planned: HashMap<&str, usize> = plan
            .items
            .iter()
            .enumerate()
            .map(|(i, p)| (p.payload.title.as_str(), i))
            .collect();
        // 既存のアイテムは 1 件ずつ復号し、タイトルを照らしたら中身を捨てる（全件の平文を
        // 持たない。復号の結果を Store に残さない）。復号できた版番号は確認済みとして残す。
        for cached in store.cache.items_in(&v.id, false) {
            let p = match u64::try_from(cached.revision)
                .context("バージョンの番号が不正です")
                .and_then(|revision| {
                    store
                        .keys()
                        .decrypt_item(&v, &cached.id, revision, &cached.encrypted_payload)
                }) {
                Ok(p) => p,
                Err(e) => {
                    // それまでに確かめた版番号は残してから止まる。
                    let _ = flush(&mut verified);
                    return Err(e);
                }
            };
            verified.push(crate::state::Verified {
                vault_id: v.id.clone(),
                item_id: cached.id.clone(),
                revision: cached.revision,
                seq: cached.version,
            });
            if let Some(&i) = planned.get(p.title.as_str()) {
                existing[i] = true;
            }
        }
    }
    let client = crate::api::Client::new(&account.server);

    let mut created = 0usize;
    let mut failure = None;
    // 対応表に載せるアイテム（今回作ったもの。同じタイトルの既存のアイテムは、別物かもしれないので
    // 載せない）。
    let mut mapped = vec![false; plan.items.len()];
    let Plan {
        items: mut planned_items,
        folders,
        skipped: mut skipped_list,
        mut warnings,
        reserved: _,
    } = plan;
    for ((item, exists), mapped) in planned_items.iter_mut().zip(existing).zip(&mut mapped) {
        if exists {
            skipped_list.push(Note {
                name: item.name.clone(),
                reason: format!(
                    "同じタイトルのアイテム {} が Vault にあります",
                    item.payload.title
                ),
            });
            continue;
        }
        // フォルダや保管庫の名前をタグとして付ける。上限を超える名前は複製しない。
        let folder_tag = item.folder.map(|i| folders[i].as_str());
        if let Some(tag) = folder_tag {
            if tag_fits(tag) {
                item.payload.tags.push(tag.to_owned());
            } else {
                warnings.push(Note {
                    name: item.name.clone(),
                    reason: tag_limit_warning(1),
                });
            }
        }
        let outcome = send_one(ctx, &store, &client, &v, &item.payload);
        item.payload.tags.zeroize();
        match outcome {
            Ok(record) => {
                created += 1;
                *mapped = true;
                verified.push(record);
                if verified.len() >= VERIFIED_BATCH {
                    if let Err(e) = flush(&mut verified) {
                        failure = Some((item.name.clone(), e));
                        break;
                    }
                }
            }
            // 上限を超えたアイテムは飛ばし、残りを続ける（流し直しても同じなので）。
            // 保存容量に収まらないアイテムは飛ばし、残りを続ける（小さいアイテムは収まることがある。
            // 容量の上限を小さくしたサーバでは、1 件だけで収まらないこともある）。数の上限では止まる。
            Err(e) if refused_with(&e, "storage_limit_exceeded") => {
                skipped_list.push(Note {
                    name: item.name.clone(),
                    reason: "アカウントの保存容量の上限に収まりません".to_owned(),
                });
            }
            Err(e) if too_large(&e) => {
                skipped_list.push(Note {
                    name: item.name.clone(),
                    reason: format!(
                        "大きすぎて保存できません（{} バイトまで）",
                        crate::agent::MAX_PLAINTEXT
                    ),
                });
            }
            Err(e) => {
                failure = Some((item.name.clone(), e));
                break;
            }
        }
    }
    if let Err(e) = flush(&mut verified) {
        if failure.is_none() {
            failure = Some((Zeroizing::new(String::new()), e));
        }
    }
    drop(store);
    if created > 0 {
        items::after_write(ctx, &account);
    }
    if let Some(table) = refs {
        let segment = |s: &str, seg| crate::uri::validate_segment(seg, s).is_ok();
        for item in &planned_items {
            table
                .sources
                .extend(item.refs.iter().map(|(from, _)| from.clone()));
        }
        let named = segment(&label, crate::uri::Segment::Vault);
        let vault_segment = if unique_label && named {
            label.as_str()
        } else {
            let reason = if named {
                "同じ名前の Vault があるので、serk:// の参照に Vault の ID を使いました"
            } else {
                "Vault の名前が serk:// の参照に使えない形なので、Vault の ID を使いました"
            };
            let any_refs = planned_items
                .iter()
                .zip(&mapped)
                .any(|(item, m)| *m && !item.refs.is_empty());
            if any_refs && !table.vault_ids.iter().any(|(l, _)| *l == label) {
                table.vault_ids.push((label.clone(), reason));
            }
            v.id.as_str()
        };
        for (item, _) in planned_items.iter().zip(&mapped).filter(|(_, m)| **m) {
            for reason in &item.ref_dropped {
                table.drop_one(*reason);
            }
            for (from, field) in &item.refs {
                if !segment(field, crate::uri::Segment::Field) {
                    table.drop_one(RefDrop::Field);
                    continue;
                }
                if from.contains(['\t', '\n', '\r']) {
                    table.drop_one(RefDrop::Control);
                    continue;
                }
                use std::fmt::Write as _;
                let _ = writeln!(
                    table.text,
                    "{}\t{}{}/{}/{}",
                    from.as_str(),
                    crate::uri::SCHEME,
                    vault_segment,
                    item.payload.title,
                    field.as_str()
                );
                table.count += 1;
            }
        }
    }
    let failure = failure.map(|(name, e)| {
        if name.is_empty() {
            e.context("確認済みのバージョン番号を保存できませんでした")
        } else if quota_exceeded(&e) {
            e.context(format!(
                "{} で止まりました。空きを作ってから再実行すると、取り込んだアイテムはスキップして残りを取り込みます",
                shown(&name)
            ))
        } else {
            e.context(format!(
                "{} で止まりました。再実行すると、取り込んだアイテムはスキップして残りを取り込みます",
                shown(&name)
            ))
        }
    });
    Ok(Outcome {
        label,
        created,
        renamed,
        skipped: skipped_list,
        warnings,
        failure,
    })
}

/// 実在しないダミーの書き出し（値はすべて作ったもの）。テストで使う。
#[cfg(test)]
pub(crate) const SAMPLE: &str = r#"{
      "encrypted": false,
      "folders": [{"id": "f-1", "name": "Work"}],
      "items": [
        {"id": "1", "type": 1, "name": "Example Site", "notes": "memo\nline2", "folderId": "f-1",
         "favorite": false, "reprompt": 0,
         "fields": [
           {"name": "PIN code", "value": "dummy-pin-0000", "type": 1, "linkedId": null},
           {"name": "region", "value": "eu", "type": 0, "linkedId": null},
           {"name": "beta", "value": "true", "type": 2, "linkedId": null},
           {"name": "linked", "value": null, "type": 3, "linkedId": 100},
           {"name": "password", "value": "dummy-extra", "type": 1, "linkedId": null}
         ],
         "login": {"username": "alice@example.com", "password": "dummy-pass-1",
           "totp": "JBSWY3DPEHPK3PXP",
           "uris": [{"match": null, "uri": "https://example.com/login"},
                    {"match": null, "uri": "https://app.example.com"}],
           "fido2Credentials": []},
         "collectionIds": null, "passwordHistory": [{"lastUsedDate": "2020-01-01T00:00:00.000Z", "password": "old-dummy"}]},
        {"id": "2", "type": 2, "name": "Note", "notes": "secret \"note\" あ", "secureNote": {"type": 0}, "folderId": null},
        {"id": "3", "type": 3, "name": "My Card", "notes": "card memo",
         "card": {"cardholderName": "Alice Example", "brand": "Visa", "number": "4111111111111111",
                  "expMonth": "1", "expYear": "2030", "code": "123"}},
        {"id": "4", "type": 4, "name": "Me", "identity": {"firstName": "Taro"}},
        {"id": "5", "type": 5, "name": "deploy key", "sshKey": {"privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\ndummy\n-----END OPENSSH PRIVATE KEY-----", "publicKey": "ssh-ed25519 AAAA dummy", "keyFingerprint": "SHA256:dummy"}},
        {"id": "6", "type": 1, "name": "Example Site", "login": {"username": "bob", "password": "dummy-pass-2", "totp": "steam://ABCDEF", "uris": null, "fido2Credentials": [{"credentialId": "x"}]}},
        {"id": "8", "type": 1, "name": "Strict", "fields": [{"name": "password", "value": "not-the-login", "type": 1}],
         "login": {"username": null, "password": null, "totp": null,
           "uris": [{"match": 0, "uri": "https://a.example.com"}, {"match": 3, "uri": "https://b.example.com/only"},
                    {"match": 5, "uri": "https://c.example.com"}]}},
        {"id": "7", "type": 9, "name": "Future"}
      ]
    }"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn get<'a>(p: &'a ItemPayload, name: &str) -> &'a Field {
        p.field("", name).unwrap_or_else(|| panic!("{name}"))
    }

    #[test]
    fn maps_items_fields_and_reasons() {
        let mut plan = plan(SAMPLE.as_bytes(), DefaultMatch::Other).unwrap();
        let renamed = assign_titles(&mut plan.items);
        let titles: Vec<&str> = plan
            .items
            .iter()
            .map(|i| i.payload.title.as_str())
            .collect();
        assert_eq!(
            titles,
            [
                "Example-Site",
                "Note",
                "My-Card",
                "deploy-key",
                "Example-Site-2",
                "Strict"
            ]
        );
        assert_eq!(renamed.len(), 4);
        assert!(
            renamed
                .iter()
                .any(|(a, b)| a.as_str() == "Example Site" && b.as_str() == "Example-Site-2")
        );

        let login = &plan.items[0].payload;
        assert_eq!(login.kind, "login");
        assert_eq!(login.notes, "memo\nline2");
        // フォルダはタグとして送る直前に付ける。計画ではフォルダの位置だけを持つ。
        assert!(login.tags.is_empty());
        let folder = plan.items[0].folder.unwrap();
        assert_eq!(plan.folders[folder].as_str(), "Work");
        assert!(plan.items[1].folder.is_none());
        assert_eq!(get(login, "username").value, "alice@example.com");
        assert_eq!(get(login, "username").field_type, FieldType::Text);
        assert_eq!(get(login, "password").value, "dummy-pass-1");
        assert_eq!(get(login, "password").field_type, FieldType::Hidden);
        assert_eq!(get(login, "url").value, "https://example.com/login");
        // 照合方式の指定が無い URL は、既定（other）では text にして候補に使わない。
        assert_eq!(get(login, "url").field_type, FieldType::Text);
        assert_eq!(get(login, "url-2").field_type, FieldType::Text);
        assert_eq!(get(login, "otp").field_type, FieldType::Totp);
        assert_eq!(get(login, "PIN-code").field_type, FieldType::Hidden);
        assert_eq!(get(login, "region").field_type, FieldType::Text);
        assert_eq!(get(login, "beta").value, "true");
        // カスタムフィールドの名前が既定のフィールドと重なれば、番号を付ける。
        assert_eq!(get(login, "password-2").value, "dummy-extra");
        assert!(login.field("", "linked").is_none());
        // パスワードの履歴は取り込まない。
        let json =
            String::from_utf8(serk_core::json::to_vec_zeroizing(login).unwrap().to_vec()).unwrap();
        assert!(!json.contains("old-dummy"));

        let note = &plan.items[1].payload;
        assert_eq!(note.kind, "secret_bundle");
        assert_eq!(note.notes, "secret \"note\" あ");
        assert!(note.sections.is_empty());

        // カードは取り込み、番号とセキュリティコードは hidden にする。
        let card = &plan.items[2].payload;
        assert_eq!(card.kind, "card");
        assert_eq!(card.notes, "card memo");
        assert_eq!(get(card, "cardholder").value, "Alice Example");
        assert_eq!(get(card, "cardholder").field_type, FieldType::Text);
        assert_eq!(get(card, "brand").value, "Visa");
        assert_eq!(get(card, "number").field_type, FieldType::Hidden);
        assert_eq!(get(card, "exp_month").value, "1");
        assert_eq!(get(card, "exp_year").value, "2030");
        assert_eq!(get(card, "security_code").field_type, FieldType::Hidden);

        let ssh = &plan.items[3].payload;
        assert_eq!(ssh.kind, "ssh_key");
        assert_eq!(get(ssh, "private_key").field_type, FieldType::SshKey);
        assert_eq!(get(ssh, "public_key").value, "ssh-ed25519 AAAA dummy");

        let second = &plan.items[4].payload;
        assert_eq!(get(second, "otp").field_type, FieldType::Hidden);
        assert!(second.field("", "url").is_none());

        // ドメインより狭い照合方式の URL は、候補に使わない text にする。ログインのパスワードが
        // 無くても、カスタムフィールドに password の名前を渡さない。
        let strict = &plan.items[5].payload;
        assert_eq!(get(strict, "url").field_type, FieldType::Url);
        assert_eq!(get(strict, "url-2").field_type, FieldType::Text);
        assert_eq!(get(strict, "url-3").field_type, FieldType::Text);
        assert!(strict.field("", "password").is_none());
        assert_eq!(get(strict, "password-2").value, "not-the-login");

        let skipped: Vec<&str> = plan.skipped.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(skipped, ["Me", "Future"]);
        assert!(plan.skipped[1].reason.contains("type 9"));
        let warnings: Vec<&str> = plan.warnings.iter().map(|n| n.reason.as_str()).collect();
        assert_eq!(warnings.len(), 4, "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("照合方式")));
        assert!(warnings.iter().any(|w| w.contains("otp")));
        assert!(warnings.iter().any(|w| w.contains("パスキー")));
        // カードの値は、取り込めなかった理由や注意に出ない。
        assert!(!format!("{:?}{:?}", plan.skipped, plan.warnings).contains("4111"));
    }

    /// カードは値のある欄だけを作り、番号とセキュリティコードは hidden にする。カスタムフィールドの
    /// 名前が既定の欄と重なれば番号を付ける。秘密の値は Debug に出ない。
    #[test]
    fn cards_keep_values_and_mark_secrets() {
        let json = r#"{"encrypted": false, "items": [
          {"type": 3, "name": "Full",
           "card": {"cardholderName": "Alice", "brand": "Visa", "number": "4111111111111111",
                    "expMonth": "12", "expYear": "2030", "code": "321"}},
          {"type": 3, "name": "Partial", "card": {"number": "", "code": "999", "expMonth": null}},
          {"type": 3, "name": "Custom", "card": {"number": "4111111111111111"},
           "fields": [{"name": "number", "value": "not-the-card", "type": 0}]},
          {"type": 3, "name": "No card", "notes": "just a note"}
        ]}"#;
        let mut plan = plan(json.as_bytes(), DefaultMatch::Domain).unwrap();
        assign_titles(&mut plan.items);

        let full = &plan.items[0].payload;
        assert_eq!(full.kind, "card");
        let names: Vec<&str> = full.sections[0]
            .fields
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "cardholder",
                "brand",
                "number",
                "exp_month",
                "exp_year",
                "security_code"
            ]
        );
        assert_eq!(get(full, "number").field_type, FieldType::Hidden);
        assert_eq!(get(full, "security_code").field_type, FieldType::Hidden);

        // 空の欄は作らない。
        let partial = &plan.items[1].payload;
        let names: Vec<&str> = partial.sections[0]
            .fields
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(names, ["security_code"]);

        // カスタムフィールドは既定の欄と重ならない名前になる。
        let custom = &plan.items[2].payload;
        assert_eq!(get(custom, "number").value, "4111111111111111");
        assert_eq!(get(custom, "number").field_type, FieldType::Hidden);
        assert_eq!(get(custom, "number-2").value, "not-the-card");
        assert_eq!(get(custom, "number-2").field_type, FieldType::Text);

        // カードの欄が無くても、メモだけのアイテムは作る。
        let plain = &plan.items[3].payload;
        assert_eq!(plain.notes, "just a note");
        assert!(plain.sections.is_empty());

        // 秘密の値は Debug に出ない（ItemPayload の Debug は値を出さない）。
        let shown = format!("{:?} {:?}", full, plan.warnings);
        assert!(!shown.contains("4111"), "{shown}");
        assert!(!shown.contains("321"), "{shown}");
    }

    #[test]
    fn refuses_encrypted_and_other_files_without_echoing_values() {
        for encrypted in [
            r#"{"encrypted": true, "passwordProtected": true, "salt": "x", "data": "2.dummy"}"#,
            r#"{"encrypted": true, "encKeyValidation_DO_NOT_EDIT": "2.x", "folders": [], "items": []}"#,
        ] {
            let err = plan(encrypted.as_bytes(), DefaultMatch::Domain)
                .err()
                .unwrap();
            assert!(format!("{err}").contains("暗号化された書き出し"), "{err}");
            assert!(format!("{err}").contains("bw export --format json"));
        }
        let err = plan(br#"{"version": 1}"#, DefaultMatch::Domain)
            .err()
            .unwrap();
        assert!(format!("{err}").contains("items"), "{err}");

        // 型の誤りのメッセージに値を出さない（serde_json は値を含めることがある）。
        let bad = r#"{"encrypted": false, "items": [{"type": "SECRETVALUE", "name": "x"}]}"#;
        let err = plan(bad.as_bytes(), DefaultMatch::Domain).err().unwrap();
        let shown = format!("{err:#} {err:?}");
        assert!(!shown.contains("SECRETVALUE"), "{shown}");
        assert!(shown.contains("行"), "{shown}");
        let broken = r#"{"items": [{"type": 1, "name": "SECRETVALUE"#;
        let shown = format!(
            "{:#}",
            plan(broken.as_bytes(), DefaultMatch::Domain).err().unwrap()
        );
        assert!(!shown.contains("SECRETVALUE"), "{shown}");
    }

    #[test]
    fn reprompt_default_match_and_shown_names() {
        let json = r#"{"encrypted": false, "items": [
          {"type": 1, "name": "bad\u001b[2Kname\n", "reprompt": 1,
           "login": {"password": "dummy", "uris": [{"uri": "https://x.example.com", "match": null},
                                                    {"uri": "https://y.example.com", "match": 0}]}}]}"#;
        let p = plan(json.as_bytes(), DefaultMatch::Domain).unwrap();
        let item = &p.items[0].payload;
        assert_eq!(get(item, "url").field_type, FieldType::Url);
        assert!(p.warnings.iter().any(|n| n.reason.contains("再確認")));
        assert!(!p.warnings.iter().any(|n| n.reason.contains("照合方式")));

        // 既定の照合方式を変えていたなら、指定の無い URL だけを text にする。
        let p = plan(json.as_bytes(), DefaultMatch::Other).unwrap();
        let item = &p.items[0].payload;
        assert_eq!(get(item, "url").field_type, FieldType::Text);
        assert_eq!(get(item, "url-2").field_type, FieldType::Url);
        assert!(p.warnings.iter().any(|n| n.reason.contains("照合方式")));

        // 端末に出す名前は制御文字をエスケープする。タイトルには使えない文字を残さない。
        let shown_name = shown(&p.items[0].name);
        assert!(!shown_name.chars().any(char::is_control), "{shown_name:?}");
        assert!(shown_name.contains("\\u{1b}"), "{shown_name:?}");
        let mut items = p.items;
        assign_titles(&mut items);
        crate::uri::validate_segment(crate::uri::Segment::Item, &items[0].payload.title).unwrap();
    }

    /// 数・配列・オブジェクトの位置に文字列が来ても、値を読まずに断る。
    #[test]
    fn strings_in_non_string_positions_are_refused() {
        for bad in [
            r#""SECRET\nVALUE""#,
            r#"{"encrypted": "SECRET\nVALUE", "items": []}"#,
            r#"{"items": "SECRET\nVALUE"}"#,
            r#"{"items": ["SECRET\nVALUE"]}"#,
            r#"{"items": [{"type": 1, "login": "SECRET\nVALUE"}]}"#,
            r#"{"items": [{"type": 1, "login": {"uris": ["SECRET\nVALUE"]}}]}"#,
            r#"{"items": [{"type": 3, "card": "SECRET\nVALUE"}]}"#,
            r#"{"items": [{"type": 3, "card": {"number": ["SECRET\nVALUE"]}}]}"#,
            r#"{"items": [{"type": 3, "card": {"expMonth": {"v": "SECRET\nVALUE"}}}]}"#,
            r#"{"items": [{"type": 1, "fields": [{"type": "SECRET\nVALUE"}]}]}"#,
            r#"{"items": [{"type": 1, "reprompt": "SECRET\nVALUE"}]}"#,
        ] {
            let err = plan(bad.as_bytes(), DefaultMatch::Domain).err().unwrap();
            let text = format!("{err:#} {err:?}");
            assert!(!text.contains("SECRET"), "{bad}: {text}");
        }
    }

    #[test]
    fn many_same_names_get_distinct_titles() {
        let mut items: Vec<Planned> = ["a b", "a-b", "a b", "a-b-2", "a b"]
            .iter()
            .map(|n| Planned {
                name: Zeroizing::new((*n).to_owned()),
                folder: None,
                payload: ItemPayload::new("login", String::new()),
                refs: Vec::new(),
                ref_dropped: Vec::new(),
            })
            .collect();
        assign_titles(&mut items);
        let titles: Vec<&str> = items.iter().map(|i| i.payload.title.as_str()).collect();
        assert_eq!(titles, ["a-b", "a-b-2", "a-b-3", "a-b-2-2", "a-b-4"]);
    }

    #[test]
    fn sanitizes_names() {
        assert_eq!(sanitize("  GitHub (work) ", "item"), "GitHub-work");
        assert_eq!(sanitize("a/b\\c", "item"), "a-b-c");
        assert_eq!(sanitize("日本語 の 名前", "item"), "日本語-の-名前");
        assert_eq!(sanitize("..", "item"), "item");
        assert_eq!(sanitize("!!!", "item"), "item");
        assert_eq!(sanitize("api.v1_x", "item"), "api.v1_x");
        for s in ["GitHub (work)", "a/b", "日本語 の 名前", "", "-x-"] {
            let out = sanitize(s, "item");
            crate::uri::validate_segment(crate::uri::Segment::Item, &out).unwrap();
        }
    }

    #[test]
    fn reads_files_within_the_limit() {
        let dir = crate::testing::TempDir::new();
        let path = dir.path().join("export.json");
        std::fs::write(&path, SAMPLE).unwrap();
        assert_eq!(read_file(&path).unwrap().as_slice(), SAMPLE.as_bytes());
        let missing = dir.path().join("none.json");
        assert!(read_file(&missing).is_err());
        // ディレクトリなど、通常のファイルでないものは読まない。
        assert!(read_file(dir.path()).is_err());
    }
}
