//! `serk vault` と `serk item` の各操作。
//!
//! 読み取りはローカルのキャッシュから行う。書き込みはオンラインのときだけで、先に同期して
//! 最新の版（`If-Match`）を得てから送り、終わったらもう一度同期してキャッシュを合わせる。
//!
//! 秘密の値は引数で受け取らない。フィールドの値は、端末なら画面に出さずに聞き、
//! 端末でなければ標準入力から読む（値が 1 つなら全体、2 つ以上なら 1 行ずつ）。

use std::io::{IsTerminal as _, Write};
use std::path::Path;

use anyhow::Context as _;
use base64::Engine as _;
use serk_core::{Field, FieldType, ItemPayload, Section};
use zeroize::{Zeroize as _, Zeroizing};

use crate::api::ItemDto;
use crate::keys::{AgentKeys, Keys};
use crate::session::{self, Ctx};
use crate::state::{Account, CachedVault, Verified};
use crate::store::{Found, Store, find_field};

/// フィールドの指定（`NAME[:TYPE]`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSpec {
    pub name: String,
    pub field_type: FieldType,
}

impl std::str::FromStr for FieldSpec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (name, ty) = match s.rsplit_once(':') {
            Some((n, t)) => (n, Some(t)),
            None => (s, None),
        };
        crate::uri::validate_segment(crate::uri::Segment::Field, name)
            .map_err(|e| e.to_string())?;
        let field_type = match ty {
            None | Some("hidden") => FieldType::Hidden,
            Some("text") => FieldType::Text,
            Some("url") => FieldType::Url,
            Some("totp") => FieldType::Totp,
            Some("multiline") => FieldType::Multiline,
            Some("ssh_key") => FieldType::SshKey,
            Some(_) => {
                return Err(
                    "型は hidden・text・url・totp・multiline・ssh_key のどれかです".to_owned(),
                );
            }
        };
        Ok(Self {
            name: name.to_owned(),
            field_type,
        })
    }
}

/// ログインの種類（サイトのログイン情報）の `kind`。
pub const KIND_LOGIN: &str = "login";

/// `--field` が 1 つも無いときの、ログインの種類の既定のフィールド（ユーザー名・パスワード・URL）。
/// URL を複数持つときは、`--field url:url --field url-2:url` のように型 `url` のフィールドを足す。
fn login_default_fields() -> Vec<FieldSpec> {
    [
        ("username", FieldType::Text),
        ("password", FieldType::Hidden),
        ("url", FieldType::Url),
    ]
    .into_iter()
    .map(|(name, field_type)| FieldSpec {
        name: name.to_owned(),
        field_type,
    })
    .collect()
}

/// 作るときに値を入力するフィールド。ログインの種類で、指定が無く、標準入力が端末のときだけ
/// 既定のフィールドにする（パイプのときは、従来どおり標準入力を読まずに空のアイテムを作る）。
fn create_fields(
    kind: &str,
    fields: &[FieldSpec],
    generate: &[GenerateSpec],
    interactive: bool,
) -> Vec<FieldSpec> {
    if kind == KIND_LOGIN && interactive && fields.is_empty() && generate.is_empty() {
        login_default_fields()
    } else {
        fields.to_vec()
    }
}

/// ランダム値の指定（`NAME[:LEN]`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerateSpec {
    pub name: String,
    pub len: usize,
}

impl std::str::FromStr for GenerateSpec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (name, len) = match s.rsplit_once(':') {
            Some((n, l)) => (
                n,
                l.parse::<usize>()
                    .ok()
                    .filter(|l| (8..=256).contains(l))
                    .ok_or("長さは 8〜256 の数で書いてください")?,
            ),
            None => (s, 32),
        };
        crate::uri::validate_segment(crate::uri::Segment::Field, name)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            name: name.to_owned(),
            len,
        })
    }
}

/// 英大文字・小文字・数字のランダムな文字列（偏りが出ないよう、棄却法で選ぶ）。
pub fn random_value(len: usize) -> anyhow::Result<Zeroizing<String>> {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = Zeroizing::new(String::with_capacity(len));
    let mut buf = Zeroizing::new([0u8; 64]);
    while out.len() < len {
        getrandom::getrandom(buf.as_mut()).map_err(|_| anyhow::anyhow!("乱数を取れません"))?;
        for &b in buf.iter() {
            // 62 × 4 = 248 未満だけを使う。
            if b < 248 && out.len() < len {
                out.push(char::from(CHARS[usize::from(b % 62)]));
            }
        }
    }
    Ok(out)
}

/// 標準入力から読む値の合計の上限（バイト）。
pub const MAX_STDIN: usize = 1024 * 1024;

/// 標準入力を、プロセスで共有するバッファを通さずに読むためのハンドル。
///
/// `std::io::stdin()` は読んだ内容を内部のバッファに写し、そのバッファはゼロ化されない。
fn unbuffered_stdin() -> anyhow::Result<std::fs::File> {
    #[cfg(unix)]
    let owned = {
        use std::os::fd::AsFd as _;
        std::io::stdin().as_fd().try_clone_to_owned()
    };
    #[cfg(windows)]
    let owned = {
        use std::os::windows::io::AsHandle as _;
        std::io::stdin().as_handle().try_clone_to_owned()
    };
    Ok(std::fs::File::from(owned.context("標準入力を読めません")?))
}

/// `limit` バイトまで読む。超えていれば、何も返さずにエラーにする（切り詰めて保存しないため）。
///
/// 上限より 1 バイト多く読んで確かめる。バッファは先に `limit + 1` を確保し、確保し直さない。
pub fn read_limited(
    mut input: impl std::io::Read,
    limit: usize,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    // `read_to_end` は末尾をスタックの一時バッファに読むことがあるので、ゼロ化する領域へ直接読む。
    let mut all = Zeroizing::new(vec![0u8; limit + 1]);
    let mut filled = 0;
    while filled < all.len() {
        match input.read(&mut all[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("標準入力を読めません"),
        }
    }
    // 読んでいない部分はゼロのままなので、切り詰めても値は残らない。
    all.truncate(filled);
    anyhow::ensure!(
        all.len() <= limit,
        "標準入力の値が大きすぎます（{limit} バイトまで）。何も保存していません"
    );
    Ok(all)
}

/// `--field` の値を読む。
fn read_values(ctx: &Ctx, specs: &[FieldSpec]) -> anyhow::Result<Vec<Zeroizing<String>>> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    if std::io::stdin().is_terminal() {
        return specs
            .iter()
            .map(|s| Ok(ctx.prompter.hidden(&format!("{} の値: ", s.name))?))
            .collect();
    }
    let all = read_limited(unbuffered_stdin()?, MAX_STDIN)?;
    let text = std::str::from_utf8(&all)
        .map_err(|_| anyhow::anyhow!("標準入力が UTF-8 ではありません"))?;
    if specs.len() == 1 {
        let v = text.strip_suffix('\n').unwrap_or(text);
        let v = v.strip_suffix('\r').unwrap_or(v);
        return Ok(vec![Zeroizing::new(v.to_owned())]);
    }
    let lines: Vec<&str> = text.lines().collect();
    anyhow::ensure!(
        lines.len() >= specs.len(),
        "標準入力の行が足りません（--field が {} 個、行が {} 行）",
        specs.len(),
        lines.len()
    );
    Ok(lines
        .iter()
        .take(specs.len())
        .map(|l| Zeroizing::new((*l).to_owned()))
        .collect())
}

/// 既定のセクション（名前が空）のフィールドを置き換えるか足す。
fn set_field(payload: &mut ItemPayload, name: &str, value: &str, ty: Option<FieldType>) {
    for section in &mut payload.sections {
        if let Some(f) = section.fields.iter_mut().find(|f| f.name == name) {
            // 古い値は、容量の全体をゼロ化してから捨てる（`clear` は中身を消さず、
            // 長い値を足すと古い領域がそのまま解放されるため）。
            f.value.zeroize();
            f.value = value.to_owned();
            if let Some(ty) = ty {
                f.field_type = ty;
            }
            return;
        }
    }
    let field = Field {
        name: name.to_owned(),
        value: value.to_owned(),
        field_type: ty.unwrap_or(FieldType::Hidden),
        protected: false,
        extra: Default::default(),
    };
    match payload.sections.iter_mut().find(|s| s.name.is_empty()) {
        Some(s) => s.fields.push(field),
        None => payload.sections.insert(
            0,
            Section {
                name: String::new(),
                fields: vec![field],
                extra: Default::default(),
            },
        ),
    }
}

fn remove_field(payload: &mut ItemPayload, name: &str) -> bool {
    let mut removed = false;
    for s in &mut payload.sections {
        let before = s.fields.len();
        s.fields.retain(|f| f.name != name);
        removed |= s.fields.len() != before;
    }
    payload
        .sections
        .retain(|s| !s.fields.is_empty() || !s.name.is_empty());
    removed
}

/// 指定どおりにフィールドを書き換える。
fn apply_fields(
    ctx: &Ctx,
    payload: &mut ItemPayload,
    fields: &[FieldSpec],
    generate: &[GenerateSpec],
) -> anyhow::Result<()> {
    let values = read_values(ctx, fields)?;
    for (spec, value) in fields.iter().zip(values.iter()) {
        set_field(payload, &spec.name, value, Some(spec.field_type.clone()));
    }
    for g in generate {
        let value = random_value(g.len)?;
        set_field(payload, &g.name, &value, Some(FieldType::Hidden));
    }
    Ok(())
}

/// 読み取り用の Store を開く。
pub fn open_store(ctx: &Ctx) -> anyhow::Result<(Account, Store)> {
    let account = ctx.home.account()?;
    let cache = session::cache_for_read(ctx, &account)?;
    let keys = session::open_keys(ctx, &account)?;
    Ok((account, Store::new(cache, keys).with_home(ctx.home.clone())))
}

/// 書き込み用：先に同期してから Store を開く。
pub(crate) fn open_for_write(ctx: &Ctx) -> anyhow::Result<(Account, Store)> {
    let account = ctx.home.account()?;
    let (cache, _) = session::sync_now(&ctx.home, &account)?;
    let keys = session::open_keys(ctx, &account)?;
    Ok((account, Store::new(cache, keys).with_home(ctx.home.clone())))
}

/// 変更の API の応答の版番号を、期待した版番号と照らし合わせ、確認済みの版番号に残す。
///
/// 期待した版番号は、自分が暗号化に使った番号（作成・更新）か、復号して確かめた番号
/// （ゴミ箱への移動・復元。中身は変わらない）なので、AAD の検証を通った番号として扱える。
/// 応答の版番号が違えば、サーバが巻き戻した疑いがあるのでエラーにする。保存は同期とは別に
/// 行うので、このあとの同期に失敗しても基準は進む（ADR 0006 の 2.1）。
pub(crate) fn check_response(ctx: &Ctx, expected: i64, item: &ItemDto) -> anyhow::Result<()> {
    ctx.home.note_verified(&[check_revision(expected, item)?])
}

/// 応答の版番号を照らし合わせ、確認済みとして残す版番号を返す（保存は呼び出し側が行う）。
pub(crate) fn check_revision(expected: i64, item: &ItemDto) -> anyhow::Result<Verified> {
    anyhow::ensure!(
        item.revision == expected,
        "サーバの応答のアイテム {} のバージョン番号が {} でした（期待したのは {expected}）。\
         巻き戻しの疑いがあるので、`serk sync` で確認してください",
        item.id,
        item.revision
    );
    Ok(Verified {
        vault_id: item.vault_id.clone(),
        item_id: item.id.clone(),
        revision: item.revision,
        seq: item.version,
    })
}

pub(crate) fn new_id() -> anyhow::Result<String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|_| anyhow::anyhow!("乱数を取れません"))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}

pub(crate) fn after_write(ctx: &Ctx, account: &Account) {
    if let Err(e) = session::sync_now(&ctx.home, account) {
        eprintln!(
            "警告: 書き込みのあとの同期に失敗しました（{}）。`serk sync` を実行してください",
            e.root_cause()
        );
    }
}

pub(crate) fn format_time(ms: i64) -> String {
    // 外部のクレートを使わずに UTC の日時を書く。
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // 1970-01-01 からの日数を暦日に直す（Howard Hinnant の civil_from_days）。
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

// ---------------------------------------------------------------------------
// vault
// ---------------------------------------------------------------------------

/// `serk vault list`：ID・名前・件数と、高機密の印（#125）を、タブ区切りで 1 行ずつ出す。
///
/// 印の列は、印があれば `高機密`、無ければ空、分からなければ（エージェントの方式で、名前を控えた
/// あとに Vault が変わった）`?`。
/// `serk vault list` の 1 行。
pub(crate) struct VaultRow {
    id: String,
    /// 名前が読めなければ `None`。
    name: Option<String>,
    label: String,
    items: usize,
    /// 高機密の印が分からなければ `None`。
    sensitive: Option<bool>,
    /// 名前と印を、預けた鍵で確かめられる。
    can_confirm: bool,
}

pub(crate) fn vault_rows(ctx: &Ctx) -> anyhow::Result<Vec<VaultRow>> {
    let (_, store) = open_store(ctx)?;
    let mut rows = Vec::new();
    for v in store.cache.vaults.values() {
        // `keys()` の借用は文の終わりまで続くので、1 つずつ別の文で読む。
        let name = store.keys().vault_name(v)?;
        let label = store.vault_label(v)?;
        let sensitive = store.keys().vault_sensitive(v)?;
        let can_confirm = store.keys().can_confirm(v);
        rows.push(VaultRow {
            id: v.id.clone(),
            name,
            label,
            items: store.cache.items_in(&v.id, false).count(),
            sensitive,
            can_confirm,
        });
    }
    Ok(rows)
}

/// `serk vault list --json` の形。
pub(crate) fn vault_list_json(rows: &[VaultRow]) -> serde_json::Value {
    serde_json::json!({
        "vaults": rows.iter().map(|v| serde_json::json!({
            "id": v.id,
            "name": v.name,
            "items": v.items,
            "sensitive": v.sensitive,
        })).collect::<Vec<_>>(),
    })
}

pub fn vault_list(ctx: &Ctx, json: bool) -> anyhow::Result<()> {
    let rows = vault_rows(ctx)?;
    let (unconfirmed, unusable): (Vec<_>, Vec<_>) = rows
        .iter()
        .filter(|v| v.sensitive.is_none())
        .partition(|v| v.can_confirm);
    if json {
        println!("{}", vault_list_json(&rows));
    } else {
        for v in &rows {
            let mark = match v.sensitive {
                Some(true) => "高機密",
                Some(false) => "",
                None => "?",
            };
            println!("{}\t{}\t{} 件\t{mark}", v.id, v.label, v.items);
        }
    }
    if !unconfirmed.is_empty() {
        let ids: Vec<_> = unconfirmed.iter().map(|v| v.id.clone()).collect();
        session::notify(&crate::keys::refresh_guide(&ids));
    }
    if !unusable.is_empty() {
        let account = ctx.home.account()?;
        let selects =
            account.approval_login || account.agent.as_ref().is_some_and(|a| a.selects_vaults());
        session::notify(&format!(
            "このデバイスで鍵を使えない Vault が {} 個あります（{}）。使う場合は {} を実行してください",
            unusable.len(),
            if json {
                "\"sensitive\": null"
            } else {
                "? の行"
            },
            if selects {
                "`serk agent deposit-vault <Vault ID>`"
            } else {
                "`serk unlock`"
            }
        ));
    }
    Ok(())
}

/// `serk vault refresh`：Vault の今の名前と高機密の印を、預けた鍵で確かめて控える。サーバには書き込まない。
///
/// 毎回の承認の Vault では、承認の画面が出る。手元のキャッシュの名前は古いかもしれないので、必ず先に
/// 同期し、同期できなければ確かめずに止める。
pub fn vault_refresh(ctx: &Ctx, vault: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !ctx.no_sync,
        "Vault の今の名前を確認するには、サーバとの同期が必要です。--no-sync を付けずに実行してください"
    );
    let (_, store) =
        open_for_write(ctx).context("サーバと同期できないので、Vault の名前を確認していません")?;
    let v = store.vault(Some(vault))?;
    let name = match store.into_keys() {
        Keys::Agent(mut agent) => {
            let (metadata, saved) = agent.confirm_metadata(&v)?;
            saved.context("このデバイスに Vault の名前と高機密の設定を保存できませんでした")?;
            metadata.name.clone()
        }
        // 鍵束の方式では、名前を控えずに毎回読む。
        mut local => local.vault_name(&v)?.unwrap_or_else(|| v.id.clone()),
    };
    println!(
        "Vault の名前を確認しました: {}",
        crate::policy_marks::named(&name, &v.id)
    );
    Ok(())
}

/// Vault の名前が、ほかの Vault（`except` を除く）と重ならないか。
pub(crate) fn ensure_vault_name_free(
    store: &Store,
    name: &str,
    except: Option<&str>,
) -> anyhow::Result<()> {
    for v in store.cache.vaults.values() {
        if Some(v.id.as_str()) == except {
            continue;
        }
        anyhow::ensure!(
            store.keys().vault_name(v)?.as_deref() != Some(name),
            "同じ名前の Vault があります（{}）",
            v.id
        );
    }
    Ok(())
}

pub fn vault_create(
    ctx: &Ctx,
    name: &str,
    description: &str,
    sensitive: bool,
) -> anyhow::Result<()> {
    vault_create_with_approval(ctx, name, description, sensitive, false)
}

pub(crate) fn vault_create_with_approval(
    ctx: &Ctx,
    name: &str,
    description: &str,
    sensitive: bool,
    require_windows_hello: bool,
) -> anyhow::Result<()> {
    crate::uri::validate_segment(crate::uri::Segment::Vault, name)
        .map_err(|e| anyhow::anyhow!("Vault の名前: {e}"))?;
    let _creation_guard = ctx.home.lock_vault_creation()?;
    if crate::vault_creation::create_if_supported(
        ctx,
        &ctx.home.account()?,
        name,
        description,
        sensitive,
    )? {
        return Ok(());
    }
    anyhow::ensure!(
        !require_windows_hello,
        "Windows Hello による Vault の作成を利用できません"
    );
    let (mut account, store) = open_for_write(ctx)?;
    ensure_vault_name_free(&store, name, None)?;
    let id = new_id()?;
    // エージェントの方式では、サーバに作る前に、新しい Vault への書き込みを承認させる
    // （拒否されたら作らない）。
    store.keys().authorize_new_vault(&id)?;
    let cache = store.cache.clone();
    drop(store);
    let current = session::master_key(ctx, &mut account, &cache)?;
    // 版 1 は Master Key、版 2 は Account Key でラップする（ADR 0017 の 1）。
    let wrap = current.wrap_key()?;
    let vk = serk_core::generate_vault_key().map_err(|e| anyhow::anyhow!("{e}"))?;
    let wrapped = wrap.wrap_vault_key(&id, 1, &vk)?;
    let meta = serk_core::encrypt_vault_metadata(
        &vk,
        &id,
        &serk_core::VaultMetadata {
            name: name.to_owned(),
            description: description.to_owned(),
            sensitive,
            extra: Default::default(),
        },
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    session::with_api(&ctx.home, &account, |api| {
        api.create_vault(
            &id,
            &meta.to_string(),
            &wrapped.to_string(),
            &wrap.binding(),
        )
    })?;
    after_write(ctx, &account);
    // エージェントの方式では、新しい Vault の鍵を預ける。
    let cache = ctx.home.load_cache()?;
    session::deposit_vault_keys(ctx, &mut account, &current.masters, &cache, Some(&id))
        .context(session::DEPOSIT_LEFT)?;
    println!(
        "Vault を作りました: {name}（{id}）{}",
        if sensitive { "。高機密" } else { "" }
    );
    if sensitive {
        policy_hint(&id, true);
    }
    Ok(())
}

/// 高機密の印を変えたあとの案内（守りはポリシーで行う。ADR 0004）。
fn policy_hint(vault_id: &str, sensitive: bool) {
    if sensitive {
        eprintln!(
            "Windows サービスを使うデバイスでは、`{}` を実行するまで、毎回の承認になりません",
            crate::policy_marks::apply_command(&[vault_id.to_owned()])
        );
    } else {
        eprintln!(
            "高機密の設定を解除しても、Windows サービスの毎回の承認は残ります。やめるには、policy.json を用意して \
             `serk agent set-policy --from-marks <policy.json> --allow-downgrade` を実行してください"
        );
    }
}

/// `serk vault edit <vault> [--name <名前>] [--sensitive | --no-sensitive]`：Vault の名前と
/// 高機密の印を変える（#125）。説明は変えない。
///
/// メタデータは Vault Key で暗号化し直して送る（サーバには暗号文だけを渡す）。編集を始めたときの
/// Vault の版を `If-Match` で送り、ほかの端末が先に変えていれば 409 で断られる。
pub fn vault_edit(
    ctx: &Ctx,
    vault: &str,
    new_name: Option<&str>,
    sensitive: Option<bool>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        new_name.is_some() || sensitive.is_some(),
        "変える内容を指定してください（--name・--sensitive・--no-sensitive）"
    );
    if let Some(n) = new_name {
        crate::uri::validate_segment(crate::uri::Segment::Vault, n)
            .map_err(|e| anyhow::anyhow!("Vault の名前: {e}"))?;
    }
    let (mut account, store) = open_for_write(ctx)?;
    let v = store.vault(Some(vault))?;
    if let Some(n) = new_name {
        ensure_vault_name_free(&store, n, Some(&v.id))?;
    }
    enum EditKey {
        Local(serk_core::SymmetricKey),
        Agent(Box<AgentKeys>),
    }
    let mut key = if account.mode == crate::state::Mode::Keyring {
        let cache = store.cache.clone();
        drop(store);
        let current = session::master_key(ctx, &mut account, &cache)?;
        EditKey::Local(crate::keys::open_vault_key_any(
            Some(&ctx.home),
            &current.masters,
            &v,
        )?)
    } else {
        let Keys::Agent(agent) = store.into_keys() else {
            anyhow::bail!("Windows サービスの鍵を取り出せません");
        };
        EditKey::Agent(agent)
    };
    let mut meta = match &mut key {
        EditKey::Local(key) => crate::keys::decrypt_vault_meta(key, &v)?,
        EditKey::Agent(agent) => {
            // 端末の控えを保存できない状態なら、サーバを更新する前に止める。
            let (meta, saved) = agent.confirm_metadata(&v)?;
            saved.with_context(|| {
                format!(
                    "このデバイスに Vault {} の名前と高機密の設定を保存できないので、変更していません",
                    v.id
                )
            })?;
            meta
        }
    };
    let mark_changed = sensitive.is_some_and(|s| s != meta.sensitive);
    let changed = new_name.is_some_and(|n| n != meta.name) || mark_changed;
    // 変えなかったときの控えは、名前を確かめたときに保存してある。
    let mut saved = !changed;
    let updated = if changed {
        if let Some(n) = new_name {
            n.clone_into(&mut meta.name);
        }
        if let Some(s) = sensitive {
            meta.sensitive = s;
        }
        let mut prepared = None;
        // エージェントによる暗号化の時点で、対象 Vault への書き込みの承認を求める。
        let env = match &mut key {
            EditKey::Local(key) => serk_core::encrypt_vault_metadata(key, &v.id, &meta)
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .to_string(),
            EditKey::Agent(agent) => {
                let env = agent.encrypt_vault_metadata(&v, &meta)?;
                // 新しい名前の一覧も先に封印する。サーバを更新したあとは、エージェントを使わない。
                prepared = agent
                    .prepare_metadata(&ctx.home, &account, &v, &meta)
                    .context(
                        "このデバイスに新しい名前と高機密の設定を保存できないので、変更していません",
                    )?;
                env
            }
        };
        let mut updated = CachedVault::from(session::with_api(&ctx.home, &account, |api| {
            api.update_vault(&v.id, v.version, &env, v.key_epoch)
        })
        .context("Vault を更新できません（ほかのデバイスで変更されていれば、`serk sync` のあとにやり直してください）")?);
        if let EditKey::Agent(agent) = &mut key {
            anyhow::ensure!(
                updated.id == v.id
                    && updated.generation == v.generation
                    && updated.key_epoch == v.key_epoch
                    && updated.wrapped_key == v.wrapped_key
                    && updated.wrapping == v.wrapping
                    && updated.account_key_id == v.account_key_id
                    && updated.version > v.version
                    && updated.encrypted_metadata == env,
                "Vault の更新結果を確認できませんでした。`serk sync` で確認してください"
            );
            // 更新の応答には、署名鍵の一覧と受取先の鍵が入らない。ラップは変わっていないので引き継ぐ。
            updated.account_encryption.clone_from(&v.account_encryption);
            updated.creator_registry.clone_from(&v.creator_registry);
            if let Some(prepared) = prepared {
                // 保存できなければ、このあとの控えの保存でやり直す。
                saved = agent
                    .commit_metadata(&ctx.home, &account, prepared, &updated)
                    .unwrap_or(false);
            }
        }
        after_write(ctx, &account);
        updated
    } else {
        v
    };
    // サーバ側は更新できても端末の控えは保存できないことがある。同じ編集を ID でやり直せば
    // サーバへの書き込みは繰り返さず、控えだけを更新できる。
    if let (EditKey::Agent(agent), false) = (&mut key, saved) {
        let remembered = agent
            .remember_vault_metadata(&ctx.home, &account, &updated, &meta)
            .with_context(|| {
                format!(
                    "サーバには変更が反映されていますが、このデバイスに名前と高機密の設定を保存できませんでした。Vault ID {} で同じ編集をやり直してください",
                    updated.id
                )
            });
        if remembered.is_err() && mark_changed {
            policy_hint(&updated.id, meta.sensitive);
        }
        remembered?;
    }
    if !changed {
        println!("変更はありません。");
        return Ok(());
    }
    println!(
        "Vault を更新しました: {}（{}）{}",
        meta.name,
        updated.id,
        if meta.sensitive { "。高機密" } else { "" }
    );
    if mark_changed {
        policy_hint(&updated.id, meta.sensitive);
    }
    Ok(())
}

use crate::api::ROTATION_BODY_LIMIT;
/// 切り替えが「そろっていない」で断られたとき、送り直して切り替え直す回数の上限。
const ROTATION_ROUNDS: usize = 5;

/// `serk vault rotate-key`：Vault Key を新しい鍵に替え、中身を暗号化し直す（ADR 0013）。
///
/// 保留中のローテーション（途中で止まったもの）があれば続きから行う。`abort` なら取りやめる。
/// 切り替えるまでは、今の鍵と暗号文がサーバに正のまま残るので、どこで止まっても失われない。
pub fn vault_rotate_key(ctx: &Ctx, name: &str, abort: bool) -> anyhow::Result<()> {
    let (mut account, store) = open_for_write(ctx)?;
    let v = store.vault(Some(name))?;
    let label = store.vault_label(&v)?;
    // エージェントの方式では、Vault への書き込みとして承認させる。取りやめも、送り済みの
    // 暗号文と保留中の鍵を捨てる書き込みなので、同じく承認させる。
    store.keys().authorize_new_vault(&v.id)?;
    if abort {
        session::with_api(&ctx.home, &account, |api| api.abort_rotation(&v.id, None))?;
        println!("Vault {label} の鍵のローテーションを中止しました");
        return Ok(());
    }
    let cache = store.cache.clone();
    drop(store);
    let current = session::master_key(ctx, &mut account, &cache)?;
    // 今の鍵は、その Vault をラップした鍵で開く。新しい鍵は、今の世代で新しく書く包み方（版 1 は
    // Master Key、版 2 は Account Key、Account Key の作り直しの途中なら保留の Account Key）で包む。
    let old = crate::keys::open_vault_key_any(Some(&ctx.home), &current.masters, &v)?;
    let done = rotate_vault(ctx, &account, current.wrap_key()?, &v, &old)?;
    // エージェントの方式では、同期で新しい鍵を取り込めたときだけ預け直す。同期に失敗した
    // キャッシュには古い鍵が残っているので、それを預け直さない（預ける前の照合でも断る）。
    match session::sync_now(&ctx.home, &account) {
        Ok((cache, _)) => {
            session::deposit_vault_keys(ctx, &mut account, &current.masters, &cache, None)
                .context(session::DEPOSIT_LEFT)?
        }
        Err(e) => eprintln!(
            "警告: 切り替えのあとの同期に失敗しました（{}）。`serk sync` を実行してください。\
             Windows サービスの方式では、そのあと `serk unlock` で新しい鍵を保存し直してください",
            e.root_cause()
        ),
    }
    println!(
        "Vault {label} の鍵をローテーションしました（鍵の世代 {}）",
        done.key_epoch
    );
    Ok(())
}

/// 1 つの Vault の鍵をローテーションする（ADR 0013）。保留中のローテーションが今の Vault のもので、
/// 新しい鍵を `wrap` で開ければ続きから行い、そうでなければ始め直す。`old` は今の Vault Key。
pub(crate) fn rotate_vault(
    ctx: &Ctx,
    account: &Account,
    wrap: crate::masterkdf::WrapKey<'_>,
    v: &CachedVault,
    old: &serk_core::SymmetricKey,
) -> anyhow::Result<crate::api::VaultDto> {
    let next_epoch = v.key_epoch.checked_add(1).context("鍵の世代が不正です")?;
    let next_epoch_u = u64::try_from(next_epoch).context("鍵の世代が不正です")?;
    let pending = session::with_api(&ctx.home, account, |api| api.rotation(&v.id))?;
    let (new, rotation_id) = match pending {
        // 途中で止まったものを続ける（始めたあとに Vault が変わっていなければ）。
        Some(p) if p.key_epoch == next_epoch && p.base_version == v.version => {
            let wrapped: serk_core::Envelope = p
                .wrapped_key
                .parse()
                .context("保留中のラップ済み鍵の形式が不正です")?;
            let key = wrap
                .unwrap_vault_key(&v.id, next_epoch_u, &wrapped)
                .map_err(|_| anyhow::anyhow!("保留中の新しい鍵を取り出せません"))?;
            eprintln!(
                "途中で止まったローテーションを続けます（残り {} 件）",
                p.missing.len()
            );
            (key, p.rotation_id)
        }
        _ => {
            let key = serk_core::generate_vault_key().map_err(|e| anyhow::anyhow!("{e}"))?;
            let wrapped = wrap.wrap_vault_key(&v.id, next_epoch_u, &key)?;
            let meta_env: serk_core::Envelope = v
                .encrypted_metadata
                .parse()
                .context("Vault のメタデータの形式が不正です")?;
            let meta = serk_core::decrypt_vault_metadata(old, &v.id, &meta_env)
                .map_err(|_| anyhow::anyhow!("Vault {} のメタデータを復号できません", v.id))?;
            let meta = serk_core::encrypt_vault_metadata(&key, &v.id, &meta)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let begun = session::with_api(&ctx.home, account, |api| {
                api.begin_rotation(
                    &v.id,
                    v.version,
                    next_epoch,
                    &wrapped.to_string(),
                    &meta.to_string(),
                    &wrap.binding(),
                )
            })?;
            (key, begun.rotation_id)
        }
    };
    run_rotation(ctx, account, wrap, v, old, &new, &rotation_id, next_epoch)
}

/// ローテーションの残りを送り、切り替える（`vault_rotate_key` と、第 2 段の切り替えの前の片付け）。
///
/// 最新の中身を取り直し、足りないアイテムを暗号化し直して送り、切り替える。切り替えの応答を
/// 確かめ、鍵の世代を確認済みとして残す（このあとの同期の成否にかかわらない）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_rotation(
    ctx: &Ctx,
    account: &Account,
    wrap: crate::masterkdf::WrapKey<'_>,
    v: &CachedVault,
    old: &serk_core::SymmetricKey,
    new: &serk_core::SymmetricKey,
    rotation_id: &str,
    next_epoch: i64,
) -> anyhow::Result<crate::api::VaultDto> {
    let rotation_id = rotation_id.to_owned();
    let mut committed = None;
    for _ in 0..ROTATION_ROUNDS {
        // 最新の中身を取り直し、足りないアイテムを暗号化し直して送る。
        let (cache, _) = session::sync_now(&ctx.home, account)?;
        let vault = cache
            .vaults
            .get(&v.id)
            .context("Vault が見つかりません（削除されました）")?
            .clone();
        anyhow::ensure!(
            vault.key_epoch == v.key_epoch && vault.version == v.version,
            "ローテーションのあいだに Vault が変わりました。もう一度実行してください"
        );
        let status = session::with_api(&ctx.home, account, |api| api.rotation(&v.id))?
            .context("保留中のローテーションが中止されました")?;
        anyhow::ensure!(
            status.rotation_id == rotation_id,
            "ほかのデバイスがこの Vault の鍵のローテーションを始め直しました。もう一度実行してください"
        );
        stage_items(
            ctx,
            account,
            &cache,
            &vault,
            &rotation_id,
            old,
            new,
            &status.missing,
        )?;
        match session::with_api(&ctx.home, account, |api| {
            api.commit_rotation(&v.id, vault.version, &rotation_id)
        }) {
            Ok(done) => {
                committed = Some(done);
                break;
            }
            Err(e) if format!("{e:#}").contains("rotation_incomplete") => continue,
            Err(e) => {
                // パスキーのあるアカウントで、step-up の時間（5 分）が過ぎた。CLI は確かめ直せないので、
                // 確定できないローテーションを残さずに取りやめる（取りやめには step-up が要らない。#199）。
                if step_up_required(&e) {
                    let _ = session::with_api(&ctx.home, account, |api| {
                        api.abort_rotation(&v.id, Some(&rotation_id))
                    });
                }
                return Err(e);
            }
        }
    }
    let done = committed.context(
        "ローテーションのあいだにアイテムが変わり続けたので、切り替えられませんでした。もう一度実行してください（続きから行います）",
    )?;
    // 応答を確かめ、鍵の世代を確認済みとして残す（このあとの同期の成否にかかわらない）。
    check_committed(&ctx.home, &done, &v.id, next_epoch, wrap, new)?;
    Ok(done)
}

/// 切り替えの応答が、頼んだ Vault・次の鍵の世代で、ラップ済み鍵から今回の新しい鍵を
/// 取り出せることを確かめる（[`crate::keys::accept_committed_key`]）。今回の新しい鍵と一致した
/// ときだけ、その鍵の世代を確認済みとして残す（ADR 0013）。
pub(crate) fn check_committed(
    home: &crate::state::Home,
    done: &crate::api::VaultDto,
    vault_id: &str,
    next_epoch: i64,
    wrap: crate::masterkdf::WrapKey<'_>,
    new: &serk_core::SymmetricKey,
) -> anyhow::Result<()> {
    let bad = || {
        anyhow::anyhow!(
            "サーバの切り替えの応答が、頼んだローテーションと合いません（Vault {vault_id}、鍵の世代 {next_epoch}）。\
             `serk sync` で確認してください"
        )
    };
    if done.id != vault_id || done.key_epoch != next_epoch {
        return Err(bad());
    }
    let committed = CachedVault::from(done.clone());
    crate::keys::accept_committed_key(Some(home), wrap, &committed, new).map_err(|_| bad())
}

/// 足りないアイテムの現行と履歴を、古い鍵で復号して新しい鍵で暗号化し直し、送る。
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_items(
    ctx: &Ctx,
    account: &Account,
    cache: &crate::state::Cache,
    vault: &CachedVault,
    rotation_id: &str,
    old: &serk_core::SymmetricKey,
    new: &serk_core::SymmetricKey,
    missing: &[String],
) -> anyhow::Result<()> {
    // 送るまとまりは、JSON 本文のバイト数で分ける。
    let mut batcher = crate::api::RotationBatcher::new(rotation_id, ROTATION_BODY_LIMIT)?;
    let send = |pieces: Vec<crate::api::RotationPiece>| {
        session::with_api(&ctx.home, account, |api| {
            api.stage_rotation(&vault.id, rotation_id, &pieces)
        })
        .map(|_| ())
    };
    let mut push = |piece: crate::api::RotationPiece| {
        if let Some(full) = batcher.push(piece)? {
            send(full)?;
        }
        anyhow::Ok(())
    };
    for id in missing {
        // 同期のあとで消えたアイテムは、サーバの「足りない」からも外れる。
        let Some(item) = cache.item(&vault.id, id) else {
            continue;
        };
        let revision = u64::try_from(item.revision).context("バージョンの番号が不正です")?;
        let env: serk_core::Envelope = item
            .encrypted_payload
            .parse()
            .context("暗号文の形式が不正です")?;
        let payload =
            serk_core::decrypt_item(old, &vault.id, id, revision, &env).map_err(|_| {
                anyhow::anyhow!(
                    "アイテム {id}（バージョン {revision}）を復号できないので、暗号化し直せません"
                )
            })?;
        // 履歴はページに分けて取り、暗号化し直した分から送る（1 つの応答を大きくしないため）。
        // 同期のあとで完全削除された（404）アイテムは飛ばす。消えたアイテムは、サーバの
        // 切り替えの条件からも外れる（途中まで送ったかけらも、切り替えでは使われない）。
        let mut before = None;
        let mut first = true;
        loop {
            let (page, more) = match session::with_api(&ctx.home, account, |api| {
                api.revisions_page(&vault.id, id, before, crate::api::REVISIONS_PAGE)
            }) {
                Ok(r) => r,
                Err(e)
                    if matches!(
                        e.downcast_ref::<crate::api::ApiError>(),
                        Some(crate::api::ApiError::Status { status: 404, .. })
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(e),
            };
            if first {
                first = false;
                let re = serk_core::encrypt_item(new, &vault.id, id, revision, &payload)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                push(crate::api::RotationPiece {
                    id: id.clone(),
                    version: item.version,
                    revision_number: None,
                    encrypted_payload: re.to_string(),
                })?;
            }
            for r in &page {
                let n = u64::try_from(r.revision_number).context("バージョンの番号が不正です")?;
                let env: serk_core::Envelope = r
                    .encrypted_payload
                    .parse()
                    .context("暗号文の形式が不正です")?;
                let p = serk_core::decrypt_item_revision(old, &vault.id, id, n, &env).map_err(
                    |_| anyhow::anyhow!("アイテム {id} の履歴（バージョン {n}）を復号できません"),
                )?;
                let re = serk_core::encrypt_item_revision(new, &vault.id, id, n, &p)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                push(crate::api::RotationPiece {
                    id: id.clone(),
                    version: item.version,
                    revision_number: Some(r.revision_number),
                    encrypted_payload: re.to_string(),
                })?;
            }
            match page.last() {
                Some(last) if more => before = Some(last.revision_number),
                _ => break,
            }
        }
    }
    drop(push);
    if let Some(rest) = batcher.finish() {
        send(rest)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// item
// ---------------------------------------------------------------------------

pub struct GetOptions {
    pub field: Option<String>,
    pub reveal: bool,
    pub field_names: bool,
    pub include_deleted: bool,
    /// ワンタイムパスワード（型 `totp`）のフィールドの、今のコードだけを出力する。
    pub otp: bool,
}

/// 今の UNIX 時刻（秒）。
fn unix_now() -> anyhow::Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("このデバイスの時計が 1970 年より前になっています")?
        .as_secs())
}

/// アイテムのワンタイムパスワードのフィールドから、`unix_secs` の時点のコードを作る。
///
/// `field` を省くと、型 `totp` のフィールドが 1 つだけのときにそれを使う。エラーには値を含めない
/// （`serk_core::Error::MalformedTotp` は、読めなかった理由だけを持つ）。
pub(crate) fn otp_code(
    p: &ItemPayload,
    field: Option<&str>,
    unix_secs: u64,
) -> anyhow::Result<serk_core::TotpCode> {
    let f = match field {
        Some(name) => {
            let f =
                find_field(p, name).with_context(|| format!("フィールド {name} がありません"))?;
            anyhow::ensure!(
                f.field_type == FieldType::Totp,
                "フィールド {name} はワンタイムパスワード（totp）ではありません"
            );
            f
        }
        None => {
            let mut otps = p
                .sections
                .iter()
                .flat_map(|s| &s.fields)
                .filter(|f| f.field_type == FieldType::Totp);
            let first = otps
                .next()
                .context("このアイテムにはワンタイムパスワード（totp）のフィールドがありません")?;
            anyhow::ensure!(
                otps.next().is_none(),
                "ワンタイムパスワードのフィールドが複数あります。--field で選んでください"
            );
            first
        }
    };
    let totp = serk_core::Totp::parse(&f.value)?;
    Ok(totp.code_at(unix_secs)?)
}

pub fn item_get(
    ctx: &Ctx,
    vault: Option<&str>,
    name: &str,
    opts: &GetOptions,
) -> anyhow::Result<()> {
    item_get_to(&mut std::io::stdout().lock(), ctx, vault, name, opts)
}

/// `item get` の出力を `out` に書く。
pub(crate) fn item_get_to(
    out: &mut impl Write,
    ctx: &Ctx,
    vault: Option<&str>,
    name: &str,
    opts: &GetOptions,
) -> anyhow::Result<()> {
    let (_, store) = open_store(ctx)?;
    let v = store.vault(vault)?;
    let found = store.item(&v, name, opts.include_deleted)?;
    if opts.field_names {
        writeln!(out, "{}", field_names(&found.payload))?;
        return Ok(());
    }
    if opts.otp {
        let code = otp_code(&found.payload, opts.field.as_deref(), unix_now()?)?;
        out.write_all(code.code().as_bytes())?;
        out.write_all(b"\n")?;
        out.flush()?;
        // 残りの秒数は秘密の値ではないので、人が見ているときだけ標準エラーに出す（標準出力はコードだけにする）。
        if std::io::stderr().is_terminal() {
            eprintln!("（次のコードまで {} 秒）", code.remaining());
        }
        return Ok(());
    }
    if let Some(field) = &opts.field {
        let f = find_field(&found.payload, field)
            .with_context(|| format!("フィールド {field} がありません"))?;
        out.write_all(f.value.as_bytes())?;
        out.write_all(b"\n")?;
        return Ok(());
    }
    let p = &found.payload;
    writeln!(out, "ID:        {}", found.item.id)?;
    writeln!(out, "Vault:     {}（{}）", store.vault_label(&v)?, v.id)?;
    writeln!(out, "タイトル:    {}", p.title)?;
    writeln!(out, "種別:        {}", p.kind)?;
    writeln!(out, "バージョン:  {}", found.item.revision)?;
    writeln!(out, "更新:        {}", format_time(found.item.updated_at))?;
    if let Some(d) = found.item.deleted_at {
        writeln!(out, "ゴミ箱:      {}", format_time(d))?;
    }
    if !p.tags.is_empty() {
        writeln!(out, "タグ:        {}", p.tags.join(", "))?;
    }
    writeln!(out, "フィールド:")?;
    for s in &p.sections {
        for f in &s.fields {
            let label = if s.name.is_empty() {
                f.name.clone()
            } else {
                format!("{}.{}", s.name, f.name)
            };
            let concealed = !matches!(f.field_type, FieldType::Text | FieldType::Url);
            let value: &str = if concealed && !opts.reveal {
                "********"
            } else {
                &f.value
            };
            writeln!(out, "  {label} ({}): {value}", f.field_type.as_str())?;
        }
    }
    if !opts.reveal
        && p.sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| !matches!(f.field_type, FieldType::Text | FieldType::Url))
    {
        writeln!(
            out,
            "（隠したフィールドの値は --reveal か --field で表示します）"
        )?;
    }
    if p.sections
        .iter()
        .flat_map(|s| &s.fields)
        .any(|f| f.field_type == FieldType::Totp)
    {
        writeln!(
            out,
            "（ワンタイムパスワードの今のコードは --otp で表示します）"
        )?;
    }
    Ok(())
}

/// `serk item list` の 1 行。フィールドの値やメモは持たない。
pub(crate) struct ItemRow {
    id: String,
    vault_id: String,
    /// Vault の名前が読めなければ `None`。
    vault: Option<String>,
    vault_label: String,
    title: String,
    kind: String,
    tags: Vec<String>,
    deleted_at: Option<i64>,
}

pub(crate) fn item_rows(
    ctx: &Ctx,
    vault: Option<&str>,
    trash: bool,
) -> anyhow::Result<Vec<ItemRow>> {
    let (_, store) = open_store(ctx)?;
    let vaults: Vec<CachedVault> = match vault {
        Some(v) => vec![store.vault(Some(v))?],
        None => store.cache.vaults.values().cloned().collect(),
    };
    let mut rows = Vec::new();
    for v in vaults {
        let name = store.keys().vault_name(&v)?;
        let label = store.vault_label(&v)?;
        for (item, mut meta) in store.items(&v, trash)? {
            if trash != item.deleted_at.is_some() {
                continue;
            }
            rows.push(ItemRow {
                id: item.id.clone(),
                vault_id: v.id.clone(),
                vault: name.clone(),
                vault_label: label.clone(),
                title: core::mem::take(&mut meta.title),
                kind: core::mem::take(&mut meta.kind),
                tags: core::mem::take(&mut meta.tags),
                deleted_at: item.deleted_at,
            });
        }
    }
    Ok(rows)
}

/// `serk item list --json` の形。
pub(crate) fn item_list_json(rows: &[ItemRow]) -> serde_json::Value {
    serde_json::json!({
        "items": rows.iter().map(|i| serde_json::json!({
            "id": i.id,
            "vault_id": i.vault_id,
            "vault": i.vault,
            "title": i.title,
            "kind": i.kind,
            "tags": i.tags,
            "deleted_at": i.deleted_at,
        })).collect::<Vec<_>>(),
    })
}

pub fn item_list(ctx: &Ctx, vault: Option<&str>, trash: bool, json: bool) -> anyhow::Result<()> {
    let rows = item_rows(ctx, vault, trash)?;
    if json {
        println!("{}", item_list_json(&rows));
        return Ok(());
    }
    for i in &rows {
        println!("{}\t{}\t{}", i.id, i.vault_label, i.title);
    }
    Ok(())
}

pub struct EditOptions {
    pub fields: Vec<FieldSpec>,
    pub generate: Vec<GenerateSpec>,
    pub remove: Vec<String>,
    pub title: Option<String>,
    pub kind: Option<String>,
    pub tags: Option<Vec<String>>,
}

pub fn item_create(
    ctx: &Ctx,
    vault: Option<&str>,
    title: &str,
    opts: &EditOptions,
) -> anyhow::Result<()> {
    crate::uri::validate_segment(crate::uri::Segment::Item, title)
        .map_err(|e| anyhow::anyhow!("アイテムのタイトル: {e}"))?;
    let (account, store) = open_for_write(ctx)?;
    let v = store.vault(vault)?;
    ensure_title_free(&store, &v, title, None)?;
    let kind = opts
        .kind
        .clone()
        .unwrap_or_else(|| "secret_bundle".to_owned());
    let fields = create_fields(
        &kind,
        &opts.fields,
        &opts.generate,
        std::io::stdin().is_terminal(),
    );
    let mut payload = ItemPayload::new(kind, title);
    if let Some(tags) = &opts.tags {
        payload.tags = tags.clone();
    }
    apply_fields(ctx, &mut payload, &fields, &opts.generate)?;
    let created = send_new_item(ctx, &account, &store, &v, &payload)?;
    println!("アイテムを作りました: {title}（{}）", created.id);
    Ok(())
}

/// 新しいアイテムを暗号化して送り、キャッシュを合わせる。
fn send_new_item(
    ctx: &Ctx,
    account: &Account,
    store: &Store,
    v: &CachedVault,
    payload: &ItemPayload,
) -> anyhow::Result<ItemDto> {
    let id = new_id()?;
    let env = store.keys().encrypt_item(v, &id, 1, payload)?;
    crate::policy_marks::warn_unprotected(ctx, store, v);
    // サーバの上限（1 件の暗号文の大きさ）を超えるなら、送らずに止める。
    anyhow::ensure!(
        env.len() <= crate::agent::MAX_ENVELOPE,
        "アイテムが大きすぎます（暗号文が {} バイトまで）。複数のアイテムに分けてください。何も保存していません",
        crate::agent::MAX_ENVELOPE
    );
    let created: ItemDto = session::with_api(&ctx.home, account, |api| {
        api.create_item(&v.id, &id, &env, v.generation, v.key_epoch)
    })?;
    check_response(ctx, 1, &created)?;
    after_write(ctx, account);
    Ok(created)
}

/// `.env` の形の内容を読む（`source` が無いか `-` なら標準入力）。
fn read_env_source(source: Option<&Path>) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    match source {
        Some(path) if path != Path::new("-") => {
            let file = std::fs::File::open(path)
                .with_context(|| format!("{} を開けません", path.display()))?;
            read_limited(file, MAX_STDIN)
        }
        _ => {
            anyhow::ensure!(
                !std::io::stdin().is_terminal(),
                "ファイルを指定するか、標準入力に渡してください"
            );
            read_limited(unbuffered_stdin()?, MAX_STDIN)
        }
    }
}

/// `serk import env`：`.env` の形の内容から、変数ごとに隠したフィールドを持つアイテムを 1 つ作る。
///
/// 読めない行が 1 つでもあれば、行の番号と理由だけを出し、何も作らない。値が `op://`・`serk://` の
/// 参照の行も、値を出さずに断る（参照のまま使うなら取り込まずに `serk run --env-file`、取り込みから
/// 外すなら `--skip-line <行番号>`）。
pub fn import_env(
    ctx: &Ctx,
    vault: Option<&str>,
    title: &str,
    source: Option<&Path>,
    skip_line: &[std::num::NonZeroUsize],
) -> anyhow::Result<()> {
    let skipped = skip_line
        .iter()
        .map(|line| line.get())
        .collect::<std::collections::BTreeSet<_>>();
    crate::uri::validate_segment(crate::uri::Segment::Item, title)
        .map_err(|e| anyhow::anyhow!("アイテムのタイトル: {e}"))?;
    // 元の内容は、同期や承認を待つ前にゼロ化して捨てる。
    let vars = {
        let bytes = read_env_source(source)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| anyhow::anyhow!("内容が UTF-8 ではありません"))?;
        let vars = crate::dotenv::parse_skipping_lines(text, &skipped)
            .map_err(|e| anyhow::anyhow!("{e}。何も保存していません"))?;
        // `op://`・`serk://` の参照の行は、参照の文字列がそのまま秘密の値として保存される。
        // 値は出さずに、行の番号と選べる直し方を伝えて止まる。
        if let Some((line, _, _)) = vars
            .iter()
            .find(|(_, _, value)| value.starts_with("op://") || value.starts_with("serk://"))
        {
            anyhow::bail!(
                "{line} 行目: 値が参照文字列（op:// / serk://）なので、そのままでは取り込めません。\
                 参照のまま使う場合は取り込まずに `serk run --env-file` で読んでください。\
                 取り込みから外す行は `--skip-line {line}` で除外してください。\
                 実際の値に置き換えてから取り込むこともできます。何も保存していません"
            );
        }
        vars.into_iter()
            .map(|(_, key, value)| (key, value))
            .collect::<crate::dotenv::Vars>()
    };
    anyhow::ensure!(!vars.is_empty(), "変数がありません。何も保存していません");
    let (account, store) = open_for_write(ctx)?;
    let v = store.vault(vault)?;
    crate::policy_marks::ensure_protected_for_import(ctx, &store, std::slice::from_ref(&v))?;
    ensure_title_free(&store, &v, title, None)?;
    let mut payload = ItemPayload::new("secret_bundle".to_owned(), title);
    // 名前の重なりは `parse` が断っているので、検索せずに並べる。
    payload.sections.push(Section {
        name: String::new(),
        fields: vars
            .iter()
            .map(|(name, value)| Field {
                name: name.clone(),
                value: value.as_str().to_owned(),
                field_type: FieldType::Hidden,
                protected: false,
                extra: Default::default(),
            })
            .collect(),
        extra: Default::default(),
    });
    drop(vars);
    let created = send_new_item(ctx, &account, &store, &v, &payload)?;
    println!("アイテムを作りました: {title}（{}）", created.id);
    println!("{}", field_names(&payload));
    if !skipped.is_empty() {
        let lines = skipped
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        println!("取り込まなかった行: {lines}");
    }
    let path = source
        .filter(|p| *p != Path::new("-"))
        .map(|p| format!("（{}）", p.display()))
        .unwrap_or_default();
    // アイテムに入れただけでは、アプリはまだ元のファイルを読み、書き忘れた変数を補ってしまう。
    println!(
        "元のファイル{path}の名前を変え、アプリが `serk run` や `serk inject` で動くことを確認してから削除してください"
    );
    Ok(())
}

/// 中身を新しくして送る（更新前の中身は履歴として暗号化し直して一緒に送る）。
fn update(
    ctx: &Ctx,
    account: &Account,
    store: &Store,
    found: &Found,
    new: &ItemPayload,
) -> anyhow::Result<ItemDto> {
    // 更新前の中身は更新前の版番号で履歴に、新しい中身は次の版番号で暗号化する。
    let rev = u64::try_from(found.item.revision).context("バージョンの番号が不正です")?;
    let next = rev.checked_add(1).context("バージョンの番号が不正です")?;
    let env = store
        .keys()
        .encrypt_item(&found.vault, &found.item.id, next, new)?;
    let revision =
        store
            .keys()
            .encrypt_revision(&found.vault, &found.item.id, rev, &found.payload)?;
    crate::policy_marks::warn_unprotected(ctx, store, &found.vault);
    let updated = session::with_api(&ctx.home, account, |api| {
        api.update_item(
            &found.vault.id,
            &found.item.id,
            found.item.version,
            next,
            &env,
            &revision,
            found.vault.key_epoch,
        )
    })?;
    check_response(ctx, found.item.revision + 1, &updated)?;
    Ok(updated)
}

/// 同じ Vault に、同じタイトルのアイテム（`except` を除く）が無いことを確かめる。
/// 重なると、そのタイトルを使う `serk://` の参照が曖昧になって読めなくなる。
fn ensure_title_free(
    store: &Store,
    vault: &CachedVault,
    title: &str,
    except: Option<&str>,
) -> anyhow::Result<()> {
    for (item, meta) in store.items(vault, false)? {
        if meta.title == title && Some(item.id.as_str()) != except {
            anyhow::bail!(
                "同じタイトルのアイテムが Vault にあります（{}）。別のタイトルにしてください",
                item.id
            );
        }
    }
    Ok(())
}

pub fn item_edit(
    ctx: &Ctx,
    vault: Option<&str>,
    name: &str,
    opts: &EditOptions,
) -> anyhow::Result<()> {
    let (account, store) = open_for_write(ctx)?;
    let v = store.vault(vault)?;
    let found = store.item(&v, name, false)?;
    let mut new = found.payload.clone();
    if let Some(t) = &opts.title {
        crate::uri::validate_segment(crate::uri::Segment::Item, t)
            .map_err(|e| anyhow::anyhow!("アイテムのタイトル: {e}"))?;
        if *t != found.payload.title {
            ensure_title_free(&store, &v, t, Some(&found.item.id))?;
        }
        new.title = t.clone();
    }
    if let Some(k) = &opts.kind {
        new.kind = k.clone();
    }
    if let Some(tags) = &opts.tags {
        new.tags = tags.clone();
    }
    for r in &opts.remove {
        anyhow::ensure!(remove_field(&mut new, r), "フィールド {r} がありません");
    }
    for f in found.payload.sections.iter().flat_map(|s| &s.fields) {
        if f.protected
            && (opts.fields.iter().any(|s| s.name == f.name)
                || opts.generate.iter().any(|g| g.name == f.name)
                || opts.remove.contains(&f.name))
        {
            anyhow::bail!("フィールド {} は上書き禁止です", f.name);
        }
    }
    apply_fields(ctx, &mut new, &opts.fields, &opts.generate)?;
    anyhow::ensure!(new != found.payload, "変更がありません");
    let updated = update(ctx, &account, &store, &found, &new)?;
    after_write(ctx, &account);
    println!(
        "更新しました: {}（バージョン {} → {}）",
        new.title, found.item.revision, updated.revision
    );
    Ok(())
}

pub fn item_delete(ctx: &Ctx, vault: Option<&str>, name: &str, purge: bool) -> anyhow::Result<()> {
    if purge {
        let account = ctx.home.account()?;
        account.ensure_logged_in()?;
        anyhow::ensure!(!account.approval_login, "{}", session::USE_WEBUI);
    }
    let (account, store) = open_for_write(ctx)?;
    let v = store.vault(vault)?;
    let found = store.item(&v, name, purge)?;
    // 復号（読み取り）の承認だけで消させない。サーバへ送る前に書き込みを承認させる。
    store.keys().authorize_write(&v, &found.item.id)?;
    let trashed = session::with_api(&ctx.home, &account, |api| {
        api.delete_item(&v.id, &found.item.id, found.item.version, purge)
    })?;
    if let Some(item) = &trashed {
        check_response(ctx, found.item.revision, item)?;
    }
    after_write(ctx, &account);
    if purge {
        println!(
            "完全に削除しました: {}（{}）",
            found.payload.title, found.item.id
        );
    } else {
        println!(
            "ゴミ箱へ移しました: {}（{}）。`serk item restore` で戻せます",
            found.payload.title, found.item.id
        );
    }
    Ok(())
}

pub fn item_history(ctx: &Ctx, vault: Option<&str>, name: &str) -> anyhow::Result<()> {
    item_history_to(&mut std::io::stdout().lock(), ctx, vault, name)
}

/// `item history` の出力を `out` に書く。版は中身の版番号（`revision`。`--revision` に渡す番号）。
pub(crate) fn item_history_to(
    out: &mut impl Write,
    ctx: &Ctx,
    vault: Option<&str>,
    name: &str,
) -> anyhow::Result<()> {
    let (account, store) = open_store(ctx)?;
    let v = store.vault(vault)?;
    let found = store.item(&v, name, true)?;
    let revisions = session::with_api(&ctx.home, &account, |api| {
        api.revisions(&v.id, &found.item.id)
    })?;
    writeln!(
        out,
        "現在\tバージョン {}\t{}\t{}",
        found.item.revision,
        format_time(found.item.updated_at),
        field_names(&found.payload)
    )?;
    for r in revisions {
        let rev = u64::try_from(r.revision_number).context("バージョンの番号が不正です")?;
        let p = store
            .keys()
            .decrypt_revision(&v, &found.item.id, rev, &r.encrypted_payload)?;
        writeln!(
            out,
            "履歴\tバージョン {}\t{}\t{}（タイトル: {}）",
            r.revision_number,
            format_time(r.created_at),
            field_names(&p),
            p.title
        )?;
    }
    Ok(())
}

fn field_names(p: &ItemPayload) -> String {
    let names: Vec<&str> = p
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .map(|f| f.name.as_str())
        .collect();
    format!("フィールド: {}", names.join(", "))
}

pub fn item_restore(
    ctx: &Ctx,
    vault: Option<&str>,
    name: &str,
    revision: Option<i64>,
) -> anyhow::Result<()> {
    let (account, store) = open_for_write(ctx)?;
    let v = store.vault(vault)?;
    let found = store.item(&v, name, true)?;
    match revision {
        None => {
            anyhow::ensure!(
                found.item.deleted_at.is_some(),
                "このアイテムはゴミ箱にありません（過去のバージョンに戻すときは --revision を付けてください）"
            );
            // ゴミ箱に入れたあとに、同じタイトルのアイテムが作られていることがある。
            ensure_title_free(&store, &v, &found.payload.title, Some(&found.item.id))?;
            store.keys().authorize_write(&v, &found.item.id)?;
            let restored = session::with_api(&ctx.home, &account, |api| {
                api.restore_item(&v.id, &found.item.id, found.item.version)
            })?;
            check_response(ctx, found.item.revision, &restored)?;
            after_write(ctx, &account);
            println!(
                "ゴミ箱から戻しました: {}（{}）",
                found.payload.title, found.item.id
            );
        }
        Some(rev_no) => {
            anyhow::ensure!(
                found.item.deleted_at.is_none(),
                "ゴミ箱のアイテムです。先に `serk item restore` で戻してください"
            );
            let revisions = session::with_api(&ctx.home, &account, |api| {
                api.revisions(&v.id, &found.item.id)
            })?;
            let r = revisions
                .iter()
                .find(|r| r.revision_number == rev_no)
                .with_context(|| {
                    format!(
                        "バージョン {rev_no} の履歴がありません（`serk item history` で確認してください）"
                    )
                })?;
            let rev = u64::try_from(rev_no).context("バージョンの番号が不正です")?;
            let old =
                store
                    .keys()
                    .decrypt_revision(&v, &found.item.id, rev, &r.encrypted_payload)?;
            // 改名する前の版に戻すと、ほかのアイテムとタイトルが重なることがある。
            if old.title != found.payload.title {
                ensure_title_free(&store, &v, &old.title, Some(&found.item.id))?;
            }
            let updated = update(ctx, &account, &store, &found, &old)?;
            after_write(ctx, &account);
            println!(
                "バージョン {rev_no} の中身に戻しました: {}（新しいバージョン {}）",
                old.title, updated.revision
            );
        }
    }
    Ok(())
}

/// サーバが step-up を求めて断った（パスキーのあるアカウント。ADR 0015 の 4）。
fn step_up_required(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<crate::api::ApiError>()
            .is_some_and(|a| a.code() == Some("step_up_required"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_specs_parse_types() {
        let f: FieldSpec = "token".parse().unwrap();
        assert_eq!(f.field_type, FieldType::Hidden);
        let f: FieldSpec = "url:url".parse().unwrap();
        assert_eq!((f.name.as_str(), f.field_type), ("url", FieldType::Url));
        assert!("token:secret".parse::<FieldSpec>().is_err());
        assert!("a b".parse::<FieldSpec>().is_err());
        let g: GenerateSpec = "pw:48".parse().unwrap();
        assert_eq!(g.len, 48);
        assert!("pw:4".parse::<GenerateSpec>().is_err());
    }

    #[test]
    fn login_kind_defaults_to_username_password_and_url() {
        let specs = create_fields(KIND_LOGIN, &[], &[], true);
        let got: Vec<_> = specs
            .iter()
            .map(|s| (s.name.as_str(), s.field_type.clone()))
            .collect();
        assert_eq!(
            got,
            [
                ("username", FieldType::Text),
                ("password", FieldType::Hidden),
                ("url", FieldType::Url)
            ]
        );
        // 明示した --field は、既定に足さずにそのまま使う（URL を複数にもできる）。
        let own: Vec<FieldSpec> = ["url:url", "url-2:url"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(create_fields(KIND_LOGIN, &own, &[], true), own);
        // ほかの種類は、何も足さない。
        assert!(create_fields("secret_bundle", &[], &[], true).is_empty());
        // 標準入力がパイプのときは、既定のフィールドを足さない（標準入力を読まない）。
        assert!(create_fields(KIND_LOGIN, &[], &[], false).is_empty());
    }

    #[test]
    fn random_values_have_requested_length_and_alphabet() {
        let a = random_value(40).unwrap();
        let b = random_value(40).unwrap();
        assert_eq!(a.len(), 40);
        assert_ne!(*a, *b);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn set_and_remove_fields() {
        let mut p = ItemPayload::new("secret_bundle", "t");
        set_field(&mut p, "a", "1", None);
        set_field(&mut p, "b", "2", Some(FieldType::Text));
        set_field(&mut p, "a", "3", None);
        assert_eq!(p.field("", "a").unwrap().value, "3");
        assert_eq!(p.field("", "b").unwrap().field_type, FieldType::Text);
        assert!(remove_field(&mut p, "a"));
        assert!(!remove_field(&mut p, "a"));
        assert!(p.field("", "a").is_none());
    }

    #[test]
    fn stdin_over_the_limit_is_an_error_not_a_truncation() {
        assert_eq!(read_limited(&b"abcd"[..], 4).unwrap().as_slice(), b"abcd");
        let err = read_limited(&b"abcde"[..], 4).unwrap_err();
        assert!(err.to_string().contains("大きすぎます"), "{err}");
        assert!(!err.to_string().contains("abcd"));
    }

    fn otp_payload(fields: &[(&str, &str, FieldType)]) -> ItemPayload {
        let mut p = ItemPayload::new("login", "t");
        p.sections.push(Section {
            name: String::new(),
            fields: fields
                .iter()
                .map(|(n, v, t)| Field {
                    name: (*n).into(),
                    value: (*v).into(),
                    field_type: t.clone(),
                    protected: false,
                    extra: Default::default(),
                })
                .collect(),
            extra: Default::default(),
        });
        p
    }

    #[test]
    fn otp_code_picks_the_totp_field_and_hides_values_in_errors() {
        let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let p = otp_payload(&[
            ("password", "hunter2-password", FieldType::Hidden),
            ("otp", seed, FieldType::Totp),
        ]);
        // RFC 6238 の付録 B（59 秒、SHA-1）の 8 桁 94287082 の下 6 桁。
        assert_eq!(otp_code(&p, None, 59).unwrap().code(), "287082");
        assert_eq!(otp_code(&p, Some("otp"), 59).unwrap().code(), "287082");
        let err = otp_code(&p, Some("password"), 59).unwrap_err();
        assert!(format!("{err:#}").contains("totp"), "{err:#}");
        assert!(!format!("{err:#}").contains("hunter2"));
        assert!(otp_code(&p, Some("missing"), 59).is_err());

        let none = otp_payload(&[("password", "x", FieldType::Hidden)]);
        assert!(otp_code(&none, None, 59).is_err());
        let two = otp_payload(&[("a", seed, FieldType::Totp), ("b", seed, FieldType::Totp)]);
        let err = otp_code(&two, None, 59).unwrap_err();
        assert!(format!("{err:#}").contains("--field"));
        assert_eq!(otp_code(&two, Some("b"), 59).unwrap().code(), "287082");

        // 読めないセットアップキーは、値を含めない文で断る。
        let bad = otp_payload(&[("otp", "not-a-seed-0189", FieldType::Totp)]);
        let err = otp_code(&bad, None, 59).unwrap_err();
        let shown = format!("{err:#} {err:?}");
        assert!(shown.contains("読めません"), "{shown}");
        assert!(!shown.contains("not-a-seed"), "{shown}");
    }

    #[test]
    fn formats_utc_time() {
        assert_eq!(format_time(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_time(1_796_733_876_000), "2026-12-08 12:44:36 UTC");
    }
}
