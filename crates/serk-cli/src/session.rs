//! ログイン・解錠・ロック・同期・ログアウト・端末の消去（ADR 0003 / 0004 / 0007 / 0009）。
//!
//! ## 鍵の持ち方
//!
//! | 方式 | Master Key | Vault Key | Secret Key |
//! |---|---|---|---|
//! | `keyring`（Linux ネイティブ） | カーネルの鍵束に期限付き（既定 15 分） | 使うたびに Master Key で取り出す（プロセスのメモリだけ） | カーネルの鍵束（期限なし、`logout`・`purge` で消す） |
//! | `agent`（WSL2） | 解錠で鍵を預けるあいだだけプロセスのメモリに置き、すぐ消す | エージェントに `persist: true` で預ける（エージェントのアンロック鍵で封印） | エージェントの端末鍵で暗号化して `account.json` に置く |
//!
//! どちらの方式でも、平文の鍵と Secret Key はディスクに書かない。

use std::collections::BTreeMap;
use std::io::IsTerminal as _;

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serk_core::{DerivedKeys, MasterKey, SecretKey, SymmetricKey};
use zeroize::Zeroizing;

use crate::agent::{self, AgentError, Caller, Link};
use crate::api::{ApiError, Authed, Client, normalize_server};
use crate::keyring;
use crate::keys::{self, Keys, LocalKeys};
use crate::prompt::Prompter;
use crate::secret_key;
use crate::state::{Account, AgentConfig, Cache, Home, KdfDto, Mode, StoredVault};
use crate::sync::{SyncOutcome, sync};

/// 解錠の既定の有効時間（秒）。
pub const DEFAULT_UNLOCK_SECS: u64 = 15 * 60;
/// 読み取りの前に自動で同期する、キャッシュの古さの目安（ミリ秒）。
const AUTO_SYNC_AFTER_MS: i64 = 5 * 60 * 1000;

/// コマンドの実行の文脈。
pub struct Ctx {
    pub home: Home,
    pub caller: Caller,
    /// 読み取りの前に同期しない（`--no-sync`）。
    pub no_sync: bool,
    /// 利用者との対話（既定は制御端末）。
    pub prompter: Box<dyn Prompter>,
}

const MASTER: &str = "master-key";
const SECRET: &str = "secret-key";

fn api_error(e: ApiError) -> anyhow::Error {
    let hint = match (e.status(), e.code()) {
        (Some(401), _) => {
            Some("メールアドレス・マスターパスワード・Secret Key のいずれかが違います")
        }
        (Some(429), _) => Some("ログインの失敗が続いたため、しばらくログインできません"),
        (Some(409), Some("version_conflict")) => Some(
            "ほかの端末で先に変更されています。`serk sync` で取り直してから、もう一度実行してください",
        ),
        (Some(409), Some("vault_generation_mismatch")) => Some(
            "Vault が作り直されています。`serk sync` で取り直してから、もう一度実行してください",
        ),
        (Some(409), Some("vault_key_changed")) => Some(
            "Vault の鍵がほかの端末でローテーションされています。`serk sync` で取り直してから、もう一度実行してください",
        ),
        (Some(409), Some("email_taken")) => Some("このメールアドレスは登録済みです"),
        (Some(404), _) => Some(
            "サーバにありません（ほかの端末で削除された可能性があります。`serk sync` で取り直してください）",
        ),
        (Some(413), _) => Some("アイテムが大きすぎます"),
        _ => None,
    };
    match hint {
        Some(h) => anyhow::Error::new(e).context(h),
        None => e.into(),
    }
}

/// ログイン済みのセッションで API を呼ぶ。トークンが取り替えられたら保存する。
pub fn with_api<T>(
    home: &Home,
    account: &Account,
    f: impl FnOnce(&mut Authed<'_>) -> Result<T, ApiError>,
) -> anyhow::Result<T> {
    let session = home
        .load_session()?
        .context("サーバのセッションがありません。`serk login` でログインしてください")?;
    let client = Client::new(&account.server);
    // トークンの取り替えは、状態のフォルダのロックの中で行い、そこで保存される。
    let mut authed = Authed::with_store(&client, session, home);
    let result = f(&mut authed);
    if matches!(result, Err(ApiError::SessionExpired)) {
        home.remove_session()?;
    }
    result.map_err(api_error)
}

/// サーバと同期してキャッシュを保存する。
///
/// 読み込みから保存までを `cache.lock` で直列にする。並んで同期したとき、先に古い応答を
/// 受けた処理が、あとから新しいキャッシュを古いもので上書きしないように。
pub fn sync_now(home: &Home, account: &Account) -> anyhow::Result<(Cache, SyncOutcome)> {
    let _guard = home.lock_cache()?;
    let mut cache = home.load_cache()?;
    let mut known = home.load_known()?;
    let outcome = with_api(home, account, |api| sync(api, &mut cache, &mut known))?;
    home.save_known(&known)?;
    home.save_cache(&cache)?;
    Ok((cache, outcome))
}

/// 読み取りの前のキャッシュ。古ければ同期を試み、サーバに届かなければキャッシュのまま続ける。
pub fn cache_for_read(ctx: &Ctx, account: &Account) -> anyhow::Result<Cache> {
    let cache = ctx.home.load_cache()?;
    let stale = cache
        .synced_at
        .is_none_or(|t| crate::api::now_ms() - t > AUTO_SYNC_AFTER_MS);
    if ctx.no_sync || !stale {
        return Ok(cache);
    }
    match sync_now(&ctx.home, account) {
        Ok((cache, _)) => Ok(cache),
        Err(e) => {
            eprintln!(
                "警告: 同期できなかったので、ローカルのキャッシュを使います（{}）",
                e.root_cause()
            );
            Ok(cache)
        }
    }
}

fn link_for(ctx: &Ctx, account: &Account) -> anyhow::Result<Link> {
    let cfg = account.agent.as_ref().context(
        "account.json にエージェントの設定がありません。`serk login` をやり直してください",
    )?;
    let pipe = std::env::var("SERK_AGENT_PIPE")
        .ok()
        .filter(|p| !p.is_empty())
        .or_else(|| cfg.pipe.clone());
    Ok(Link::new(cfg.bridge.clone(), pipe, ctx.caller.clone()))
}

/// 復号に使う鍵を用意する。ロック中ならエラー。
pub fn open_keys(ctx: &Ctx, account: &Account) -> anyhow::Result<Keys> {
    account.ensure_logged_in()?;
    match account.mode {
        Mode::Keyring => {
            let master = keyring::get(&keyring::name(&account.tag, MASTER))?
                .context("ロックされています。`serk unlock` を実行してください")?;
            let master = MasterKey::from_slice(&master).map_err(|_| {
                anyhow::anyhow!(
                    "鍵束の Master Key の形式が不正です。`serk unlock` をやり直してください"
                )
            })?;
            Ok(Keys::Local(
                LocalKeys::new(master).with_home(ctx.home.clone()),
            ))
        }
        Mode::Agent => {
            let cfg = account.agent.clone().unwrap_or_default();
            Ok(Keys::Agent(Box::new(
                keys::AgentKeys::new(link_for(ctx, account)?, account.tag.clone(), &cfg)
                    .with_home(ctx.home.clone()),
            )))
        }
    }
}

fn read_password(ctx: &Ctx, confirm: bool) -> anyhow::Result<Zeroizing<String>> {
    let pw = ctx.prompter.hidden("マスターパスワード: ")?;
    anyhow::ensure!(!pw.is_empty(), "マスターパスワードが空です");
    if confirm {
        let again = ctx.prompter.hidden("マスターパスワード（確認）: ")?;
        anyhow::ensure!(*pw == *again, "確認のマスターパスワードが一致しません");
    }
    Ok(pw)
}

fn read_secret_key(ctx: &Ctx) -> anyhow::Result<SecretKey> {
    let text = ctx.prompter.hidden("Secret Key: ")?;
    secret_key::parse(&text).context(
        "Secret Key の形が違います（`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の 26 文字。区切りと小文字は省いてもよい）",
    )
}

fn derive(
    kdf: &serk_core::KdfParams,
    password: &str,
    sk: &SecretKey,
) -> anyhow::Result<DerivedKeys> {
    serk_core::derive_keys(password.as_bytes(), sk, kdf)
        .map_err(|e| anyhow::anyhow!("鍵を導出できません: {e}"))
}

fn auth_key_b64(keys: &DerivedKeys) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(43));
    URL_SAFE_NO_PAD.encode_string(keys.auth_key.as_bytes(), &mut s);
    s
}

fn kdf_from(dto: &KdfDto) -> anyhow::Result<serk_core::KdfParams> {
    let salt = URL_SAFE_NO_PAD
        .decode(&dto.salt)
        .map_err(|_| anyhow::anyhow!("サーバの KDF のソルトが不正です"))?;
    Ok(serk_core::KdfParams {
        memory_kib: dto.memory_kib,
        iterations: dto.iterations,
        parallelism: dto.parallelism,
        salt,
    })
}

fn device_name(given: Option<String>) -> String {
    given
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|h| h.trim().to_owned())
                .filter(|h| !h.is_empty())
        })
        .map_or_else(|| "serk-cli".to_owned(), |h| format!("serk-cli ({h})"))
}

/// `serk login` / `serk register` の引数。
pub struct LoginArgs {
    pub server: String,
    pub email: Option<String>,
    pub device_name: Option<String>,
    pub no_agent: bool,
    pub timeout: u64,
}

fn choose_mode(no_agent: bool) -> Mode {
    if !no_agent && agent::is_wsl() {
        Mode::Agent
    } else {
        Mode::Keyring
    }
}

/// エージェントの方式なら、ブリッジを置いて疎通を確かめる（パスワードを聞く前に）。
fn prepare_agent(ctx: &Ctx, mode: Mode) -> anyhow::Result<Option<(AgentConfig, Link)>> {
    if mode != Mode::Agent {
        return Ok(None);
    }
    let bridge = agent::install_bridge().context(
        "エージェントのブリッジを用意できません（エージェントを使わないときは --no-agent を付けてください）",
    )?;
    let pipe = std::env::var("SERK_AGENT_PIPE")
        .ok()
        .filter(|p| !p.is_empty());
    let mut link = Link::new(bridge.clone(), pipe.clone(), ctx.caller.clone());
    link.ping()?;
    Ok(Some((
        AgentConfig {
            bridge,
            pipe,
            ..AgentConfig::default()
        },
        link,
    )))
}

fn check_other_account(home: &Home, server: &str, email: &str) -> anyhow::Result<()> {
    if let Some(a) = home.load_account()? {
        anyhow::ensure!(
            a.server == server && a.email == email,
            "この端末は別のアカウント（{} / {}）でログインしています。`serk purge` で消してからログインしてください",
            a.email,
            a.server
        );
    }
    Ok(())
}

fn read_email(ctx: &Ctx, given: Option<String>) -> anyhow::Result<String> {
    let email = match given {
        Some(e) => e,
        None => ctx.prompter.visible("メールアドレス: ")?,
    };
    let email = email.trim().to_lowercase();
    anyhow::ensure!(email.contains('@'), "メールアドレスの形式が違います");
    Ok(email)
}

/// `serk register`：Secret Key を作って端末に出し、利用者が控えたことを確かめてから
/// アカウントを登録し、そのままログインする（WebUI と同じく、登録の API を呼ぶ前に表示する）。
pub fn register(ctx: &Ctx, args: LoginArgs) -> anyhow::Result<()> {
    let server = normalize_server(&args.server)?;
    keyring::check_timeout(Some(args.timeout))?;
    let email = read_email(ctx, args.email.clone())?;
    check_other_account(&ctx.home, &server, &email)?;
    let mode = choose_mode(args.no_agent);
    let agent = prepare_agent(ctx, mode)?;
    let password = read_password(ctx, true)?;
    let sk = SecretKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
    show_and_confirm_secret_key(ctx, &sk)?;
    let mut salt = vec![0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|_| anyhow::anyhow!("乱数を取れません"))?;
    let params = serk_core::KdfParams::recommended(salt);
    let dto = KdfDto {
        memory_kib: params.memory_kib,
        iterations: params.iterations,
        parallelism: params.parallelism,
        salt: URL_SAFE_NO_PAD.encode(&params.salt),
    };
    let derived = derive(&params, &password, &sk)?;
    let client = Client::new(&server);
    if let Err(e) = client.register(&email, &dto, &auth_key_b64(&derived)) {
        let unknown = !matches!(e, ApiError::Status { status, .. } if status < 500);
        let err = api_error(e);
        return Err(if unknown {
            err.context(
                "登録が済んだかどうか分かりません。済んでいれば、控えた Secret Key で `serk login` できます",
            )
        } else {
            err
        });
    }
    finish_login(ctx, &client, server, email, dto, derived, sk, agent, &args)
}

/// Secret Key を制御端末だけに出し、打ち直してもらって控えたことを確かめる。
fn show_and_confirm_secret_key(ctx: &Ctx, sk: &SecretKey) -> anyhow::Result<()> {
    let shown = secret_key::format(sk);
    let text = Zeroizing::new(format!(
        "\n次の Secret Key を、パスワードとは別の安全な場所に控えてください。\n\
         ほかの端末でログインするときに要ります。serk もサーバも、この値をあとから表示できません。\n\n    {}\n",
        shown.as_str()
    ));
    ctx.prompter
        .show_secret(&text)
        .context("Secret Key を表示できなかったので、登録を止めました")?;
    drop(text);
    drop(shown);
    let typed = ctx
        .prompter
        .hidden("控えた Secret Key を入力してください（確認のため）: ")?;
    let ok = secret_key::parse(&typed).is_some_and(|k| k == *sk);
    anyhow::ensure!(
        ok,
        "入力した Secret Key が表示したものと違うので、登録を止めました。もう一度 `serk register` を実行してください"
    );
    Ok(())
}

/// `serk login`。
pub fn login(ctx: &Ctx, args: LoginArgs) -> anyhow::Result<()> {
    let server = normalize_server(&args.server)?;
    keyring::check_timeout(Some(args.timeout))?;
    let email = read_email(ctx, args.email.clone())?;
    check_other_account(&ctx.home, &server, &email)?;
    let mode = choose_mode(args.no_agent);
    let agent = prepare_agent(ctx, mode)?;
    let client = Client::new(&server);
    let dto = client.kdf_params(&email).map_err(api_error)?;
    let params = kdf_from(&dto)?;
    let password = read_password(ctx, false)?;
    let sk = read_secret_key(ctx)?;
    let derived = derive(&params, &password, &sk)?;
    drop(password);
    finish_login(ctx, &client, server, email, dto, derived, sk, agent, &args)
}

#[allow(clippy::too_many_arguments)]
fn finish_login(
    ctx: &Ctx,
    client: &Client,
    server: String,
    email: String,
    kdf: KdfDto,
    derived: DerivedKeys,
    sk: SecretKey,
    agent: Option<(AgentConfig, Link)>,
    args: &LoginArgs,
) -> anyhow::Result<()> {
    let device = device_name(args.device_name.clone());
    let session = client
        .login(&email, &auth_key_b64(&derived), &device)
        .map_err(api_error)?;
    // 以前のセッションが残っていれば失効させる（ベストエフォート）。
    if let (Ok(Some(_)), Ok(Some(old))) = (ctx.home.load_session(), ctx.home.load_account()) {
        let _ = with_api(&ctx.home, &old, |api| api.logout());
    }
    let mode = if agent.is_some() {
        Mode::Agent
    } else {
        Mode::Keyring
    };
    let mut account = Account {
        tag: Account::tag_for(&server, &email, ctx.home.dir()),
        server,
        email,
        kdf,
        device_name: device,
        mode,
        agent: agent.as_ref().map(|(cfg, _)| cfg.clone()),
        logged_out: false,
    };
    ctx.home.save_account(&account)?;
    ctx.home.save_session(&session)?;
    // 前のアカウントのキャッシュは使わない（同じアカウントでも取り直す）。確認済みの版番号
    // （`known-revisions.json`、巻き戻しを比べる基準）は残す。別のアカウントでログインするには
    // `serk purge` が要り、そのときに消える（ADR 0006 の 2.1）。
    ctx.home.save_cache(&Cache::default())?;
    let (cache, outcome) = sync_now(&ctx.home, &account)?;
    let master = derived.master_key;
    // 鍵を取り出して確かめた Vault の鍵の世代は、エージェントに預けるかどうかにかかわらず残す。
    verify_master(&ctx.home, &master, &cache)?;
    match agent {
        None => keyring_unlock(&account, &master, &sk, args.timeout)?,
        Some((_, mut link)) => {
            let un = link.unlock()?;
            policy_notice(un.policy_trusted);
            deposit_keys(
                &ctx.home,
                &mut link,
                &mut account,
                &master,
                Some(&sk),
                &cache,
            )?;
            ctx.home.save_account(&account)?;
        }
    }
    println!(
        "ログインしました（{}、{}）。Vault {} 個・アイテム {} 件を同期しました。",
        account.email,
        match account.mode {
            Mode::Agent => "Windows のエージェントで解錠",
            Mode::Keyring => "この端末の鍵束で解錠",
        },
        cache.vaults.len(),
        outcome.changed_items
    );
    Ok(())
}

/// 導出した鍵が正しいかを確かめる。Vault があればその鍵を取り出して確かめ、1 つも無ければ
/// サーバにログインして確かめる（照らし合わせるものが無いまま、誤った鍵で最初の Vault を
/// 作らないため）。
fn verify_derived(
    ctx: &Ctx,
    account: &Account,
    derived: &DerivedKeys,
    cache: &Cache,
) -> anyhow::Result<()> {
    if cache.vaults.is_empty() {
        relogin(ctx, account, derived)
    } else {
        verify_master(&ctx.home, &derived.master_key, cache)
    }
}

/// キャッシュの Vault の鍵を 1 つ取り出して、Master Key が正しいかを確かめる。
///
/// 取り出しは [`keys::open_vault_key`] を通す（確認済みの鍵の世代と照らし、取り出せたら残す）。
fn verify_master(home: &Home, master: &MasterKey, cache: &Cache) -> anyhow::Result<()> {
    if let Some(v) = cache.vaults.values().next() {
        // 鍵の世代が古いときは、その理由のまま返す（パスワードの誤りと取り違えない）。
        keys::check_vault_epoch(Some(home), v)?;
        keys::open_vault_key(Some(home), master, v)
            .map_err(|_| anyhow::anyhow!("マスターパスワードか Secret Key が違います"))?;
    }
    Ok(())
}

pub(crate) fn keyring_unlock(
    account: &Account,
    master: &MasterKey,
    sk: &SecretKey,
    timeout: u64,
) -> anyhow::Result<()> {
    keyring::check_timeout(Some(timeout))?;
    keyring::put(&keyring::name(&account.tag, SECRET), sk.as_bytes(), None)?;
    keyring::put(
        &keyring::name(&account.tag, MASTER),
        master.as_bytes(),
        Some(timeout),
    )?;
    Ok(())
}

fn policy_notice(trusted: Option<bool>) {
    if trusted == Some(false) {
        eprintln!(
            "注意: エージェントのポリシー（policy.json）がまだ承認されていないため、エージェントは安全側\
             （すべての Vault で毎回承認、時間付きの許可なし）で動いています。ポリシーを確かめて \
             `serk agent approve-policy` を実行すると、ポリシーどおりに動きます。"
        );
    }
}

/// エージェントに鍵を預ける：端末鍵（Secret Key と Vault の名前の一覧の暗号化用）と、
/// キャッシュにあるすべての Vault の Vault Key。どれも `persist: true`。
///
/// `sk` を渡したときは端末鍵を作り直し、Secret Key を暗号化し直す。渡さないときは、
/// 預けてある端末鍵で Vault の名前の一覧だけを暗号化し直す。
fn deposit_keys(
    home: &Home,
    link: &mut Link,
    account: &mut Account,
    master: &MasterKey,
    sk: Option<&SecretKey>,
    cache: &Cache,
) -> anyhow::Result<()> {
    let tag = account.tag.clone();
    let sealed_sk = match sk {
        Some(sk) => {
            let device = SymmetricKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
            link.store_key(
                &keys::device_key_id(&tag),
                &keys::device_vault_id(&tag),
                &device,
                true,
            )?;
            drop(device);
            Some(keys::seal(
                link,
                &tag,
                keys::SEALED_SECRET_KEY,
                sk.as_bytes(),
            )?)
        }
        None => None,
    };

    let mut names = BTreeMap::new();
    let mut stored = BTreeMap::new();
    for v in cache.vaults.values() {
        // 確認済みの鍵の世代と照らしてから取り出し、取り出せた世代を残す（アイテムが空の
        // Vault でも、このあとの同期で古い世代の鍵を断れるように）。古い鍵は預けない。
        let vk = keys::open_vault_key(Some(home), master, v)?;
        names.insert(v.id.clone(), keys::decrypt_vault_name(&vk, v)?);
        link.store_key(&keys::vault_key_id(&tag, v), &v.id, &vk, true)?;
        stored.insert(v.id.clone(), StoredVault::of(v));
    }
    let names_json = serk_core::json::to_vec_zeroizing(&names)
        .map_err(|_| anyhow::anyhow!("Vault の名前の一覧を書き出せません"))?;
    let sealed_names = keys::seal(link, &tag, keys::SEALED_VAULT_NAMES, &names_json)?;
    let cfg = account.agent.get_or_insert_with(AgentConfig::default);
    if sealed_sk.is_some() {
        cfg.sealed_secret_key = sealed_sk;
    }
    cfg.sealed_vault_names = Some(sealed_names);
    cfg.stored = stored;
    Ok(())
}

/// エージェントの方式で Master Key を作る（マスターパスワードを聞き、Secret Key は端末鍵で戻す）。
fn agent_master(
    ctx: &Ctx,
    link: &mut Link,
    account: &Account,
    cache: &Cache,
    ask_secret_key: bool,
) -> anyhow::Result<(MasterKey, SecretKey)> {
    let password = read_password(ctx, false)?;
    let sealed = account
        .agent
        .as_ref()
        .and_then(|a| a.sealed_secret_key.clone());
    let sk = match sealed.filter(|_| !ask_secret_key) {
        Some(sealed) => match keys::unseal(link, &account.tag, keys::SEALED_SECRET_KEY, &sealed) {
            Ok(pt) => SecretKey::from_slice(pt.as_bytes())
                .map_err(|_| anyhow::anyhow!("保存した Secret Key の形式が不正です"))?,
            Err(e) if is_missing_key(&e) => read_secret_key(ctx)?,
            Err(e) => return Err(e),
        },
        None => read_secret_key(ctx)?,
    };
    let derived = derive(&account.kdf_params()?, &password, &sk)?;
    verify_derived(ctx, account, &derived, cache)?;
    Ok((derived.master_key, sk))
}

fn is_missing_key(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<AgentError>(),
        Some(AgentError::KeyNotFound | AgentError::CryptoFailed)
    )
}

/// Master Key を返す（Vault の作成など、Master Key が要る操作のため）。エージェントの方式では
/// マスターパスワードを聞いて作る。
pub fn master_key(ctx: &Ctx, account: &mut Account, cache: &Cache) -> anyhow::Result<MasterKey> {
    account.ensure_logged_in()?;
    match account.mode {
        Mode::Keyring => {
            let master = keyring::get(&keyring::name(&account.tag, MASTER))?
                .context("ロックされています。`serk unlock` を実行してください")?;
            MasterKey::from_slice(&master)
                .map_err(|_| anyhow::anyhow!("鍵束の Master Key が不正です"))
        }
        Mode::Agent => {
            let mut link = link_for(ctx, account)?;
            Ok(agent_master(ctx, &mut link, account, cache, false)?.0)
        }
    }
}

/// エージェントの方式で、キャッシュにあるすべての Vault の鍵を預け、名前の一覧を作り直す
/// （Vault を作ったあとなど）。
pub fn deposit_vault_keys(
    ctx: &Ctx,
    account: &mut Account,
    master: &MasterKey,
    cache: &Cache,
) -> anyhow::Result<()> {
    if account.mode != Mode::Agent {
        return Ok(());
    }
    let mut link = link_for(ctx, account)?;
    deposit_keys(&ctx.home, &mut link, account, master, None, cache)?;
    ctx.home.save_account(account)
}

/// `serk unlock`。
pub fn unlock(ctx: &Ctx, timeout: u64, rekey: bool) -> anyhow::Result<()> {
    let mut account = ctx.home.account()?;
    account.ensure_logged_in()?;
    if account.mode == Mode::Keyring {
        // パスワードを聞く前に、解錠の時間を確かめる。
        keyring::check_timeout(Some(timeout))?;
    }
    let cache = cache_for_read(ctx, &account)?;
    match account.mode {
        Mode::Keyring => {
            let password = read_password(ctx, false)?;
            let sk = match keyring::get(&keyring::name(&account.tag, SECRET))? {
                Some(bytes) if !rekey => SecretKey::from_slice(&bytes)
                    .map_err(|_| anyhow::anyhow!("鍵束の Secret Key が不正です"))?,
                _ => read_secret_key(ctx)?,
            };
            let derived = derive(&account.kdf_params()?, &password, &sk)?;
            drop(password);
            verify_derived(ctx, &account, &derived, &cache)?;
            keyring_unlock(&account, &derived.master_key, &sk, timeout)?;
            println!(
                "解錠しました（{} 分で自動的にロックします）。",
                timeout.max(1).div_ceil(60)
            );
        }
        Mode::Agent => {
            let mut link = link_for(ctx, &account)?;
            let un = link.unlock()?;
            policy_notice(un.policy_trusted);
            let cfg = account.agent.clone().unwrap_or_default();
            let stale = cfg.stale_vaults(&cache);
            if rekey || !stale.is_empty() || cfg.sealed_secret_key.is_none() {
                if !stale.is_empty() && !rekey {
                    eprintln!(
                        "エージェントの鍵か名前が古い Vault（新しい・作り直された・鍵か名前が変わった）が {} 個あります。\
                         マスターパスワードを入力してください。",
                        stale.len()
                    );
                }
                let (master, sk) = agent_master(ctx, &mut link, &account, &cache, rekey)?;
                deposit_keys(
                    &ctx.home,
                    &mut link,
                    &mut account,
                    &master,
                    Some(&sk),
                    &cache,
                )?;
                ctx.home.save_account(&account)?;
                println!("解錠し、エージェントに Vault の鍵を預けました。");
            } else {
                println!(
                    "解錠しました（エージェントが復元した鍵: {} 個）。",
                    un.restored_keys
                );
            }
            if un.unrestored_keys > 0 {
                eprintln!(
                    "注意: エージェントが復元できなかった鍵が {} 個あります。`serk unlock --rekey` で預け直せます。",
                    un.unrestored_keys
                );
            }
        }
    }
    Ok(())
}

/// サーバにログインし直して資格を確かめ、新しいセッションに入れ替える。
fn relogin(ctx: &Ctx, account: &Account, derived: &DerivedKeys) -> anyhow::Result<()> {
    let client = Client::new(&account.server);
    let session = client
        .login(&account.email, &auth_key_b64(derived), &account.device_name)
        .map_err(api_error)?;
    let _ = with_api(&ctx.home, account, |api| api.logout());
    ctx.home.save_session(&session)
}

/// `serk lock`。
pub fn lock(ctx: &Ctx) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    match account.mode {
        Mode::Keyring => {
            keyring::remove(&keyring::name(&account.tag, MASTER))?;
        }
        Mode::Agent => link_for(ctx, &account)?.lock()?,
    }
    println!("ロックしました。");
    Ok(())
}

/// `serk sync`。
pub fn sync_command(ctx: &Ctx) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    let (cache, out) = sync_now(&ctx.home, &account)?;
    println!(
        "同期しました（変更: Vault {} 件・アイテム {} 件、削除 {} 件{}）。Vault {} 個・アイテム {} 件。",
        out.changed_vaults,
        out.changed_items,
        out.deleted,
        if out.full_resync {
            "、全件を取り直しました"
        } else {
            ""
        },
        cache.vaults.len(),
        cache.items.values().map(|m| m.len()).sum::<usize>()
    );
    if account.mode == Mode::Agent {
        let stale = account
            .agent
            .as_ref()
            .map_or(cache.vaults.len(), |a| a.stale_vaults(&cache).len());
        if stale > 0 {
            eprintln!(
                "エージェントの鍵か名前が古い Vault が {stale} 個あります（新しい・作り直された・鍵か名前が変わった）。\
                 `serk unlock` で預け直してください。"
            );
        }
    }
    Ok(())
}

/// `serk logout`：サーバのセッションを失効させ、エージェントに預けた鍵を消し、この端末を
/// ロックし、ログインし直すまで解錠できないようにする（キャッシュと設定は残す）。
///
/// エージェントの鍵を消せなかったとき（エージェントが動いていない、古い）の備えとして、
/// `account.json` にログアウトの印も残す。`unlock` と復号はその印を見て断る。
///
/// 鍵を消す前に、ログアウトの印を保存し、エージェントをロックする。鍵の削除の途中で CLI が
/// 止められても、解錠中のエージェントで別の CLI がキャッシュを復号できる状態を残さないため。
/// ロックしたエージェントは、承認を求めずに保存ファイルから鍵を消す。
pub fn logout(ctx: &Ctx) -> anyhow::Result<()> {
    let mut account = ctx.home.account()?;
    let server = with_api(&ctx.home, &account, |api| api.logout());
    account.logged_out = true;
    clear_agent_state(&mut account);
    ctx.home.save_account(&account)?;
    ctx.home.remove_session()?;
    for w in lock_all(ctx, &account) {
        eprintln!("警告: {w}");
    }
    if account.mode == Mode::Agent {
        match forget_agent_keys(ctx, &account) {
            Ok(f) => println!("{}", forgotten_message(&f)),
            Err(e) => eprintln!(
                "警告: {e}。エージェントを起動してから、もう一度 `serk logout` を実行してください。\n  \
                 ログアウトの印を残したので、この端末からは `serk login` するまで解錠しません。"
            ),
        }
    }
    match server {
        Ok(()) => println!("ログアウトしました。"),
        Err(e) => println!(
            "この端末からはログアウトしました（サーバのセッションの失効には失敗しました: {}）。",
            e.root_cause()
        ),
    }
    Ok(())
}

/// エージェントに預けたこのアカウントの鍵（`<識別子>:` で始まる Vault Key と端末鍵）を、
/// エージェントのメモリと保存ファイル（`keys.json`）から消す。消せなかったら、その理由の文を返す。
pub(crate) fn forget_agent_keys(ctx: &Ctx, account: &Account) -> Result<agent::Forgotten, String> {
    let mut link = link_for(ctx, account)
        .map_err(|e| format!("エージェントに預けた鍵を消せませんでした（{e:#}）"))?;
    forget_tag_keys(&mut link, &account.tag)
}

/// アカウントの識別子（`tag`）で始まる鍵を、エージェントに消させる。消せなかったら理由の文を返す
/// （末尾に句点を付けない。呼び出し側が、次にすることを続けて書く）。
pub(crate) fn forget_tag_keys(link: &mut Link, tag: &str) -> Result<agent::Forgotten, String> {
    link.forget_keys(&format!("{tag}:")).map_err(|e| match e {
        AgentError::NotRunning => {
            "Windows のエージェントが動いていないので、エージェントに預けた鍵を消せませんでした"
                .to_owned()
        }
        AgentError::Denied { detail } => format!(
            "エージェントで鍵の削除が承認されなかったので、エージェントに預けた鍵は残っています{}",
            detail.map(|d| format!("（{d}）")).unwrap_or_default()
        ),
        e => format!("エージェントに預けた鍵を消せませんでした（{e}）"),
    })
}

/// アカウントの識別子として受け付ける形か（`Account::tag_for` が作る 16 進の文字列）。
fn is_tag(tag: &str) -> bool {
    !tag.is_empty() && tag.len() <= 64 && tag.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `purge` で鍵を消せなかったときの、あとから消す案内。`account.json` を消したあとでも、
/// 識別子を指定すればそのアカウントの鍵だけを消せる（`serk agent forget`）。
fn purge_forget_hint(tag: &str) -> String {
    format!(
        "エージェントを起動して、`serk agent forget {tag}` を実行すると、このアカウントの鍵だけを消せます"
    )
}

/// `serk agent forget <識別子>`：識別子で始まる鍵をエージェントに消させる。`purge` で消せなかった
/// 鍵を、`account.json` を消したあとに消すのに使う。
pub fn agent_forget(ctx: &Ctx, tag: &str) -> anyhow::Result<()> {
    let tag = tag.trim_end_matches(':');
    anyhow::ensure!(
        is_tag(tag),
        "識別子の形が違います（`serk purge` が表示した 16 進の文字列を指定してください）"
    );
    let mut link = match ctx.home.load_account().ok().flatten() {
        Some(a) if a.mode == Mode::Agent => link_for(ctx, &a)?,
        _ => {
            let bridge =
                agent::install_bridge().context("エージェントのブリッジを用意できません")?;
            let pipe = std::env::var("SERK_AGENT_PIPE")
                .ok()
                .filter(|p| !p.is_empty());
            Link::new(bridge, pipe, ctx.caller.clone())
        }
    };
    let f = forget_tag_keys(&mut link, tag).map_err(anyhow::Error::msg)?;
    println!("{}", forgotten_message(&f));
    Ok(())
}

/// エージェントの端末鍵で暗号化した控えと、鍵を預けた Vault の記録を消す（ログインし直すと作り直す）。
fn clear_agent_state(account: &mut Account) {
    if let Some(cfg) = account.agent.as_mut() {
        cfg.sealed_secret_key = None;
        cfg.sealed_vault_names = None;
        cfg.stored.clear();
    }
}

fn forgotten_message(f: &agent::Forgotten) -> String {
    format!(
        "エージェントに預けた鍵を {} 件消しました{}。",
        f.forgotten,
        if f.was_locked {
            "（エージェントはロック中だったので、保存ファイルから消しました）"
        } else {
            ""
        }
    )
}

/// 鍵束の鍵を消し、エージェントをロックする。できなかったことを返す。
fn lock_all(ctx: &Ctx, account: &Account) -> Vec<String> {
    let mut problems = Vec::new();
    for what in [MASTER, SECRET] {
        if let Err(e) = keyring::remove(&keyring::name(&account.tag, what)) {
            if account.mode == Mode::Keyring {
                problems.push(format!("鍵束の鍵を消せませんでした: {e}"));
            }
        }
    }
    if account.mode == Mode::Agent {
        if let Err(e) = link_for(ctx, account).and_then(|mut l| Ok(l.lock()?)) {
            problems.push(format!("エージェントをロックできませんでした: {e:#}"));
        }
    }
    problems
}

/// `serk purge`。設定やセッションのファイルが壊れていても、消せるものは消す。できなかった
/// こと（サーバのセッションの失効、鍵の後始末、ファイルの削除）は最後にまとめて知らせる。
pub fn purge(ctx: &Ctx, yes: bool) -> anyhow::Result<()> {
    let (removed, failed, problems) = purge_steps(ctx, yes)?;
    println!(
        "消去しました（{}）。",
        if removed.is_empty() {
            "消すものはありませんでした".to_owned()
        } else {
            removed.join("、")
        }
    );
    if !problems.is_empty() {
        eprintln!("次のことはできませんでした:");
        for p in &problems {
            eprintln!("  - {p}");
        }
        eprintln!("  サーバのセッションは、ほかの端末か WebUI から失効できます。");
    }
    anyhow::ensure!(
        failed.is_empty(),
        "消せなかったファイルがあります: {}",
        failed.join("; ")
    );
    Ok(())
}

/// `purge` の本体。消したファイル、消せなかったファイル、できなかったことを返す。
#[allow(clippy::type_complexity)]
pub(crate) fn purge_steps(
    ctx: &Ctx,
    yes: bool,
) -> anyhow::Result<(Vec<String>, Vec<String>, Vec<String>)> {
    let mut problems: Vec<String> = Vec::new();
    let account = match ctx.home.load_account() {
        Ok(a) => a,
        Err(e) => {
            problems.push(format!(
                "account.json を読めないので、サーバのセッションの失効と鍵の後始末をしていません（{e:#}）。\
                 WSL2 で Windows のエージェントを使っていたなら、エージェントに預けた鍵も残っています"
            ));
            None
        }
    };
    if !yes {
        anyhow::ensure!(
            std::io::stdin().is_terminal(),
            "確認できないので止めました。消してよければ --yes を付けてください"
        );
        let answer = ctx.prompter.visible(&format!(
            "{} のキャッシュ・設定・セッションと、鍵束の鍵を消します。よろしいですか [y/N]: ",
            ctx.home.dir().display()
        ))?;
        anyhow::ensure!(matches!(answer.trim(), "y" | "Y" | "yes"), "取りやめました");
    }
    if let Some(account) = &account {
        match ctx.home.load_session() {
            Ok(Some(_)) => {
                if let Err(e) = with_api(&ctx.home, account, |api| api.logout()) {
                    problems.push(format!(
                        "サーバのセッションを失効できませんでした（{}）",
                        e.root_cause()
                    ));
                }
            }
            Ok(None) => {}
            Err(e) => problems.push(format!(
                "session.json を読めないので、サーバのセッションを失効できませんでした（{e:#}）"
            )),
        }
        // 先にロックする（ロックしたエージェントは、承認を求めずに保存ファイルから消す）
        problems.extend(lock_all(ctx, account));
        if account.mode == Mode::Agent {
            match forget_agent_keys(ctx, account) {
                Ok(f) => println!("{}", forgotten_message(&f)),
                Err(e) => problems.push(format!("{e}。{}", purge_forget_hint(&account.tag))),
            }
        }
    }
    let (removed, failed) = ctx.home.purge();
    let removed = removed.into_iter().map(str::to_owned).collect();
    Ok((removed, failed, problems))
}

/// `serk status`。
pub fn status(ctx: &Ctx) -> anyhow::Result<()> {
    let Some(account) = ctx.home.load_account()? else {
        println!("ログインしていません。");
        return Ok(());
    };
    let cache = ctx.home.load_cache()?;
    println!("サーバ:       {}", account.server);
    println!("アカウント:   {}", account.email);
    println!(
        "セッション:   {}",
        if ctx.home.load_session()?.is_some() {
            "あり"
        } else {
            "なし（`serk login`）"
        }
    );
    match account.mode {
        Mode::Keyring => {
            let unlocked = keyring::get(&keyring::name(&account.tag, MASTER))?.is_some();
            println!("解錠の方式:   この端末の鍵束（Linux）");
            println!(
                "状態:         {}",
                if unlocked {
                    "解錠中"
                } else {
                    "ロック中"
                }
            );
        }
        Mode::Agent => {
            println!("解錠の方式:   Windows のエージェント");
            match link_for(ctx, &account)?.status() {
                Ok(s) => {
                    println!(
                        "状態:         {}",
                        if s.locked {
                            "ロック中"
                        } else {
                            "解錠中"
                        }
                    );
                    println!(
                        "ポリシー:     {}",
                        match s.policy_trusted {
                            Some(true) => "承認済み",
                            Some(false) => "未承認（安全側で動作。`serk agent approve-policy`）",
                            None => "不明（ロック中）",
                        }
                    );
                }
                Err(e) => println!("状態:         エージェントにつながりません（{e}）"),
            }
        }
    }
    println!(
        "キャッシュ:   Vault {} 個・アイテム {} 件（カーソル {}）",
        cache.vaults.len(),
        cache.items.values().map(|m| m.len()).sum::<usize>(),
        cache.cursor
    );
    Ok(())
}

/// `serk agent status` / `ping` / `approve-policy`。
pub fn agent_command(ctx: &Ctx, what: &str) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    anyhow::ensure!(
        account.mode == Mode::Agent,
        "このアカウントはエージェントを使っていません（Linux の鍵束で解錠しています）"
    );
    let mut link = link_for(ctx, &account)?;
    match what {
        "ping" => {
            link.ping()?;
            println!("エージェントは動いています。");
        }
        "status" => {
            let s = link.status()?;
            println!(
                "locked={} policy_trusted={} keys={} unrestored={} expires_in_secs={}",
                s.locked,
                s.policy_trusted.map_or("null".into(), |b| b.to_string()),
                s.key_count,
                s.unrestored_keys,
                s.expires_in_secs.map_or("null".into(), |n| n.to_string())
            );
            policy_notice(s.policy_trusted);
        }
        "approve-policy" => {
            // 一覧に無い Vault を名前で出せるよう、端末鍵で暗号化した名前の一覧を添える
            let device = keys::device_key_id(&account.tag);
            let names = account
                .agent
                .as_ref()
                .and_then(|a| a.sealed_vault_names.as_deref())
                .map(|sealed| (device.as_str(), sealed));
            link.approve_policy(names)?;
            println!("ポリシーを承認しました。");
        }
        _ => anyhow::bail!("不明な操作です"),
    }
    Ok(())
}
