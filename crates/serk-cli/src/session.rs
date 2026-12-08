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
use crate::prompt;
use crate::secret_key;
use crate::state::{Account, AgentConfig, Cache, Home, KdfDto, Mode};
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
    let mut authed = Authed::new(&client, session);
    let result = f(&mut authed);
    if authed.refreshed {
        home.save_session(&authed.session)?;
    }
    if matches!(result, Err(ApiError::SessionExpired)) {
        home.remove_session()?;
    }
    result.map_err(api_error)
}

/// サーバと同期してキャッシュを保存する。
pub fn sync_now(home: &Home, account: &Account) -> anyhow::Result<(Cache, SyncOutcome)> {
    let mut cache = home.load_cache()?;
    let outcome = with_api(home, account, |api| sync(api, &mut cache))?;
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
    match account.mode {
        Mode::Keyring => {
            let master = keyring::get(&keyring::name(&account.tag, MASTER))?
                .context("ロックされています。`serk unlock` を実行してください")?;
            let master = MasterKey::from_slice(&master).map_err(|_| {
                anyhow::anyhow!(
                    "鍵束の Master Key の形式が不正です。`serk unlock` をやり直してください"
                )
            })?;
            Ok(Keys::Local(LocalKeys::new(master)))
        }
        Mode::Agent => {
            let sealed = account
                .agent
                .as_ref()
                .and_then(|a| a.sealed_vault_names.clone());
            Ok(Keys::Agent(Box::new(keys::AgentKeys::new(
                link_for(ctx, account)?,
                account.tag.clone(),
                sealed,
            ))))
        }
    }
}

fn read_password(confirm: bool) -> anyhow::Result<Zeroizing<String>> {
    let pw = prompt::hidden("マスターパスワード: ")?;
    anyhow::ensure!(!pw.is_empty(), "マスターパスワードが空です");
    if confirm {
        let again = prompt::hidden("マスターパスワード（確認）: ")?;
        anyhow::ensure!(*pw == *again, "確認のマスターパスワードが一致しません");
    }
    Ok(pw)
}

fn read_secret_key() -> anyhow::Result<SecretKey> {
    let text = prompt::hidden("Secret Key: ")?;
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

fn read_email(given: Option<String>) -> anyhow::Result<String> {
    let email = match given {
        Some(e) => e,
        None => prompt::visible("メールアドレス: ")?,
    };
    let email = email.trim().to_lowercase();
    anyhow::ensure!(email.contains('@'), "メールアドレスの形式が違います");
    Ok(email)
}

/// `serk register`：アカウントを作り、Secret Key を表示してからログインする。
pub fn register(ctx: &Ctx, args: LoginArgs) -> anyhow::Result<()> {
    let server = normalize_server(&args.server)?;
    let email = read_email(args.email.clone())?;
    check_other_account(&ctx.home, &server, &email)?;
    let mode = choose_mode(args.no_agent);
    let agent = prepare_agent(ctx, mode)?;
    let password = read_password(true)?;
    let sk = SecretKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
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
    client
        .register(&email, &dto, &auth_key_b64(&derived))
        .map_err(api_error)?;
    let shown = secret_key::format(&sk);
    prompt::say(&format!(
        "\nアカウントを作りました。次の Secret Key を、パスワードとは別の安全な場所に控えてください。\n\
         ほかの端末でログインするときに要ります。serk もサーバも、この値をあとから表示できません。\n\n    {}\n",
        shown.as_str()
    ));
    drop(shown);
    finish_login(ctx, &client, server, email, dto, derived, sk, agent, &args)
}

/// `serk login`。
pub fn login(ctx: &Ctx, args: LoginArgs) -> anyhow::Result<()> {
    let server = normalize_server(&args.server)?;
    let email = read_email(args.email.clone())?;
    check_other_account(&ctx.home, &server, &email)?;
    let mode = choose_mode(args.no_agent);
    let agent = prepare_agent(ctx, mode)?;
    let client = Client::new(&server);
    let dto = client.kdf_params(&email).map_err(api_error)?;
    let params = kdf_from(&dto)?;
    let password = read_password(false)?;
    let sk = read_secret_key()?;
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
    };
    ctx.home.save_account(&account)?;
    ctx.home.save_session(&session)?;
    // 前のアカウントのキャッシュは使わない（同じアカウントでも取り直す）。
    ctx.home.save_cache(&Cache::default())?;
    let (cache, outcome) = sync_now(&ctx.home, &account)?;
    let master = derived.master_key;
    verify_master(&master, &cache)?;
    match agent {
        None => keyring_unlock(&account, &master, &sk, args.timeout)?,
        Some((_, mut link)) => {
            let un = link.unlock()?;
            policy_notice(un.policy_trusted);
            deposit_keys(&mut link, &mut account, &master, Some(&sk), &cache)?;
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

/// キャッシュの Vault の鍵を 1 つ取り出して、Master Key が正しいかを確かめる。
fn verify_master(master: &MasterKey, cache: &Cache) -> anyhow::Result<()> {
    if let Some(v) = cache.vaults.values().next() {
        keys::unwrap_vault_key(master, v)
            .map_err(|_| anyhow::anyhow!("マスターパスワードか Secret Key が違います"))?;
    }
    Ok(())
}

fn keyring_unlock(
    account: &Account,
    master: &MasterKey,
    sk: &SecretKey,
    timeout: u64,
) -> anyhow::Result<()> {
    keyring::put(&keyring::name(&account.tag, SECRET), sk.as_bytes(), None)?;
    keyring::put(
        &keyring::name(&account.tag, MASTER),
        master.as_bytes(),
        Some(timeout.max(1)),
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
    let mut stored = Vec::new();
    for v in cache.vaults.values() {
        let vk = keys::unwrap_vault_key(master, v)?;
        names.insert(v.id.clone(), keys::decrypt_vault_name(&vk, v)?);
        link.store_key(&keys::vault_key_id(&tag, &v.id), &v.id, &vk, true)?;
        stored.push(v.id.clone());
    }
    let names_json = serk_core::json::to_vec_zeroizing(&names)
        .map_err(|_| anyhow::anyhow!("Vault の名前の一覧を書き出せません"))?;
    let sealed_names = keys::seal(link, &tag, keys::SEALED_VAULT_NAMES, &names_json)?;
    let cfg = account.agent.get_or_insert_with(AgentConfig::default);
    if sealed_sk.is_some() {
        cfg.sealed_secret_key = sealed_sk;
    }
    cfg.sealed_vault_names = Some(sealed_names);
    cfg.stored_vaults = stored;
    Ok(())
}

/// エージェントの方式で Master Key を作る（マスターパスワードを聞き、Secret Key は端末鍵で戻す）。
fn agent_master(
    link: &mut Link,
    account: &Account,
    cache: &Cache,
    ask_secret_key: bool,
) -> anyhow::Result<(MasterKey, SecretKey)> {
    let password = read_password(false)?;
    let sealed = account
        .agent
        .as_ref()
        .and_then(|a| a.sealed_secret_key.clone());
    let sk = match sealed.filter(|_| !ask_secret_key) {
        Some(sealed) => match keys::unseal(link, &account.tag, keys::SEALED_SECRET_KEY, &sealed) {
            Ok(pt) => SecretKey::from_slice(pt.as_bytes())
                .map_err(|_| anyhow::anyhow!("保存した Secret Key の形式が不正です"))?,
            Err(e) if is_missing_key(&e) => read_secret_key()?,
            Err(e) => return Err(e),
        },
        None => read_secret_key()?,
    };
    let derived = derive(&account.kdf_params()?, &password, &sk)?;
    verify_master(&derived.master_key, cache)?;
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
    match account.mode {
        Mode::Keyring => {
            let master = keyring::get(&keyring::name(&account.tag, MASTER))?
                .context("ロックされています。`serk unlock` を実行してください")?;
            MasterKey::from_slice(&master)
                .map_err(|_| anyhow::anyhow!("鍵束の Master Key が不正です"))
        }
        Mode::Agent => {
            let mut link = link_for(ctx, account)?;
            Ok(agent_master(&mut link, account, cache, false)?.0)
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
    deposit_keys(&mut link, account, master, None, cache)?;
    ctx.home.save_account(account)
}

/// `serk unlock`。
pub fn unlock(ctx: &Ctx, timeout: u64, rekey: bool) -> anyhow::Result<()> {
    let mut account = ctx.home.account()?;
    let cache = cache_for_read(ctx, &account)?;
    match account.mode {
        Mode::Keyring => {
            let password = read_password(false)?;
            let sk = match keyring::get(&keyring::name(&account.tag, SECRET))? {
                Some(bytes) if !rekey => SecretKey::from_slice(&bytes)
                    .map_err(|_| anyhow::anyhow!("鍵束の Secret Key が不正です"))?,
                _ => read_secret_key()?,
            };
            let derived = derive(&account.kdf_params()?, &password, &sk)?;
            drop(password);
            if cache.vaults.is_empty() {
                // 照らし合わせる Vault が無いので、サーバにログインして確かめる。
                relogin(ctx, &account, &derived)?;
            } else {
                verify_master(&derived.master_key, &cache)?;
            }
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
            let missing: Vec<&String> = cache
                .vaults
                .keys()
                .filter(|id| !cfg.stored_vaults.contains(id))
                .collect();
            if rekey || !missing.is_empty() || cfg.sealed_secret_key.is_none() {
                if !missing.is_empty() && !rekey {
                    eprintln!(
                        "エージェントに鍵を預けていない Vault が {} 個あります。マスターパスワードを入力してください。",
                        missing.len()
                    );
                }
                let (master, sk) = agent_master(&mut link, &account, &cache, rekey)?;
                deposit_keys(&mut link, &mut account, &master, Some(&sk), &cache)?;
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
        let stored = account
            .agent
            .as_ref()
            .map(|a| a.stored_vaults.clone())
            .unwrap_or_default();
        let missing = cache
            .vaults
            .keys()
            .filter(|id| !stored.contains(id))
            .count();
        if missing > 0 {
            eprintln!(
                "新しい Vault が {missing} 個あります。`serk unlock` で、その鍵をエージェントに預けてください。"
            );
        }
    }
    Ok(())
}

/// `serk logout`：サーバのセッションを失効させ、鍵を消す（キャッシュと設定は残す）。
pub fn logout(ctx: &Ctx) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    let server = with_api(&ctx.home, &account, |api| api.logout());
    ctx.home.remove_session()?;
    lock_all(ctx, &account);
    match server {
        Ok(()) => println!("ログアウトしました。"),
        Err(e) => println!(
            "この端末からはログアウトしました（サーバのセッションの失効には失敗しました: {}）。",
            e.root_cause()
        ),
    }
    Ok(())
}

/// 鍵束の鍵を消し、エージェントをロックする（失敗は警告だけ）。
fn lock_all(ctx: &Ctx, account: &Account) {
    for what in [MASTER, SECRET] {
        if let Err(e) = keyring::remove(&keyring::name(&account.tag, what)) {
            if account.mode == Mode::Keyring {
                eprintln!("警告: {e}");
            }
        }
    }
    if account.mode == Mode::Agent {
        if let Err(e) = link_for(ctx, account).and_then(|mut l| Ok(l.lock()?)) {
            eprintln!("警告: エージェントをロックできませんでした: {e:#}");
        }
    }
}

/// `serk purge`。
pub fn purge(ctx: &Ctx, yes: bool) -> anyhow::Result<()> {
    let account = ctx.home.load_account()?;
    if !yes {
        anyhow::ensure!(
            std::io::stdin().is_terminal(),
            "確認できないので止めました。消してよければ --yes を付けてください"
        );
        let answer = prompt::visible(&format!(
            "{} のキャッシュ・設定・セッションと、鍵束の鍵を消します。よろしいですか [y/N]: ",
            ctx.home.dir().display()
        ))?;
        anyhow::ensure!(matches!(answer.trim(), "y" | "Y" | "yes"), "取りやめました");
    }
    if let Some(account) = &account {
        if ctx.home.load_session()?.is_some() {
            if let Err(e) = with_api(&ctx.home, account, |api| api.logout()) {
                eprintln!(
                    "警告: サーバのセッションを失効できませんでした: {}",
                    e.root_cause()
                );
            }
        }
        lock_all(ctx, account);
    }
    let removed = ctx.home.purge()?;
    println!(
        "消去しました（{}）。",
        if removed.is_empty() {
            "消すものはありませんでした".to_owned()
        } else {
            removed.join("、")
        }
    );
    if account.is_some_and(|a| a.mode == Mode::Agent) {
        println!(
            "Windows のエージェントに預けた鍵（keys.json）は残っています。端末を手放すときは、\
             エージェントのデータのフォルダ（%LOCALAPPDATA%\\serk\\agent）も消してください。"
        );
    }
    Ok(())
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
            link.approve_policy()?;
            println!("ポリシーを承認しました。");
        }
        _ => anyhow::bail!("不明な操作です"),
    }
    Ok(())
}
