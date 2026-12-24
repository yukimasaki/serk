//! ADR 0021 の WebUI ログイン承認と Windows Hello による解錠。

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::{
    Account, AgentConfig, Authed, Cache, Client, Ctx, Link, LoginArgs, Mode, api_error,
    approval_page, cache_for_unlock, check_other_account, choose_mode, device_name, link_for,
    normalize_server, policy_notice, prepare_agent, read_email, valid_user_code, wait_for_approval,
};
use crate::agent;
use crate::api::ApprovedCliLogin;
use crate::state::KeyMatch;

pub(super) const LOGIN_AGAIN: &str =
    "サーバのセッションが切れました。`serk login --approval` でログインし直してください";
pub(crate) const USE_WEBUI: &str = "WebUI でパスキーによる本人確認を行い、操作を完了してください";
const DEPOSIT_KEYS: &str = "`serk agent deposit-vault <Vault ID>` で Vault の鍵を保存してください。パスワードで保存する場合は `serk unlock --rekey` を使ってください（Windows Hello で作った Vault の鍵は、パスワードでは保存できません）";

pub fn login(ctx: &Ctx, args: LoginArgs) -> anyhow::Result<()> {
    anyhow::ensure!(
        choose_mode(args.no_agent) == Mode::Agent && !args.recovery_code,
        "承認ログインには WSL2 の Windows サービスが必要です"
    );
    let server = normalize_server(&args.server)?;
    let previous = ctx.home.load_account()?;
    let email = read_email(
        ctx,
        args.email.or_else(|| {
            previous
                .as_ref()
                .filter(|account| account.server == server)
                .map(|account| account.email.clone())
        }),
    )?;
    check_other_account(&ctx.home, &server, &email)?;
    let (config, _) = prepare_agent(
        ctx,
        Mode::Agent,
        previous.as_ref().and_then(|account| account.agent.as_ref()),
    )?
    .context("Windows サービスに接続できません")?;
    login_to_agent(
        ctx,
        &Client::new(&server),
        &email,
        &device_name(args.device_name),
        config,
    )
}

fn login_to_agent(
    ctx: &Ctx,
    client: &Client,
    email: &str,
    device: &str,
    config: AgentConfig,
) -> anyhow::Result<()> {
    let (pending, device) = client.start_cli_approval(email, device).map_err(|e| {
        match (e.status(), e.code()) {
            (Some(404), _) | (Some(503), Some("passkey_not_configured")) => {
                anyhow::anyhow!(
                    "このサーバでは承認ログインを利用できません。パスワードでログインするには `serk login` を実行してください"
                )
            }
            _ => api_error(e),
        }
    })?;
    let page = pending
        .verification_uri
        .as_deref()
        .filter(|url| {
            approval_page(client.server(), url)
                && !url.contains('#')
                && url
                    .split_once('?')
                    .is_some_and(|(_, query)| query == "flow=cli")
        })
        .context("サーバが返した承認ページの URL が不正です")?;
    anyhow::ensure!(
        valid_user_code(&pending.user_code)
            && !device.is_empty()
            && !device.chars().any(char::is_control),
        "サーバが返したデバイス名か確認コードが不正です"
    );
    eprintln!("WebUI でログインを承認してください");
    eprintln!("{page}");
    eprintln!("デバイス名  {device}");
    eprintln!("コード  {}", pending.user_code.as_str());
    eprintln!("承認待ち…");
    let approved = wait_for_approval(
        pending.interval,
        "ログインが拒否されたか、有効期限が切れました。もう一度 `serk login --approval` を実行してください",
        || client.poll_cli_approval(&pending),
    )?;
    install_session(ctx, client, email, device, config, approved)?;
    println!(
        "ログインしました。Windows Hello でロックを解除するには `serk unlock` を実行してください。"
    );
    Ok(())
}

fn install_session(
    ctx: &Ctx,
    client: &Client,
    requested_email: &str,
    device: String,
    config: AgentConfig,
    approved: ApprovedCliLogin,
) -> anyhow::Result<()> {
    let ApprovedCliLogin {
        session,
        account_id,
        email,
    } = approved;
    let mut api = Authed::new(client, session);
    let saved = (|| {
        anyhow::ensure!(
            email == requested_email
                && URL_SAFE_NO_PAD
                    .decode(&account_id)
                    .is_ok_and(|id| id.len() == 16),
            "承認されたアカウントを確認できません"
        );
        let server = client.server();
        let kdf = client.kdf_params(&email).map_err(api_error)?;
        ctx.home.save_approval_login(&api.session, |previous| {
            let mut account = match previous {
                Some(previous) => {
                    anyhow::ensure!(
                        previous.server == server && previous.email == email,
                        "このデバイスには別のアカウントが設定されています"
                    );
                    anyhow::ensure!(
                        previous.account_id.as_deref() == Some(account_id.as_str()),
                        "このデバイスのアカウント ID を確認できません。パスワードでログインするには `serk login` を実行してください"
                    );
                    previous
                }
                None => Account {
                    tag: Account::tag_for(server, &email, ctx.home.dir()),
                    server: server.to_owned(),
                    email: email.clone(),
                    account_id: Some(account_id),
                    kdf: kdf.clone(),
                    device_name: String::new(),
                    mode: Mode::Agent,
                    agent: None,
                    logged_out: false,
                    approval_login: true,
                    kdf_known: Vec::new(),
                    kdf_candidate: None,
                    policy_marks: None,
                    finalizing_account_key_id: None,
                    discarded_account_key_ids: Default::default(),
                    recovery_notified: Default::default(),
                },
            };
            if let Some(agent) = account.agent.as_mut() {
                agent.bridge = config.bridge;
                agent.pipe = config.pipe;
                agent.user_mode_keys |= config.user_mode_keys;
            } else {
                account.agent = Some(config);
            }
            account.device_name = device;
            account.kdf = kdf;
            account.mode = Mode::Agent;
            account.logged_out = false;
            account.approval_login = true;
            Ok(account)
        })
    })();

    match saved {
        Ok(previous) => {
            if let Some(old) = previous {
                let _ = Authed::new(client, old).logout();
            }
            Ok(())
        }
        Err(e) => {
            let _ = api.logout();
            Err(e)
        }
    }
}

pub(super) fn unlock(ctx: &Ctx, account: &Account) -> anyhow::Result<()> {
    let cache = if ctx.home.load_session()?.is_some() {
        match cache_for_unlock(ctx, account, true) {
            Ok((cache, _)) => cache,
            Err(e) if crate::masterkdf::is_unverified(&e) => return Err(e.context(DEPOSIT_KEYS)),
            Err(e) => return Err(e),
        }
    } else {
        ctx.home.load_cache()?
    };
    if ctx
        .home
        .load_session()?
        .is_none_or(|s| s.refresh_expires_at <= crate::api::now_ms())
    {
        eprintln!("{LOGIN_AGAIN}");
    }
    let account = ctx.home.account()?;
    account.ensure_logged_in()?;
    let config = account.agent.as_ref().context(DEPOSIT_KEYS)?;
    let owner = account.server_account().context(DEPOSIT_KEYS)?;
    let mut key_ids: Vec<_> = cache
        .vaults
        .values()
        .filter(|v| {
            config
                .stored
                .get(&v.id)
                .is_some_and(|stored| stored.key_match(v) != KeyMatch::Changed)
        })
        .map(|vault| {
            crate::keys::deposited_vault_key_id(
                &owner,
                &account.tag,
                vault,
                config.stored.get(&vault.id),
            )
        })
        .collect();
    anyhow::ensure!(
        cache.vaults.is_empty() || !key_ids.is_empty(),
        "{DEPOSIT_KEYS}"
    );
    if key_ids.len() < cache.vaults.len() {
        eprintln!("{DEPOSIT_KEYS}");
        super::print_undeposited(config, &cache);
    }

    // サービスに固定してから解錠し、鍵があるかはそのあとで確かめる（ロック中は照合を断られる）。
    let (mut link, adopt) = connect_deposited_keys(ctx, &account, config)?;
    let unlocked = link.unlock()?;
    policy_notice(unlocked.policy_trusted);
    if adopt {
        adopt_service_keys(ctx, &account, &mut link)?;
    }
    let mut names_lost = false;
    if config.sealed_vault_names.is_some() {
        let device = crate::keys::device_key_id(&account.tag);
        if unlocked.unrestored_keys == 0 && !link.check_keys(std::slice::from_ref(&device))? {
            names_lost = true;
        } else {
            key_ids.push(device);
        }
    }
    for batch in key_ids.chunks(128) {
        anyhow::ensure!(link.check_keys(batch)?, "{DEPOSIT_KEYS}");
    }
    let checked = refresh_names(ctx, link, &cache, names_lost)?;
    save_names_in_service(ctx, &cache, checked);
    println!("Windows サービスのロックを解除しました。");
    Ok(())
}

/// 名前を確かめた結果。
#[derive(Default)]
pub(super) struct NameCheck {
    /// 承認が要るかもしれないので飛ばした Vault。[`save_names_in_service`] が、確かめるコマンドを案内する。
    pub skipped: Vec<String>,
    /// 確かめられなかった Vault。同じコマンドの中では、もう頼まない。
    pub failed: Vec<String>,
}

/// 1 回のコマンドで、サービスに名前を控えさせる Vault の数。残りは、次の同期かロック解除で頼む。
const MAX_NAMES_PER_RUN: usize = 20;

/// サービスが名前を控えていない Vault のメタデータを開かせ、承認ウィンドウに名前が出るようにする（#414）。
///
/// サービスは、メタデータを開いたときに名前を控える。この CLI で名前を確かめ済みの Vault は、ほかに開く機会が
/// 無いので、`serk sync` と `serk unlock` の終わりに頼む。承認が要る Vault は頼まず、`checked` で飛ばした
/// ものと合わせて、確かめるコマンドを 1 回だけ案内する。頼めなくても、同期とロックの解除は成功とする。
pub(super) fn save_names_in_service(ctx: &Ctx, cache: &Cache, checked: NameCheck) {
    let NameCheck {
        skipped: mut ask,
        failed,
    } = checked;
    let missing = (|| -> anyhow::Result<Vec<String>> {
        let account = ctx.home.account()?;
        let config = account.agent.clone().unwrap_or_default();
        if !config.sealed_by_service {
            return Ok(Vec::new());
        }
        let mut link =
            crate::agent::open_link(ctx.caller.clone(), super::agent_pipe(Some(&config)), || {
                anyhow::bail!("サービスが登録されていません")
            })?;
        let status = link.status_for(&account.tag)?;
        let mut keys = crate::keys::AgentKeys::new(
            link,
            account.tag.clone(),
            account.server_account(),
            &config,
        )
        .with_home(ctx.home.clone());
        let usable = |id: &String| {
            cache.vaults.get(id).filter(|vault| {
                config
                    .stored
                    .get(id)
                    .is_some_and(|stored| stored.key_match(vault) != KeyMatch::Changed)
            })
        };
        let unnamed = status.unnamed_vaults.unwrap_or_default();
        for vault in unnamed
            .iter()
            .filter(|id| !ask.contains(id) && !failed.contains(id))
            .filter_map(usable)
            .take(MAX_NAMES_PER_RUN)
        {
            // 名前が出ないだけなので、開けなくても知らせない。鍵が違うときは、鍵を使うときに分かる
            let _ = keys.confirm_metadata(vault);
        }
        Ok(status
            .unnamed_vaults_needing_approval
            .unwrap_or_default()
            .into_iter()
            .filter(|id| usable(id).is_some())
            .collect())
    })()
    .unwrap_or_default();
    for id in missing {
        if !ask.contains(&id) {
            ask.push(id);
        }
    }
    if !ask.is_empty() {
        super::notify(&crate::keys::refresh_guide(&ask));
    }
}

/// 名前と印を確かめていない Vault を、預けた鍵で確かめる。
///
/// 毎回の承認にしていないと分かる Vault だけを確かめる。解錠のあとに、予告の無い承認の画面を
/// 続けて出さないため。ほかの Vault には、確かめるコマンドを案内する。
pub(super) fn refresh_names(
    ctx: &Ctx,
    link: Link,
    cache: &Cache,
    names_lost: bool,
) -> anyhow::Result<NameCheck> {
    let account = ctx.home.account()?;
    let config = account.agent.clone().unwrap_or_default();
    let mut keys =
        crate::keys::AgentKeys::new(link, account.tag.clone(), account.server_account(), &config)
            .with_home(ctx.home.clone());
    if names_lost {
        keys.discard_lost_names()?;
    }
    let pending: Vec<_> = keys
        .unconfirmed(cache.vaults.values())
        .into_iter()
        .cloned()
        .collect();
    if pending.is_empty() {
        return Ok(NameCheck::default());
    }
    let status = keys.link.status()?;
    let mut checked = NameCheck::default();
    for vault in pending {
        if !never_prompts(&status, account.policy_marks.as_ref(), &vault.id) {
            checked.skipped.push(vault.id);
            continue;
        }
        if let Err(e) = keys.confirm_metadata(&vault).and_then(|(_, saved)| saved) {
            eprintln!(
                "警告: Vault {} の名前と高機密の設定を確認できませんでした（{e:#}）",
                vault.id
            );
            checked.failed.push(vault.id);
        }
    }
    Ok(checked)
}

/// 鍵を預けたばかりの Vault の名前と印を、その鍵で確かめる（#418）。
///
/// 利用者が選んで承認した Vault なので、毎回の承認の Vault でも、先に知らせてから確かめる。
/// 確かめられなくても、鍵は預けてあるので、預託は失敗にしない。
pub(crate) fn confirm_deposited(ctx: &Ctx, link: Link, vault: &crate::state::CachedVault) {
    let account = match ctx.home.account() {
        Ok(account) => account,
        Err(e) => {
            return super::notify(&format!("警告: デバイスの設定を読めませんでした（{e:#}）"));
        }
    };
    let config = account.agent.clone().unwrap_or_default();
    let mut keys =
        crate::keys::AgentKeys::new(link, account.tag.clone(), account.server_account(), &config)
            .with_home(ctx.home.clone());
    if keys.unconfirmed(std::iter::once(vault)).is_empty() {
        return;
    }
    let confirmed = (|| {
        let status = keys.link.status()?;
        if !never_prompts(&status, account.policy_marks.as_ref(), &vault.id) {
            super::notify(&format!(
                "Vault {} の名前を確認します。Windows の承認ウィンドウが表示されたら、承認してください",
                vault.id
            ));
        }
        keys.confirm_metadata(vault).and_then(|(_, saved)| saved)
    })();
    if let Err(e) = confirmed {
        super::notify(&format!(
            "警告: 鍵は登録しましたが、名前を確認できませんでした（{e:#}）。{}",
            crate::keys::refresh_guide(std::slice::from_ref(&vault.id))
        ));
        super::forget_after_logout(&ctx.home, &mut keys.link, &account.tag);
    }
}

/// この Vault の読み取りで承認の画面が出ないと分かるか。サービスは Vault ごとのポリシーを返さない
/// ので、ポリシーがまだ無いときと、この端末が全体を作った版のままのときだけ真にする。
fn never_prompts(
    status: &agent::Status,
    marks: Option<&crate::state::PolicyMarks>,
    vault_id: &str,
) -> bool {
    if status.policy_trusted == Some(false) {
        return false;
    }
    match status.policy_version {
        Some(0) => status.policy_present == Some(false),
        Some(version) => marks.is_some_and(|marks| {
            marks.version == version
                && !marks.partial
                && !marks.default_prompt
                && !marks.prompt.contains(vault_id)
                && !marks.inherited_prompt.contains(vault_id)
        }),
        None => false,
    }
}

/// 預けた鍵を使う接続。2 つ目は、サービスに預けた印（`sealed_by_service`）を立て忘れた端末か。
/// 真なら、解錠したあとに [`adopt_service_keys`] を呼ぶまで鍵を使わない。
pub(super) fn connect_deposited_keys(
    ctx: &Ctx,
    account: &Account,
    config: &AgentConfig,
) -> anyhow::Result<(Link, bool)> {
    let mut link = link_for(ctx, account)?;
    if config.sealed_by_service {
        anyhow::ensure!(link.is_service(), "{DEPOSIT_KEYS}");
        link = link.pin_service_mode();
    }
    link.ping()?;
    if config.stored.is_empty() || config.sealed_by_service == link.is_service() {
        return Ok((link, false));
    }
    anyhow::ensure!(
        link.is_service() && config.only_created_vaults(),
        "{DEPOSIT_KEYS}"
    );
    Ok((link.pin_service_mode(), true))
}

pub(super) fn open_deposited_keys(
    ctx: &Ctx,
    account: &Account,
    config: &AgentConfig,
) -> anyhow::Result<Link> {
    let (mut link, adopt) = connect_deposited_keys(ctx, account, config)?;
    if adopt {
        adopt_service_keys(ctx, account, &mut link)?;
    }
    Ok(link)
}

/// 控えの鍵がすべてサービスにあると確かめて、サービスに預けた印を立てる（#359）。
///
/// 前の版の CLI は、最初の Vault を Windows Hello で作ったときに印を立てなかった。user モードの
/// エージェントに預けた鍵の控えを、サービスのものとみなさないように、次をすべて満たすときだけ
/// 立てる（#316）：封印した控えが無い、控えがすべて Windows Hello で作った Vault のもの、その鍵が
/// すべてサービスにある、確かめるあいだに設定が変わっていない。
///
/// `link` は、サービスに固定して解錠したもの。ロック中なら、解錠を促すエラーになる。
pub(crate) fn adopt_service_keys(
    ctx: &Ctx,
    account: &Account,
    link: &mut Link,
) -> anyhow::Result<()> {
    let config = account.agent.as_ref().context(DEPOSIT_KEYS)?;
    anyhow::ensure!(
        link.is_service() && config.only_created_vaults(),
        "{DEPOSIT_KEYS}"
    );
    let owner = account.server_account().context(DEPOSIT_KEYS)?;
    let ids: Vec<_> = config
        .stored
        .iter()
        .map(|(id, stored)| {
            serk_core::local_transfer::created_vault_key_id(
                &owner,
                &account.tag,
                id,
                stored.generation,
                stored.key_epoch,
            )
        })
        .collect();
    for batch in ids.chunks(128) {
        anyhow::ensure!(link.check_keys(batch)?, "{DEPOSIT_KEYS}");
    }
    ctx.home
        .update_account(|disk| {
            disk.ensure_logged_in()?;
            let same = disk.tag == account.tag;
            let current = disk
                .agent
                .as_mut()
                .filter(|current| same && *current == config)
                .context("Windows サービスの設定が変わりました。もう一度実行してください")?;
            current.sealed_by_service = true;
            Ok(())
        })?
        .context("デバイスの設定が消えました")
}

#[cfg(test)]
mod stored_vault_tests;

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use serk_server::config::{Argon2Cost, Settings};

    use super::*;
    use crate::agent::AgentError;
    use crate::session::{self, PAUSE};
    use crate::testing::{EMAIL, Fixture, Scripted};

    const TARGET: Argon2Cost = Argon2Cost {
        memory_kib: 128,
        iterations: 1,
        parallelism: 1,
    };

    fn setup(f: &mut Fixture) {
        let mut settings = Settings::for_tests();
        settings.kdf_target = Some(TARGET);
        settings.key_hierarchy_v2 = true;
        f.server.restart_with_local_webauthn(settings);
        f.account.server.clone_from(&f.server.url);
        f.home.save_account(&f.account).unwrap();
        f.switch_to_v2(TARGET);
        crate::account::track_account_id(&f.home, true).unwrap();
        session::sync_now(&f.home, &f.home.account().unwrap()).unwrap();
        f.reload();
        add_passkey(f);
    }

    fn add_passkey(f: &Fixture) {
        f.server.exec(
            "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
             SELECT id, x'01', '{}', 'test', 0 FROM users",
            &[],
        );
    }

    fn approve(f: &Fixture) {
        let db = f.server.db();
        let mut polls = 0;
        PAUSE.with(|pause| {
            *pause.borrow_mut() = Box::new(move |_| {
                polls += 1;
                if polls == 2 {
                    db.exec(
                        "UPDATE cli_approval_requests
                         SET user_id = (SELECT id FROM users), credential_id = (SELECT id FROM webauthn_credentials),
                             auth_epoch = (SELECT auth_epoch FROM users), last_poll_at = NULL",
                    );
                }
            });
        });
    }

    fn login(f: &Fixture, prompts: &Rc<Scripted>) -> anyhow::Result<()> {
        login_to_agent(
            &f.ctx(prompts.clone()),
            &Client::new(&f.server.url),
            EMAIL,
            "test laptop",
            f.home.account().unwrap().agent.unwrap_or_default(),
        )
    }

    #[test]
    fn approved_login_keeps_deposited_keys_and_imports_after_windows_unlock() {
        use crate::agent::{AgentMode, test_mode};

        let mut f = Fixture::new(Mode::Agent);
        let vault = f.create_vault("dev");
        let (item, payload) = f.create_item(&vault, "existing");
        setup(&mut f);
        let fake = f.use_fake_agent();
        fake.set_item(&item, &payload);
        let mut account = f.home.account().unwrap();
        let config = account.agent.as_mut().unwrap();
        config.sealed_by_service = true;
        // 高機密の印が無いと分かっている Vault（印が分からなければ、取り込みは止まる）。
        config.sealed_vault_names = Some("sealed".into());
        let mut names = std::collections::BTreeMap::from([(vault.clone(), "dev".to_owned())]);
        crate::keys::add_marks_to_names(&mut names, &Default::default());
        fake.set_plaintext(
            crate::keys::SEALED_VAULT_NAMES,
            &serde_json::to_vec(&names).unwrap(),
        );
        test_mode::set(AgentMode::Service {
            bridge: config.bridge.clone(),
        });
        f.home.save_account(&account).unwrap();

        let old_session = f.home.load_session().unwrap().unwrap().session_id;
        let prompts = Scripted::new(&[]);
        approve(&f);
        login(&f, &prompts).unwrap();
        assert!(fake.log().is_empty(), "{:?}", fake.log());
        let account = f.home.account().unwrap();
        assert!(account.approval_login);
        assert_eq!(account.agent.as_ref().unwrap().stored.len(), 1);
        assert_ne!(
            f.home.load_session().unwrap().unwrap().session_id,
            old_session
        );
        assert_eq!(f.server.scalar(
            "SELECT COUNT(*) FROM sessions WHERE kind = 'cli_approval' AND second_factor_at IS NULL"
        ), 1);
        assert_eq!(
            f.server
                .scalar("SELECT COUNT(*) FROM sessions WHERE kind = 'full' AND revoked_at IS NULL"),
            0
        );

        let cache = f.home.load_cache().unwrap();
        let existing = cache.item(&vault, &item).unwrap();
        let error = session::with_api(&f.home, &account, |api| {
            api.delete_item(&vault, &item, existing.version, true)
        })
        .unwrap_err();
        assert_eq!(error.to_string(), USE_WEBUI);

        let ctx = f.ctx(prompts.clone());
        let error = crate::items::item_delete(&ctx, Some(&vault), &item, true).unwrap_err();
        assert_eq!(error.to_string(), USE_WEBUI);
        let error = crate::account::password(&ctx).unwrap_err();
        assert_eq!(error.to_string(), USE_WEBUI);
        session::unlock(&ctx, 60, false).unwrap();
        assert!(fake.mode_log().iter().any(|line| line == "svc unlock"));
        fake.set_envelope(&existing.encrypted_payload);
        let source = f.home.dir().join("import.env");
        std::fs::write(&source, "EXAMPLE=fixture\n").unwrap();
        crate::items::import_env(&ctx, Some(&vault), "imported", Some(&source), &[]).unwrap();
        assert_eq!(f.server.scalar("SELECT COUNT(*) FROM items"), 2);
        assert!(prompts.asked.borrow().is_empty());
        test_mode::set(AgentMode::User);
    }

    #[test]
    fn approval_reuses_the_saved_agent_pipe_and_bridge() {
        let mut f = Fixture::new(Mode::Agent);
        let _fake = f.use_fake_agent();
        let mut account = f.home.account().unwrap();
        let agent = account.agent.as_mut().unwrap();
        agent.pipe = Some(r"\\.\pipe\serk-test".to_owned());
        let ctx = f.ctx(Scripted::new(&[]));

        let (prepared, _) = prepare_agent(&ctx, Mode::Agent, Some(agent))
            .unwrap()
            .unwrap();
        let pipe = std::env::var("SERK_AGENT_PIPE")
            .ok()
            .filter(|p| !p.is_empty())
            .or_else(|| agent.pipe.clone());
        assert_eq!(prepared.pipe, pipe);
        assert_eq!(prepared.bridge, agent.bridge);
    }

    #[test]
    fn new_device_can_log_in_without_receiving_keys() {
        let mut f = Fixture::new(Mode::Agent);
        f.create_vault("dev");
        setup(&mut f);
        let prompts = Scripted::new(&[]);
        let mut ctx = f.ctx(prompts.clone());
        ctx.home = crate::state::Home::new(f.home.dir().join("new-device"));

        approve(&f);
        login_to_agent(
            &ctx,
            &Client::new(&f.server.url),
            EMAIL,
            "new device",
            AgentConfig::default(),
        )
        .unwrap();

        let account = ctx.home.account().unwrap();
        assert_eq!(account.account_id, f.account.account_id);
        let cfg = account.agent.unwrap();
        assert!(cfg.stored.is_empty() && cfg.sealed_secret_key.is_none());
        assert!(ctx.home.load_session().unwrap().is_some());
        let error = session::unlock(&ctx, 60, false).unwrap_err();
        assert_eq!(error.to_string(), DEPOSIT_KEYS);
        assert!(prompts.asked.borrow().is_empty());
    }

    #[test]
    fn denied_and_expired_requests_keep_the_current_session() {
        let mut f = Fixture::new(Mode::Agent);
        setup(&mut f);
        let previous = f.home.load_session().unwrap().unwrap().session_id;
        let prompts = Scripted::new(&[]);
        // 拒否はサーバが要求を削除する。期限切れと同じ 410 が返る。
        for update in [
            "DELETE FROM cli_approval_requests",
            "UPDATE cli_approval_requests SET expires_at = 0",
        ] {
            let db = f.server.db();
            PAUSE.with(|pause| *pause.borrow_mut() = Box::new(move |_| db.exec(update)));
            let error = login(&f, &prompts).unwrap_err();
            assert!(error.to_string().contains("拒否されたか、有効期限"));
            assert!(error.to_string().contains("serk login --approval"));
            assert_eq!(f.home.load_session().unwrap().unwrap().session_id, previous);
        }
        assert!(!f.home.account().unwrap().approval_login);
        assert!(prompts.asked.borrow().is_empty());
    }

    #[test]
    fn expired_server_session_and_agent_lock_are_independent() {
        let mut f = Fixture::new(Mode::Agent);
        let vault = f.create_vault("dev");
        let (id, _) = f.create_item(&vault, "existing");
        setup(&mut f);
        let fake = f.use_fake_agent();
        let prompts = Scripted::new(&[]);
        approve(&f);
        login(&f, &prompts).unwrap();
        let ctx = f.ctx(prompts.clone());
        let account = f.home.account().unwrap();

        let cache = f.home.load_cache().unwrap();
        let item = cache.item(&vault, &id).unwrap();
        fake.fail("user", "decrypt", Some("locked"));
        let error = session::open_keys(&ctx, &account)
            .unwrap_or_else(|e| panic!("{e:#}"))
            .decrypt_item(&cache.vaults[&vault], &id, 1, &item.encrypted_payload)
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<AgentError>(),
            Some(AgentError::Locked)
        ));
        assert!(error.to_string().contains("serk unlock"));
        assert!(f.home.load_session().unwrap().is_some());
        {
            let _sync_in_progress = f.home.lock_cache().unwrap();
            session::unlock(&ctx, 60, false).unwrap();
        }

        f.server.exec(
            "UPDATE sessions SET revoked_at = 1 WHERE kind = 'cli_approval'",
            &[],
        );
        let error = session::sync_now(&f.home, &account).unwrap_err();
        assert_eq!(error.to_string(), LOGIN_AGAIN);
        assert!(f.home.load_session().unwrap().is_none());
        fake.clear_log();
        session::unlock(&ctx, 60, false).unwrap();
        assert!(fake.log().iter().any(|line| line.trim_end() == "unlock"));
        assert!(f.home.load_session().unwrap().is_none());
        assert!(prompts.asked.borrow().is_empty());
    }

    #[test]
    fn missing_deposit_stops_before_windows_hello_or_a_password_prompt() {
        let mut f = Fixture::new(Mode::Agent);
        f.create_vault("dev");
        setup(&mut f);
        let fake = f.use_fake_agent();
        let mut account = f.home.account().unwrap();
        account.agent.as_mut().unwrap().stored.clear();
        f.home.save_account(&account).unwrap();
        let prompts = Scripted::new(&[]);
        approve(&f);
        login(&f, &prompts).unwrap();

        let error = session::unlock(&f.ctx(prompts.clone()), 60, false).unwrap_err();
        assert_eq!(error.to_string(), DEPOSIT_KEYS);
        assert!(fake.log().is_empty(), "{:?}", fake.log());
        assert!(prompts.asked.borrow().is_empty());
        assert!(f.home.load_session().unwrap().is_some());
    }

    #[test]
    fn password_rekey_can_verify_a_rotated_account_key() {
        use crate::testing::PASSWORD;

        let mut f = Fixture::new(Mode::Agent);
        f.create_vault("dev");
        setup(&mut f);
        f.use_fake_agent();
        let before = f.home.account().unwrap();
        let cache = f.home.load_cache().unwrap();
        let known = f.home.load_known().unwrap();

        // 別の端末が Account Key をローテーションした状態にする。
        f.server.exec("DELETE FROM webauthn_credentials", &[]);
        crate::account::rotate_key(&f.ctx(Scripted::new(&[PASSWORD, "y"])), false).unwrap();
        assert_eq!(f.home.account().unwrap().newest_known().generation, 2);
        f.home
            .update_account(|account| {
                *account = before;
                Ok(())
            })
            .unwrap();
        f.home.save_cache(&cache).unwrap();
        f.home.save_known(&known).unwrap();
        add_passkey(&f);
        let prompts = Scripted::new(&[]);
        approve(&f);
        login(&f, &prompts).unwrap();
        let error = session::unlock(&f.ctx(prompts.clone()), 60, false).unwrap_err();
        assert_eq!(error.to_string(), DEPOSIT_KEYS);
        assert!(prompts.asked.borrow().is_empty());

        let sk = f.sk_text();
        let prompts = Scripted::new(&[PASSWORD, &sk]);
        session::unlock(&f.ctx(prompts.clone()), 60, true).unwrap();
        assert_eq!(f.home.account().unwrap().newest_known().generation, 2);
        assert_eq!(prompts.asked.borrow().len(), 2);
    }

    #[test]
    fn unlock_checks_only_the_current_accounts_vault_keys() {
        let mut f = Fixture::new(Mode::Agent);
        let vault = f.create_vault("dev");
        setup(&mut f);
        let fake = f.use_fake_agent();
        let prompts = Scripted::new(&[]);
        approve(&f);
        login(&f, &prompts).unwrap();

        let ctx = f.ctx(prompts.clone());
        fake.flag("unrestored", true);
        fake.flag("already-unlocked", true);
        session::unlock(&ctx, 60, false).unwrap();
        let account = f.home.account().unwrap();
        let cache = f.home.load_cache().unwrap();
        let key_id = crate::keys::vault_key_id(
            &account.server_account().unwrap(),
            &account.tag,
            &cache.vaults[&vault],
        );
        fake.flag(&format!("missing-{key_id}"), true);
        let error = session::unlock(&ctx, 60, false).unwrap_err();
        assert_eq!(error.to_string(), DEPOSIT_KEYS);
        assert!(prompts.asked.borrow().is_empty());
    }

    #[test]
    fn rekey_for_an_empty_vault_list_keeps_the_approval_session() {
        use crate::testing::PASSWORD;

        let mut f = Fixture::new(Mode::Agent);
        setup(&mut f);
        f.use_fake_agent();
        let prompts = Scripted::new(&[]);
        approve(&f);
        login(&f, &prompts).unwrap();
        let previous = f.home.load_session().unwrap().unwrap().session_id;
        let sk = f.sk_text();
        let prompts = Scripted::new(&[PASSWORD, &sk]);

        session::unlock(&f.ctx(prompts.clone()), 60, true).unwrap();

        assert_eq!(f.home.load_session().unwrap().unwrap().session_id, previous);
        assert!(f.home.account().unwrap().approval_login);
        assert_eq!(prompts.asked.borrow().len(), 2);
    }
}
