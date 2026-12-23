//! 照合済みの Windows サービスと WebUI の間の登録を開始する。
use std::time::Duration;

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serk_core::local_transfer::{PairingKey, Scope, Subject, pairing_slot};
use zeroize::Zeroizing;

use crate::agent::{AgentError, Link, LocalPairStatus};
use crate::session::{self, Ctx};
use crate::state::{Account, Mode, StoredVault};

fn service(ctx: &Ctx, account: &Account) -> anyhow::Result<Link> {
    account.ensure_logged_in()?;
    anyhow::ensure!(
        account.mode == Mode::Agent,
        "Windows 常駐エージェント方式が必要です"
    );
    let link = session::link_for(ctx, account)?;
    anyhow::ensure!(link.is_service(), "Windows サービスに接続してください");
    let mut pinned = link.pin_service_mode();
    pinned.ping()?;
    Ok(pinned)
}

fn account_origin(account: &Account) -> anyhow::Result<String> {
    Ok(url::Url::parse(&account.server)?
        .origin()
        .ascii_serialization())
}

fn account_id<'a>(account: &'a Account, origin: &str) -> anyhow::Result<&'a str> {
    let id = account
        .account_id
        .as_deref()
        .context("この端末で `serk login` を実行してください")?;
    pairing_slot(origin, id).context("WebUI と同じサーバのオリジンでログインしてください")?;
    Ok(id)
}

pub(crate) fn pair_web(ctx: &Ctx, replace: bool, json: bool, manual: bool) -> anyhow::Result<()> {
    if manual {
        return pair_web_manual(ctx, replace);
    }
    println!("{}", pair_web_automatic(ctx, replace, json)?);
    Ok(())
}

/// 新しい形：CLI が要求を始め、WebUI を開き、登録が済むまで状態を照会する（#277）。
///
/// 端末（`/dev/tty`）は開かない。標準出力に出すのは最後の 1 行だけで、URL と案内は標準エラーに出す。
/// 返すのは、標準出力に書く 1 行。
pub(crate) fn pair_web_automatic(
    ctx: &Ctx,
    replace: bool,
    json: bool,
) -> anyhow::Result<&'static str> {
    let account = ctx.home.account()?;
    let origin = account_origin(&account)?;
    let id = account_id(&account, &origin)?;
    let mut link = service(ctx, &account)?;
    let offer = link
        .local_pair_begin(&origin, id, &account.tag, replace)
        .map_err(|e| match e {
            // 古いサービスは `local_pair_begin` を知らず、`bad_request` で断る（ping の版は変わらない）。
            // `typed` がそれを `Unsupported` に写すので、どちらも同じ案内にする。
            AgentError::Other {
                ref code,
                ref message,
            } if code == "bad_request" && message.contains("unknown command") => {
                anyhow::Error::new(e).context("Windows の serk を更新してください")
            }
            AgentError::Unsupported(_) => {
                anyhow::Error::new(e).context("Windows の serk を更新してください")
            }
            other => other.into(),
        })?;
    let page = pair_page(&origin, &offer.request_id, &offer.service_public, replace);
    eprintln!("WebUI でペアリングを承認してください。");
    eprintln!("{page}");
    open_page(&page);
    loop {
        match link.local_pair_status(&offer.request_id)? {
            LocalPairStatus::Paired => break,
            LocalPairStatus::Gone => anyhow::bail!(
                "ペアリングが中止されたか、期限が切れました。もう一度実行してください"
            ),
            LocalPairStatus::Pending => {}
        }
        let now = u64::try_from(crate::api::now_ms()).unwrap_or(0);
        if now >= offer.expires_at_ms {
            anyhow::bail!("ペアリングが中止されたか、期限が切れました。もう一度実行してください");
        }
        session::pause(Duration::from_secs(1));
    }
    if replace {
        eprintln!(
            "登録をやり直しました。拡張機能で使い続けるには、対象の Vault の鍵を WebUI から預け直し、Vault 作成用の受取先を登録し直してください。"
        );
    }
    Ok(if json {
        r#"{"paired":true}"#
    } else {
        "WebUI を登録しました。"
    })
}

/// 今の形：WebUI が作ったペアリングコードを打ち、登録確認コードを WebUI に入力してもらう。
fn pair_web_manual(ctx: &Ctx, replace: bool) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    let origin = account_origin(&account)?;
    let id = account_id(&account, &origin)?;
    let mut link = service(ctx, &account)?;
    eprintln!("WebUI でペアリングコードを生成してください");
    let mode = if replace { "replace" } else { "1" };
    eprintln!("{origin}/?pair-local={mode}");
    let code = ctx.prompter.hidden("WebUI のペアリングコード: ")?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(32));
    anyhow::ensure!(code.trim().len() == 43, "ペアリングコードの形式が不正です");
    B64.decode_vec(code.trim(), &mut bytes)
        .context("ペアリングコードの形式が不正です")?;
    let pairing = PairingKey::from_slice(&bytes)?;
    drop(bytes);
    drop(code);
    let receipt = link.local_pair(&origin, id, &account.tag, &pairing, replace)?;
    pairing.verify_receipt(&origin, id, &receipt)?;
    println!("WebUI に次の登録確認コードを入力してください。");
    println!("{receipt}");
    if replace {
        eprintln!(
            "登録をやり直しました。拡張機能で使い続けるには、対象の Vault の鍵を WebUI から預け直し、Vault 作成用の受取先を登録し直してください。"
        );
    }
    Ok(())
}

/// WebUI のペアリングの画面の URL（#277）。`#` の後ろはサーバに送られず、どちらも公開の値。
pub(crate) fn pair_page(
    origin: &str,
    request_id: &str,
    service_public: &str,
    replace: bool,
) -> String {
    let mut page =
        format!("{origin}/setup/creator-checkpoint#pair={request_id}&service={service_public}");
    if replace {
        page.push_str("&replace=1");
    }
    page
}

/// 承認の画面をブラウザで開く（開けなければ何もしない。URL は表示してある）。
fn open_page(page: &str) {
    #[cfg(not(test))]
    {
        if !session::is_safe_browser_url(page) {
            return;
        }
        // Windows のブラウザで開き、登録した Chrome 拡張と同じ端末からサービスへ接続する。
        // `explorer.exe` は `#` や `&` で URL を切るので、シェルを経ない `rundll32` に渡す（#290）。
        let spawned = std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", page])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok();
        if !spawned {
            session::open_browser(page);
        }
    }
    #[cfg(test)]
    let _ = page;
}

/// 承認ログイン済みの端末でも、照合済みの WebUI から確認値を登録できる。
pub(crate) fn trust_local_creator_checkpoint(ctx: &Ctx) -> anyhow::Result<()> {
    transfer_creator(ctx, None)
}

pub(crate) fn register_vault_creator(ctx: &Ctx, initialize: bool) -> anyhow::Result<()> {
    transfer_creator(ctx, Some(initialize))
}

fn transfer_creator(ctx: &Ctx, initialize: Option<bool>) -> anyhow::Result<()> {
    use std::time::{Duration, Instant};

    let account = ctx.home.account()?;
    let mut link = service(ctx, &account)?;
    let account_id = account
        .account_id
        .as_deref()
        .context("アカウント ID を確認できません")?;
    let origin = account_origin(&account)?;
    // 承認ログイン直後の端末は Account Key ID をまだ控えていない。WebUI が解錠済みの鍵と
    // 照合できた場合だけサービスが登録するため、サーバ上の値は申告として要求に使える。
    let state = session::with_api(&ctx.home, &account, |api| api.master_kdf())?;
    anyhow::ensure!(
        state.key_hierarchy == Some(2) && state.pending_account_key_id.is_none(),
        "Account Key の現在の状態を確認してください"
    );
    let account_key_id = state
        .account_key_id
        .context("Account Key を用意してください")?;
    link.unlock()?;
    let subject = if let Some(initialize) = initialize {
        let mut nonce = [0; 32];
        getrandom::getrandom(&mut nonce)
            .map_err(|_| anyhow::anyhow!("乱数の取得に失敗しました"))?;
        let enrollment = link.creator_enrollment(account_id, &nonce)?;
        serk_core::creator::verify_enrollment_proof(
            account_id,
            &nonce,
            &enrollment.public_key,
            &enrollment.proof,
        )?;
        Subject::CreatorRegistration {
            account_tag: account.tag.clone(),
            signer_id: enrollment.signer_id,
            service_id: enrollment.service_id,
            public_key: enrollment.public_key,
            initialize,
        }
    } else {
        Subject::CreatorCheckpoint
    };
    let scope = Scope {
        origin,
        account_id: account_id.into(),
        account_key_id,
        subject,
    };
    scope.validate()?;
    let offer = link.begin_creator_checkpoint(&scope, &account.tag)?;
    let now = u64::try_from(crate::api::now_ms())?;
    offer.request.validate(now)?;
    anyhow::ensure!(
        offer.request.scope == scope,
        "Windows サービスの要求が一致しません"
    );
    let id = &offer.request.request_id;
    let flow = if initialize.is_some() {
        "&register=1"
    } else {
        ""
    };
    let page = format!(
        "{}/setup/creator-checkpoint#request={id}{flow}",
        scope.origin
    );
    eprintln!("WebUI で署名鍵の確認値を登録してください。");
    eprintln!("{page}");
    open_page(&page);
    let deadline = Instant::now() + Duration::from_millis(offer.request.expires_at_ms - now);
    while Instant::now() < deadline {
        if let Some(pin) = link.creator_checkpoint(&scope, Some(id))? {
            pin.validate()?;
            anyhow::ensure!(
                pin.account_id == scope.account_id && pin.account_key_id == scope.account_key_id,
                "署名鍵一覧の確認値のアカウントが一致しません"
            );
            ctx.home.save_creator_pin(&pin, true)?;
            println!("署名鍵一覧の確認値を登録しました。");
            return Ok(());
        }
        session::pause(Duration::from_secs(1));
    }
    anyhow::bail!("署名鍵一覧の確認値の登録がタイムアウトしました")
}

pub(crate) fn deposit_vault(ctx: &Ctx, vault_id: &str) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    let origin = account_origin(&account)?;
    let id = account_id(&account, &origin)?;
    let config = account
        .agent
        .as_ref()
        .context("エージェントの設定を確認できません")?;
    anyhow::ensure!(
        config.sealed_by_service || config.has_no_keys() || config.only_created_vaults(),
        "先に `serk agent migrate` でエージェントの鍵をサービスへ移行してください"
    );
    let mut link = service(ctx, &account)?;
    if !config.sealed_by_service && !config.has_no_keys() {
        link.unlock()?;
        session::adopt_service_keys(ctx, &account, &mut link)?;
    }
    let state = session::with_api(&ctx.home, &account, |api| api.master_kdf())?;
    anyhow::ensure!(
        state.pending_account_key_id.is_none(),
        "Account Key のローテーションを完了してください"
    );
    let account_key_id = state
        .account_key_id
        .context("鍵階層を版 2 に切り替えてください")?;
    let (cache, _) = session::sync_now(&ctx.home, &account)?;
    let vault = cache
        .vaults
        .get(vault_id)
        .context("指定した Vault がありません")?;
    anyhow::ensure!(
        vault.wrapping.is_symmetric()
            && vault.account_key_id.as_deref() == Some(account_key_id.as_str())
            && vault.wrapped_key.parse::<serk_core::Envelope>().is_ok(),
        "この Vault の鍵は WebUI から預けられません"
    );
    let scope = Scope {
        origin: origin.clone(),
        account_id: id.to_owned(),
        account_key_id,
        subject: Subject::VaultKey {
            vault_id: vault.id.clone(),
            generation: u64::try_from(vault.generation)?,
            key_epoch: u64::try_from(vault.key_epoch)?,
        },
    };
    link.unlock()?;
    let offer = link
        .begin_local_vault_deposit(&scope, &account.tag)
        .map_err(|e| match e {
            crate::agent::AgentError::KeyNotFound => anyhow::Error::new(e)
                .context("先に `serk agent pair-web` で WebUI を登録してください"),
            other => other.into(),
        })?;
    anyhow::ensure!(
        offer.request.scope == scope,
        "サービスの預託要求が一致しません"
    );
    let request = &offer.request;
    request.validate(crate::api::now_ms().max(0) as u64)?;
    session::with_api(&ctx.home, &account, |api| api.relay_transfer(&offer))?;
    let request_id = &request.request_id;
    eprintln!("WebUI で Vault の鍵の預託を承認してください");
    eprintln!("{origin}/?local-transfer={request_id}");

    let result = (|| {
        let reply = loop {
            anyhow::ensure!(
                (crate::api::now_ms().max(0) as u64) < request.expires_at_ms,
                "預託の有効期限が切れました"
            );
            if let Some(reply) = session::with_api(&ctx.home, &account, |api| {
                api.poll_local_transfer(request_id)
            })? {
                break reply;
            }
            std::thread::sleep(Duration::from_secs(2));
        };
        link.local_transfer_finish(&reply)?;
        let (latest, _) = session::sync_now(&ctx.home, &account)?;
        let latest_vault = latest
            .vaults
            .get(vault_id)
            .context("預託中に Vault が削除されました")?;
        anyhow::ensure!(
            latest_vault.generation == vault.generation
                && latest_vault.key_epoch == vault.key_epoch
                && latest_vault.wrapping.is_symmetric()
                && latest_vault.account_key_id == vault.account_key_id,
            "預託中に Vault の鍵が変わりました。もう一度実行してください"
        );
        let latest_state = session::with_api(&ctx.home, &account, |api| api.master_kdf())?;
        anyhow::ensure!(
            latest_state.pending_account_key_id.is_none()
                && latest_state.account_key_id.as_deref() == Some(scope.account_key_id.as_str()),
            "預託中に Account Key が変わりました。もう一度実行してください"
        );
        link.local_transfer_commit(request_id)?;
        ctx.home
            .update_account(|current| {
                anyhow::ensure!(
                    current.tag == account.tag && current.account_id == account.account_id,
                    "預託中にこの端末のアカウントが変わりました"
                );
                current.ensure_logged_in()?;
                let config = current
                    .agent
                    .as_mut()
                    .context("エージェントの設定を確認できません")?;
                config.sealed_by_service = true;
                let mut stored = config
                    .stored
                    .get(vault_id)
                    .filter(|stored| stored.has_confirmed_metadata(latest_vault))
                    .cloned()
                    .unwrap_or_else(|| StoredVault::without_verified_metadata(latest_vault));
                stored.web_deposited = true;
                config.stored.insert(vault_id.to_owned(), stored);
                Ok(())
            })?
            .context("預託中にこの端末の設定が消えました")?;
        Ok(())
    })();
    let _ = session::with_api(&ctx.home, &account, |api| {
        api.remove_local_transfer(request_id)
    });
    result?;
    println!("Vault の鍵を預けました。");
    Ok(())
}
