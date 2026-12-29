//! 照合済みの Windows サービスと WebUI の間の登録を開始する。
use std::time::Duration;

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serk_core::creator::SignedVaultWrap;
use serk_core::local_transfer::{PairingKey, Scope, ServerAccount, Subject, wrapped_key_digest};
use serk_core::vault_creation::CreatorServiceAccount;
use zeroize::Zeroizing;

use crate::agent::{AgentError, Deposited, Leftovers, Link, LocalPairStatus};
use crate::api::ApiError;
use crate::session::{self, Ctx};
use crate::state::{Account, CachedVault, Mode, StoredVault};

fn service(ctx: &Ctx, account: &Account) -> anyhow::Result<Link> {
    account.ensure_logged_in()?;
    anyhow::ensure!(
        account.mode == Mode::Agent,
        "Windows サービス方式が必要です"
    );
    let link = session::link_for(ctx, account)?;
    anyhow::ensure!(link.is_service(), "Windows サービスに接続してください");
    let mut pinned = link.pin_service_mode();
    pinned.ping()?;
    Ok(pinned)
}

fn server_account(account: &Account) -> anyhow::Result<ServerAccount> {
    let id = account
        .account_id
        .as_deref()
        .context("このデバイスで `serk login` を実行してください")?;
    ServerAccount::from_server(&account.server, id)
        .context("WebUI と同じサーバのオリジンでログインしてください")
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
    let peer = server_account(&account)?;
    let (origin, id) = (peer.origin(), peer.account_id());
    let mut link = service(ctx, &account)?;
    let offer = link
        .local_pair_begin(origin, id, &account.tag, replace)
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
    let page = pair_page(origin, &offer.request_id, &offer.service_public, replace);
    eprintln!("WebUI でペアリングを承認してください。");
    eprintln!("{page}");
    open_page(&page);
    let leftovers = loop {
        match link.local_pair_status(&offer.request_id)? {
            LocalPairStatus::Paired(leftovers) => break leftovers,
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
    };
    if replace {
        eprintln!("{}", replaced_guide(&leftovers));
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
    let peer = server_account(&account)?;
    let (origin, id) = (peer.origin(), peer.account_id());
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
    let (receipt, leftovers) = link.local_pair(origin, id, &account.tag, &pairing, replace)?;
    pairing.verify_receipt(origin, id, &receipt)?;
    println!("WebUI に次の登録確認コードを入力してください。");
    println!("{receipt}");
    if replace {
        eprintln!("{}", replaced_guide(&leftovers));
    }
    Ok(())
}

/// `--replace` のあとにすること（ADR 0020 の「`--replace` で戻るものと、戻らないもの」）。
fn replaced_guide(leftovers: &Leftovers) -> String {
    let mut lines = vec![
        "登録をやり直しました。続けて、次を行ってください。".to_owned(),
        "- Windows Hello で Vault を作るか、作った Vault を保存し直すなら、先に `serk account register-vault-creator` で公開鍵を登録し直す"
            .to_owned(),
    ];
    match leftovers.redeposit.as_deref() {
        Some([]) => {}
        Some(vaults) => lines.push(format!(
            "- 拡張機能で使う Vault の鍵を、`serk agent deposit-vault <Vault ID>` で保存し直す。保存し直すまで使えない Vault: {}",
            vaults.join(", ")
        )),
        None => lines.push(
            "- 拡張機能で使う Vault の鍵を、`serk agent deposit-vault <Vault ID>` で保存し直す"
                .to_owned(),
        ),
    }
    lines.push(
        "心当たりのない登録を解除したときは、保存し直す前に、`serk agent forget --vault <Vault ID>` でその Vault の鍵を削除してください。\
         偽の鍵が残っていると、保存し直しが拒否されるか、拡張機能で使えないままになります。"
            .to_owned(),
    );
    if let Some(vaults) = leftovers.unrecorded.as_deref().filter(|v| !v.is_empty()) {
        lines.push(format!(
            "保存した記録の無い鍵が残っている Vault（別のデバイスで作った Vault か、偽の鍵）: {}。心当たりのある Vault は、`serk trust-creator-checkpoint --local` で署名鍵のチェックポイントを登録し直してから `serk agent deposit-vault <Vault ID>` で保存し直してください",
            vaults.join(", ")
        ));
    }
    lines.join("\n")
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
    let peer = server_account(&account)?;
    let (origin, account_id) = (peer.origin(), peer.account_id());
    // 承認ログイン直後の端末は Account Key ID をまだ控えていない。WebUI が解錠済みの鍵と
    // 照合できた場合だけサービスが登録するため、サーバ上の値は申告として要求に使える。
    let state = session::with_api(&ctx.home, &account, |api| api.master_kdf())?;
    anyhow::ensure!(
        state.key_hierarchy == Some(2) && state.pending_account_key_id.is_none(),
        "アカウントの鍵の現在の状態を確認してください"
    );
    let account_key_id = state
        .account_key_id
        .context("アカウントの鍵を用意してください")?;
    // WebUI は一覧の写しを持たず、失効が消えたことに気づけない。サービスの控えが進む前に止める。
    if ctx
        .home
        .last_creator_registry(account_id, &account_key_id)
        .is_some()
    {
        if let Some(registry) =
            session::with_api(&ctx.home, &account, |api| api.creator_registry())?
        {
            crate::account::ensure_revocations_kept(&ctx.home, &registry)?;
        }
    }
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
    let mut scope = Scope {
        origin: origin.to_owned(),
        account_id: account_id.into(),
        account_key_id,
        subject,
    };
    scope.validate()?;
    // 常駐サービスとサーバ（WebUI）の両方が新用途に対応するときだけ、署名鍵の状態も運ぶ（ADR 0020）。
    let key_states_supported = link.supports_creator_key_states()
        && session::with_api(&ctx.home, &account, |api| api.vault_creation_capabilities())
            .map(|c| c.creator_key_states)
            .unwrap_or(false);
    let offer = if key_states_supported {
        // 別 PC の署名鍵はまだ記録に無いので、サーバの一覧からも ID を渡して状態を聞く（ADR 0020 の 2.2）。
        let signer_ids = session::with_api(&ctx.home, &account, |api| {
            Ok(api
                .creator_registry()?
                .map(|registry| {
                    registry
                        .signers
                        .into_iter()
                        .filter(|s| !s.revoked)
                        .take(serk_core::local_transfer::MAX_KEY_STATE_IDS)
                        .map(|s| s.signer_id)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default())
        })?;
        link.begin_creator_key_states(&scope, &account.tag, &signer_ids)?
    } else {
        link.begin_creator_checkpoint(&scope, &account.tag)?
    };
    let now = u64::try_from(crate::api::now_ms())?;
    offer.request.validate(now)?;
    if key_states_supported {
        // 署名鍵 ID の一覧はサービスが記録とサーバの一覧から埋める。それ以外が頼んだものと完全一致することを確かめる。
        let signer_ids = offer
            .request
            .scope
            .subject
            .key_state_signer_ids()
            .context("Windows サービスの要求が一致しません")?
            .to_vec();
        scope.subject = match scope.subject {
            Subject::CreatorCheckpoint => Subject::CreatorKeyStates { signer_ids },
            Subject::CreatorRegistration {
                account_tag,
                signer_id,
                service_id,
                public_key,
                initialize,
            } => Subject::CreatorRegistrationKeyStates {
                account_tag,
                signer_id,
                service_id,
                public_key,
                initialize,
                signer_ids,
            },
            other => anyhow::bail!("Windows サービスの要求が一致しません: {other:?}"),
        };
        scope.validate()?;
    }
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
    eprintln!("WebUI で署名鍵のチェックポイントを登録してください。");
    eprintln!("{page}");
    open_page(&page);
    let deadline = Instant::now() + Duration::from_millis(offer.request.expires_at_ms - now);
    while Instant::now() < deadline {
        if let Some(pin) = link.creator_checkpoint(&scope, Some(id))? {
            pin.validate()?;
            anyhow::ensure!(
                pin.account_id == scope.account_id && pin.account_key_id == scope.account_key_id,
                "署名鍵一覧のチェックポイントのアカウントが一致しません"
            );
            session::ensure_pin_keeps_revocations(&ctx.home, &account, &pin)?;
            ctx.home.save_creator_pin(&pin, true)?;
            println!("署名鍵一覧のチェックポイントを登録しました。");
            return Ok(());
        }
        session::pause(Duration::from_secs(1));
    }
    anyhow::bail!("署名鍵一覧のチェックポイントの登録がタイムアウトしました")
}

/// 預託の用途。公開鍵ラップの Vault では、サーバの行とラップから組み立てる。
fn deposit_subject(
    link: &mut Link,
    service: &CreatorServiceAccount,
    account_key_id: &str,
    vault: &CachedVault,
) -> anyhow::Result<Subject> {
    const REFUSED: &str = "この Vault の鍵は WebUI から保存できません";
    anyhow::ensure!(
        vault.account_key_id.as_deref() == Some(account_key_id),
        REFUSED
    );
    let generation = u64::try_from(vault.generation)?;
    let key_epoch = u64::try_from(vault.key_epoch)?;
    if vault.wrapping.is_symmetric() {
        anyhow::ensure!(
            vault.wrapped_key.parse::<serk_core::Envelope>().is_ok(),
            REFUSED
        );
        return Ok(Subject::VaultKey {
            vault_id: vault.id.clone(),
            generation,
            key_epoch,
        });
    }
    let signed = SignedVaultWrap::parse(&vault.wrapped_key).context(REFUSED)?;
    link.creator_setup(service)?.context(
        "Vault 作成用の公開鍵を `serk account register-vault-creator` で登録してください",
    )?;
    Ok(Subject::CreatedVaultKey {
        vault_id: vault.id.clone(),
        generation,
        key_epoch,
        recipient_key_id: vault.wrapping.recipient_key_id.clone().context(REFUSED)?,
        recipient_generation: vault.wrapping.recipient_key_generation.context(REFUSED)?,
        signer_id: signed.signer_id.to_owned(),
        wrapped_key_sha256: wrapped_key_digest(&vault.wrapped_key),
        // 拡張機能で使えるかは、サービスが決めて要求に入れる
        extension: false,
    })
}

/// 預託を断られたときの、次にすること。
fn deposit_error(error: AgentError, vault_id: &str) -> anyhow::Error {
    let guide = match &error {
        AgentError::KeyNotFound => {
            Some("先に `serk agent pair-web` で WebUI を登録してください".to_owned())
        }
        AgentError::Other { code, message } if code == "bad_request" => {
            if message.contains("malformed fields") {
                Some("Windows の serk を更新してください".to_owned())
            } else if message.contains("別の鍵素材") {
                Some(format!(
                    "この Vault の別の鍵が、このデバイスに残っています。`serk agent forget --vault {vault_id}` でその Vault の鍵を削除してから、もう一度保存してください"
                ))
            } else {
                None
            }
        }
        _ => None,
    };
    let error = anyhow::Error::new(error);
    match guide {
        Some(guide) => error.context(guide),
        None => error,
    }
}

/// 古いサーバは、知らない用途の要求を、本文を解釈する段階で断る。
fn relay_error(error: anyhow::Error) -> anyhow::Error {
    let outdated = matches!(
        error.downcast_ref::<ApiError>(),
        Some(ApiError::Status { status: 400, code, .. }) if code == "invalid_json"
    );
    if outdated {
        error.context("サーバの serk を更新してください")
    } else {
        error
    }
}

/// 預けたあとに出す文。
fn deposited_message(vault_id: &str, symmetric: bool, deposited: &Deposited) -> String {
    let mut lines = vec!["Vault の鍵を保存しました。".to_owned()];
    let reason = deposited.reason.as_deref();
    if reason == Some("prompt_every_time") {
        lines.push(
            "CLI で使えます。毎回の承認を設定している Vault なので、拡張機能では使えません。"
                .to_owned(),
        );
    } else if reason == Some("creator_key_revoked") {
        lines.push(
            "CLI で使えます。別のデバイスの署名鍵が失効しているため、拡張機能では使えません。有効な署名鍵で作った Vault に鍵をローテーションしてから保存し直してください。"
                .to_owned(),
        );
    } else if matches!(
        reason,
        Some("creator_key_unverified" | "created_by_another_service")
    ) || (!symmetric && deposited.recorded == Some(false))
    {
        lines.push(format!(
            "CLI で使えます。別のデバイスの署名鍵をこのデバイスで確認できていないため、拡張機能では使えません。`serk trust-creator-checkpoint --local` で署名鍵のチェックポイントを登録し直してから、`serk agent deposit-vault {vault_id}` で保存し直してください。"
        ));
    } else if !deposited.other_account_tags.is_empty() {
        lines.push("CLI で使えます。別の CLI の設定で保存した鍵が残っているので、拡張機能では使えません。その設定を使っていなければ、次を実行してください（その設定で保存した鍵はすべて削除されます）。それでも拡張機能で使えなければ、もう一度保存してください。".to_owned());
        for tag in &deposited.other_account_tags {
            lines.push(format!("serk agent forget {tag}"));
        }
    } else if reason == Some("unrestored_key") {
        lines.push(format!("CLI で使えます。この Vault の復元できない鍵が残っているので、拡張機能では使えません。拡張機能で使うには、`serk agent forget --vault {vault_id}` で鍵を削除してから、もう一度保存してください。"));
    }
    lines.join("\n")
}

pub(crate) fn deposit_vault(ctx: &Ctx, vault_id: &str) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    let peer = server_account(&account)?;
    let (origin, id) = (peer.origin(), peer.account_id());
    let config = account
        .agent
        .as_ref()
        .context("Windows サービスの設定を確認できません")?;
    anyhow::ensure!(
        config.sealed_by_service || config.has_no_keys() || config.only_created_vaults(),
        "先に `serk agent migrate` で user モードのエージェントの鍵を Windows サービスへ移行してください"
    );
    let mut link = service(ctx, &account)?;
    if !config.sealed_by_service && !config.has_no_keys() {
        link.unlock()?;
        session::adopt_service_keys(ctx, &account, &mut link)?;
    }
    let state = session::with_api(&ctx.home, &account, |api| api.master_kdf())?;
    anyhow::ensure!(
        state.pending_account_key_id.is_none(),
        "アカウントの鍵の再生成を完了してください"
    );
    let account_key_id = state
        .account_key_id
        .context("鍵階層をバージョン 2 に切り替えてください")?;
    let (cache, _) = session::sync_now(&ctx.home, &account)?;
    let vault = cache
        .vaults
        .get(vault_id)
        .context("指定した Vault がありません")?;
    let service_account = CreatorServiceAccount {
        origin: origin.to_owned(),
        account_id: id.to_owned(),
        account_tag: account.tag.clone(),
    };
    link.unlock()?;
    let mut scope = Scope {
        subject: deposit_subject(&mut link, &service_account, &account_key_id, vault)?,
        origin: origin.to_owned(),
        account_id: id.to_owned(),
        account_key_id,
    };
    let offer = link
        .begin_local_vault_deposit(&scope, &account.tag)
        .map_err(|e| deposit_error(e, vault_id))?;
    if let (
        Subject::CreatedVaultKey { extension, .. },
        Subject::CreatedVaultKey {
            extension: decided, ..
        },
    ) = (&mut scope.subject, &offer.request.scope.subject)
    {
        *extension = *decided;
    }
    anyhow::ensure!(
        offer.request.scope == scope,
        "サービスの保存要求が一致しません"
    );
    let request = &offer.request;
    request.validate(crate::api::now_ms().max(0) as u64)?;
    session::with_api(&ctx.home, &account, |api| api.relay_transfer(&offer))
        .map_err(relay_error)?;
    let request_id = &request.request_id;
    eprintln!("WebUI で Vault の鍵の保存を承認してください");
    eprintln!("{origin}/?local-transfer={request_id}");

    let result = (|| {
        let reply = loop {
            anyhow::ensure!(
                (crate::api::now_ms().max(0) as u64) < request.expires_at_ms,
                "保存の承認の有効期限が切れました。もう一度実行してください"
            );
            if let Some(reply) = session::with_api(&ctx.home, &account, |api| {
                api.poll_local_transfer(request_id)
            })? {
                break reply;
            }
            std::thread::sleep(Duration::from_secs(2));
        };
        link.local_transfer_finish(&reply)
            .map_err(|e| deposit_error(e, vault_id))?;
        let (latest, _) = session::sync_now(&ctx.home, &account)?;
        let latest_vault = latest
            .vaults
            .get(vault_id)
            .context("保存中に Vault が削除されました")?;
        // 公開鍵ラップでは、預けた鍵がこのラップのものだと分かるように、ラップの全文も比べる
        anyhow::ensure!(
            latest_vault.generation == vault.generation
                && latest_vault.key_epoch == vault.key_epoch
                && latest_vault.wrapping.is_symmetric() == vault.wrapping.is_symmetric()
                && (vault.wrapping.is_symmetric() || latest_vault.wrapped_key == vault.wrapped_key)
                && latest_vault.account_key_id == vault.account_key_id,
            "保存中に Vault の鍵が変わりました。もう一度実行してください"
        );
        let latest_state = session::with_api(&ctx.home, &account, |api| api.master_kdf())?;
        anyhow::ensure!(
            latest_state.pending_account_key_id.is_none()
                && latest_state.account_key_id.as_deref() == Some(scope.account_key_id.as_str()),
            "保存中にアカウントの鍵が変わりました。もう一度実行してください"
        );
        let deposited = link
            .local_transfer_commit(request_id)
            .map_err(|e| deposit_error(e, vault_id))?;
        ctx.home
            .update_account(|current| {
                anyhow::ensure!(
                    current.tag == account.tag && current.account_id == account.account_id,
                    "保存中にこのデバイスのアカウントが変わりました"
                );
                current.ensure_logged_in()?;
                let owner = server_account(current)?;
                let config = current
                    .agent
                    .as_mut()
                    .context("Windows サービスの設定を確認できません")?;
                config.sealed_by_service = true;
                let mut stored = config
                    .stored
                    .get(vault_id)
                    .filter(|stored| stored.has_confirmed_metadata(latest_vault))
                    .cloned()
                    .unwrap_or_else(|| {
                        StoredVault::without_verified_metadata(latest_vault, &owner)
                    });
                // 公開鍵ラップの鍵は `:c:` の名前で預かるので、WebUI から預けた印（`:w:`）を付けない
                stored.web_deposited = latest_vault.wrapping.is_symmetric();
                config.stored.insert(vault_id.to_owned(), stored);
                Ok(())
            })?
            .context("保存中にこのデバイスの設定が消えました")?;
        Ok((deposited, latest_vault.clone()))
    })()
    .inspect_err(|_| session::forget_after_logout(&ctx.home, &mut link, &account.tag));
    let _ = session::with_api(&ctx.home, &account, |api| {
        api.remove_local_transfer(request_id)
    });
    let (deposited, deposited_vault): (Deposited, CachedVault) = result?;
    println!(
        "{}",
        deposited_message(vault_id, vault.wrapping.is_symmetric(), &deposited)
    );
    session::confirm_deposited(ctx, link, &deposited_vault);
    Ok(())
}

/// `serk agent forget --vault <Vault ID>`：Vault の鍵を、だれが預けたものかを問わずにサービスから消す。
///
/// 偽のペアリングで預けられた鍵は、この端末の識別子で始まるとは限らないので、サービスに一覧を聞く。
pub(crate) fn forget_vault(ctx: &Ctx, vault_id: &str) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    let mut link = service(ctx, &account)?;
    link.unlock()?;
    let key_ids = link.vault_key_ids(vault_id)?;
    if key_ids.is_empty() {
        println!("この Vault の鍵は保存していません。");
    } else {
        let forgotten = link.forget_key_ids(&key_ids)?;
        println!("{}", session::forgotten_message(&forgotten));
    }
    ctx.home.update_account(|current| {
        if current.tag == account.tag {
            if let Some(config) = current.agent.as_mut() {
                config.unregister(vault_id);
            }
        }
        Ok(())
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacing_the_pairing_explains_what_to_deposit_and_what_to_delete() {
        let unknown = replaced_guide(&Leftovers::default());
        assert!(unknown.contains("serk account register-vault-creator"));
        assert!(unknown.contains("serk agent deposit-vault <Vault ID>"));
        assert!(unknown.contains("serk agent forget --vault <Vault ID>"));
        assert!(!unknown.contains("記録の無い"));
        let known = replaced_guide(&Leftovers {
            redeposit: Some(vec!["a".into(), "b".into()]),
            unrecorded: Some(vec!["c".into()]),
        });
        assert!(known.contains("使えない Vault: a, b"));
        let last = known.lines().last().unwrap();
        assert!(last.contains(": c"), "{last}");
        assert!(last.contains("deposit-vault"), "{last}");
        assert!(known.contains("serk trust-creator-checkpoint --local"));
        let none = replaced_guide(&Leftovers {
            redeposit: Some(vec![]),
            unrecorded: Some(vec![]),
        });
        assert!(!none.contains("deposit-vault") && !none.contains("記録の無い"));
    }

    /// 拡張機能で使えないときは、理由と、直せるなら次の操作を出す。
    #[test]
    fn deposits_that_do_not_reach_the_extension_are_explained() {
        let message = |reason: Option<&str>, recorded, tags: &[&str]| {
            let deposited = Deposited {
                recorded: Some(recorded),
                reason: reason.map(str::to_owned),
                other_account_tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            };
            deposited_message("v1", false, &deposited)
        };
        assert_eq!(message(None, true, &[]), "Vault の鍵を保存しました。");
        // ほかの理由が重なっていても、直しても使えるようにならない操作は案内しない。
        for (recorded, tags) in [(true, &[][..]), (true, &["001122334455"]), (false, &[])] {
            let prompted = message(Some("prompt_every_time"), recorded, tags);
            assert!(prompted.contains("CLI で使えます") && prompted.contains("毎回の承認"));
            assert!(prompted.contains("拡張機能では使えません"), "{prompted}");
            assert!(!prompted.contains("serk agent") && !prompted.contains("ローテーション"));
        }
        let broken = message(Some("unrestored_key"), true, &[]);
        assert!(broken.contains("拡張機能では使えません"), "{broken}");
        assert!(
            broken.contains("`serk agent forget --vault v1`"),
            "{broken}"
        );
        // 復元できない鍵も重なっていると、消すだけでは使えないので、言い切らない。
        let others = message(Some("other_account_tags"), true, &["t"]);
        assert!(others.contains("serk agent forget t"), "{others}");
        assert!(!others.contains("使えるようになります"), "{others}");
        assert!(others.contains("もう一度保存して"), "{others}");
        let unverified = message(Some("creator_key_unverified"), false, &[]);
        assert!(unverified.contains("別のデバイス"), "{unverified}");
        assert!(
            unverified.contains("serk trust-creator-checkpoint --local"),
            "{unverified}"
        );
        assert!(
            unverified.contains("serk agent deposit-vault v1"),
            "{unverified}"
        );
        let revoked = message(Some("creator_key_revoked"), false, &[]);
        assert!(revoked.contains("失効"), "{revoked}");
        assert!(revoked.contains("ローテーション"), "{revoked}");
        assert!(message(Some("created_by_another_service"), false, &[]).contains("別のデバイス"));
    }

    #[test]
    fn refused_deposits_explain_what_to_do() {
        let refused = |message: &str| {
            let error = AgentError::Other {
                code: "bad_request".into(),
                message: message.into(),
            };
            deposit_error(error, "v1").to_string()
        };
        assert!(refused("invalid request: malformed fields").contains("Windows の serk を更新"));
        assert!(
            refused("この key_id は別の Vault の鍵か、別の鍵素材か、預託鍵か")
                .contains("serk agent forget --vault v1")
        );
        assert!(
            !refused("Vault の鍵かラップが、この端末に残っている記録と一致しません")
                .contains("forget")
        );

        let server = |code: &str| {
            relay_error(anyhow::Error::new(ApiError::Status {
                status: 400,
                code: code.into(),
                current_version: None,
            }))
            .to_string()
        };
        assert!(server("invalid_json").contains("サーバの serk を更新"));
        assert!(!server("invalid_local_transfer").contains("更新"));
    }
}
