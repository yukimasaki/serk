//! 照合済みの Windows サービスと WebUI の間の登録を開始する。
use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serk_core::local_transfer::{PairingKey, Scope, Subject, pairing_slot};
use zeroize::Zeroizing;

use crate::agent::Link;
use crate::session::{self, Ctx};
use crate::state::{Account, Mode};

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

pub(crate) fn pair_web(ctx: &Ctx, replace: bool) -> anyhow::Result<()> {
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
    Ok(())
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
    #[cfg(not(test))]
    {
        // Windows のブラウザで開き、登録した Chrome 拡張と同じ端末からサービスへ接続する。
        if std::process::Command::new("explorer.exe")
            .arg(&page)
            .spawn()
            .is_err()
        {
            session::open_browser(&page);
        }
    }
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
