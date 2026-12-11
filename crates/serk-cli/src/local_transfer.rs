//! 照合済みの Windows サービスと WebUI の間の登録を開始する。
use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serk_core::local_transfer::{PairingKey, pairing_slot};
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

fn account_id(account: &Account) -> anyhow::Result<&str> {
    let id = account
        .account_id
        .as_deref()
        .context("この端末で `serk login` を実行してください")?;
    pairing_slot(&account.server, id)
        .context("WebUI と同じサーバのオリジンでログインしてください")?;
    Ok(id)
}

pub(crate) fn pair_web(ctx: &Ctx) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    let id = account_id(&account)?;
    let mut link = service(ctx, &account)?;
    eprintln!("WebUI でペアリングコードを生成してください");
    eprintln!("{}/?pair-local=1", account.server);
    let code = ctx.prompter.hidden("WebUI のペアリングコード: ")?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(32));
    anyhow::ensure!(code.trim().len() == 43, "ペアリングコードの形式が不正です");
    B64.decode_vec(code.trim(), &mut bytes)
        .context("ペアリングコードの形式が不正です")?;
    let pairing = PairingKey::from_slice(&bytes)?;
    drop(bytes);
    drop(code);
    link.local_pair(&account.server, id, &account.tag, &pairing)?;
    println!("Windows サービスに WebUI を登録しました。");
    Ok(())
}
