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

mod approval;

pub(crate) use approval::USE_WEBUI;
pub(crate) use approval::adopt_service_keys;
pub(crate) use approval::confirm_deposited;
pub use approval::login as login_with_approval;

use std::collections::BTreeMap;
use std::io::IsTerminal as _;

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serk_core::account_encryption::{
    AccountEncryptionBinding, AccountEncryptionSecret, verify_public_key,
};
use serk_core::local_transfer::{Scope, ServerAccount, Subject};
use serk_core::{FirstStage, MasterKdfParams, MasterKey, SecretKey, SymmetricKey};
use zeroize::Zeroizing;

use crate::agent::{self, AgentError, Caller, Link};
use crate::api::{
    AccountKeyRewrap, ApiError, Authed, Client, LoginOutcome, MasterKdfState, PollOutcome,
    RevokedReason, VaultRewrap, normalize_server,
};
use crate::keyring;
use crate::keys::{self, Keys, LocalKeys};
use crate::masterkdf::{self, Masters, WrapKey};
use crate::prompt::Prompter;
use crate::secret_key;
use crate::state::{
    Account, AccountEncryptionKey, AccountEncryptionState, AgentConfig, Cache, Home, KdfCandidate,
    KdfDto, KeyMatch, KnownMasterKdf, MasterKdfDto, Mode, StoredVault,
};
use crate::sync::SyncOutcome;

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

pub(crate) const SECRET: &str = "secret-key";

pub(crate) fn api_error(e: ApiError) -> anyhow::Error {
    let hint = match (e.status(), e.code()) {
        (Some(401), _) => {
            Some("メールアドレス・マスターパスワード・Secret Key のいずれかが違います")
        }
        (Some(429), _) => Some("ログインの失敗が続いたため、しばらくログインできません"),
        (Some(409), Some("version_conflict")) => Some(
            "ほかのデバイスで先に変更されています。`serk sync` で再取得してから、もう一度実行してください",
        ),
        (Some(409), Some("vault_generation_mismatch")) => Some(
            "Vault が作り直されています。`serk sync` で再取得してから、もう一度実行してください",
        ),
        (Some(409), Some("vault_key_changed")) => Some(
            "Vault の鍵がほかのデバイスでローテーションされています。`serk sync` で再取得してから、もう一度実行してください",
        ),
        (Some(409), Some("email_taken")) => Some("このメールアドレスは登録済みです"),
        (Some(403), Some("registration_closed")) => {
            Some("このサーバはアカウントの登録を受け付けていません")
        }
        (Some(403), Some("invite_invalid")) => Some("招待コードが正しくありません"),
        (Some(403), Some("invite_required")) => Some("招待コードが必要です"),
        (Some(409), Some("master_key_changed")) => Some(
            "ほかのデバイスで鍵導出のパラメータが切り替わりました。`serk unlock` でロックを解除し直してから、もう一度実行してください",
        ),
        (Some(409), Some("rotation_pending")) => Some(
            "Vault の鍵のローテーションが途中です。`serk vault rotate-key` で終えるか、`--abort` で中止してください",
        ),
        (Some(404), _) => Some(
            "サーバにありません（ほかのデバイスで削除された可能性があります。`serk sync` で再取得してください）",
        ),
        (Some(409), Some("item_limit_exceeded")) => Some(
            "アイテム数が上限に達しました。不要なアイテムを `serk item delete --purge` で完全に削除してください",
        ),
        (Some(409), Some("storage_limit_exceeded")) => Some(
            "保存容量が上限に達しました。不要なアイテムを `serk item delete --purge` で完全に削除してください",
        ),
        (Some(409), Some("staging_limit_exceeded")) => Some(
            "一時保存の容量が上限に達しました。途中の鍵のローテーションを `serk vault rotate-key` で、パスワードの変更を `serk account password` で完了するか、`serk vault rotate-key --abort` で中止してください",
        ),
        (Some(413), _) => Some("アイテムが大きすぎます"),
        (Some(403), Some("step_up_required")) => Some(USE_WEBUI),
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
    with_api_on(home, &Client::new(&account.server), f)
}

/// [`with_api`] を、呼び出し側が持つクライアントで行う（続けて呼ぶとき、接続を使い回すため）。
pub(crate) fn with_api_client<T>(
    home: &Home,
    client: &Client,
    f: impl FnOnce(&mut Authed<'_>) -> Result<T, ApiError>,
) -> anyhow::Result<T> {
    with_api_on(home, client, f)
}

/// [`with_api`] を、渡したクライアント（時間の上限などを変えたもの）で行う。
fn with_api_on<T>(
    home: &Home,
    client: &Client,
    f: impl FnOnce(&mut Authed<'_>) -> Result<T, ApiError>,
) -> anyhow::Result<T> {
    let approval_login = home.load_account()?.is_some_and(|a| a.approval_login);
    let session = home.load_session()?.ok_or_else(|| {
        if approval_login {
            anyhow::Error::new(ApiError::SessionExpired).context(approval::LOGIN_AGAIN)
        } else {
            anyhow::anyhow!("サーバのセッションがありません。`serk login` でログインしてください")
        }
    })?;
    let used = session.session_id.clone();
    // トークンの取り替えは、状態のフォルダのロックの中で行い、そこで保存される。
    let mut authed = Authed::with_store(client, session, home);
    let mut result = f(&mut authed);
    // 手元で期限が切れた・理由の無い 401 でも、サーバが失効の理由を保持していれば、それを出す。
    if matches!(result, Err(ApiError::SessionExpired)) {
        if let Some((reason, at)) = authed.revocation() {
            result = Err(ApiError::SessionRevoked { reason, at });
        }
    }
    if let Err(ApiError::SessionRevoked { reason, at }) = &result {
        // パスワードを聞く前に、なぜログインし直しになったかを出す（ADR 0018 の 6）。
        notify(&revoked_notice(*reason, *at));
    }
    if matches!(
        result,
        Err(ApiError::SessionExpired | ApiError::SessionRevoked { .. })
    ) {
        // 失敗した要求に使ったセッションが、ディスクの今のセッションのときだけ消す。同じフォルダで
        // 別のコマンドがパスワードを変え、新しいセッションを先に保存していれば、それを消さない
        // （ADR 0016 の 2-4 の 6）。
        home.remove_session_if(&used)?;
        if approval_login {
            return result.context(approval::LOGIN_AGAIN);
        }
    }
    result.map_err(api_error)
}

pub fn trust_creator_checkpoint(ctx: &Ctx, file: &std::path::Path) -> anyhow::Result<()> {
    use std::io::Read as _;

    let mut bytes = Vec::new();
    std::fs::File::open(file)?
        .take(4097)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() <= 4096,
        "署名鍵一覧のチェックポイントが大きすぎます"
    );
    let pin: serk_core::creator::CreatorRegistryPin =
        serde_json::from_slice(&bytes).context("署名鍵一覧のチェックポイントの形式が不正です")?;
    pin.validate()?;
    let account = ctx.home.account()?;
    account.ensure_logged_in()?;
    anyhow::ensure!(
        account.account_id.as_deref() == Some(pin.account_id.as_str())
            && account.newest_known().account_key_id.as_deref()
                == Some(pin.account_key_id.as_str()),
        "署名鍵一覧のチェックポイントのアカウントが一致しません"
    );
    if !ctx.no_sync {
        ensure_pin_keeps_revocations(&ctx.home, &account, &pin)?;
    }
    ctx.home.save_creator_pin(&pin, true)
}

/// 版とダイジェストだけの確認値を取り込む前に、その一覧で、この端末で確かめた失効が消えていないかを見る。
///
/// 中身は、サーバの今の一覧が確認値と同じときだけ分かる。分からなければ通す。写しは残るので、一覧を使う
/// ときに [`crate::account::ensure_revocations_kept`] が止める。
pub(crate) fn ensure_pin_keeps_revocations(
    home: &Home,
    account: &Account,
    pin: &serk_core::creator::CreatorRegistryPin,
) -> anyhow::Result<()> {
    let known = home
        .last_creator_registry(&pin.account_id, &pin.account_key_id)
        .and_then(|copy| copy.checkpoint().ok());
    if known.is_none_or(|known| known == *pin) {
        return Ok(());
    }
    match with_api(home, account, |api| api.creator_registry()) {
        Ok(Some(registry)) if registry.checkpoint().is_ok_and(|own| own == *pin) => {
            crate::account::ensure_revocations_kept(home, &registry)
        }
        _ => Ok(()),
    }
}

/// 照合済みのローカルサービスから、サーバ・アカウント・Account Key の一致する控えを読む。
fn local_creator_checkpoint(
    account: &Account,
    link: &mut Link,
) -> anyhow::Result<Option<serk_core::creator::CreatorRegistryPin>> {
    let current = account.newest_known();
    let (Some(account_id), Some(account_key_id)) = (&account.account_id, &current.account_key_id)
    else {
        return Ok(None);
    };
    let peer = ServerAccount::from_server(&account.server, account_id)?;
    let scope = Scope {
        origin: peer.origin().to_owned(),
        account_id: account_id.clone(),
        account_key_id: account_key_id.clone(),
        subject: Subject::CreatorCheckpoint,
    };
    scope.validate()?;
    let Some(pin) = link.creator_checkpoint(&scope, None)? else {
        return Ok(None);
    };
    pin.validate()?;
    anyhow::ensure!(
        pin.account_id == scope.account_id && pin.account_key_id == scope.account_key_id,
        "署名鍵一覧のチェックポイントのアカウントが一致しません"
    );
    Ok(Some(pin))
}

/// 一覧を変える前に見る、常駐サービスの控え。端末の確認値より新しいことがある（別の設定フォルダから
/// 進めた、端末のファイルが前のものに替えられた）。控えを持たない user モードのエージェントと古い
/// サービスでは `None`。読めなければ止める。
pub(crate) fn service_creator_checkpoint(
    ctx: &Ctx,
    account: &Account,
) -> anyhow::Result<Option<serk_core::creator::CreatorRegistryPin>> {
    if account.mode != Mode::Agent {
        return Ok(None);
    }
    let mut link = link_for(ctx, account)?;
    match local_creator_checkpoint(account, &mut link) {
        // この利用者がサービスに登録されていなければ、要求のあいだに user モードへ切り替わる
        Err(_) if !link.is_service() => Ok(None),
        Err(e) if matches!(e.downcast_ref(), Some(AgentError::Unsupported(_))) => Ok(None),
        result => result.context("Windows サービスの署名鍵一覧のチェックポイントを読めません"),
    }
}

/// 常駐サービスの控えを、端末の確認値に取り込む。
pub(crate) fn take_local_creator_checkpoint(
    home: &Home,
    account: &Account,
    link: &mut Link,
) -> anyhow::Result<()> {
    let Some(pin) = local_creator_checkpoint(account, link)? else {
        return Ok(());
    };
    if home.creator_pin()?.is_some_and(|old| {
        old.account_id == pin.account_id
            && old.account_key_id == pin.account_key_id
            && old.version > pin.version
    }) {
        return Ok(());
    }
    ensure_pin_keeps_revocations(home, account, &pin)?;
    home.save_creator_pin(&pin, true)
}

pub fn show_creator_checkpoint(ctx: &Ctx) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    let pin = ctx
        .home
        .creator_pin()?
        .context("署名鍵一覧のチェックポイントがありません")?;
    anyhow::ensure!(
        account.account_id.as_deref() == Some(pin.account_id.as_str())
            && account.newest_known().account_key_id.as_deref()
                == Some(pin.account_key_id.as_str()),
        "署名鍵一覧のチェックポイントのアカウントが一致しません"
    );
    println!("{}", serde_json::to_string(&pin)?);
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// テストだけ：[`notify`] で出した知らせ。
    pub(crate) static NOTICES: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// 利用者への知らせを標準エラーに出す（復旧キーでの再設定、セッションの失効の理由）。
pub(crate) fn notify(text: &str) {
    eprintln!("{text}");
    #[cfg(test)]
    NOTICES.with(|n| n.borrow_mut().push(text.to_owned()));
}

/// セッションが失効させられた理由の案内（WebUI と同じ文言）。
pub(crate) fn revoked_notice(reason: RevokedReason, at: i64) -> String {
    let at = crate::items::format_time(at);
    match reason {
        RevokedReason::Recovery => format!(
            "{at} に、復旧キーでマスターパスワードが再設定されました。心当たりがない場合はサーバの管理者に連絡してください。"
        ),
        RevokedReason::PasswordChanged => {
            format!("{at} に、マスターパスワードが変更されました。")
        }
    }
}

/// ログインでパスワードを聞く前に、同じサーバの前のセッションを確かめる。失効させられていれば、その理由を
/// 出す（[`with_api`] が出し、セッションを消す）。ほかの失敗は、ログインを止めない。
fn check_previous_session(home: &Home, server: &str) {
    if let (Ok(Some(_)), Ok(Some(old))) = (home.load_session(), home.load_account()) {
        if old.server == server {
            let _ = with_api(home, &old, |api| api.account());
        }
    }
}

/// サーバがセッションを失効させたと明示したエラーか（通信の失敗とは分けて、解錠を止める）。
fn is_revoked(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<ApiError>(),
        Some(ApiError::SessionRevoked { .. })
    )
}

/// サーバと同期してキャッシュを保存する。
///
/// 読み込みから保存までを `cache.lock` で直列にする。並んで同期したとき、先に古い応答を
/// 受けた処理が、あとから新しいキャッシュを古いもので上書きしないように。
pub fn sync_now(home: &Home, account: &Account) -> anyhow::Result<(Cache, SyncOutcome)> {
    sync_now_with(home, account, None)
}

/// [`sync_now`] に、ほかの端末が作り直した Account Key を確かめる鍵（[`masterkdf::Verify`]）を渡す。
pub(crate) fn sync_now_with(
    home: &Home,
    account: &Account,
    verify: Option<masterkdf::Verify<'_>>,
) -> anyhow::Result<(Cache, SyncOutcome)> {
    let guard = home.lock_cache()?;
    sync_locked(home, account, guard, None, verify)
}

/// [`sync_now`] の本体（`cache.lock` を取ったあと）。
///
/// `budget` を渡すと、同期の全体をその時間で打ち切る（1 回の要求の上限もその時間にする）。
fn sync_locked(
    home: &Home,
    account: &Account,
    _guard: crate::state::DirLock,
    budget: Option<std::time::Duration>,
    verify: Option<masterkdf::Verify<'_>>,
) -> anyhow::Result<(Cache, SyncOutcome)> {
    let mut cache = home.load_cache()?;
    let mut known = home.load_known()?;
    let deadline = budget.map(|limit| std::time::Instant::now() + limit);
    let outcome = with_sync_budget(home, account, deadline, |api| {
        crate::sync::sync_until(api, &mut cache, &mut known, deadline)
    })?;
    // 新しい世代のラップを含むキャッシュは、その世代のパラメータを `account.json` に残してから
    // 保存する（取れなければ前のキャッシュのまま残し、開けなくならないようにする）。
    if let Some(generation) = outcome.master_key_generation {
        take_new_generation(home, account, generation, verify)?;
    }
    take_new_account_keys(home, account, &cache)?;
    take_account_encryption_key(home, account, &mut cache, deadline)?;
    home.save_known(&known)?;
    home.save_cache(&cache)?;
    keep_creator_registry(home, account, &cache, deadline);
    if let Some(generation) = outcome.master_key_generation {
        prune_generations(home, account, generation);
    }
    if let Err(e) = masterkdf::prune_retired(home, &cache) {
        eprintln!(
            "警告: 使わなくなったアカウントの鍵の控えを片付けられませんでした（{}）",
            e.root_cause()
        );
    }
    Ok((cache, outcome))
}

fn newest_generation(home: &Home, account: &Account) -> i64 {
    home.load_account()
        .ok()
        .flatten()
        .map_or_else(|| account.newest_known(), |a| a.newest_known())
        .generation
}

/// 差分同期の最後のページの世代が手元の最も新しい世代より新しければ（ほかの端末が切り替えた）、
/// サーバのパラメータを取って `kdf_known` に足す（旧い世代は残す。ADR 0012 の 6・6-1）。
/// 取れなければエラーにし、呼び出し側はキャッシュを保存しない（前のキャッシュは開けるまま残る）。
fn take_new_generation(
    home: &Home,
    account: &Account,
    generation: i64,
    verify: Option<masterkdf::Verify<'_>>,
) -> anyhow::Result<()> {
    let has = |home: &Home| -> bool {
        home.load_account()
            .ok()
            .flatten()
            .unwrap_or_else(|| account.clone())
            .known_generations()
            .iter()
            .any(|k| k.generation == generation)
    };
    if has(home) {
        return Ok(());
    }
    // 手元に無い世代：新しい世代ならサーバから取り込む。古い世代（サーバを古いバックアップに戻した、
    // 消したあとの世代）なら、そのキャッシュは開けないので保存しない。
    if generation > newest_generation(home, account) {
        // 確かめる鍵を渡されていなければ、解錠してある鍵束の Master Key で確かめる。
        let disk = home.account()?;
        let keyring = match verify {
            None if disk.mode == Mode::Keyring => keyring_masters(home, &disk).ok(),
            _ => None,
        };
        let from_keyring = keyring.as_ref().map(|m| m.verifier(&disk));
        let verify = verify.or(from_keyring.as_ref().map(|v| v as masterkdf::Verify<'_>));
        fetch_and_reconcile(home, verify).context(
            "ほかのデバイスで切り替わった鍵導出のパラメータを取り込めなかったので、キャッシュを更新しませんでした",
        )?;
    }
    // 同期したページの世代そのもののパラメータが手元に無ければ（取り込むあいだにさらに切り替わった
    // など）、開けないキャッシュを保存しない。
    anyhow::ensure!(
        has(home),
        "同期したキャッシュの鍵導出の世代（{generation}）のパラメータが手元に無いので、キャッシュを更新しませんでした。もう一度実行してください"
    );
    Ok(())
}

/// キャッシュの Vault の `account_key_id` が `account.json` の控え（どの世代の今か保留の Account Key）に
/// 無ければ（ほかの端末が Account Key の作り直しを始めた。ADR 0019 の 8）、サーバの状態を取り込み、保留の
/// Account Key の控えを、その Vault を入れたキャッシュより先に保存する。取れなければエラーにし、呼び出し側は
/// キャッシュを保存しない（オフラインで開けない Vault を保存しない）。
fn take_new_account_keys(home: &Home, account: &Account, cache: &Cache) -> anyhow::Result<()> {
    // 捨てた Account Key でラップした Vault は受け取らない（サーバの巻き戻し）。
    let disk = home
        .load_account()
        .ok()
        .flatten()
        .unwrap_or_else(|| account.clone());
    if let Some(v) = cache.vaults.values().find(|v| {
        v.account_key_id
            .as_deref()
            .is_some_and(|id| disk.discarded_account_key_ids.contains(id))
    }) {
        anyhow::bail!(
            "サーバが、破棄したアカウントの鍵でラップした Vault {} を返しました。巻き戻しの疑いがあるので、キャッシュを更新しませんでした",
            v.id
        );
    }
    let missing = |home: &Home| -> bool {
        let disk = home
            .load_account()
            .ok()
            .flatten()
            .unwrap_or_else(|| account.clone());
        let known = disk.known_generations();
        cache
            .vaults
            .values()
            .filter_map(|v| v.account_key_id.as_deref())
            .any(|id| !known.iter().any(|k| k.account_key_ids().any(|x| x == id)))
    };
    if !missing(home) {
        return Ok(());
    }
    fetch_and_reconcile(home, None).context(
        "ほかのデバイスで再生成したアカウントの鍵を取り込めなかったので、キャッシュを更新しませんでした",
    )?;
    anyhow::ensure!(
        !missing(home),
        "同期したキャッシュの Vault を開くアカウントの鍵が手元に無いので、キャッシュを更新しませんでした。もう一度実行してください"
    );
    Ok(())
}

/// 同期の残り時間で API を呼ぶ。時間制限の無い同期は従来のクライアントを使う。
fn with_sync_budget<T>(
    home: &Home,
    account: &Account,
    deadline: Option<std::time::Instant>,
    f: impl FnOnce(&mut Authed<'_>) -> Result<T, ApiError>,
) -> anyhow::Result<T> {
    let Some(deadline) = deadline else {
        return with_api(home, account, f);
    };
    let remaining = deadline
        .checked_duration_since(std::time::Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(ApiError::Deadline)?;
    with_api_on(home, &Client::with_timeout(&account.server, remaining), f)
}

/// 公開鍵で包んだ Vault と、復号に要る封印済みの鍵レコードを同じキャッシュで保存する。
fn take_account_encryption_key(
    home: &Home,
    account: &Account,
    cache: &mut Cache,
    deadline: Option<std::time::Instant>,
) -> anyhow::Result<()> {
    let mut vaults = cache
        .vaults
        .values()
        .filter(|v| !v.wrapping.is_symmetric())
        .peekable();
    if vaults.peek().is_none() {
        cache.account_encryption = None;
        cache.creator_registry = None;
        return Ok(());
    }
    let disk = home.account()?;
    anyhow::ensure!(
        disk.tag == account.tag && disk.server == account.server,
        "アカウントが切り替わりました"
    );
    let account_id = match disk.account_id {
        Some(id) => id,
        None => {
            let info = with_sync_budget(home, account, deadline, |api| api.account())?;
            home.update_master_kdf(|current| {
                anyhow::ensure!(
                    current.tag == account.tag
                        && current.server == account.server
                        && current
                            .account_id
                            .as_ref()
                            .is_none_or(|id| id == &info.account_id),
                    "アカウントが切り替わりました"
                );
                current.set_account_id(info.account_id.clone());
                Ok(())
            })?;
            info.account_id
        }
    };
    let matches = |state: &crate::state::AccountEncryptionState| {
        state.account_id == account_id && vaults.clone().all(|v| state.recipient_for(v).is_some())
    };
    if !cache.account_encryption.as_ref().is_some_and(matches) {
        let state = with_sync_budget(home, account, deadline, |api| api.account_encryption())?;
        anyhow::ensure!(matches(&state), "公開鍵ラップの受取先を確認できません");
        cache.account_encryption = Some(state);
    }
    let registry = with_sync_budget(home, account, deadline, |api| api.creator_registry())?;
    cache.creator_registry = registry.filter(|registry| registry.account_id == account_id);
    cache.attach_account_encryption();
    Ok(())
}

/// 確認値だけを受け取っていて、一覧の写しが無ければ、サーバの一覧から残す。確認値と同じものだけを使う。
/// 取れなくても、同期は止めない（次の同期で取り直す）。
fn keep_creator_registry(
    home: &Home,
    account: &Account,
    cache: &Cache,
    deadline: Option<std::time::Instant>,
) {
    let Ok(Some(pin)) = home.creator_pin() else {
        return;
    };
    let is_current = home.account().is_ok_and(|disk| {
        disk.account_id.as_ref() == Some(&pin.account_id)
            && disk.newest_known().account_key_id.as_ref() == Some(&pin.account_key_id)
    });
    if !is_current || home.creator_registry_copy(&pin).is_some() {
        return;
    }
    let registry = cache.creator_registry.clone().or_else(|| {
        with_sync_budget(home, account, deadline, |api| api.creator_registry())
            .ok()
            .flatten()
    });
    // 失効が消えた一覧で、前の写しを置き換えない。
    if let Some(registry) =
        registry.filter(|r| crate::account::ensure_revocations_kept(home, r).is_ok())
    {
        home.remember_creator_registry(&registry);
    }
}

/// キャッシュを保存したあとで、最後のページの世代が最も新しい世代と同じなら、旧い世代を消す
/// （ADR 0012 の 6-1）。同期そのものは済んでいるので、失敗は警告にとどめる（旧い世代は残る）。
fn prune_generations(home: &Home, account: &Account, generation: i64) {
    let newest = newest_generation(home, account);
    if generation < newest {
        eprintln!(
            "警告: サーバの鍵導出の世代（{generation}）が、手元で確認した世代（{newest}）より古くなっています\
             （巻き戻しの疑いがあります）"
        );
        return;
    }
    if let Err(e) = masterkdf::prune_after_save(home, generation) {
        eprintln!(
            "警告: 旧い鍵導出のパラメータを片付けられませんでした（{}）",
            e.root_cause()
        );
    }
}

/// 解錠の前に、ほかのプロセスの同期（`cache.lock`）を待つ時間の上限。
/// 解錠の前の同期の全体の時間の上限。過ぎたら、ローカルのキャッシュで解錠する。
#[cfg(not(test))]
const UNLOCK_SYNC_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);
#[cfg(test)]
const UNLOCK_SYNC_BUDGET: std::time::Duration = std::time::Duration::from_millis(800);
#[cfg(not(test))]
const UNLOCK_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg(test)]
const UNLOCK_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(300);

/// 解錠の前のキャッシュ。読み取りと違い、キャッシュが新しくても同期する（ほかの端末で足した Vault に
/// 気づき、エージェントに鍵を預け直すため。#70）。同期できなければ、今までどおりキャッシュで解錠し、
/// 同期できなかったことを案内する。2 つ目は同期できたか。
fn cache_for_unlock(
    ctx: &Ctx,
    account: &Account,
    strict_sync: bool,
) -> anyhow::Result<(Cache, bool)> {
    let hint = "ほかのデバイスで足した Vault や変更は、まだ取り込んでいません。オンラインで `serk sync` のあと `serk unlock` してください";
    if ctx.no_sync {
        eprintln!(
            "注意: 同期せずに（--no-sync）、ローカルのキャッシュでロックを解除します。{hint}"
        );
        return Ok((ctx.home.load_cache()?, false));
    }
    // ほかのプロセスの同期を待つのは、決まった時間まで（手元のキャッシュで開ける状態で、
    // パスワードの入力を長く待たせない）。
    let synced = match ctx.home.lock_cache_within(UNLOCK_LOCK_WAIT)? {
        Some(guard) => sync_locked(&ctx.home, account, guard, Some(UNLOCK_SYNC_BUDGET), None),
        None => Err(anyhow::Error::new(ApiError::Deadline).context(format!(
            "ほかの serk の同期が {} 秒で終わりませんでした",
            UNLOCK_LOCK_WAIT.as_secs()
        ))),
    };
    match synced {
        Ok((cache, _)) => Ok((cache, true)),
        // サーバが失効させたと明示したら、古いキャッシュを開かずにログインし直しにする（ADR 0018 の 6）。
        Err(e) if is_revoked(&e) => Err(e),
        Err(e) => {
            let offline = matches!(
                e.downcast_ref::<ApiError>(),
                Some(ApiError::Connect { .. } | ApiError::SessionExpired | ApiError::Deadline)
                    | Some(ApiError::Status {
                        status: 500..=599,
                        ..
                    })
            );
            if strict_sync && !offline {
                return Err(e);
            }
            eprintln!(
                "警告: 同期できなかったので、ローカルのキャッシュでロックを解除します（{e}）。{hint}"
            );
            Ok((ctx.home.load_cache()?, false))
        }
    }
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
                e
            );
            Ok(cache)
        }
    }
}

pub(crate) fn link_for(ctx: &Ctx, account: &Account) -> anyhow::Result<Link> {
    let cfg = account.agent.as_ref().context(
        "account.json に Windows サービスの設定がありません。`serk login` をやり直してください",
    )?;
    let pipe = agent_pipe(Some(cfg));
    // サービスが登録されていれば、account.json のブリッジは使わない（ADR 0011 の 2）。
    // サービスを外した（ロールバックした）端末では、ログインのときに記録したサービスのフォルダの
    // ブリッジが無くなっているので、user モードのブリッジを置き直す
    agent::open_link(ctx.caller.clone(), pipe, || {
        if cfg.bridge.is_file() {
            Ok(cfg.bridge.clone())
        } else {
            agent::install_bridge().context("Windows サービスのブリッジを用意できません")
        }
    })
}

/// 復号に使う鍵を用意する。ロック中ならエラー。
pub fn open_keys(ctx: &Ctx, account: &Account) -> anyhow::Result<Keys> {
    account.ensure_logged_in()?;
    match account.mode {
        Mode::Keyring => {
            // 同期で、ほかの端末が切り替えた世代を取り込んでいるかもしれない（ディスクを読み直す）。
            let disk = ctx
                .home
                .load_account()?
                .filter(|d| d.tag == account.tag)
                .unwrap_or_else(|| account.clone());
            let masters = keyring_masters(&ctx.home, &disk)?;
            let newest = disk.newest_known();
            let stale = masters.get(newest.generation).is_none();
            Ok(Keys::Local(
                LocalKeys::from_masters(masters)
                    .with_stale(stale)
                    .with_home(ctx.home.clone()),
            ))
        }
        Mode::Agent => {
            // 同期で補った記録（名前の暗号文のダイジェスト）を使う（ディスクを読み直す）。
            let disk = ctx.home.load_account()?;
            let mut cfg = disk
                .as_ref()
                .filter(|d| d.tag == account.tag)
                .and_then(|d| d.agent.clone())
                .or_else(|| account.agent.clone())
                .unwrap_or_default();
            let link = if account.approval_login {
                let link = approval::open_deposited_keys(ctx, account, &cfg)?;
                // 接続のときに、サービスに預けた印を立てることがある。
                if let Some(config) = ctx.home.account()?.agent {
                    cfg = config;
                }
                link
            } else {
                link_for(ctx, account)?
            };
            Ok(Keys::Agent(Box::new(
                keys::AgentKeys::new(link, account.tag.clone(), account.server_account(), &cfg)
                    .with_home(ctx.home.clone()),
            )))
        }
    }
}

pub(crate) fn read_password(ctx: &Ctx, confirm: bool) -> anyhow::Result<Zeroizing<String>> {
    let pw = ctx.prompter.hidden("マスターパスワード: ")?;
    anyhow::ensure!(!pw.is_empty(), "マスターパスワードが空です");
    if confirm {
        let again = ctx.prompter.hidden("マスターパスワード（確認）: ")?;
        anyhow::ensure!(*pw == *again, "確認のマスターパスワードが一致しません");
    }
    Ok(pw)
}

pub(crate) fn read_secret_key(ctx: &Ctx) -> anyhow::Result<SecretKey> {
    let text = ctx.prompter.hidden("Secret Key: ")?;
    secret_key::parse(&text).context(
        "Secret Key の形が違います（`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の 26 文字。区切りと小文字は省いてもよい）",
    )
}

/// 鍵束の Master Key（世代ごと）と、`account` の `kdf_known` に控えた版 2 の世代の Account Key
/// （ADR 0017 の 1。鍵束には Account Key を置かず、控えから開き直す）。
fn keyring_masters(home: &Home, account: &Account) -> anyhow::Result<Masters> {
    let raw = keyring::get_master(home, &account.tag)?
        .context("ロックされています。`serk unlock` を実行してください")?;
    Masters::decode(&raw)?.with_account_keys(account)
}

/// 第 1 段を計算する。コストを範囲で検査してから導出する（ADR 0012 の 4 節）。
pub(crate) fn first_stage(
    kdf: &serk_core::KdfParams,
    password: &str,
    sk: &SecretKey,
) -> anyhow::Result<FirstStage> {
    masterkdf::check_base(kdf)?;
    serk_core::derive_first_stage(password.as_bytes(), sk, kdf)
        .map_err(|e| anyhow::anyhow!("鍵を導出できません: {e}"))
}

pub(crate) fn auth_key_b64(first: &FirstStage) -> anyhow::Result<Zeroizing<String>> {
    let auth = first
        .auth_key()
        .map_err(|e| anyhow::anyhow!("鍵を導出できません: {e}"))?;
    let mut s = Zeroizing::new(String::with_capacity(43));
    URL_SAFE_NO_PAD.encode_string(auth.as_bytes(), &mut s);
    Ok(s)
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
    /// 2 段階認証を、パスキーの代わりに復旧コードで通す（`--recovery-code`）。
    pub recovery_code: bool,
}

fn choose_mode(no_agent: bool) -> Mode {
    if !no_agent && agent::is_wsl() {
        Mode::Agent
    } else {
        Mode::Keyring
    }
}

fn agent_pipe(saved: Option<&AgentConfig>) -> Option<String> {
    std::env::var("SERK_AGENT_PIPE")
        .ok()
        .filter(|p| !p.is_empty())
        .or_else(|| saved.and_then(|config| config.pipe.clone()))
}

/// エージェントの方式なら、ブリッジを置いて疎通を確かめる（パスワードを聞く前に）。
fn prepare_agent(
    ctx: &Ctx,
    mode: Mode,
    saved: Option<&AgentConfig>,
) -> anyhow::Result<Option<(AgentConfig, Link)>> {
    if mode != Mode::Agent {
        return Ok(None);
    }
    let pipe = agent_pipe(saved);
    let mut link = agent::open_link(ctx.caller.clone(), pipe.clone(), || {
        if let Some(config) = saved.filter(|a| a.bridge.is_file()) {
            return Ok(config.bridge.clone());
        }
        agent::install_bridge().context(
            "Windows サービスのブリッジを用意できません（Windows サービスを使わないときは --no-agent を付けてください）",
        )
    })?;
    link.ping()?;
    Ok(Some((
        AgentConfig {
            bridge: link.bridge().to_path_buf(),
            // 前のログインで user モードに預けた鍵が残っているかもしれなければ、記録を引き継ぐ
            user_mode_keys: !link.is_service()
                || ctx
                    .home
                    .load_account()
                    .ok()
                    .flatten()
                    .and_then(|a| a.agent)
                    .is_some_and(|a| a.user_mode_keys),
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
            "このデバイスは別のアカウント（{} / {}）でログインしています。`serk purge` で削除してからログインしてください",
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
    let client = Client::new(&server);
    // 登録を閉じたサーバ（403 `registration_closed`）なら、パスワードを聞く前、Secret Key を作る前に
    // 止める。控えた Secret Key が使えないまま残らないように（ADR 0016 の 1-1）。第 2 段の目標は
    // 登録の直前に取り直すが、範囲の外の目標なら、ここで止める（登録の直前にも確かめ直す）。
    //
    // 招待制のサーバ（403 `invite_required`）では、招待コードを聞いて確かめる（ADR 0016 の 1-2）。
    // 確かめたコードは、登録の直前の取り直しと登録にも使う。
    let invite = match client.registration_params() {
        Ok(target) => {
            if let Some(t) = target {
                masterkdf::check_master(&t.cost())?;
            }
            None
        }
        Err(ApiError::Status {
            status: 403,
            ref code,
            ..
        }) if code == "invite_required" => {
            let code = ctx.prompter.hidden("招待コード: ")?;
            if let Some(t) = client
                .registration_params_with_invite(&code, &email)
                .map_err(api_error)?
            {
                masterkdf::check_master(&t.cost())?;
            }
            Some(code)
        }
        Err(e) => return Err(api_error(e)),
    };
    let mode = choose_mode(args.no_agent);
    let agent = prepare_agent(ctx, mode, None)?;
    let password = read_password(ctx, true)?;
    let sk = SecretKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
    show_and_confirm_secret_key(ctx, &sk)?;
    let mut salt = vec![0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|_| anyhow::anyhow!("乱数を取れません"))?;
    let params = registration_kdf(salt);
    let dto = KdfDto {
        memory_kib: params.memory_kib,
        iterations: params.iterations,
        parallelism: params.parallelism,
        salt: URL_SAFE_NO_PAD.encode(&params.salt),
    };
    let first = first_stage(&params, &password, &sk)?;
    drop(password);
    let auth = auth_key_b64(&first)?;
    // サーバに第 2 段の目標があれば、最初から目標のコストで登録する（ADR 0012 の 7 節）。目標が
    // 登録のあいだに変わった（409 `kdf_target_changed`）ら、取り直して 1 回だけやり直す。
    let mut tries = 0;
    loop {
        tries += 1;
        let target = match &invite {
            Some(code) => client.registration_params_with_invite(code, &email),
            None => client.registration_params(),
        }
        .map_err(api_error)?;
        let master_kdf = match target {
            Some(t) => {
                masterkdf::check_master(&t.cost())?;
                let p = MasterKdfParams::generate(t.cost()).map_err(|e| anyhow::anyhow!("{e}"))?;
                Some(masterkdf::dto_of(&p))
            }
            None => None,
        };
        match client.register(
            &email,
            &dto,
            master_kdf.as_ref(),
            &auth,
            invite.as_deref().map(String::as_str),
        ) {
            Ok(()) => break,
            Err(ApiError::Status {
                status: 409,
                ref code,
                ..
            }) if code == "kdf_target_changed" && tries < 2 => {}
            Err(e) => {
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
        }
    }
    drop(auth);
    finish_login(ctx, &client, server, email, dto, first, sk, agent, &args)
}

/// 登録する第 1 段のパラメータ（サーバの既定と同じ。テストではテストのサーバの既定に合わせる）。
fn registration_kdf(salt: Vec<u8>) -> serk_core::KdfParams {
    #[cfg(not(test))]
    let params = serk_core::KdfParams::recommended(salt);
    #[cfg(test)]
    let params = serk_core::KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
        salt,
    };
    params
}

/// Secret Key を制御端末だけに出し、打ち直してもらって控えたことを確かめる。
fn show_and_confirm_secret_key(ctx: &Ctx, sk: &SecretKey) -> anyhow::Result<()> {
    let shown = secret_key::format(sk);
    let text = Zeroizing::new(format!(
        "\n次の Secret Key を、パスワードとは別の安全な場所に控えてください。\n\
         ほかのデバイスでログインするときに必要です。serk もサーバも、この値をあとから表示できません。\n\n    {}\n",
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
    let agent = prepare_agent(ctx, mode, None)?;
    let client = Client::new(&server);
    let dto = client.kdf_params(&email).map_err(api_error)?;
    let params = kdf_from(&dto)?;
    // 範囲の外のコストなら、パスワードを聞く前に止める。
    masterkdf::check_base(&params)?;
    check_previous_session(&ctx.home, &server);
    let password = read_password(ctx, false)?;
    let sk = read_secret_key(ctx)?;
    let first = first_stage(&params, &password, &sk)?;
    drop(password);
    finish_login(ctx, &client, server, email, dto, first, sk, agent, &args)
}

/// パスワードでログインし直すときに引き継ぐ、エージェントに預けた鍵の控え。
///
/// Windows Hello で作った Vault の鍵は、パスワードでは預け直せない。控えを捨てると、鍵がサービスに
/// 残っていても使えなくなる。ログアウトしておらず、控えがサービスのもので、今もサービスにつないで
/// いるときだけ引き継ぐ。アカウントの ID は、呼び出し側が照らす。
fn inherited_agent(config: &AgentConfig, link: &Link, previous: &Account) -> Option<AgentConfig> {
    let old = previous.agent.as_ref()?;
    (previous.mode == Mode::Agent
        && !previous.logged_out
        && previous.account_id.is_some()
        && link.is_service()
        && (old.sealed_by_service || old.only_created_vaults()))
    .then(|| AgentConfig {
        bridge: config.bridge.clone(),
        pipe: config.pipe.clone(),
        user_mode_keys: config.user_mode_keys || old.user_mode_keys,
        ..old.clone()
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_login(
    ctx: &Ctx,
    client: &Client,
    server: String,
    email: String,
    kdf: KdfDto,
    first: FirstStage,
    sk: SecretKey,
    mut agent: Option<(AgentConfig, Link)>,
    args: &LoginArgs,
) -> anyhow::Result<()> {
    let device = device_name(args.device_name.clone());
    let session = sign_in(
        ctx,
        client,
        &email,
        &auth_key_b64(&first)?,
        &device,
        args.recovery_code,
    )?;
    let inherit = |disk: Option<&Account>| {
        let previous = disk.filter(|p| p.server == server)?;
        let (config, link) = agent.as_ref()?;
        Some((inherited_agent(config, link, previous)?, previous.clone()))
    };
    // 引き継げる控えがあれば、端末の設定を書き換える前に、ログインしたアカウントの ID を照らす。
    // 確かめられなければ、前の設定のまま止める。
    let mut api = Authed::new(client, session);
    let mut account_id = None;
    if inherit(ctx.home.load_account().ok().flatten().as_ref()).is_some() {
        match api.account() {
            Ok(info) => account_id = Some(info.account_id),
            Err(e) => {
                let _ = api.logout();
                return Err(api_error(e)).context(
                    "ログインしたアカウントを確認できないので、デバイスの設定を変えずに止めました",
                );
            }
        }
    }
    let (mut previous, mut confirmed) = (None, false);
    // 通信のあいだに、ほかのプロセスが控えを足したり、ログアウトしたりしていることがある。引き継ぐかは、
    // 書き換えるときの内容で決める。
    let saved = ctx.home.replace_account(|disk| {
        previous = disk.cloned();
        let inherited = inherit(disk);
        anyhow::ensure!(
            inherited.is_none() || account_id.is_some(),
            "ログインのあいだに、ほかの serk がデバイスの設定を変えたので、上書きしていません。もう一度実行してください"
        );
        // 同じメールアドレスで作り直されたアカウントなら、前の鍵の控えは使わない。
        let inherited = inherited.filter(|(_, p)| p.account_id == account_id);
        confirmed = inherited.is_some();
        let (agent_config, tag) = match inherited {
            Some((config, previous)) => (Some(config), previous.tag),
            None => (
                agent.as_ref().map(|(config, _)| config.clone()),
                Account::tag_for(&server, &email, ctx.home.dir()),
            ),
        };
        Ok(Account {
            tag,
            server: server.clone(),
            email,
            kdf,
            device_name: device,
            mode: if agent.is_some() {
                Mode::Agent
            } else {
                Mode::Keyring
            },
            agent: agent_config,
            logged_out: false,
            approval_login: false,
            // 第 2 段のパラメータは、同じアカウントなら前の値が残る。
            kdf_known: Vec::new(),
            kdf_candidate: None,
            policy_marks: None,
            account_id: account_id.clone(),
            finalizing_account_key_id: None,
            discarded_account_key_ids: Default::default(),
            recovery_notified: Default::default(),
        })
    });
    let account = match saved {
        Ok(account) => account,
        Err(e) => {
            let _ = api.logout();
            return Err(e);
        }
    };
    let old_session = ctx.home.load_session().ok().flatten();
    ctx.home.save_session(&api.session)?;
    // 以前のセッションが残っていれば失効させる（ベストエフォート）。
    if let Some((old, previous)) = old_session.zip(previous.as_ref()) {
        let _ = Authed::new(&Client::new(&previous.server), old).logout();
    }
    // 第 2 段のパラメータと世代を取り込む（ログインしたので、オンラインで取れなければ止める）。
    let verify = masterkdf::verify_with_first(&first);
    // 取る前の控えと照らして取り込む（第 2 段を知らないサーバ（404）なら何もしない）。
    let seen = ctx.home.account()?.known_generations();
    let state = match fetch_master_kdf(&ctx.home, &account)? {
        Some(fetched) => Some(fetch_and_reconcile_from(
            &ctx.home,
            Some(&verify),
            Some((seen, fetched)),
        )?),
        None => None,
    };
    // ログインしたアカウントの ID を控える（ADR 0016 の 3-3）。前と同じサーバの同じアカウント
    // （ID が一致する）なら、`tag`（鍵束とエージェントの鍵の名前）は前のものを引き継ぐ。メールアドレスを
    // 変えたあとにログインし直しても、前の名前の鍵を残さない。
    // 控えを引き継いだときは ID を照らしてあるので、違う ID が返ったら止める。
    crate::account::track_account_id(&ctx.home, !confirmed)?;
    if let Some(prev) = previous.filter(|p| p.server == account.server && p.account_id.is_some()) {
        ctx.home.update_master_kdf(|a| {
            if a.account_id == prev.account_id {
                a.tag = prev.tag.clone();
            }
            Ok(())
        })?;
    }
    // `tag` とメールアドレスは、上で変わっていることがある。
    let account = ctx.home.account()?;
    // 前のアカウントのキャッシュは使わない（同じアカウントでも取り直す）。確認済みの版番号
    // （`known-revisions.json`、巻き戻しを比べる基準）は残す。別のアカウントでログインするには
    // `serk purge` が要り、そのときに消える（ADR 0006 の 2.1）。
    ctx.home.save_cache(&Cache::default())?;
    if let Some((_, link)) = agent.as_mut().filter(|(_, link)| link.is_service()) {
        let current = ctx.home.account()?;
        let _ = take_local_creator_checkpoint(&ctx.home, &current, link);
    }
    let (cache, outcome) = sync_now_with(&ctx.home, &account, Some(&verify))?;
    drop(verify);
    let masters = Masters::derive(&first, &ctx.home.account()?)?;
    // 鍵を取り出して確かめた Vault の鍵の世代は、エージェントに預けるかどうかにかかわらず残す。
    verify_master(&ctx.home, &masters, &cache)?;
    // 鍵導出のコストの切り替え（同期し直すことがある）を先に済ませ、承認の要約に出す Vault と、
    // 実際に鍵を預ける Vault を、同じキャッシュから取る。
    let (masters, cache) = upgrade_after_password(ctx, &first, state, cache, masters);
    prepare_account_encryption_key_on_unlock(ctx, &first, &masters);
    let link = match agent {
        Some((_, mut link)) => {
            let un = link.unlock()?;
            // 鍵を預ける前に、ポリシーの承認を求める（#64）。承認されれば、このあとの端末鍵の保存・
            // 封印・Vault ごとの鍵の保存は、ポリシーどおり（高機密の Vault だけ承認）に進む。
            // 要約にこのあと預ける Vault を出せないエージェント（古い版）では求めず、今までどおり
            // 鍵の操作ごとに承認する（一覧の無い画面で承認させないため）。
            let trusted = match un.policy_trusted {
                Some(false) if un.policy_summary_upcoming => {
                    let config = ctx.home.account()?.agent.unwrap_or_default();
                    let upcoming = upcoming_vaults(&ctx.home, &masters, &cache, &config)?;
                    approve_policy_first(&mut link, &upcoming)?
                }
                other => other,
            };
            policy_notice(trusted);
            Some(link)
        }
        None => None,
    };
    drop(first);
    match link {
        None => keyring_unlock(&ctx.home, &ctx.home.account()?, &masters, &sk, args.timeout)?,
        Some(mut link) => {
            adopt_before_deposit(ctx, &link)?;
            let before = ctx.home.account()?;
            let mut account = before.clone();
            deposit_and_save(
                &ctx.home,
                &mut link,
                &before,
                &mut account,
                &masters,
                Some(&sk),
                &cache,
                Targets::Registered { created: None },
            )?;
            notify_unregistered(&account.agent.unwrap_or_default(), &cache);
        }
    }
    let account = ctx.home.account()?;
    println!(
        "ログインしました（{}、{}）。Vault {} 個・アイテム {} 件を同期しました。",
        account.email,
        match account.mode {
            Mode::Agent => "Windows サービスでロック解除",
            Mode::Keyring => "このデバイスの鍵束でロック解除",
        },
        cache.vaults.len(),
        outcome.changed_items
    );
    Ok(())
}

fn prepare_account_encryption_key_on_unlock(ctx: &Ctx, first: &FirstStage, masters: &Masters) {
    if ctx.no_sync {
        return;
    }
    if let Err(err) = prepare_account_encryption_key(&ctx.home, first, masters) {
        if err
            .downcast_ref::<ApiError>()
            .is_some_and(|err| err.status() == Some(404))
        {
            return;
        }
        // 従来の Vault の解錠を維持する。公開鍵の登録・利用では別途検証が必要。
        eprintln!("警告: アカウントの公開鍵を確認できませんでした。");
    }
}

pub(crate) fn prepare_account_encryption_key(
    home: &Home,
    first: &FirstStage,
    masters: &Masters,
) -> anyhow::Result<()> {
    let account = home.account()?;
    let current = account.newest_known();
    if current.pending_account_key()?.is_some() {
        return Ok(());
    }
    let (Some(account_id), Some(WrapKey::Account { id, key })) = (
        account.account_id.as_deref(),
        masters.wrap_key(current.generation)?,
    ) else {
        return Ok(());
    };
    with_api(home, &account, |api| {
        let mut state = api.account_encryption()?;
        if state.account_id != account_id {
            return Err(ApiError::Malformed("account encryption identity"));
        }
        if state.key.is_none() {
            let generation = state
                .last_generation
                .checked_add(1)
                .filter(|generation| i64::try_from(*generation).is_ok())
                .ok_or(ApiError::Malformed("account encryption generation"))?;
            let key_id = serk_core::generate_key_id()
                .map_err(|_| ApiError::Malformed("recipient key ID"))?;
            let binding = AccountEncryptionBinding {
                account_id,
                key_id: &key_id,
                generation,
            };
            let secret = AccountEncryptionSecret::generate()
                .map_err(|_| ApiError::Malformed("account encryption key"))?;
            let proposed = AccountEncryptionKey {
                account_key_id: id.to_owned(),
                key_id: key_id.clone(),
                generation,
                public_key: URL_SAFE_NO_PAD.encode(secret.public_key()),
                wrapped_private_key: secret
                    .seal(key, &binding)
                    .map_err(|_| ApiError::Malformed("account encryption key"))?,
                public_key_mac: secret
                    .authenticate_public_key(key, &binding)
                    .map_err(|_| ApiError::Malformed("account encryption key"))?,
            };
            drop(secret);
            let auth_key = auth_key_b64(first).map_err(|_| ApiError::Malformed("auth key"))?;
            state = match api.put_account_encryption(&proposed, &auth_key) {
                Ok(result) if result.key.as_ref() == Some(&proposed) => result,
                Ok(_) => return Err(ApiError::Malformed("account encryption key")),
                Err(err)
                    if err.status() == Some(409)
                        && err.code() == Some("account_encryption_key_exists") =>
                {
                    api.account_encryption()?
                }
                Err(err) => return Err(err),
            };
            if state.last_generation != generation {
                return Err(ApiError::Malformed("account encryption generation"));
            }
        }
        verify_account_encryption_key(&state, account_id, id, key)
    })?;
    Ok(())
}

pub(crate) fn verify_account_encryption_key(
    state: &AccountEncryptionState,
    account_id: &str,
    account_key_id: &str,
    account_key: &serk_core::AccountKey,
) -> Result<(), ApiError> {
    let invalid = || ApiError::Malformed("account encryption key");
    let key = state
        .key
        .as_ref()
        .filter(|key| {
            key.account_key_id == account_key_id && key.generation == state.last_generation
        })
        .filter(|_| state.account_id == account_id)
        .ok_or_else(invalid)?;
    let binding = AccountEncryptionBinding {
        account_id,
        key_id: &key.key_id,
        generation: key.generation,
    };
    let public = URL_SAFE_NO_PAD
        .decode(&key.public_key)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(invalid)?;
    verify_public_key(account_key, &binding, &public, &key.public_key_mac)
        .map_err(|_| invalid())?;
    AccountEncryptionSecret::open(account_key, &binding, &key.wrapped_private_key, &public)
        .map_err(|_| invalid())?;
    Ok(())
}

/// `GET /account/master-kdf`。第 2 段を知らないサーバ（404）なら `None`。
pub(crate) fn fetch_master_kdf(
    home: &Home,
    account: &Account,
) -> anyhow::Result<Option<MasterKdfState>> {
    match with_api(home, account, |api| api.master_kdf()) {
        Ok(state) => Ok(Some(state)),
        Err(e)
            if matches!(
                e.downcast_ref::<ApiError>(),
                Some(ApiError::Status { status: 404, .. })
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// マスターパスワードを入力したあと（ログイン・解錠）に、第 2 段が目標より低ければ切り替える
/// （ADR 0012 の 4 節）。使う Master Key の組と、キャッシュ（切り替えたら新しいもの）を返す。
///
/// 切り替えに失敗しても、今の値のまま開けるので、警告にとどめる（合格ライン 2）。
pub(crate) fn upgrade_after_password(
    ctx: &Ctx,
    first: &FirstStage,
    state: Option<MasterKdfState>,
    cache: Cache,
    masters: Masters,
) -> (Masters, Cache) {
    let Some(state) = state else {
        return (masters, cache);
    };
    // 版 1 のアカウントは版 2 に切り替える（ADR 0017 の 1）。版 2 への切り替えは第 2 段の目標も入れるので、
    // 第 2 段の切り替えは、切り替えなかったときだけ行う。
    let state = match crate::key_hierarchy::switch_after_password(ctx, first, state) {
        Ok(crate::key_hierarchy::Outcome::Skipped(state)) => Some(state),
        Ok(crate::key_hierarchy::Outcome::Switched) => None,
        Err(e) => {
            eprintln!(
                "警告: 鍵の階層を切り替えられませんでした（{e:#}）。次にマスターパスワードを入力したときにやり直します"
            );
            None
        }
    };
    if let Some(state) = state {
        if let Err(e) = upgrade_master_kdf(ctx, first, state, SWITCH_BODY_LIMIT) {
            // パスキーのあるアカウントで、step-up の時間を過ぎていれば断られる（#193）。利用者が頼んだ操作では
            // ないので知らせず、次にパスキーで確かめたあとのログインでやり直す。
            let step_up = e.chain().any(|c| {
                c.downcast_ref::<ApiError>()
                    .is_some_and(|a| a.code() == Some("step_up_required"))
            });
            if !step_up {
                eprintln!(
                    "警告: 鍵導出のコストを上げられませんでした（{e:#}）。今のパラメータのまま使います。次にマスターパスワードを入力したときにやり直します"
                );
            }
        }
    }
    // 切り替えの中の同期（追従した・やり直した）で、ディスクのキャッシュが新しくなっていることがある。
    // ディスクの `kdf_known` は、ディスクのキャッシュを開ける世代を必ず含むので、両方をディスクから取る。
    let cache = match ctx.home.load_cache() {
        Ok(disk) if disk.synced_at >= cache.synced_at => disk,
        _ => cache,
    };
    // ほかの端末の切り替えに追従した・自分で切り替えた世代を含めて導出し直す（変わっていなければ
    // 導出し直さない。第 2 段の Argon2id は重い）。
    match ctx.home.account().and_then(|a| {
        if masters.derived_from(&a) {
            Ok(None)
        } else {
            Masters::derive(first, &a).map(Some)
        }
    }) {
        Ok(Some(m)) => (m, cache),
        Ok(None) => (masters, cache),
        Err(e) => {
            eprintln!("警告: 鍵を導出し直せませんでした（{e:#}）");
            (masters, cache)
        }
    }
}

#[cfg(test)]
thread_local! {
    /// テストだけ：切り替えを送る直前に呼ぶ（ほかの端末が先に切り替えた、を起こす）。
    pub(crate) static BEFORE_SWITCH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// 切り替えをやり直す回数の上限（ほかの端末の変更や目標の変更で 409 になったとき）。
const SWITCH_ROUNDS: usize = 4;
/// 切り替えの 1 回の要求の本文の上限（サーバの上限より小さくする）。超えるときは分けて預ける。
pub(crate) const SWITCH_BODY_LIMIT: usize = 4 * 1024 * 1024;

/// 第 2 段を目標のコストに切り替える（ADR 0012 の 4・5・6 節）。切り替えたら、同期し直した
/// キャッシュを返す。切り替える必要が無い・できないときは `None`。
///
/// 1. 目標を範囲で検査する。今の値より低い目標では切り替えない
/// 2. 最後のページまで同期し、新しいソルトと目標のコストで新しい Master Key を導出する
/// 3. 全 Vault の Vault Key を新しい Master Key でラップし直し、取り出して確かめる。鍵の階層の版 2 の
///    アカウントでは、Vault のラップは送らず、Account Key を新しい Master Key で包み直して送る
///    （ADR 0017 の 1。一時保存は使わない）
/// 4. 候補を `account.json` に書いてから送る。成功したら候補を `kdf_known` に移す
/// 5. 409 でコミットされなかったら、候補を捨ててサーバの値を取り直し（ほかの端末が先に切り替えて
///    いれば追従する）、やり直す。保留中の Vault Key のローテーションがあれば、片付けてからやり直す
/// 6. 結果が分からない失敗（通信の切断など）では候補を残す（次の解錠で候補も試す）
pub(crate) fn upgrade_master_kdf(
    ctx: &Ctx,
    first: &FirstStage,
    mut state: MasterKdfState,
    body_limit: usize,
) -> anyhow::Result<Option<Cache>> {
    let home = &ctx.home;
    for _ in 0..SWITCH_ROUNDS {
        // Account Key の作り直しのあいだは、Master Key を替えない（ADR 0019 の 4。今のコストのまま使う）。
        if state.pending_account_key_id.is_some() {
            return Ok(None);
        }
        let Some(target) = state.master_kdf_target.map(|t| t.cost()) else {
            return Ok(None);
        };
        let current = state.master_kdf.as_ref().map(MasterKdfDto::cost);
        if current == Some(target) {
            return Ok(None);
        }
        if let Err(e) = masterkdf::check_master(&target) {
            eprintln!("警告: {e:#}。鍵導出の切り替えはしません");
            return Ok(None);
        }
        if current.is_some_and(|c| !target.at_least(&c)) {
            eprintln!("警告: サーバの鍵導出の目標が、今のコストより低いので切り替えません");
            return Ok(None);
        }
        let account = home.account()?;
        let (cache, synced) = sync_now(home, &account)?;
        if synced.master_key_generation != Some(state.master_key_generation) {
            // 同期のあいだに、ほかの端末が切り替えた。取り直してから決め直す。
            state = refresh_master_kdf(home)?;
            continue;
        }
        let account = home.account()?;
        let masters = Masters::derive(first, &account)?;
        let params = MasterKdfParams::generate(target).map_err(|e| anyhow::anyhow!("{e}"))?;
        let new_master = first
            .master_key_v2(&params)
            .map_err(|e| anyhow::anyhow!("鍵を導出できません: {e}"))?;
        let expected = state.master_key_generation;
        let (rewraps, account_key) =
            rewrap_for_new_master(home, &masters, expected, &new_master, &cache)?;
        let dto = masterkdf::dto_of(&params);
        // 送る前に候補を書く（送ったあとに落ちても、次の解錠で候補を試せる）。旧い世代は残す。
        home.update_master_kdf(|a| {
            a.kdf_candidate = Some(
                KdfCandidate::v1(expected, dto.clone()).with_account_key(account_key.as_ref()),
            );
            Ok(())
        })?;
        #[cfg(test)]
        if let Some(hook) = BEFORE_SWITCH.with(|h| h.borrow_mut().take()) {
            hook();
        }
        match send_switch(
            home,
            &account,
            expected,
            &dto,
            &rewraps,
            account_key.as_ref(),
            body_limit,
        ) {
            Ok(generation) => {
                anyhow::ensure!(
                    generation == expected + 1,
                    "サーバの切り替えの応答の世代（{generation}）が、送った世代（{expected}）の次ではありません"
                );
                home.update_master_kdf(|a| {
                    a.kdf_known = a.known_generations();
                    a.kdf_known.push(new_generation(
                        generation,
                        dto.clone(),
                        account_key.as_ref(),
                    ));
                    a.kdf_known.sort_by_key(|x| std::cmp::Reverse(x.generation));
                    a.kdf_candidate = None;
                    Ok(())
                })?;
                eprintln!(
                    "鍵導出のコストを上げました（{} KiB・{} 回・並列度 {}）。",
                    dto.memory_kib, dto.iterations, dto.parallelism
                );
                // 新しいラップの入ったキャッシュを保存し、保存できたら旧い世代を消す（`sync_now`）。
                return match sync_now(home, &home.account()?) {
                    Ok((cache, _)) => Ok(Some(cache)),
                    Err(e) => {
                        eprintln!(
                            "警告: 切り替えのあとの同期に失敗しました（{}）。旧い鍵導出のパラメータは、次に同期できるまで残します",
                            e.root_cause()
                        );
                        Ok(None)
                    }
                };
            }
            Err(e) => {
                let code = e
                    .downcast_ref::<ApiError>()
                    .filter(|a| a.status() == Some(409))
                    .and_then(|a| a.code().map(str::to_owned));
                match code.as_deref() {
                    // コミットされなかった。サーバの値を取り直す（候補は捨てる）。
                    Some(
                        "master_key_changed"
                        | "kdf_up_to_date"
                        | "kdf_target_changed"
                        | "version_conflict"
                        | "key_hierarchy_changed"
                        | "account_key_changed",
                    ) => {}
                    Some("account_key_rotation_pending") => {
                        refresh_master_kdf(home)?;
                        return Ok(None);
                    }
                    Some("rotation_pending") => {
                        // 保留中の Vault Key のローテーションは、この端末からは終えも取りやめもしない
                        // （ほかの端末が進めているかもしれない）。切り替えを見送り、案内する。
                        refresh_master_kdf(home)?;
                        return Err(pending_rotations_error(
                            home,
                            &account,
                            &cache,
                            "鍵導出の切り替え",
                        ));
                    }
                    _ => {
                        // 結果が分からない。候補は残し、サーバの値で確かめられれば片付ける。
                        let _ = fetch_and_reconcile(home, None);
                        return Err(e);
                    }
                }
                state = refresh_master_kdf(home)?;
            }
        }
    }
    eprintln!(
        "警告: ほかのデバイスの変更が続いたので、鍵導出のコストを上げられませんでした。次にマスターパスワードを入力したときにやり直します"
    );
    Ok(None)
}

/// サーバの第 2 段の状態を取り直し、`account.json` に取り込む。
pub(crate) fn refresh_master_kdf(home: &Home) -> anyhow::Result<MasterKdfState> {
    refresh_master_kdf_with(home, None)
}

#[cfg(test)]
thread_local! {
    /// テストだけ：サーバの状態を取ったあと、取り込む前に呼ぶ（並んだ serk が控えを変えた、を起こす）。
    pub(crate) static BEFORE_RECONCILE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

/// 状態を取り直す回数の上限（取るあいだに、ほかのプロセスが控えを変え続けたとき）。
const RECONCILE_ROUNDS: usize = 4;

/// `GET /account/master-kdf` を取り、`account.json` に取り込む。取る前に手元の控えを読み、取り込むまでに
/// ほかのプロセスが控えを変えていたら（[`masterkdf::StaleState`]）、古い応答で控えを上書き・破棄せず、
/// 状態を取り直す。取り込んだ状態を返す。
pub(crate) fn fetch_and_reconcile(
    home: &Home,
    verify: Option<masterkdf::Verify<'_>>,
) -> anyhow::Result<MasterKdfState> {
    fetch_and_reconcile_from(home, verify, None)
}

/// [`fetch_and_reconcile`] の 1 回目に、呼び出し側が取る前に読んだ控え（`seen`）と、そのあとに取った応答を
/// 使う（取得を 2 回に増やさない）。取り直すのは、控えが変わっていた（[`masterkdf::StaleState`]）ときだけ。
pub(crate) fn fetch_and_reconcile_from(
    home: &Home,
    verify: Option<masterkdf::Verify<'_>>,
    mut fetched: Option<(Vec<KnownMasterKdf>, MasterKdfState)>,
) -> anyhow::Result<MasterKdfState> {
    let mut last = None;
    for _ in 0..RECONCILE_ROUNDS {
        let (seen, state) = match fetched.take() {
            Some(f) => f,
            None => {
                let seen = home.account()?.known_generations();
                (
                    seen,
                    with_api(home, &home.account()?, |api| api.master_kdf())?,
                )
            }
        };
        #[cfg(test)]
        if let Some(hook) = BEFORE_RECONCILE.with(|h| h.borrow_mut().take()) {
            hook();
        }
        match masterkdf::reconcile_seen(home, &state, verify, Some(&seen)) {
            Ok(_) => return Ok(state),
            Err(e) if masterkdf::is_stale(&e) => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::Error::new(masterkdf::StaleState)))
}

/// [`refresh_master_kdf`] に、作り直した Account Key を確かめる鍵を渡す。
pub(crate) fn refresh_master_kdf_with(
    home: &Home,
    verify: Option<masterkdf::Verify<'_>>,
) -> anyhow::Result<MasterKdfState> {
    let state = fetch_and_reconcile(home, verify)?;
    Ok(state)
}

/// Master Key を変える確定（第 2 段の切り替え・パスワードの変更）で送るもの。`expected` の世代が
/// 版 1 なら、全 Vault の Vault Key を新しい Master Key でラップし直したもの（[`rewrap_vaults`]）。
/// 版 2 なら、Vault のラップは空にし、その世代の Account Key を新しい Master Key で包み直したもの
/// （ADR 0017 の 1。Vault Key は Account Key でラップしてあり、Master Key が変わっても変わらない）。
pub(crate) fn rewrap_for_new_master(
    home: &Home,
    masters: &Masters,
    expected: i64,
    new_master: &MasterKey,
    cache: &Cache,
) -> anyhow::Result<(Vec<VaultRewrap>, Option<AccountKeyRewrap>)> {
    match masters.wrap_key(expected)? {
        Some(WrapKey::Account { id, key }) => Ok((
            Vec::new(),
            Some(masterkdf::rewrap_account_key(new_master, id, key)?),
        )),
        Some(WrapKey::Master { .. }) => {
            Ok((rewrap_vaults(home, masters, new_master, cache)?, None))
        }
        None => Err(anyhow::anyhow!(
            "サーバの今の世代（{expected}）の鍵がありません。`serk unlock` でロックを解除し直してください"
        )),
    }
}

/// 確定した Master Key の世代の、`account.json` に控える形（版 2 なら、送った Account Key の控えを付ける）。
pub(crate) fn new_generation(
    generation: i64,
    dto: MasterKdfDto,
    account_key: Option<&AccountKeyRewrap>,
) -> KnownMasterKdf {
    match account_key {
        Some(a) => KnownMasterKdf::v2(
            generation,
            dto,
            a.account_key_id.clone(),
            a.wrapped_account_key.clone(),
        ),
        None => KnownMasterKdf::v1(generation, Some(dto)),
    }
}

/// 全 Vault の Vault Key を新しい Master Key でラップし直し、送る前に取り出して確かめる
/// （ADR 0012 の 4 節の手順 4）。AAD（`vault_id`・鍵の世代）は今と同じ。
pub(crate) fn rewrap_vaults(
    home: &Home,
    masters: &Masters,
    new_master: &MasterKey,
    cache: &Cache,
) -> anyhow::Result<Vec<VaultRewrap>> {
    // 包む鍵の世代は、ラップには入らない（印にだけ使う）。
    let new = WrapKey::Master {
        generation: -1,
        key: new_master,
    };
    rewrap_vaults_with(home, masters, new, cache)
}

/// 全 Vault の Vault Key を `new`（新しい Master Key か Account Key）でラップし直し、送る前に取り出して
/// 確かめる。AAD（`vault_id`・鍵の世代）は今と同じ。開けない Vault があればエラー。
pub(crate) fn rewrap_vaults_with(
    home: &Home,
    masters: &Masters,
    new: WrapKey<'_>,
    cache: &Cache,
) -> anyhow::Result<Vec<VaultRewrap>> {
    let mut out = Vec::with_capacity(cache.vaults.len());
    for v in cache.vaults.values() {
        // 確認済みの鍵の世代と照らしてから取り出す（ADR 0013）。
        let vk = keys::open_vault_key_any(Some(home), masters, v)?;
        let epoch = u64::try_from(v.key_epoch).context("鍵の世代が不正です")?;
        let wrapped = new.wrap_vault_key(&v.id, epoch, &vk)?;
        let back = new
            .unwrap_vault_key(&v.id, epoch, &wrapped)
            .map_err(|_| anyhow::anyhow!("ラップし直した Vault {} の鍵を取り出せません", v.id))?;
        anyhow::ensure!(
            back == vk,
            "ラップし直した Vault {} の鍵が元の鍵と一致しません",
            v.id
        );
        out.push(VaultRewrap {
            vault_id: v.id.clone(),
            generation: v.generation,
            version: v.version,
            key_epoch: v.key_epoch,
            wrapped_key: wrapped.to_string(),
        });
    }
    Ok(out)
}

/// ラップを、JSON の本文のバイト数で分ける。最後のまとまり（空のこともある）は切り替えの要求で送る。
pub(crate) fn split_rewraps(
    rewraps: &[VaultRewrap],
    limit: usize,
) -> anyhow::Result<Vec<Vec<VaultRewrap>>> {
    // 世代・パラメータ・JSON の外側の分。
    const BASE: usize = 1024;
    let mut chunks = vec![Vec::new()];
    let mut bytes = BASE;
    for r in rewraps {
        let size = serde_json::to_vec(r)
            .map_err(|_| anyhow::anyhow!("切り替えの本文を書き出せません"))?
            .len()
            + 1;
        let full = chunks.last().is_some_and(|c| !c.is_empty()) && bytes + size > limit;
        if full {
            chunks.push(Vec::new());
            bytes = BASE;
        }
        bytes += size;
        if let Some(last) = chunks.last_mut() {
            last.push(r.clone());
        }
    }
    Ok(chunks)
}

/// 切り替えを送る。1 つの本文に収まらなければ、先のまとまりを預けてから、最後のまとまりで確定する。
/// 版 2（`account_key` がある）では Vault のラップが無いので、預けずに確定だけを送る。
fn send_switch(
    home: &Home,
    account: &Account,
    expected: i64,
    dto: &MasterKdfDto,
    rewraps: &[VaultRewrap],
    account_key: Option<&AccountKeyRewrap>,
    limit: usize,
) -> anyhow::Result<i64> {
    let chunks = split_rewraps(rewraps, limit)?;
    let (last, staged) = chunks.split_last().context("切り替えの本文を作れません")?;
    for chunk in staged {
        with_api(home, account, |api| {
            api.stage_master_kdf_vaults(expected, dto, chunk)
        })?;
    }
    with_api(home, account, |api| {
        api.switch_master_kdf(expected, dto, last, account_key)
    })
}

/// 保留中の Vault Key のローテーションがあるので切り替えを見送ったことと、次にすることの案内
/// （ADR 0012 の 5-2。サーバは保留中のあいだ切り替えを断る）。
pub(crate) fn pending_rotations_error(
    home: &Home,
    account: &Account,
    cache: &Cache,
    what: &str,
) -> anyhow::Error {
    let pending: Vec<&str> = cache
        .vaults
        .values()
        .filter(|v| with_api(home, account, |api| api.rotation(&v.id)).is_ok_and(|p| p.is_some()))
        .map(|v| v.id.as_str())
        .collect();
    let which = if pending.is_empty() {
        String::new()
    } else {
        format!("（Vault: {}）", pending.join(", "))
    };
    anyhow::anyhow!(
        "Vault の鍵のローテーションが途中{which}なので、{what}を見送りました。\
         `serk vault rotate-key <vault>` で終えるか `--abort` で中止してから、もう一度 `serk unlock` してください"
    )
}

/// 導出した鍵が正しいかを確かめる。Vault があればその鍵を取り出して確かめ、1 つも無ければ
/// サーバにログインして確かめる（照らし合わせるものが無いまま、誤った鍵で最初の Vault を
/// 作らないため）。
fn verify_derived(
    ctx: &Ctx,
    account: &Account,
    first: &FirstStage,
    masters: &Masters,
    cache: &Cache,
) -> anyhow::Result<()> {
    if !cache.vaults.is_empty() {
        return verify_master(&ctx.home, masters, cache);
    }
    if account.approval_login {
        // 版 2 の Account Key のラップで確かめ、承認で取得したサーバセッションを維持する。
        anyhow::ensure!(
            matches!(
                masters.wrap_key(account.newest_known().generation)?,
                Some(WrapKey::Account { .. })
            ),
            "サーバに接続して `serk sync` を実行してから、もう一度ロックを解除してください"
        );
        return Ok(());
    }
    relogin(ctx, account, first)
}

/// キャッシュの Vault の鍵を 1 つ取り出して、Master Key が正しいかを確かめる。
///
/// 取り出しは [`keys::open_vault_key`] を通す（確認済みの鍵の世代と照らし、取り出せたら残す）。
fn verify_master(home: &Home, masters: &Masters, cache: &Cache) -> anyhow::Result<()> {
    if let Some(v) = cache
        .vaults
        .values()
        .find(|vault| vault.wrapping.is_symmetric())
    {
        keys::check_vault_epoch(Some(home), v)?;
        keys::open_vault_key_any(Some(home), masters, v)
            .map_err(|_| anyhow::anyhow!("マスターパスワードか Secret Key が違います"))?;
    } else if !cache.vaults.is_empty() {
        let mut failure = None;
        for vault in cache.vaults.values() {
            match keys::open_vault_key_any(Some(home), masters, vault) {
                Ok(_) => return Ok(()),
                Err(err) => failure = Some(err),
            }
        }
        return Err(failure.unwrap_or_else(|| anyhow::anyhow!("Vault の鍵を確認できません")));
    }
    Ok(())
}

/// 鍵束に Secret Key（期限なし）と、世代ごとの Master Key（期限付き）を置く。
pub(crate) fn keyring_unlock(
    home: &Home,
    account: &Account,
    masters: &Masters,
    sk: &SecretKey,
    timeout: u64,
) -> anyhow::Result<()> {
    keyring::unlock(
        home,
        &account.tag,
        sk.as_bytes(),
        &masters.encode(),
        timeout,
    )
}

/// 初めてのログインで、ポリシーの承認を求める（`serk agent approve-policy` と同じ要求。#64）。
///
/// 承認されなければ、ログインは続け、今までどおり鍵の操作ごとに承認する（守る範囲は変えない）。
/// 承認の結果のポリシーの状態を返す。
fn approve_policy_first(
    link: &mut Link,
    upcoming: &[agent::UpcomingVault],
) -> anyhow::Result<Option<bool>> {
    eprintln!(
        "user モードのエージェントのポリシーがまだ承認されていません。ポリシーの内容を確認して承認すると、\
         このあとの鍵の保存は、ポリシーどおり（高機密の Vault だけ承認）に進みます。"
    );
    // 端末鍵はまだ無いので、封印した名前の一覧は添えない。代わりに、このあと預ける Vault の ID と
    // 名前を添え、承認の要約に（申告として）全件を出させる。
    match link.approve_policy(None, upcoming) {
        Ok(()) => {
            println!("ポリシーを承認しました。");
            Ok(Some(true))
        }
        // 承認を待つあいだにエージェントの解錠が切れた。このまま進んでも鍵の保存がロックで断られる
        // ので、鍵を預けずに止め、解錠し直すよう案内する。
        Err(AgentError::Locked) => Err(anyhow::anyhow!(
            "ポリシーの承認を待つあいだに、user モードのエージェントがロックされました。ログインは済んでいます。\
             `serk unlock` でロックを解除し直すと、鍵を保存します"
        )),
        Err(AgentError::Denied { .. }) => {
            eprintln!("ポリシーが承認されなかったので、鍵の操作ごとに承認を求めます。");
            Ok(Some(false))
        }
        Err(e) => {
            eprintln!(
                "ポリシーの承認を求められませんでした（{e}）。鍵の操作ごとに承認を求めます。"
            );
            Ok(Some(false))
        }
    }
}

/// このあと預ける Vault の ID と名前（[`approve_policy_first`] に添える）。鍵を取り出せない Vault は
/// [`deposit_keys`] でも預けられないので、ここで止める。
fn upcoming_vaults(
    home: &Home,
    masters: &Masters,
    cache: &Cache,
    config: &AgentConfig,
) -> anyhow::Result<Vec<agent::UpcomingVault>> {
    let mut upcoming = Vec::new();
    for vault in cache.vaults.values() {
        if vault.wrapping.is_symmetric() && !config.registers(&vault.id) {
            continue;
        }
        let Some(key) = vault_key_for_deposit(home, masters, vault)? else {
            continue;
        };
        let name = Zeroizing::new(keys::decrypt_vault_name(&key, vault)?);
        upcoming.push(agent::UpcomingVault {
            id: vault.id.clone(),
            name: Some(truncate_name(&name)),
        });
    }
    Ok(upcoming)
}

/// 承認の要求に添える名前の長さの上限（文字数）。エージェントは名前を 1024 バイトまで受け付け、要約には
/// さらに切り詰めて出す。長い名前 1 つで要求ごと断られないよう、送る前に文字の境で切る。
const UPCOMING_NAME_CHARS: usize = 64;

pub(crate) fn truncate_name(name: &str) -> Zeroizing<String> {
    Zeroizing::new(name.chars().take(UPCOMING_NAME_CHARS).collect())
}

fn policy_notice(trusted: Option<bool>) {
    if trusted == Some(false) {
        eprintln!(
            "注意: user モードのエージェントのポリシー（policy.json）がまだ承認されていないため、エージェントは安全側\
             （すべての Vault で毎回の承認、時間付きの許可なし）で動いています。ポリシーを確認して \
             `serk agent approve-policy` を実行すると、ポリシーどおりに動きます。"
        );
    }
}

/// 鍵の ID に入れるサーバとアカウントが分からない。
pub(crate) const ACCOUNT_UNKNOWN: &str =
    "アカウントの ID を確認していません。`serk sync` を実行してから、もう一度実行してください";

fn vault_key_for_deposit(
    home: &Home,
    masters: &Masters,
    vault: &crate::state::CachedVault,
) -> anyhow::Result<Option<serk_core::SymmetricKey>> {
    match keys::open_vault_key_any(Some(home), masters, vault) {
        Ok(key) => Ok(Some(key)),
        Err(err) if !vault.wrapping.is_symmetric() => {
            eprintln!(
                "警告: Vault {} の署名を確認できないため、鍵を保存しませんでした（{}）",
                vault.id,
                err.root_cause()
            );
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// パスワードから作った鍵で、どの Vault の鍵を預けるか。
#[derive(Clone, Copy)]
enum Targets<'a> {
    /// キャッシュにあるすべての Vault（`serk unlock --rekey`）。
    All,
    /// この端末に登録した Vault（[`AgentConfig::registers`]）と、今作った Vault。最初の登録では、すべての Vault。
    Registered { created: Option<&'a str> },
}

impl Targets<'_> {
    fn include(self, config: &AgentConfig, vault_id: &str) -> bool {
        match self {
            Self::All => true,
            Self::Registered { created } => created == Some(vault_id) || config.registers(vault_id),
        }
    }
}

/// 預け直すと控えが消える Vault がキャッシュに無ければ、先に同期させる（#425）。Windows Hello で作った
/// Vault の控えは、消すとパスワードでは戻せない。
fn ensure_records_synced(config: &AgentConfig, cache: &Cache) -> anyhow::Result<()> {
    let ids = config.unsynced_vaults(cache);
    // サーバを古いバックアップに戻したときなどは、同期しても残る。
    let remove = if config.sealed_by_service {
        "その Vault を使わないことを確認して、`serk agent forget --vault <Vault ID>` で登録を解除してください"
    } else {
        "`serk logout` のあと `serk login` でログインし直してください"
    };
    anyhow::ensure!(
        ids.is_empty(),
        "このデバイスに登録した Vault のうち {} 個が、ローカルのキャッシュにありません: {}\n\
         登録は変更していません。`serk sync` を実行してから、もう一度実行してください。\
         同期しても同じエラーになる場合は、{remove}",
        ids.len(),
        crate::state::printable(&ids.join("、"))
    );
    Ok(())
}

/// エージェントに鍵を預ける：端末鍵（Secret Key と Vault の名前の一覧の暗号化用）と、
/// `targets` の Vault の Vault Key。どれも `persist: true`。
///
/// `sk` を渡したときは端末鍵を作り直し、Secret Key を暗号化し直す。渡さないときは、
/// 預けてある端末鍵で Vault の名前の一覧だけを暗号化し直す。
///
/// 先に、サーバのアカウントの ID を控えと照らす。前のアカウントの ID を控えたまま預けると、鍵をどの
/// アカウントのものとして預けたかが食い違うため。確かめられなければ、鍵を 1 つも預けない。
fn deposit_keys(
    home: &Home,
    link: &mut Link,
    account: &mut Account,
    masters: &Masters,
    sk: Option<&SecretKey>,
    cache: &Cache,
    targets: Targets<'_>,
) -> anyhow::Result<()> {
    link.require_scoped_key_ids()?;
    account.set_account_id(crate::account::confirm_account_id(home, account)?);
    let owner = account.server_account().context(ACCOUNT_UNKNOWN)?;
    let tag = account.tag.clone();
    let previous = account.agent.clone().unwrap_or_default();
    ensure_records_synced(&previous, cache)?;
    // 先に全 Vault の鍵を取り出し、サービスにある鍵も確かめる。端末鍵を置き換えてから止まると、前の
    // 端末鍵で封印した Secret Key と名前の一覧を戻せなくなる。
    let mut opened = Vec::with_capacity(cache.vaults.len());
    let mut kept = Vec::new();
    for v in cache.vaults.values() {
        if v.wrapping.is_symmetric() && !targets.include(&previous, &v.id) {
            continue;
        }
        // 確認済みの鍵の世代と照らしてから取り出し、取り出せた世代を残す（アイテムが空の
        // Vault でも、このあとの同期で古い世代の鍵を断れるように）。古い鍵は預けない。
        let key = vault_key_for_deposit(home, masters, v)?;
        if v.wrapping.is_symmetric() {
            if let Some(stored) = previous.stored.get(&v.id) {
                // 名前を確かめた版より古い版を、パスワードで開けただけで受け入れない。
                anyhow::ensure!(
                    !stored.is_newer_than(v),
                    "Vault {} の名前が、確認したバージョン {} より古いバージョン {} です。サーバが古い名前を返した疑いがあるので、鍵を保存し直していません。\
                     サーバを復元したのであれば、`serk agent deposit-vault {}` で保存し直してください",
                    v.id,
                    stored.version,
                    v.version,
                    v.id
                );
            }
            if let Some(vk) = key {
                let meta = keys::decrypt_vault_meta(&vk, v)?;
                opened.push((v, vk, meta.name.clone(), meta.sensitive));
            }
            continue;
        }
        // サービスは、Windows Hello で作った Vault の鍵を `store_key` で受け取らない。前からある控えだけを、
        // 鍵がサービスに残っているときに引き継ぐ。`check_keys` は中身を確かめないので、控えの無い
        // Vault を、鍵の ID があるというだけで預けたことにはしない。
        // user モードのエージェントに預けた鍵の控えは、サービスの鍵のものとみなさない。
        let Some(stored) = previous
            .stored
            .get(&v.id)
            .filter(|_| previous.sealed_by_service == link.is_service())
            .filter(|stored| stored.key_match(v) != KeyMatch::Changed)
        else {
            notify(&format!(
                "鍵を保存せずにスキップしました。{}",
                keys::created_vault_guide(&v.id)
            ));
            continue;
        };
        if !link.check_keys(&[keys::vault_key_id(&owner, &tag, v)])? {
            notify(&format!(
                "鍵を保存せずにスキップしました。{}",
                keys::created_vault_guide(&v.id)
            ));
            continue;
        }
        let name = key
            .filter(|_| stored.has_confirmed_metadata(v))
            .map(|vk| keys::decrypt_vault_meta(&vk, v))
            .transpose()?;
        kept.push((v, stored.clone(), name));
    }

    // 同じ鍵の預け直しは何も変えないので、ここまでで止まっても、前の控えはそのまま使える。
    let mut names = BTreeMap::new();
    let mut sensitive = std::collections::BTreeSet::new();
    let mut stored = BTreeMap::new();
    for (v, vk, name, marked) in opened {
        names.insert(v.id.clone(), name);
        if marked {
            sensitive.insert(v.id.clone());
        }
        link.store_key(&keys::vault_key_id(&owner, &tag, v), &v.id, &vk, true)?;
        stored.insert(v.id.clone(), StoredVault::of(v, &owner));
    }
    for (v, record, meta) in kept {
        if let Some(meta) = meta {
            names.insert(v.id.clone(), meta.name.clone());
            if meta.sensitive {
                sensitive.insert(v.id.clone());
            }
        }
        stored.insert(v.id.clone(), record);
    }

    let sealed_sk = match sk {
        Some(sk) if seals_secret_key(link, &tag, &previous, sk) => {
            previous.sealed_secret_key.clone()
        }
        Some(sk) => {
            // 前の端末鍵で Secret Key を戻せないときだけ、端末鍵を作り直す。Secret Key の控えが無い端末の
            // 端末鍵は、この CLI が作ったものとは限らない（[`keys::AgentKeys`] の `ensure_device_key`）ので、
            // 必ず消してから新しい鍵で封印する。
            let device = SymmetricKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
            // 同じ key_id に別の鍵素材があると store_key が KeyConflict で断るので、先に消す
            // （解錠中なら承認なしで消える。無ければ 0 件で成功する）
            link.forget_key_ids(&[keys::device_key_id(&tag)])?;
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
    // 高機密の印も同じ一覧に入れる（端末鍵での復号を増やさない。#125）
    keys::add_marks_to_names(&mut names, &sensitive);
    let names_json = serk_core::json::to_vec_zeroizing(&names)
        .map_err(|_| anyhow::anyhow!("Vault の名前の一覧を書き出せません"))?;
    let sealed_names = keys::seal(link, &tag, keys::SEALED_VAULT_NAMES, &names_json)?;
    let cfg = account.agent.get_or_insert_with(AgentConfig::default);
    if sealed_sk.is_some() {
        cfg.sealed_secret_key = sealed_sk;
        cfg.sealed_by_service = link.is_service();
    }
    // サービスが `not_enrolled` を返して user モードに切り替わったあとに預けた鍵は、user モード側の
    // エージェントに残る。`logout`・`purge`・`agent migrate` がそれを片付けられるよう、記録する（#313）。
    cfg.user_mode_keys |= !link.is_service();
    cfg.sealed_vault_names = Some(sealed_names);
    cfg.sealed_marks = true;
    cfg.stored = stored;
    if matches!(targets, Targets::All) {
        cfg.unregistered_all = false;
    }
    Ok(())
}

/// 鍵を預け直して保存する。あいだにログアウトか `serk purge` をされて止まったら、預けた鍵を残さない。
#[allow(clippy::too_many_arguments)]
fn deposit_and_save(
    home: &Home,
    link: &mut Link,
    before: &Account,
    account: &mut Account,
    masters: &Masters,
    sk: Option<&SecretKey>,
    cache: &Cache,
    targets: Targets<'_>,
) -> anyhow::Result<()> {
    deposit_keys(home, link, account, masters, sk, cache, targets)
        .and_then(|()| save_deposited_keys(home, before, account))
        .inspect_err(|_| forget_after_logout(home, link, &before.tag))
}

/// 鍵を預けるのに失敗したときの後始末。あいだに `serk logout` か `serk purge` が鍵を消していれば、その
/// あとに預けた鍵を消す。消す範囲は、どちらのコマンドとも同じ。
///
/// 同じ識別子でログインしているあいだは消さない。消し終えるまで（承認を待つあいだも）ログインし直せない
/// ように、`account.json` のロックの中で行う。
pub(crate) fn forget_after_logout(home: &Home, link: &mut Link, tag: &str) {
    let result = home.with_account(|disk| {
        let same = disk.filter(|account| account.tag == tag);
        let after = match &same {
            Some(account) if !account.logged_out => return,
            Some(_) => After::Logout,
            None => After::Purge,
        };
        match forget_account_keys(link, tag).1 {
            Some(KeysLeft::Failed(e)) => notify(&format!(
                "ログアウトのあとに保存した鍵が残っている可能性があります（{e}）。{}",
                after.retry(tag)
            )),
            Some(left) => notify(&left.message(tag, after)),
            None => {}
        }
    });
    if let Err(e) = result {
        eprintln!("警告: 保存した鍵の後始末が必要かを確認できませんでした（{e:#}）");
    }
}

/// 預け直しの結果を保存する。
///
/// 鍵を預けるあいだに、ほかのプロセスが Vault を作ったり、ログアウトしたりしていることがある。
/// `before`（預け始める前に読んだもの。アカウントの ID は、預ける前に確かめた値）から変わっていれば、
/// 上書きせずに止める。Windows Hello で作った Vault の控えは、消すとパスワードでは戻せない。預けた鍵は、やり直せば同じ状態になる。
fn save_deposited_keys(home: &Home, before: &Account, deposited: &Account) -> anyhow::Result<()> {
    let mut before = before.clone();
    if let Some(id) = &deposited.account_id {
        before.set_account_id(id.clone());
    }
    home.update_account(|disk| {
        disk.ensure_logged_in()?;
        anyhow::ensure!(
            disk.tag == before.tag
                && disk.account_id == deposited.account_id
                && disk.mode == before.mode
                && disk.agent == before.agent,
            "鍵を保存するあいだに、ほかの serk がデバイスの設定を変えたので、上書きしていません。もう一度実行してください"
        );
        disk.agent.clone_from(&deposited.agent);
        Ok(())
    })?
    .context("鍵を保存するあいだにデバイスの設定が消えました")
}

/// 鍵を預け直す前に、サービスに預けた印を立て忘れた端末を直す（[`adopt_service_keys`]）。直せなければ、
/// 控えは引き継がれない。
fn adopt_before_deposit(ctx: &Ctx, link: &Link) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    let forgotten = account
        .agent
        .as_ref()
        .is_some_and(|config| !config.sealed_by_service && config.only_created_vaults());
    if forgotten && link.is_service() {
        // user モードのエージェントに聞き直さないように、サービスに固定した接続で確かめる。
        let adopted = link_for(ctx, &account)
            .and_then(|link| adopt_service_keys(ctx, &account, &mut link.pin_service_mode()));
        if let Err(e) = adopted {
            eprintln!("警告: 前に保存した鍵を確認できませんでした（{e:#}）");
        }
    }
    Ok(())
}

/// 前に封印した Secret Key を、今つないでいるエージェントの端末鍵で開けて、`sk` と一致するか。
/// 真なら、その端末鍵をそのまま使う。
fn seals_secret_key(link: &mut Link, tag: &str, previous: &AgentConfig, sk: &SecretKey) -> bool {
    let Some(sealed) = previous
        .sealed_secret_key
        .as_deref()
        .filter(|_| previous.sealed_by_service == link.is_service())
    else {
        return false;
    };
    keys::unseal(link, tag, keys::SEALED_SECRET_KEY, sealed)
        .is_ok_and(|opened| opened.as_bytes() == sk.as_bytes())
}

/// 使える鍵を預けていない、Windows Hello で作った Vault と、その戻し方を知らせる。
pub(crate) fn print_undeposited(config: &AgentConfig, cache: &Cache) {
    let ids = config.undeposited_created_vaults(cache);
    if !ids.is_empty() {
        eprintln!("鍵を保存していない Vault が {} 個あります。", ids.len());
    }
    for id in ids {
        eprintln!("{}", keys::created_vault_guide(id));
    }
}

/// 一度も鍵を預けていない Vault を知らせる。使わない Vault かもしれないので、登録は求めない（#417）。
fn notify_unregistered(config: &AgentConfig, cache: &Cache) {
    let ids = config.unregistered_vaults(cache);
    if !ids.is_empty() {
        notify(&format!(
            "このデバイスに鍵を登録していない Vault が {} 個あります: {}\n\
             使う Vault だけを登録するには `serk agent deposit-vault <Vault ID>`、\
             \
             すべて登録するには `serk unlock --rekey` を実行してください（マスターパスワードと Secret Key の入力が必要です）",
            ids.len(),
            ids.join("、")
        ));
    }
}

/// エージェントの方式で Master Key を作る（マスターパスワードを聞き、Secret Key は端末鍵で戻す）。
pub(crate) fn agent_master(
    ctx: &Ctx,
    link: &mut Link,
    account: &Account,
    cache: Cache,
    ask_secret_key: bool,
) -> anyhow::Result<(FirstStage, Masters, SecretKey, Cache)> {
    let password = read_password(ctx, false)?;
    let sk = agent_secret_key(ctx, link, account, ask_secret_key)?;
    masters_from(ctx, account, cache, password, sk)
}

pub(crate) fn agent_secret_key(
    ctx: &Ctx,
    link: &mut Link,
    account: &Account,
    ask_secret_key: bool,
) -> anyhow::Result<SecretKey> {
    let sealed = account
        .agent
        .as_ref()
        .and_then(|a| a.sealed_secret_key.clone());
    Ok(match sealed.filter(|_| !ask_secret_key) {
        Some(sealed) => match keys::unseal(link, &account.tag, keys::SEALED_SECRET_KEY, &sealed) {
            Ok(pt) => SecretKey::from_slice(pt.as_bytes())
                .map_err(|_| anyhow::anyhow!("保存した Secret Key の形式が不正です"))?,
            Err(e) if is_missing_key(&e) => read_secret_key(ctx)?,
            Err(e) => return Err(e),
        },
        None => read_secret_key(ctx)?,
    })
}

/// マスターパスワードと Secret Key から Master Key を作り、キャッシュの鍵で確かめる。
pub(crate) fn masters_from(
    ctx: &Ctx,
    account: &Account,
    cache: Cache,
    password: Zeroizing<String>,
    sk: SecretKey,
) -> anyhow::Result<(FirstStage, Masters, SecretKey, Cache)> {
    let first = first_stage(&account.kdf_params()?, &password, &sk)?;
    drop(password);
    // 同期で取り込んだ世代を含める（ディスクを読み直す）。
    let masters = Masters::derive(&first, &ctx.home.account()?)?;
    let (masters, cache) = verify_derived_fresh(ctx, account, &first, masters, cache)?;
    Ok((first, masters, sk, cache))
}

/// 鍵を確かめる。失敗したら、`cache.lock` の中でディスクのキャッシュと `kdf_known` を同じ時点で
/// 読み直し、確かめ直す。読み込みのあいだに、ほかのプロセスが同期して新しいキャッシュを保存し、
/// 旧い世代を消していることがある（ADR 0012 の 6-1）。確かめ直せたら、その組を返す。
pub(crate) fn verify_derived_fresh(
    ctx: &Ctx,
    account: &Account,
    first: &FirstStage,
    masters: Masters,
    cache: Cache,
) -> anyhow::Result<(Masters, Cache)> {
    let Err(e) = verify_derived(ctx, account, first, &masters, &cache) else {
        return Ok((masters, cache));
    };
    // ほかのプロセスの同期を、決まった時間より長くは待たない（待てなければ元のエラーを返す）。
    let (disk_cache, disk_account) = {
        let Some(_guard) = ctx.home.lock_cache_within(UNLOCK_LOCK_WAIT)? else {
            return Err(e);
        };
        (ctx.home.load_cache()?, ctx.home.account()?)
    };
    if disk_cache == cache && masters.derived_from(&disk_account) {
        return Err(e);
    }
    let masters = if masters.derived_from(&disk_account) {
        masters
    } else {
        Masters::derive(first, &disk_account)?
    };
    verify_derived(ctx, &disk_account, first, &masters, &disk_cache).map_err(|_| e)?;
    Ok((masters, disk_cache))
}

fn is_missing_key(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<AgentError>(),
        Some(AgentError::KeyNotFound | AgentError::CryptoFailed)
    )
}

/// 書き込みに使う鍵：サーバの今の世代（手元の最も新しい世代）と、世代ごとの鍵の組。
pub struct CurrentMaster {
    pub generation: i64,
    pub masters: Masters,
}

impl CurrentMaster {
    /// 今の世代で新しく書く Vault Key を包む鍵（版 1 は Master Key、版 2 は Account Key。ADR 0017 の 1。
    /// Account Key の作り直しの途中なら保留の Account Key。ADR 0019 の 3）。
    pub fn wrap_key(&self) -> anyhow::Result<WrapKey<'_>> {
        self.masters.write_key(self.generation)?.context(
            "ほかのデバイスで鍵導出のパラメータが切り替わりました。`serk unlock` でロックを解除し直してください",
        )
    }
}

/// Master Key を返す（Vault の作成など、Master Key が要る操作のため）。エージェントの方式では
/// マスターパスワードを聞いて作る。
pub fn master_key(
    ctx: &Ctx,
    account: &mut Account,
    cache: &Cache,
) -> anyhow::Result<CurrentMaster> {
    anyhow::ensure!(
        !account.approval_login,
        "この Vault の操作は WebUI で行ってください。CLI で続けるにはパスワードで `serk login` してください"
    );
    account.ensure_logged_in()?;
    // 同期で取り込んだ世代を含める（ディスクを読み直す）。
    let disk = ctx.home.account()?;
    let generation = disk.newest_known().generation;
    let masters = match account.mode {
        Mode::Keyring => keyring_masters(&ctx.home, &disk)?,
        Mode::Agent => {
            let mut link = link_for(ctx, account)?;
            agent_master(ctx, &mut link, account, cache.clone(), false)?.1
        }
    };
    let current = CurrentMaster {
        generation,
        masters,
    };
    current.wrap_key()?;
    Ok(current)
}

/// エージェントの方式で、この端末に登録した Vault の鍵を預け直し、名前の一覧を作り直す（鍵の
/// ローテーションのあとなど）。この端末で Vault を作ったときは、その ID を `created` に渡すと、合わせて預ける。
pub fn deposit_vault_keys(
    ctx: &Ctx,
    account: &mut Account,
    masters: &Masters,
    cache: &Cache,
    created: Option<&str>,
) -> anyhow::Result<()> {
    if account.mode != Mode::Agent {
        return Ok(());
    }
    let before = ctx.home.account()?;
    account.agent.clone_from(&before.agent);
    let mut link = link_for(ctx, account)?;
    deposit_and_save(
        &ctx.home,
        &mut link,
        &before,
        account,
        masters,
        None,
        cache,
        Targets::Registered { created },
    )
}

/// [`deposit_vault_keys`] が、サーバを変えたあとで失敗したときの文（`serk unlock` で済む操作）。
pub(crate) const DEPOSIT_LEFT: &str = "サーバの変更は済みましたが、Windows サービスに鍵を保存していません。`serk unlock` を実行してください";

/// `serk unlock`。
pub fn unlock(ctx: &Ctx, timeout: u64, rekey: bool) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    account.ensure_logged_in()?;
    if account.approval_login && !rekey {
        return approval::unlock(ctx, &account);
    }
    if account.mode == Mode::Keyring {
        // パスワードを聞く前に、解錠の時間を確かめる。
        keyring::check_timeout(Some(timeout))?;
    }
    // 範囲の外のコストなら、パスワードを聞く前に止める。
    masterkdf::check_base(&account.kdf_params()?)?;
    // キャッシュの古さにかかわらず同期する（ほかの端末で足した Vault に気づき、その鍵を預けるため）。
    let (cache, synced) = cache_for_unlock(ctx, &account, false)?;
    // 第 2 段の今の値（オフラインなら、控えた値のまま開く）。同期だけが失敗しても取りに行く
    // （候補を確かめて片付けるため。ADR 0012 の 6 節）。
    // ほかの端末が作り直した Account Key は、パスワードを入れたあとに確かめてから取り込む。
    let mut deferred = false;
    // 取る前の控えを読み、取った応答をその控えと照らして取り込む（取得は 1 回。控えが変わっていたときだけ
    // 取り直す）。
    let seen = ctx.home.account()?.known_generations();
    let state = if ctx.no_sync {
        None
    } else {
        match fetch_master_kdf(&ctx.home, &account) {
            Ok(Some(fetched)) => {
                let state = match fetch_and_reconcile_from(
                    &ctx.home,
                    None,
                    Some((seen, fetched.clone())),
                ) {
                    Ok(state) => Some(state),
                    Err(e) if masterkdf::is_unverified(&e) => {
                        deferred = true;
                        Some(fetched)
                    }
                    // 取り直しが通信で落ちたときは、今までどおり手元に控えた値で解錠する。
                    Err(e) if e.downcast_ref::<ApiError>().is_some() => {
                        eprintln!(
                            "警告: サーバの鍵導出のパラメータを取れなかったので、手元に控えた値でロックを解除します（{}）",
                            e.root_cause()
                        );
                        None
                    }
                    Err(e) => return Err(e),
                };
                // アカウントの ID を控え、違う ID が返ったら止める（ADR 0016 の 3-3）。
                if state.is_some() {
                    crate::account::track_account_id(&ctx.home, false)?;
                }
                state
            }
            Ok(None) => None,
            Err(e) => {
                // 同期もできなかったときは、同期の警告で足りる。
                if synced {
                    eprintln!(
                        "警告: サーバの鍵導出のパラメータを取れなかったので、手元に控えた値でロックを解除します（{}）",
                        e.root_cause()
                    );
                }
                None
            }
        }
    };
    let account = ctx.home.account()?;
    match account.mode {
        Mode::Keyring => {
            let password = read_password(ctx, false)?;
            let sk = match keyring::get(&keyring::name(&account.tag, SECRET))? {
                Some(bytes) if !rekey => SecretKey::from_slice(&bytes)
                    .map_err(|_| anyhow::anyhow!("鍵束の Secret Key が不正です"))?,
                _ => read_secret_key(ctx)?,
            };
            let first = first_stage(&account.kdf_params()?, &password, &sk)?;
            drop(password);
            let masters = Masters::derive(&first, &account)?;
            let (masters, cache) = verify_derived_fresh(ctx, &account, &first, masters, cache)?;
            if deferred {
                take_deferred(ctx, &first, state.as_ref())?;
            }
            let (masters, _) = upgrade_after_password(ctx, &first, state, cache, masters);
            prepare_account_encryption_key_on_unlock(ctx, &first, &masters);
            drop(first);
            keyring_unlock(&ctx.home, &account, &masters, &sk, timeout)?;
            println!(
                "ロックを解除しました（{} 分で自動的にロックします）。",
                timeout.max(1).div_ceil(60)
            );
        }
        Mode::Agent => {
            // 承認とパスワードを求める前に確かめる。`deferred` なら、パスワードを入れたあとに同期し直すので、
            // 鍵を預けるときに確かめる。
            if rekey && !deferred {
                ensure_records_synced(&account.agent.clone().unwrap_or_default(), &cache)?;
            }
            let mut link = link_for(ctx, &account)?;
            let un = link.unlock()?;
            policy_notice(un.policy_trusted);
            adopt_before_deposit(ctx, &link)?;
            let mut account = ctx.home.account()?;
            // 名前だけが変わった Vault は、預けた鍵で確かめれば、パスワードも預け直しも要らない。
            let mut checked = approval::NameCheck::default();
            if !rekey && link.is_service() {
                let names = link_for(ctx, &account)?;
                checked = approval::refresh_names(ctx, names, &cache, false)?;
                account = ctx.home.account()?;
            }
            let cfg = account.agent.clone().unwrap_or_default();
            let mut stale = cfg.stale_vaults(&cache);
            // 名前の確認だけを飛ばした Vault の鍵は使えるので、パスワードは要らない。
            stale.retain(|id| !checked.skipped.iter().any(|skipped| skipped == id));
            // 印を足す前の CLI が封印した名前の一覧には、高機密の印が無い（#125）。預け直して入れる。
            let needs_marks = !cfg.sealed_marks && !cache.vaults.is_empty();
            // 第 2 段を目標に上げる・鍵の階層を版 2 に切り替えるには、マスターパスワードが要る
            // （ADR 0012 の 2 節、ADR 0017 の 1）。
            let switch = deferred
                || state.as_ref().is_some_and(|s| {
                    masterkdf::wants_switch(s)
                        || crate::key_hierarchy::can_switch(&ctx.home, &account, s)
                });
            // 切り替えだけが理由か（預けた鍵も名前も、Secret Key の控えもそのまま使える）。
            let only_switch =
                !rekey && stale.is_empty() && !needs_marks && cfg.sealed_secret_key.is_some();
            if rekey
                || switch
                || !stale.is_empty()
                || needs_marks
                || cfg.sealed_secret_key.is_none()
            {
                if !only_switch && !deferred {
                    ensure_records_synced(&cfg, &cache).context("ロックは解除しました")?;
                }
                if switch && !rekey {
                    eprintln!(
                        "サーバの設定に合わせて鍵を切り替えます。マスターパスワードを入力してください。"
                    );
                } else if needs_marks && stale.is_empty() && !rekey {
                    eprintln!(
                        "Vault の高機密の設定を控えるため、マスターパスワードを入力してください（この 1 回だけ）。"
                    );
                } else if !stale.is_empty() && !rekey {
                    eprintln!(
                        "Windows サービスの鍵か名前が古い Vault（新しい・作り直された・鍵か名前が変わった）が {} 個あります。\
                         マスターパスワードを入力してください。",
                        stale.len()
                    );
                    if cfg.selects_vaults() {
                        notify(&format!(
                            "このデバイスで使わない Vault は、`serk agent forget --vault <Vault ID>` で登録を解除できます: {}",
                            stale.join("、")
                        ));
                    }
                }
                let (first, masters, sk, cache) =
                    agent_master(ctx, &mut link, &account, cache, rekey)?;
                if deferred {
                    take_deferred(ctx, &first, state.as_ref())?;
                }
                let (masters, cache) = if account.approval_login {
                    let latest = ctx.home.account()?;
                    if masters.derived_from(&latest) {
                        (masters, cache)
                    } else {
                        (Masters::derive(&first, &latest)?, ctx.home.load_cache()?)
                    }
                } else {
                    let (masters, cache) =
                        upgrade_after_password(ctx, &first, state, cache, masters);
                    prepare_account_encryption_key_on_unlock(ctx, &first, &masters);
                    (masters, cache)
                };
                drop(first);
                let before = ctx.home.account()?;
                let mut account = before.clone();
                // 切り替えだけが理由で、預けた記録がキャッシュと一致していれば、預け直さない
                // （端末鍵を作り直さない。Vault Key と名前は切り替えで変わらない。ADR 0012 の 6 節）。
                if only_switch
                    && account
                        .agent
                        .as_ref()
                        .is_some_and(|cfg| cfg.stale_vaults(&cache).is_empty())
                {
                    print_undeposited(&cfg, &cache);
                    notify_unregistered(&cfg, &cache);
                    println!(
                        "ロックを解除しました（Windows サービスに保存した鍵は、そのまま使います）。"
                    );
                } else {
                    deposit_and_save(
                        &ctx.home,
                        &mut link,
                        &before,
                        &mut account,
                        &masters,
                        Some(&sk),
                        &cache,
                        if rekey {
                            Targets::All
                        } else {
                            Targets::Registered { created: None }
                        },
                    )
                    .map_err(|e| {
                        if !e.is::<crate::account::Unconfirmed>() {
                            return e;
                        }
                        // 前の形の ID で預けた鍵（#368）などは、預け直すまで使えない
                        let usable = before.agent.as_ref().is_some_and(|cfg| {
                            cfg.undeposited_vaults(&cache).len() < cache.vaults.len()
                        });
                        e.context(if usable {
                            "ロックは解除しました。前に保存した鍵は使えます"
                        } else {
                            "ロックは解除しました"
                        })
                    })?;
                    notify_unregistered(&account.agent.unwrap_or_default(), &cache);
                    println!("ロックを解除し、Windows サービスに Vault の鍵を保存しました。");
                }
            } else {
                print_undeposited(&cfg, &cache);
                notify_unregistered(&cfg, &cache);
                println!(
                    "ロックを解除しました（Windows サービスが復元した鍵: {} 個）。",
                    un.restored_keys
                );
            }
            if un.unrestored_keys > 0 {
                eprintln!(
                    "注意: Windows サービスが復元できなかった鍵が {} 個あります。`serk unlock --rekey` で保存し直せます（Windows Hello で作った Vault を除く）。",
                    un.unrestored_keys
                );
            }
            if let Ok(cache) = ctx.home.load_cache() {
                approval::save_names_in_service(ctx, &cache, checked);
            }
        }
    }
    Ok(())
}

/// 解錠の前に確かめられなかった、ほかの端末が作り直した Account Key を、パスワードから導出した鍵で
/// 確かめてから取り込み、同期し直す（[`masterkdf::UnverifiedAccountKey`]）。
fn take_deferred(
    ctx: &Ctx,
    first: &FirstStage,
    state: Option<&MasterKdfState>,
) -> anyhow::Result<()> {
    if state.is_none() {
        return Ok(());
    }
    let verify = masterkdf::verify_with_first(first);
    fetch_and_reconcile(&ctx.home, Some(&verify))?;
    sync_now_with(&ctx.home, &ctx.home.account()?, Some(&verify))?;
    Ok(())
}

/// Auth Key でログインする。パスキーを登録したアカウントなら、2 つ目の要素を終えてからセッションを
/// 返す（ADR 0015 の 3-2）。承認の画面の URL とコードを出し、ブラウザで開いて、承認されるまで問い合わせる。
/// `recovery_code` か、サーバにパスキーの設定が無いときは、復旧コードを端末で聞く（引数では受け取らない）。
/// 案内は標準エラーに出す（標準出力にデータを出すコマンドの途中で呼ばれても混ざらないように）。
fn sign_in(
    ctx: &Ctx,
    client: &Client,
    email: &str,
    auth_key: &str,
    device: &str,
    recovery_code: bool,
) -> anyhow::Result<crate::state::Session> {
    let pending = match client.login(email, auth_key, device).map_err(api_error)? {
        LoginOutcome::Signed(session) => return Ok(session),
        LoginOutcome::SecondFactor(pending) => pending,
    };
    match &pending.verification_uri {
        Some(page) if !recovery_code => approve_in_browser(client, &pending, page, LOGIN_EXPIRED),
        _ => {
            let code = ctx.prompter.hidden("復旧コード: ")?;
            client
                .recovery_login(&pending, code.trim())
                .map_err(second_factor_error)
        }
    }
}

/// 承認の画面 `page` を案内し、保留中のログインが承認されるまで待ってセッションを返す。
fn approve_in_browser(
    client: &Client,
    pending: &crate::api::PendingLogin,
    page: &str,
    expired: &'static str,
) -> anyhow::Result<crate::state::Session> {
    // サーバが返した値は、決まった形のときだけ表示する（端末の表示を書き換える文字を出さない）。
    // ブラウザで開くのは、ログイン先のサーバと同じオリジンの承認の画面だけ（偽のサーバに、任意の
    // URL やプログラムを開かせない）。
    anyhow::ensure!(
        normalize_server(page).is_ok()
            && !page.chars().any(|c| c.is_control() || c.is_whitespace())
            && valid_user_code(&pending.user_code),
        "サーバが返した承認ページの URL かコードが不正です"
    );
    eprintln!("承認ページ: {page}");
    eprintln!("コード: {}", pending.user_code.as_str());
    if let Some(complete) = pending
        .verification_uri_complete
        .as_deref()
        .filter(|u| approval_page(client.server(), u))
    {
        open_browser(complete);
    }
    eprintln!("承認を待っています…");
    wait_for_approval(pending.interval, expired, || client.poll_login(pending))
}

/// `url` が、ログイン先のサーバ（`normalize_server` を通したもの）と同じオリジンの承認の画面か。
/// ループバックの名前（`localhost`・`127.0.0.1`・`[::1]`）どうしは、スキームとポートが同じなら同じとみなす
/// （サーバの既定の公開名は `localhost`、接続先は `127.0.0.1` のことが多いため）。
fn approval_page(server: &str, url: &str) -> bool {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some((origin, path)) = url.split_once("://").and_then(|(scheme, rest)| {
        let at = rest.find('/')?;
        Some(((scheme, &rest[..at]), &rest[at..]))
    }) else {
        return false;
    };
    let Some((scheme, server_location)) = server.split_once("://") else {
        return false;
    };
    let host = server_location.split('/').next().unwrap_or_default();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    let host = host.strip_suffix(default_port).unwrap_or(host);
    let page_host = origin.1.strip_suffix(default_port).unwrap_or(origin.1);
    let loopback = |h: &str| {
        let (name, port) = h
            .rsplit_once(':')
            .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or((h, ""));
        matches!(name, "localhost" | "127.0.0.1" | "[::1]").then_some(port.to_owned())
    };
    let same_host = page_host.eq_ignore_ascii_case(host)
        || loopback(page_host).is_some_and(|p| loopback(host) == Some(p));
    origin.0.eq_ignore_ascii_case(scheme)
        && same_host
        && path.split(['?', '#']).next() == Some("/login/approve")
}

#[cfg(test)]
pub(crate) fn approval_page_for_tests(server: &str, url: &str) -> bool {
    approval_page(server, url)
}

/// 承認のコードの形（Crockford の base32 とハイフン）。
fn valid_user_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 16
        && code
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase() || b == b'-')
}

const LOGIN_EXPIRED: &str =
    "ログインが拒否されたか、有効期限が切れました。もう一度 `serk login` を実行してください";

/// 承認を待つ時間の上限（手元の時計で数える。期限はサーバが 410 で知らせる）。
const APPROVAL_WAIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(15 * 60);
/// 問い合わせの間隔の上限。
const MAX_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// 承認されるまで、サーバの間隔を守って問い合わせる。`slow_down` なら間隔を 5 秒延ばす（RFC 8628 の
/// 3.5）。拒否・期限切れ（410）なら止める。通信の失敗とサーバの 5xx は、待つ時間の上限まで問い合わせ
/// 直す。Ctrl+C で止めたら、保留中のログインはサーバで期限切れになる。
fn wait_for_approval<T>(
    poll_interval: u64,
    expired: &'static str,
    mut poll: impl FnMut() -> Result<PollOutcome<T>, ApiError>,
) -> anyhow::Result<T> {
    use std::time::{Duration, Instant};
    let started = Instant::now();
    let mut interval =
        Duration::from_secs(poll_interval).clamp(Duration::from_secs(1), MAX_POLL_INTERVAL);
    loop {
        let waited = started.elapsed();
        anyhow::ensure!(waited < APPROVAL_WAIT_LIMIT, "{expired}");
        pause(interval.min(APPROVAL_WAIT_LIMIT - waited));
        anyhow::ensure!(started.elapsed() < APPROVAL_WAIT_LIMIT, "{expired}");
        match poll() {
            Ok(PollOutcome::Pending) => {}
            Ok(PollOutcome::SlowDown) => {
                interval = (interval + Duration::from_secs(5)).min(MAX_POLL_INTERVAL);
            }
            Ok(PollOutcome::Approved(session)) => return Ok(session),
            Err(ApiError::Connect { .. }) => {}
            Err(ApiError::Status { status, .. }) if status >= 500 => {}
            Err(e) if e.status() == Some(410) => return Err(anyhow::Error::new(e).context(expired)),
            Err(e) => return Err(second_factor_error(e)),
        }
    }
}

/// 2 つ目の要素の API の失敗を、利用者に見せる文にする（コードやトークンは入れない）。
fn second_factor_error(e: ApiError) -> anyhow::Error {
    let hint = match (e.status(), e.code()) {
        (Some(410), _) => LOGIN_EXPIRED,
        (Some(403), Some("second_factor_failed")) => "復旧コードが正しくありません",
        (Some(429), _) => "2 段階認証の失敗が続いたため、しばらくログインできません",
        _ => return api_error(e),
    };
    anyhow::Error::new(e).context(hint)
}

/// 問い合わせのあいだ待つ（テストでは差し替える）。
#[cfg(not(test))]
pub(crate) fn pause(d: std::time::Duration) {
    std::thread::sleep(d);
}

#[cfg(test)]
thread_local! {
    /// テストで、問い合わせのあいだの待ちの代わりに呼ぶ関数（待った時間を記録し、承認などを起こす）。
    pub(crate) static PAUSE: std::cell::RefCell<Box<dyn FnMut(std::time::Duration)>> =
        std::cell::RefCell::new(Box::new(|_| {}));
}

#[cfg(test)]
pub(crate) fn pause(d: std::time::Duration) {
    PAUSE.with(|p| (p.borrow_mut())(d));
}

/// ブラウザで開いてよい URL か。https と、ループバック（`localhost`・`127.0.0.1`・`[::1]`）の
/// http だけを許し、制御文字と空白は含めない。
///
/// URL をシェルや URL ハンドラに渡す前に絞るためのもの。`file://`・`javascript:` のような
/// 別のスキームを開かせず、端末の表示を書き換える文字も渡さない。
pub(crate) fn is_safe_browser_url(url: &str) -> bool {
    if url.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() {
        return false;
    }
    if scheme.eq_ignore_ascii_case("https") {
        return true;
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    // ループバックだけを開く（開発中の WebUI）。ポートはあってもなくてもよい。
    let (name, _port) = host
        .rsplit_once(':')
        .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or((host, ""));
    matches!(name, "localhost" | "127.0.0.1" | "[::1]")
}

/// 承認の画面をブラウザで開く（開けなければ何もしない。URL は表示してある）。
#[cfg(not(test))]
pub(crate) fn open_browser(url: &str) {
    use std::process::{Command, Stdio};
    if !is_safe_browser_url(url) {
        return;
    }
    let mut cmd = if cfg!(target_os = "macos") {
        let mut cmd = Command::new("open");
        cmd.arg(url);
        cmd
    } else if cfg!(windows) {
        // `explorer.exe` は `#` や `&` で URL を切ってドキュメントフォルダを開く。シェルを経ない
        // `rundll32` の URL ハンドラに、URL を 1 つの引数として渡す（#290）。
        let mut cmd = Command::new("rundll32.exe");
        cmd.args(["url.dll,FileProtocolHandler", url]);
        cmd
    } else {
        let mut cmd = Command::new("xdg-open");
        cmd.arg(url);
        cmd
    };
    let _ = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(test)]
pub(crate) fn open_browser(_url: &str) {}

/// `sign_in` で新しいセッションを作り、今のセッションと入れ替える。
///
/// 新しいセッションを保存してから、前のセッションを失効させる。入れ替えられなければ、新しいセッションを
/// 失効させて止まる（[`Home::replace_session`]）。
fn swap_session(
    home: &Home,
    client: &Client,
    account: &Account,
    sign_in: impl FnOnce() -> anyhow::Result<crate::state::Session>,
) -> anyhow::Result<()> {
    let before = home.load_session().ok().flatten().map(|s| s.session_id);
    let session = sign_in()?;
    match home.replace_session(&account.tag, before.as_deref(), &session) {
        Ok(previous) => {
            if let Some(previous) = previous {
                let _ = Authed::new(client, previous).logout();
            }
            Ok(())
        }
        Err(e) => {
            let _ = Authed::new(client, session).logout();
            Err(e)
        }
    }
}

/// サーバにログインし直して資格を確かめ、新しいセッションに入れ替える。
pub(crate) fn relogin(ctx: &Ctx, account: &Account, first: &FirstStage) -> anyhow::Result<()> {
    let client = Client::new(&account.server);
    let auth_key = auth_key_b64(first)?;
    swap_session(&ctx.home, &client, account, || {
        sign_in(
            ctx,
            &client,
            &account.email,
            &auth_key,
            &account.device_name,
            false,
        )
    })
}

/// 承認を新しく求めて作った、1 つの操作にだけ使うセッション。端末には保存せず、ドロップで失効させる。
///
/// 端末のセッションは変えない。`serk login --approval` の制限付きのセッションを、通常のものに広げない
/// （ADR 0021）。新しい承認の時刻が付いたセッションも、操作のあとに残さない。
pub(crate) struct OneTimeSession {
    client: Client,
    /// 失効させるときに取り出す（トークンを複製しない）。
    session: Option<crate::state::Session>,
}

impl OneTimeSession {
    pub(crate) fn call<T>(
        &mut self,
        f: impl FnOnce(&mut Authed<'_>) -> Result<T, ApiError>,
    ) -> anyhow::Result<T> {
        let session = self.session.take().context("承認は使用済みです")?;
        let mut api = Authed::new(&self.client, session);
        let result = f(&mut api);
        // トークンを取り替えていれば、失効には新しいほうを使う。
        self.session = Some(api.session);
        result.map_err(api_error)
    }
}

impl Drop for OneTimeSession {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            let _ = Authed::new(&self.client, session).logout();
        }
    }
}

/// パスキーの承認を新しく求め、その操作にだけ使うセッションを返す。
///
/// サーバの step-up は、直前の承認を決まった時間だけ使い回せる。取り消せない操作の前には、今のセッションの
/// 承認の時刻によらず、ここで新しい承認を求める。承認なしでログインできた・サーバにパスキーの設定が無い・
/// 待つあいだに端末のログインの状態が変わったなら断る（復旧コードでは代えない）。
pub(crate) fn approve_with_passkey(
    ctx: &Ctx,
    account: &Account,
    first: &FirstStage,
) -> anyhow::Result<OneTimeSession> {
    const EXPIRED: &str = "承認が拒否されたか、有効期限が切れました。もう一度実行してください";
    let home = &ctx.home;
    let before = home.load_session().ok().flatten().map(|s| s.session_id);
    let client = Client::new(&account.server);
    let outcome = client
        .login(&account.email, &auth_key_b64(first)?, &account.device_name)
        .map_err(api_error)?;
    let (session, approved) = match outcome {
        LoginOutcome::SecondFactor(pending) => {
            let page = pending
                .verification_uri
                .as_deref()
                .context("このサーバではパスキーによる承認を利用できません")?;
            (approve_in_browser(&client, &pending, page, EXPIRED)?, true)
        }
        LoginOutcome::Signed(session) => (session, false),
    };
    let session = OneTimeSession {
        client,
        session: Some(session),
    };
    anyhow::ensure!(approved, "パスキーの承認を確認できません");
    home.unchanged_session(&account.tag, before.as_deref())?;
    Ok(session)
}

/// `serk lock`。
pub fn lock(ctx: &Ctx) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    match account.mode {
        Mode::Keyring => {
            keyring::remove_master(&ctx.home, &account.tag)?;
        }
        Mode::Agent => {
            let problems = lock_agents(ctx, &account);
            anyhow::ensure!(problems.is_empty(), "{}", problems.join("。"));
        }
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
            "、全件を再取得しました"
        } else {
            ""
        },
        cache.vaults.len(),
        cache.items.values().map(|m| m.len()).sum::<usize>()
    );
    if account.mode == Mode::Agent {
        let config = account.agent.clone().unwrap_or_default();
        // 預けた鍵を使える Vault は、名前を確認するだけでよい。
        let unconfirmed = config.unconfirmed_vaults(&cache);
        let stale = config
            .stale_vaults(&cache)
            .into_iter()
            .filter(|id| !unconfirmed.iter().any(|unconfirmed| unconfirmed == id))
            .count();
        if stale > 0 {
            notify(&format!(
                "Windows サービスの鍵が古い Vault が {stale} 個あります（新しい・作り直された・鍵が変わった）。{}",
                if account.approval_login {
                    "`serk agent deposit-vault <Vault ID>` で登録してください。ID は `serk status` で確認できます"
                } else {
                    "`serk unlock` で登録し直してください"
                }
            ));
        }
        approval::save_names_in_service(
            ctx,
            &cache,
            approval::NameCheck {
                skipped: unconfirmed,
                failed: Vec::new(),
            },
        );
        if let Some(config) = &account.agent {
            print_undeposited(config, &cache);
            notify_unregistered(config, &cache);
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
/// 鍵を消す前に、ログアウトの印を保存する。鍵の削除の途中で CLI が止められても、解錠中の
/// エージェントで別の CLI がキャッシュを復号できる状態を残さないため。
/// 端末鍵は解錠中にしか消せないので、鍵はロックする前に消しに行く。消せなかったときは、
/// ロックしたあとにもう一度、承認の要らない範囲（`:v:` の鍵）で試す。
pub fn logout(ctx: &Ctx) -> anyhow::Result<()> {
    let mut account = ctx.home.account()?;
    let created = created_vault_ids(&account);
    let server = with_api(&ctx.home, &account, |api| api.logout());
    account.logged_out = true;
    clear_agent_state(&mut account);
    ctx.home.save_account(&account)?;
    ctx.home.remove_session()?;
    // 解錠中なら、ロックする前に端末鍵も含めて消す
    let before_lock = if account.mode == Mode::Agent {
        Some(forget_agent_keys(ctx, &account)).filter(|removal| !removal.retry_after_lock())
    } else {
        None
    };
    for w in lock_all(ctx, &account) {
        eprintln!("警告: {w}");
    }
    let mut service_keys_left = false;
    if account.mode == Mode::Agent {
        let removal = before_lock.unwrap_or_else(|| forget_agent_keys(ctx, &account));
        service_keys_left = removal.service_keys_left();
        removal.print_count();
        for left in &removal.left {
            notify(&format!(
                "警告: {}",
                left.message(&account.tag, After::Logout)
            ));
        }
        if removal.retry_after_lock() {
            eprintln!(
                "ログアウトの記録を残したので、このデバイスからは `serk login` するまでロックを解除しません。"
            );
        }
        if removal.user_mode_is_empty() {
            // user モードのエージェントに、このアカウントの鍵は残っていない
            if let Some(a) = account.agent.as_mut().filter(|a| a.user_mode_keys) {
                a.user_mode_keys = false;
                if let Err(e) = ctx.home.save_account(&account) {
                    eprintln!("警告: account.json を保存できませんでした（{e:#}）");
                }
            }
        }
    }
    match server {
        Ok(()) => println!("ログアウトしました。"),
        Err(e) => println!(
            "このデバイスからはログアウトしました（サーバのセッションの失効には失敗しました: {}）。",
            e.root_cause()
        ),
    }
    notify_removed_created_vaults(&created, service_keys_left);
    Ok(())
}

/// Windows Hello で作った Vault のうち、この端末に控えのあるもの。控えだけから集め、鍵は使わない。
fn created_vault_ids(account: &Account) -> Vec<String> {
    account
        .agent
        .iter()
        .flat_map(|config| &config.stored)
        .filter(|(_, stored)| stored.public_wrap.is_some())
        .map(|(id, _)| id.clone())
        .collect()
}

/// `logout` と `purge` で控えを消したあとに、パスワードでは戻らない Vault を知らせる。漏えいのときに
/// すぐ切れるように、消す前の確認は求めない。`keys_left` は、サービスに鍵が残ったか。
fn notify_removed_created_vaults(ids: &[String], keys_left: bool) {
    if !ids.is_empty() {
        let removed = if keys_left { "控え" } else { "鍵と控え" };
        notify(&format!(
            "Windows Hello で作った Vault の{removed}も、このデバイスから削除しました: {}\n\
             次に使うときは、WebUI から保存し直してください（パスワードでは保存できません）。",
            ids.join("、")
        ));
    }
}

/// 解錠せずに鍵を消したあとの、エージェントに残った鍵。
#[derive(Debug)]
pub(crate) enum KeysLeft {
    /// 消せなかった（サービスか、エージェントにつなぐ準備の失敗）。
    Failed(String),
    /// ロック中のサービスに、解錠しないと消せない鍵（端末鍵など）が残っている。
    ServiceLocked,
    /// ロック中の user モードのエージェントに、解錠しないと消せない鍵（端末鍵など）が残っている。
    UserModeLocked,
    /// user モードのエージェントに、鍵が残っていないことを確かめられない。
    UserModeUnknown(String),
}

/// 鍵を消した操作。残った鍵を消す手順が、操作のあとの状態で変わる。
#[derive(Debug, Clone, Copy)]
enum After {
    /// `account.json` に、ログアウトの印がある。
    Logout,
    /// `account.json` が無い。
    Purge,
    /// `serk agent forget`。
    Forget,
}

impl After {
    /// 消せなかったときに、やり直す手順。
    fn retry(self, tag: &str) -> String {
        match self {
            Self::Logout => {
                "Windows サービスか user モードのエージェントを起動してから、もう一度 `serk logout` を実行してください".to_owned()
            }
            Self::Purge => purge_forget_hint(tag),
            Self::Forget => {
                format!(
                    "Windows サービスか user モードのエージェントを起動してから、もう一度 `serk agent forget {tag}` を実行してください"
                )
            }
        }
    }

    /// サービスを解錠して、残った鍵を消す手順。ログアウトと消去のあとは `serk unlock` を使えないので、
    /// サービスの解錠まで行う `serk login` を使う。
    fn unlock_and_forget(self, tag: &str) -> String {
        match self {
            Self::Logout => {
                "削除するには、`serk login` でログインし直してから、`serk logout` を実行してください"
                    .to_owned()
            }
            // `account.json` が無いので `--server` が要る。メールアドレスを変えたことのあるアカウントは、ログイン
            // し直すと識別子が変わる。`serk account delete` のあとは、同じアカウントではログインできない
            Self::Purge => format!(
                "削除するには、`serk login --server <サーバの URL>` でログインしてから（アカウントを削除したあとは、別のアカウントで）、\
                 `serk agent forget {tag}` を実行してください。デバイスの設定も削除するなら、続けて `serk purge` を実行してください"
            ),
            Self::Forget => format!(
                "削除するには、`serk unlock`（ログインしていなければ `serk login`）でロックを解除してから、もう一度 `serk agent forget {tag}` を実行してください"
            ),
        }
    }
}

impl KeysLeft {
    /// 利用者に見せる文。末尾に句点を付けない。
    fn message(&self, tag: &str, after: After) -> String {
        let command = format!("`serk agent forget {tag} --user-mode`");
        match self {
            Self::Failed(e) => format!("{e}。{}", after.retry(tag)),
            Self::ServiceLocked => format!(
                "Windows サービスに、デバイスの鍵などが残っています。{}",
                after.unlock_and_forget(tag)
            ),
            Self::UserModeLocked => format!(
                "user モードのエージェントに、デバイスの鍵などが残っています。{command} で削除できます"
            ),
            Self::UserModeUnknown(e) => format!(
                "user モードのエージェントに、鍵が残っている可能性があります（{e}）。\
                 エージェントを起動して、{command} を実行してください"
            ),
        }
    }
}

/// [`forget_agent_keys`] の結果。
#[derive(Debug)]
pub(crate) struct Removal {
    pub(crate) forgotten: agent::Forgotten,
    /// 残った鍵（つなぎ先と、サービスモードに移る前の user モードのエージェント）。空なら、残っていない。
    pub(crate) left: Vec<KeysLeft>,
}

impl Removal {
    /// ロックしたあとに、もう一度試す意味があるか。ロック中に消せない鍵だけが残ったなら、無い。
    fn retry_after_lock(&self) -> bool {
        self.left
            .iter()
            .any(|left| !matches!(left, KeysLeft::ServiceLocked | KeysLeft::UserModeLocked))
    }

    /// サービスに、鍵が残ったか、残った可能性があるか。
    fn service_keys_left(&self) -> bool {
        self.left
            .iter()
            .any(|left| matches!(left, KeysLeft::ServiceLocked | KeysLeft::Failed(_)))
    }

    /// user モードのエージェントに、鍵が残っていないと確かめたか。[`KeysLeft::Failed`] は、
    /// user モードのエージェントにつなぐ前の失敗を含む。
    fn user_mode_is_empty(&self) -> bool {
        self.left
            .iter()
            .all(|left| matches!(left, KeysLeft::ServiceLocked))
    }

    fn print_count(&self) {
        if self.forgotten.forgotten > 0 || self.left.is_empty() {
            println!("{}", forgotten_message(&self.forgotten));
        }
    }
}

/// エージェントに預けたこのアカウントの鍵（`<識別子>:` で始まる Vault Key と端末鍵）を、
/// エージェントのメモリと保存ファイル（`keys.json`）から消す。解錠は求めない。
pub(crate) fn forget_agent_keys(ctx: &Ctx, account: &Account) -> Removal {
    let mut link = match link_for(ctx, account) {
        Ok(link) => link,
        Err(e) => {
            let e = format!("Windows サービスに保存した鍵を削除できませんでした（{e:#}）");
            return Removal {
                forgotten: NOTHING_FORGOTTEN,
                left: vec![KeysLeft::Failed(e)],
            };
        }
    };
    // サービスと、移る前の user モードのエージェントの両方を、片方の失敗にかかわらず試す
    let (mut forgotten, left) = forget_account_keys(&mut link, &account.tag);
    let mut left = Vec::from_iter(left);
    if let Some(mut old) = legacy_user_link(account, &link) {
        let (f, old_left) = forget_account_keys(&mut old, &account.tag);
        forgotten.forgotten += f.forgotten;
        forgotten.forgotten_from_disk += f.forgotten_from_disk;
        forgotten.was_locked &= f.was_locked;
        left.extend(old_left);
    }
    Removal { forgotten, left }
}

const NOTHING_FORGOTTEN: agent::Forgotten = agent::Forgotten {
    forgotten: 0,
    forgotten_from_disk: 0,
    was_locked: true,
};

/// アカウントの識別子（`tag`）で始まる鍵を、解錠せずに消せるだけ消させ、残った鍵を調べる。
fn forget_account_keys(link: &mut Link, tag: &str) -> (agent::Forgotten, Option<KeysLeft>) {
    let (forgotten, error) = match forget_without_unlock(link, tag) {
        Ok((f, None)) => return (f, None),
        Ok((f, Some(e))) => (f, e),
        Err(e) => (NOTHING_FORGOTTEN, e),
    };
    // サービスが登録されていないと答えると、要求のあいだに user モードへ切り替わる
    let left = match (error, link.is_service()) {
        (AgentError::Locked, true) => KeysLeft::ServiceLocked,
        (AgentError::Locked, false) => KeysLeft::UserModeLocked,
        (e, true) => KeysLeft::Failed(forget_error(e)),
        (e, false) => KeysLeft::UserModeUnknown(forget_error(e)),
    };
    (forgotten, Some(left))
}

/// `tag` で始まる鍵を、解錠せずに消せるだけ消させる。鍵が残ったか、残っていないと確かめられなければ、
/// その理由も返す（[`AgentError::Locked`] なら、残っている）。
///
/// ロック中のエージェントとサービスは、承認の要る鍵（端末鍵など）を残して成功を返し、残りだけを選ぶと
/// 何も変えずに断る。同じ要求をもう一度送って見分ける。
fn forget_without_unlock(
    link: &mut Link,
    tag: &str,
) -> Result<(agent::Forgotten, Option<AgentError>), AgentError> {
    let prefix = format!("{tag}:");
    match link.forget_keys(&prefix) {
        Ok(f) if f.was_locked => Ok((f, link.forget_keys(&prefix).err())),
        Ok(f) => Ok((f, None)),
        Err(AgentError::Locked) => Ok((NOTHING_FORGOTTEN, Some(AgentError::Locked))),
        Err(e) => Err(e),
    }
}

/// ログインのときは user モードのエージェントに鍵を預け、いまはサービスモードで話しているなら、
/// user モードのエージェントに残った鍵を消す・ロックするための接続（鍵や平文を送る要求には使わない）。
fn legacy_user_link(account: &Account, link: &Link) -> Option<Link> {
    let deposited_in_user_mode = account.agent.as_ref().is_some_and(|a| a.user_mode_keys);
    (link.is_service() && deposited_in_user_mode).then(|| link.user_mode_twin())
}

/// エージェントをロックする。サービスモードに移る前に user モードのエージェントへ鍵を預けていれば、
/// そちらもロックする（動いていなければ、解錠中の鍵も無い）。できなかったことを返す。
fn lock_agents(ctx: &Ctx, account: &Account) -> Vec<String> {
    let mut problems = Vec::new();
    let mut link = match link_for(ctx, account) {
        Ok(link) => link,
        Err(e) => {
            return vec![format!(
                "Windows サービスか user モードのエージェントをロックできませんでした: {e:#}"
            )];
        }
    };
    if let Err(e) = link.lock() {
        problems.push(format!(
            "Windows サービスか user モードのエージェントをロックできませんでした: {e}"
        ));
    }
    if let Some(mut old) = legacy_user_link(account, &link) {
        match old.lock() {
            Ok(()) | Err(AgentError::NotRunning) => {}
            Err(e) => problems.push(format!(
                "サービスモードに移る前の user モードのエージェントをロックできませんでした: {e}"
            )),
        }
    }
    problems
}

/// アカウントの識別子（`tag`）で始まる鍵を、エージェントに消させる。消せなかったら理由の文を返す
/// （[`forget_error`]）。
pub(crate) fn forget_tag_keys(link: &mut Link, tag: &str) -> Result<agent::Forgotten, String> {
    link.forget_keys(&format!("{tag}:")).map_err(forget_error)
}

/// 鍵を消せなかった理由の文（末尾に句点を付けない。呼び出し側が、次にすることを続けて書く）。
fn forget_error(e: AgentError) -> String {
    match e {
        AgentError::NotRunning | AgentError::ServiceNotRunning => {
            "Windows サービスか user モードのエージェントが動いていないので、保存した鍵を削除できませんでした"
                .to_owned()
        }
        AgentError::Denied { detail } => format!(
            "鍵の削除が承認されなかったので、保存した鍵は残っています{}",
            detail.map(|d| format!("（{d}）")).unwrap_or_default()
        ),
        e => format!("保存した鍵を削除できませんでした（{e}）"),
    }
}

/// アカウントの識別子として受け付ける形か（`Account::tag_for` が作る 16 進の文字列）。
fn is_tag(tag: &str) -> bool {
    !tag.is_empty() && tag.len() <= 64 && tag.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `purge` で鍵を消せなかったときの、あとから消す案内。`account.json` を消したあとでも、
/// 識別子を指定すればそのアカウントの鍵だけを消せる（`serk agent forget`）。
fn purge_forget_hint(tag: &str) -> String {
    format!(
        "Windows サービスか user モードのエージェントを起動して、`serk agent forget {tag}` を実行すると、このアカウントの鍵だけを削除できます"
    )
}

/// `serk agent forget [<識別子>] [--user-mode]`：識別子で始まる鍵をエージェントに消させる。`logout` と
/// `purge` で残った鍵を消すのに使う（`account.json` を消したあとでもよい）。
///
/// `--user-mode` では、サービスが登録された端末でも、サービスモードに移る前の user モードの
/// エージェントから消す（識別子を省くと、`account.json` のアカウント）。そのアカウントの鍵を消せたら、
/// `account.json` の `agent.user_mode_keys` を `false` にする（ログアウトしたあとも）。
pub fn agent_forget(ctx: &Ctx, tag: Option<&str>, user_mode: bool) -> anyhow::Result<()> {
    let account = ctx.home.load_account().ok().flatten();
    let tag = match (tag, &account) {
        (Some(tag), _) => tag.trim_end_matches(':').to_owned(),
        (None, Some(a)) if user_mode => a.tag.clone(),
        (None, _) if user_mode => anyhow::bail!(
            "ログインしていないので、識別子を指定してください（`serk logout` か `serk purge` が表示した 16 進の文字列）"
        ),
        (None, _) => {
            anyhow::bail!(
                "識別子を指定してください（`serk logout` か `serk purge` が表示した 16 進の文字列）"
            )
        }
    };
    anyhow::ensure!(
        is_tag(&tag),
        "識別子の形が違います（`serk logout` か `serk purge` が表示した 16 進の文字列を指定してください）"
    );
    let link = match &account {
        Some(a) if a.mode == Mode::Agent => link_for(ctx, a)?,
        _ => {
            let pipe = std::env::var("SERK_AGENT_PIPE")
                .ok()
                .filter(|p| !p.is_empty());
            agent::open_link(ctx.caller.clone(), pipe, || {
                agent::install_bridge().context("Windows サービスのブリッジを用意できません")
            })?
        }
    };
    // サービスが登録されていなければ、つなぎ先はもともと user モードのエージェント
    let from_service = user_mode && link.is_service();
    let mut link = if from_service {
        link.user_mode_twin()
    } else {
        link
    };
    if user_mode {
        let f = forget_user_mode_keys(&mut link, &tag).map_err(anyhow::Error::msg)?;
        println!("{}", forgotten_message(&f));
    } else {
        let (forgotten, left) = forget_account_keys(&mut link, &tag);
        let removal = Removal {
            forgotten,
            left: Vec::from_iter(left),
        };
        removal.print_count();
        if let Some(left) = removal.left.first() {
            anyhow::bail!(left.message(&tag, After::Forget));
        }
    }
    if user_mode {
        // 消しているあいだに、消去か別のアカウントへのログインがあれば、書き戻さない。
        // サービスの無い端末でログイン中なら、次の解錠で同じエージェントに預け直すので、記録を残す
        ctx.home.update_account(|a| {
            if a.tag == tag && (from_service || a.logged_out) {
                if let Some(cfg) = a.agent.as_mut() {
                    cfg.user_mode_keys = false;
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// `serk agent migrate` の、user モードのエージェントのポリシー（policy.json）の出どころ。
pub(crate) enum PolicySource {
    /// 移さない（`--no-policy`）。
    None,
    /// 指定したファイル（`--policy`）。サービスにポリシーがあっても送る。
    Given(std::path::PathBuf),
    /// user モードのエージェントのもの。無ければ移さない。サービスにまだポリシーが無いときだけ送る。
    UserAgent(std::path::PathBuf),
}

/// `serk agent migrate [--policy <path> | --no-policy]`（ADR 0011 の 8 の 7）。
pub fn agent_migrate(
    ctx: &Ctx,
    policy: Option<&std::path::Path>,
    no_policy: bool,
) -> anyhow::Result<()> {
    let source = match (policy, no_policy) {
        (_, true) => PolicySource::None,
        (Some(p), false) => PolicySource::Given(p.to_path_buf()),
        (None, false) => PolicySource::UserAgent(
            agent::windows_local_appdata()?
                .join("serk")
                .join("agent")
                .join("policy.json"),
        ),
    };
    agent_migrate_from(ctx, source)
}

/// ポリシーのファイルを、上限を 1 バイト超えるところまで読む。`missing_ok` なら、無いときに `None`。
fn read_policy_file(path: &std::path::Path, missing_ok: bool) -> anyhow::Result<Option<String>> {
    use std::io::Read as _;
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if missing_ok && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("{} を開けません", path.display())),
    };
    let mut bytes = Vec::new();
    file.take(agent::MAX_POLICY_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("{} を読めません", path.display()))?;
    let body = agent::check_policy_body(&bytes)
        .with_context(|| format!("{} のポリシーを移せません", path.display()))?;
    Ok(Some(body.to_owned()))
}

/// user モードのエージェントに預けた鍵とポリシーを、サービスへ移す。
///
/// | 順 | すること | ここで失敗したら |
/// |---|---|---|
/// | 1 | サービスの登録から接続を作り、`ping`（ブリッジがパイプの所有者を確かめる。登録されていなければ止める） | 何も送っていない |
/// | 2 | ポリシーのファイルを読んで形を確かめる（既定の user モードのものは、サービスが `policy_present: false` のときだけ、そのときの版 + 1 で送る） | 何も送っていない |
/// | 3 | マスターパスワードと Secret Key で鍵を作り直して確かめる（Secret Key は user モードのエージェントの端末鍵で戻し、戻せなければ聞く。解錠した user モードのエージェントは、終わるか止まるときにロックへ戻す） | サービスには何も送っていない |
/// | 4 | ポリシーをサービスに送る（承認） | サービスのポリシーは前のまま。user モードはそのまま |
/// | 5 | サービスを解錠し、端末鍵と Vault Key を預け、Secret Key と名前の一覧を封印し直す | サービスに一部の鍵が残る（あいだにログアウトか `serk purge` をしていれば消す）。`account.json` と user モードはそのまま |
/// | 6 | サービスで封印した Secret Key を戻して一致を確かめ、鍵の数を確かめる | 5 と同じ |
/// | 7 | `account.json` に、サービスで封印した控えを書く（`sealed_by_service`。`account.json` のロックの中で読み直し、同じアカウントでログイン中のときだけ書く） | user モードはそのまま |
/// | 8 | user モードのエージェントから、このアカウントの鍵をすべて消し、ロックする（端末鍵は解錠中にしか消せないので、3 の解錠のまま消す。ロックされていれば解錠し直す） | `user_mode_keys` は `true` のまま。`serk agent forget --user-mode` で消せる |
/// | 9 | `user_mode_keys` を `false` にする（7 と同じ確かめ） | — |
///
/// サービスが途中で `not_enrolled` を返しても、user モードには切り替えない（[`Link::pin_service_mode`]）。
/// `account.json` を読み直すたびに、始めたときと同じアカウントでログイン中かを確かめる。
/// `sealed_by_service` が立っていれば（前の移行で 7 まで済んだか、サービスモードで預け直した）、ポリシーを
/// 2・4 のとおり扱ったうえで、サービスで控えを戻せることと鍵の数を確かめて 8 から続ける（鍵を預け直さない。
/// 確かめられなければ 3 からやり直す）。
pub(crate) fn agent_migrate_from(ctx: &Ctx, source: PolicySource) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    account.ensure_logged_in()?;
    anyhow::ensure!(
        account.mode == Mode::Agent,
        "このアカウントは Windows サービスを使っていません（Linux の鍵束でロックを解除しています）"
    );
    let tag = account.tag.clone();
    let cfg = account.agent.clone().context(
        "account.json に Windows サービスの設定がありません。`serk login` をやり直してください",
    )?;
    if !cfg.user_mode_keys {
        println!("user モードのエージェントに保存した鍵はありません（移すものはありません）。");
        return Ok(());
    }
    let pipe = std::env::var("SERK_AGENT_PIPE")
        .ok()
        .filter(|p| !p.is_empty())
        .or_else(|| cfg.pipe.clone());

    // 1. サービスにつなぐ。登録されていなければ、ブリッジを用意せずに止める
    let mut link = agent::open_link(ctx.caller.clone(), pipe, || {
        anyhow::bail!(
            "Windows サービス（serk-agent）が登録されていないので、移せません。サービスを登録し、\
             昇格したターミナルで承認の鍵を登録（enroll）してから実行してください"
        )
    })?
    .pin_service_mode();
    link.ping().map_err(|e| match e {
        AgentError::NotEnrolled => anyhow::anyhow!(
            "サービス（serk-agent）に、この Windows ユーザーの承認の鍵が登録されていないので、移せません。\
             昇格したターミナルで承認の鍵を登録（enroll）してから実行してください"
        ),
        e => e.into(),
    })?;
    anyhow::ensure!(link.is_service(), "サービスに接続していません");

    // 2. ポリシー（送るのは 4）
    let policy = migrate_policy(&mut link, &source)?;
    let mut old = MigrationSource {
        link: link.user_mode_twin(),
        relock: false,
    };

    // 前に鍵を預け終えていれば、預け直さずに削除から続ける（預け直すと、サービスの端末鍵を作り直してしまう）
    if cfg.sealed_by_service {
        send_policy(ctx, &mut link, policy.as_ref())?;
        match verify_service_keys(&mut link, &account, None) {
            Ok(()) => {
                println!(
                    "サービスには鍵を保存してあります。user モードのエージェントの鍵を削除します。"
                );
                return forget_user_mode_after_migrate(ctx, &mut old, &tag);
            }
            Err(e) => {
                eprintln!(
                    "サービスに保存した鍵を確認できなかったので（{e:#}）、鍵を保存し直します。"
                )
            }
        }
    }

    // 3. 鍵を作り直す（サービスにはまだ鍵を送らない）
    let (cache, _) = cache_for_unlock(ctx, &account, false)?;
    let account = same_account(ctx, &tag)?;
    ensure_records_synced(&account.agent.clone().unwrap_or_default(), &cache)?;
    let password = read_password(ctx, false)?;
    let sk = match user_mode_secret_key(&mut old, &account) {
        Ok(sk) => sk,
        Err(e) => {
            eprintln!(
                "user モードのエージェントから Secret Key を戻せませんでした（{e:#}）。Secret Key を入力してください。"
            );
            read_secret_key(ctx)?
        }
    };
    let (first, masters, sk, cache) = masters_from(ctx, &account, cache, password, sk)?;
    drop(first);

    // 4. ポリシー（やり直しの経路で送ったものは、もう送らない）
    if !cfg.sealed_by_service {
        send_policy(ctx, &mut link, policy.as_ref())?;
    }

    // 5. 鍵を預け直す
    let un = link
        .unlock()
        .context("サービスのロックを解除できませんでした。鍵は移していません")?;
    policy_notice(un.policy_trusted);
    migrate_keys(ctx, &mut link, &tag, &masters, sk, &cache)
        .inspect_err(|_| forget_after_logout(&ctx.home, &mut link, &tag))?;
    drop(masters);
    println!("サービスに Vault の鍵を保存しました。");

    // 8・9. user モードのエージェントの鍵を消す
    forget_user_mode_after_migrate(ctx, &mut old, &tag)
}

/// 移行の 5 から 7（サービスを解錠したあと）：鍵を預け、確かめ、控えを書く。
fn migrate_keys(
    ctx: &Ctx,
    link: &mut Link,
    tag: &str,
    masters: &Masters,
    sk: SecretKey,
    cache: &Cache,
) -> anyhow::Result<()> {
    let before = same_account(ctx, tag)?;
    let mut account = before.clone();
    deposit_keys(
        &ctx.home,
        link,
        &mut account,
        masters,
        Some(&sk),
        cache,
        Targets::Registered { created: None },
    )
    .context(
        "サービスに鍵を保存できませんでした。user モードのエージェントの鍵は削除していません",
    )?;

    // 6. サービスが鍵を持っていることを確かめる
    verify_service_keys(link, &account, Some(&sk)).context(
        "サービスに保存した鍵を確認できませんでした。user モードのエージェントの鍵は削除していません",
    )?;
    drop(sk);

    // 7. 控えを書く（user モードの鍵を消すまでは、user_mode_keys を true のままにする）
    account
        .agent
        .as_mut()
        .context("Windows サービスの設定がありません")?
        .user_mode_keys = true;
    // ログアウトやアカウントの変更は、移行の文で断る。
    same_account(ctx, tag)?;
    save_deposited_keys(&ctx.home, &before, &account)
}

/// 移行するポリシーの本文を決める（2）。既定（user モードのもの）は、サービスにまだポリシーが無いときだけ、
/// そのときの版 + 1 を付けて送る（あいだに別のポリシーが入っていれば、サービスが版番号で断る）。
fn migrate_policy(
    link: &mut Link,
    source: &PolicySource,
) -> anyhow::Result<Option<(String, Option<u64>)>> {
    Ok(match source {
        PolicySource::None => None,
        PolicySource::Given(p) => read_policy_file(p, false)?.map(|b| (b, None)),
        PolicySource::UserAgent(p) => match read_policy_file(p, true)? {
            None => {
                println!(
                    "user モードのエージェントのポリシー（policy.json）が無いので、ポリシーは移しません。"
                );
                None
            }
            Some(body) => {
                let st = link.status()?;
                match (st.policy_present, st.policy_version) {
                    (Some(false), Some(v)) if v < agent::MAX_POLICY_VERSION => {
                        Some((body, Some(v + 1)))
                    }
                    (present, _) => {
                        println!(
                            "{}ので、user モードのポリシーは移しません。移すときは `--policy` でファイルを指定してください。",
                            if present == Some(true) {
                                "サービスには既にポリシーがある"
                            } else {
                                "サービスにポリシーがあるかを確認できない（サービスが古い）"
                            }
                        );
                        None
                    }
                }
            }
        },
    })
}

/// 移行のポリシーをサービスに送る（4）。
fn send_policy(
    ctx: &Ctx,
    link: &mut Link,
    policy: Option<&(String, Option<u64>)>,
) -> anyhow::Result<()> {
    if let Some((body, version)) = policy {
        let applied = link.set_policy(body, *version).context(
            "ポリシーをサービスに移せませんでした。鍵は移していません（移さずに進めるときは --no-policy）",
        )?;
        drop_outdated_marks(ctx, applied)?;
        println!("ポリシーをサービスに移しました（バージョン {applied}）。");
    }
    Ok(())
}

/// `account.json` を読み直し、始めたときと同じアカウントでログイン中かを確かめる。
fn same_account(ctx: &Ctx, tag: &str) -> anyhow::Result<Account> {
    let account = ctx.home.load_account()?.filter(|a| a.tag == tag).context(
        "移行のあいだに account.json が削除されたか、別のアカウントに変わったので、止めました",
    )?;
    anyhow::ensure!(
        !account.logged_out,
        "移行のあいだにログアウトしたので、止めました"
    );
    Ok(account)
}

/// `account.json` のロックの中で読み直し、始めたときと同じアカウントでログイン中のときだけ `f` で変えて書く。
fn update_same_account(ctx: &Ctx, tag: &str, f: impl FnOnce(&mut Account)) -> anyhow::Result<()> {
    let written = ctx.home.update_account(|a| {
        anyhow::ensure!(
            a.tag == tag,
            "移行のあいだに別のアカウントに変わったので、移行の結果を書き戻しません"
        );
        anyhow::ensure!(
            !a.logged_out,
            "移行のあいだにログアウトしたので、移行の結果を書き戻しません。サービスに保存した鍵は \
             `serk agent forget {tag}` で削除できます"
        );
        f(a);
        Ok(())
    })?;
    written.context("移行のあいだに account.json が削除されたので、移行の結果を書き戻しません")
}

/// 移行元の user モードのエージェントへの接続。`relock` なら、移行が終わるときにロックする（途中で
/// 止まっても、この移行で解錠したまま残さない）。
struct MigrationSource {
    link: Link,
    relock: bool,
}

impl Drop for MigrationSource {
    fn drop(&mut self) {
        if self.relock {
            match self.link.lock() {
                Ok(()) | Err(AgentError::NotRunning) => {}
                Err(e) => {
                    eprintln!("警告: user モードのエージェントをロックできませんでした（{e}）")
                }
            }
        }
    }
}

/// user モードのエージェントから、このアカウントの鍵をすべて消す。
///
/// 解錠しないと消せない鍵が残っているときだけ、解錠して消し、ロックに戻す。
fn forget_user_mode_keys(link: &mut Link, tag: &str) -> Result<agent::Forgotten, String> {
    let (f, left) = forget_without_unlock(link, tag).map_err(forget_error)?;
    match left {
        None => return Ok(f),
        Some(AgentError::Locked) => {}
        Some(e) => return Err(forget_error(e)),
    }
    let unlocked_first = f.forgotten;
    link.unlock().map_err(|e| {
        format!("user モードのエージェントのロックを解除できないので、デバイスの鍵などが残っています（{e}）")
    })?;
    let forgotten = forget_tag_keys(link, tag);
    if let Err(e) = link.lock() {
        eprintln!("警告: user モードのエージェントをロックに戻せませんでした（{e}）");
    }
    forgotten.map(|mut f| {
        f.forgotten += unlocked_first;
        f.forgotten_from_disk += unlocked_first;
        f
    })
}

/// 移行の 8・9：user モードのエージェントからこのアカウントの鍵を消し、ロックし、消せたら
/// `user_mode_keys` を `false` にする。
fn forget_user_mode_after_migrate(
    ctx: &Ctx,
    old: &mut MigrationSource,
    tag: &str,
) -> anyhow::Result<()> {
    // 消す前に、同じアカウントでログイン中かを確かめる（別のアカウントの鍵を消さない）
    same_account(ctx, tag)?;
    old.relock = true;
    match forget_user_mode_keys(&mut old.link, tag) {
        Ok(f) => {
            println!("user モードのエージェントから、{}", forgotten_message(&f));
            update_same_account(ctx, tag, |a| {
                if let Some(cfg) = a.agent.as_mut() {
                    cfg.user_mode_keys = false;
                }
            })?;
            println!("サービスモードへの移行が終わりました。");
            Ok(())
        }
        Err(e) => anyhow::bail!(
            "鍵はサービスに移しましたが、{e}。user モードのエージェントを起動してから、\
             `serk agent forget --user-mode` を実行してください"
        ),
    }
}

/// user モードのエージェントの端末鍵で、`account.json` の Secret Key の控えを戻す（今までの `decrypt` を
/// 使う。鍵を取り出す API は使わない）。ロック中なら解錠し、移行の最後に端末鍵を消すまで保つ（承認を
/// 増やさないため。[`MigrationSource`] がロックに戻す）。
fn user_mode_secret_key(old: &mut MigrationSource, account: &Account) -> anyhow::Result<SecretKey> {
    let sealed = account
        .agent
        .as_ref()
        .and_then(|a| a.sealed_secret_key.clone())
        .context("Secret Key の控えがありません")?;
    old.relock = !old.link.unlock()?.already_unlocked;
    let pt = keys::unseal(
        &mut old.link,
        &account.tag,
        keys::SEALED_SECRET_KEY,
        &sealed,
    )?;
    SecretKey::from_slice(pt.as_bytes())
        .map_err(|_| anyhow::anyhow!("保存した Secret Key の形式が不正です"))
}

/// サービスに預けた鍵を確かめる：サービスを解錠し、サービスの端末鍵で封印した Secret Key をサービスで戻す
/// （`sk` を渡せば一致も見る）。サービスの鍵の数が、端末鍵と預けた Vault の数より少なくないことを見る。
fn verify_service_keys(
    link: &mut Link,
    account: &Account,
    sk: Option<&SecretKey>,
) -> anyhow::Result<()> {
    anyhow::ensure!(link.is_service(), "サービスに接続していません");
    let cfg = account
        .agent
        .as_ref()
        .context("Windows サービスの設定がありません")?;
    let sealed = cfg
        .sealed_secret_key
        .as_deref()
        .context("Secret Key の控えがありません")?;
    link.unlock()?;
    let pt = keys::unseal(link, &account.tag, keys::SEALED_SECRET_KEY, sealed)?;
    let got = SecretKey::from_slice(pt.as_bytes())
        .map_err(|_| anyhow::anyhow!("保存した Secret Key の形式が不正です"))?;
    if let Some(sk) = sk {
        anyhow::ensure!(
            got.as_bytes() == sk.as_bytes(),
            "サービスで戻した Secret Key が一致しません"
        );
    }
    let status = link.status()?;
    let want = cfg.stored.len() as u64 + 1;
    anyhow::ensure!(
        !status.locked && status.key_count >= want,
        "サービスの鍵が足りません（{} 個。{want} 個以上のはず）",
        status.key_count
    );
    Ok(())
}

/// エージェントの端末鍵で暗号化した控えと、鍵を預けた Vault の記録を消す（ログインし直すと作り直す）。
fn clear_agent_state(account: &mut Account) {
    if let Some(cfg) = account.agent.as_mut() {
        cfg.sealed_secret_key = None;
        cfg.sealed_vault_names = None;
        cfg.sealed_by_service = false;
        cfg.stored.clear();
        cfg.unregistered_all = false;
    }
}

pub(crate) fn forgotten_message(f: &agent::Forgotten) -> String {
    format!(
        "Windows サービスに保存した鍵を {} 件削除しました{}。",
        f.forgotten,
        if f.was_locked {
            "（Windows サービスはロック中だったので、保存ファイルから削除しました）"
        } else {
            ""
        }
    )
}

/// 鍵束の鍵を消し、エージェントをロックする。できなかったことを返す。
fn lock_all(ctx: &Ctx, account: &Account) -> Vec<String> {
    let mut problems = Vec::new();
    if let Err(e) = keyring::remove_account(&ctx.home, &account.tag) {
        if account.mode == Mode::Keyring {
            problems.push(format!("鍵束の鍵を削除できませんでした: {e}"));
        }
    }
    if account.mode == Mode::Agent {
        problems.extend(lock_agents(ctx, account));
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
            "削除するものはありませんでした".to_owned()
        } else {
            removed.join("、")
        }
    );
    if !problems.is_empty() {
        eprintln!("次のことはできませんでした:");
        for p in &problems {
            eprintln!("  - {p}");
        }
        eprintln!("  サーバのセッションは、ほかのデバイスか WebUI から失効できます。");
    }
    anyhow::ensure!(
        failed.is_empty(),
        "削除できなかったファイルがあります: {}",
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
                 WSL2 で Windows サービスを使っていたなら、Windows サービスに保存した鍵も残っています"
            ));
            None
        }
    };
    if !yes {
        anyhow::ensure!(
            std::io::stdin().is_terminal(),
            "確認できないので止めました。削除してよければ --yes を付けてください"
        );
        let answer = ctx.prompter.visible(&format!(
            "{} のキャッシュ・設定・セッションと、鍵束の鍵を削除します。よろしいですか [y/N]: ",
            ctx.home.dir().display()
        ))?;
        anyhow::ensure!(matches!(answer.trim(), "y" | "Y" | "yes"), "中止しました");
    }
    let mut service_keys_left = false;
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
        // `logout` と同じく、鍵を消す前に印を保存する。このあとに鍵を預けたほかのプロセスが、印を見て
        // 自分で消せるようにする（保存できなくても続ける）。
        let _ = ctx.home.update_account(|disk| {
            disk.logged_out = true;
            Ok(())
        });
        // 解錠中なら、ロックする前に端末鍵も含めて消す（端末鍵は解錠中にしか消せない）。
        // 消せなかったときは、ロックしたあとに承認の要らない範囲（:v: の鍵）でもう一度試す
        let before_lock = if account.mode == Mode::Agent {
            Some(forget_agent_keys(ctx, account)).filter(|removal| !removal.retry_after_lock())
        } else {
            None
        };
        problems.extend(lock_all(ctx, account));
        if account.mode == Mode::Agent {
            let removal = before_lock.unwrap_or_else(|| forget_agent_keys(ctx, account));
            service_keys_left = removal.service_keys_left();
            removal.print_count();
            problems.extend(
                removal
                    .left
                    .iter()
                    .map(|left| left.message(&account.tag, After::Purge)),
            );
        }
    }
    let (removed, failed) = ctx.home.purge();
    if let Some(account) = &account {
        notify_removed_created_vaults(&created_vault_ids(account), service_keys_left);
    }
    let removed = removed.into_iter().map(str::to_owned).collect();
    Ok((removed, failed, problems))
}

/// `serk status`。
/// `serk status` で見せる状態。文と JSON の両方をここから出す。
pub(crate) struct StatusView {
    account: Account,
    session: bool,
    unlock: UnlockState,
    vaults: usize,
    items: usize,
    cursor: i64,
    /// 使える鍵をエージェントに預けていない Vault の ID。
    pub(crate) undeposited: Vec<String>,
}

enum UnlockState {
    Keyring {
        unlocked: bool,
    },
    /// つなぐ準備（ブリッジの用意など）の失敗も、つないだあとの失敗も、理由の文で持つ。
    Agent(Result<agent::Status, String>),
}

/// ログインしていなければ `None`。`json` のときは、ログアウトしたあと（account.json が残っている）も
/// 鍵束やエージェントを見ずに `None` を返し、エージェントにつなぐ準備の失敗も結果に入れて返す。
/// 文の出力では、つなぐ準備の失敗をエラーにする（終了コードで分かるように）。
pub(crate) fn status_view(ctx: &Ctx, json: bool) -> anyhow::Result<Option<StatusView>> {
    let Some(account) = ctx.home.load_account()? else {
        return Ok(None);
    };
    if json && account.logged_out {
        return Ok(None);
    }
    let cache = ctx.home.load_cache()?;
    let session = ctx
        .home
        .load_session()?
        .is_some_and(|s| !account.approval_login || s.refresh_expires_at > crate::api::now_ms());
    let unlock = match account.mode {
        Mode::Keyring => UnlockState::Keyring {
            unlocked: keyring::get_master(&ctx.home, &account.tag)?.is_some(),
        },
        Mode::Agent => {
            let link = match &account.agent {
                Some(config) if account.approval_login => {
                    approval::connect_deposited_keys(ctx, &account, config).map(|(link, _)| link)
                }
                _ => link_for(ctx, &account),
            };
            UnlockState::Agent(match link {
                Ok(mut link) => link.status().map_err(|e| e.to_string()),
                Err(e) if json => Err(format!("{e:#}")),
                Err(e) => return Err(e),
            })
        }
    };
    Ok(Some(StatusView {
        session,
        unlock,
        vaults: cache.vaults.len(),
        items: cache.items.values().map(|m| m.len()).sum(),
        cursor: cache.cursor,
        undeposited: match account.mode {
            Mode::Agent => account
                .agent
                .clone()
                .unwrap_or_default()
                .undeposited_vaults(&cache)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            Mode::Keyring => Vec::new(),
        },
        account,
    }))
}

impl StatusView {
    /// サーバとアカウントの行。Windows の承認の画面と見比べられるように、アカウント ID と、`server` と書き方の
    /// 違う origin も出す（#394）。ID を控えていなければ省く。
    pub(crate) fn account_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("サーバ:       {}", self.account.server),
            format!("アカウント:   {}", self.account.email),
        ];
        if let Some(peer) = self.account.server_account() {
            if peer.origin() != self.account.server {
                lines.insert(1, format!("origin:       {}", peer.origin()));
            }
            lines.push(format!("アカウント ID: {}", peer.account_id()));
        }
        lines
    }
}

/// `serk status --json` の形。ログインしていなければ `{"logged_in": false}` だけ。
pub(crate) fn status_json(view: Option<&StatusView>) -> serde_json::Value {
    let Some(v) = view else {
        return serde_json::json!({ "logged_in": false });
    };
    let (method, unlocked, policy, agent_error) = match &v.unlock {
        UnlockState::Keyring { unlocked } => ("keyring", Some(*unlocked), None, None),
        UnlockState::Agent(Ok(s)) => (
            "agent",
            Some(!s.locked),
            Some(match s.policy_trusted {
                Some(true) => "approved",
                Some(false) => "unapproved",
                None => "unknown",
            }),
            None,
        ),
        UnlockState::Agent(Err(e)) => ("agent", None, None, Some(e.clone())),
    };
    let mut json = serde_json::json!({
        "logged_in": true,
        "server": v.account.server,
        "email": v.account.email,
        "session": v.session,
        "unlock_method": method,
        "unlocked": unlocked,
        "policy": policy,
        "agent_error": agent_error,
        "cache": {
            "vaults": v.vaults,
            "items": v.items,
            "cursor": v.cursor,
        },
        "undeposited_vaults": v.undeposited,
    });
    if let Some(peer) = v.account.server_account() {
        json["origin"] = peer.origin().into();
        json["account_id"] = peer.account_id().into();
    }
    json
}

pub fn status(ctx: &Ctx, json: bool) -> anyhow::Result<()> {
    let view = status_view(ctx, json)?;
    if json {
        println!("{}", status_json(view.as_ref()));
        return Ok(());
    }
    let Some(view) = view else {
        println!("ログインしていません。");
        return Ok(());
    };
    for line in view.account_lines() {
        println!("{line}");
    }
    println!(
        "セッション:   {}",
        if view.session {
            "あり"
        } else if view.account.approval_login {
            "なし（`serk login --approval`）"
        } else {
            "なし（`serk login`）"
        }
    );
    match &view.unlock {
        UnlockState::Keyring { unlocked } => {
            println!("ロック解除:   このデバイスの鍵束（Linux）");
            println!(
                "状態:         {}",
                if *unlocked {
                    "ロック解除済み"
                } else {
                    "ロック中"
                }
            );
        }
        UnlockState::Agent(status) => {
            println!("ロック解除:   Windows Hello（Windows サービスか user モードのエージェント）");
            match status {
                Ok(s) => {
                    println!(
                        "状態:         {}",
                        if s.locked {
                            "ロック中"
                        } else {
                            "ロック解除済み"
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
                Err(e) => println!(
                    "状態:         Windows サービスか user モードのエージェントに接続できません（{e}）"
                ),
            }
        }
    }
    println!(
        "キャッシュ:   Vault {} 個・アイテム {} 件（カーソル {}）",
        view.vaults, view.items, view.cursor
    );
    if !view.undeposited.is_empty() {
        println!(
            "未保存の鍵:   Vault {} 個（`serk agent deposit-vault <Vault ID>`）",
            view.undeposited.len()
        );
        for id in &view.undeposited {
            println!("  {id}");
        }
    }
    Ok(())
}

/// エージェントの動き方の 1 行（ADR 0011 の 7）。
fn mode_line(link: &Link) -> &'static str {
    if link.is_service() {
        "mode=service（Windows サービス。同じユーザーのコードから隔離されています）"
    } else {
        "mode=user（利用者のユーザーで動くエージェント。同じユーザーのコードからは守られていません）"
    }
}

/// `serk agent set-policy <path> [--version <n>]`：サービスモードのポリシーを変える（#84、ADR 0011 の 4）。
///
/// 送る前に、ファイルの大きさ（64 KiB まで）と形を確かめる。サービスが承認の画面で要約を出し、利用者が
/// Windows Hello で承認したときだけ適用される。user モードでは送らずに断る。
///
/// ポリシーは serk のアカウントではなく Windows ユーザーごとなので、`account.json` が無くてもよい（ログインの
/// 前や、鍵束の方式のアカウントでも使える）。あれば、前のポリシーの控えだけを片付ける。つなぎ先はサービスの登録だけから決め、user モードのブリッジは用意しない。
pub fn agent_set_policy(
    ctx: &Ctx,
    path: &std::path::Path,
    version: Option<u64>,
) -> anyhow::Result<()> {
    check_policy_version_arg(version)?;
    let bytes = read_policy_arg(path)?;
    let body = agent::check_policy_body(&bytes)?;
    let applied = send_policy_to_service(ctx, body, version)?;
    println!("ポリシーを適用しました（バージョン {applied}）。");
    Ok(())
}

fn check_policy_version_arg(version: Option<u64>) -> anyhow::Result<()> {
    if let Some(v) = version {
        anyhow::ensure!(
            (1..=agent::MAX_POLICY_VERSION).contains(&v),
            "--version は 1〜{} で指定してください",
            agent::MAX_POLICY_VERSION
        );
    }
    Ok(())
}

/// `set-policy` に渡されたファイルを、上限を 1 バイト超えるところまでだけ読む。
fn read_policy_arg(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .with_context(|| format!("{} を開けません", path.display()))?
        .take(agent::MAX_POLICY_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("{} を読めません", path.display()))?;
    Ok(bytes)
}

/// ポリシーの本文をサービスに送り、適用した版番号を返す。
fn send_policy_to_service(ctx: &Ctx, body: &str, version: Option<u64>) -> anyhow::Result<u64> {
    // サービスが登録されていなければ、ブリッジを用意せずに断る
    let mut link = agent::open_link(ctx.caller.clone(), None, || {
        Err(AgentError::ServiceModeOnly("ポリシーの変更（set-policy）").into())
    })?;
    // ping を挟まない（挟むと、サービスに登録されていない利用者では user モードに切り替わり、
    // 関係のない user モードのエージェントの失敗を返すため）。サービスに登録されていなければ、
    // set_policy が not_enrolled の案内を返す
    let applied = link.set_policy(body, version)?;
    drop_outdated_marks(ctx, applied)?;
    Ok(applied)
}

/// 印の反映のほかの操作でポリシーを版 `applied` にしたあと、今の版と取り違えるおそれのある控えを捨てる
/// （[`crate::policy_marks::surviving_record`]）。ログインしていなければ何もしない。
fn drop_outdated_marks(ctx: &Ctx, applied: u64) -> anyhow::Result<()> {
    use crate::policy_marks::{PolicyChange, surviving_record};
    ctx.home
        .update_account(|disk| {
            disk.policy_marks =
                surviving_record(disk.policy_marks.take(), PolicyChange::Other { applied });
            Ok(())
        })
        .with_context(|| {
            format!(
                "ポリシーは適用しましたが（バージョン {applied}）、このデバイスにある前のポリシーの控えを削除できませんでした。\
                 `serk agent set-policy --from-marks` で、高機密の Vault が毎回の承認になっているかを確認してください"
            )
        })?;
    Ok(())
}

/// Vault の ID・名前・高機密の印（分からなければ `None`）。
pub(crate) type VaultMark = (String, String, Option<bool>);

/// このアカウントの Vault の ID・名前・高機密の印。
///
/// `sync` なら先に同期する（ポリシーを作るときに、ほかの端末で付けた印を取り込む）。偽ならキャッシュだけを読む。
fn account_marks(ctx: &Ctx, sync: bool) -> anyhow::Result<(Account, Vec<VaultMark>)> {
    let account = ctx.home.account()?;
    let cache = if sync {
        sync_now(&ctx.home, &account)?.0
    } else {
        ctx.home.load_cache()?
    };
    let keys = open_keys(ctx, &account)?;
    let store = crate::store::Store::new(cache, keys).with_home(ctx.home.clone());
    let mut out = Vec::with_capacity(store.cache.vaults.len());
    for v in store.cache.vaults.values() {
        let mark = store.keys().vault_sensitive(v)?;
        out.push((v.id.clone(), store.vault_label(v)?, mark));
    }
    Ok((account, out))
}

/// `serk agent set-policy --from-marks <path> [--version <n>] [--dry-run]`：`path` の policy.json を元に、
/// このアカウントの Vault の毎回の承認を高機密の印から作って送る（#125、ADR 0004）。
///
/// 送る前に、変わる Vault を出す。適用したら、適用した版番号と Vault の扱いをアカウントに控え、
/// `serk agent status` でずれを知らせられるようにする。元のファイルは書き換えない。
pub fn agent_set_policy_from_marks(
    ctx: &Ctx,
    path: &std::path::Path,
    version: Option<u64>,
    dry_run: bool,
    allow_downgrade: bool,
) -> anyhow::Result<()> {
    check_policy_version_arg(version)?;
    let bytes = read_policy_arg(path)?;
    let base = agent::check_policy_body(&bytes)?;
    let (_, vaults) = account_marks(ctx, true)?;
    let unknown: Vec<_> = vaults
        .iter()
        .filter(|(_, _, m)| m.is_none())
        .map(|(id, label, _)| crate::policy_marks::named(label, id))
        .collect();
    anyhow::ensure!(
        unknown.is_empty(),
        "高機密の設定を確認できない Vault が {} 個あります: {}。`serk unlock` か、\
         `serk agent set-policy --from-marks --vault <Vault ID>` で設定を確認してから、もう一度実行してください",
        unknown.len(),
        unknown.join("、")
    );
    let marks: Vec<(String, bool)> = vaults
        .iter()
        .map(|(id, _, m)| (id.clone(), m.unwrap_or(false)))
        .collect();
    let plan = crate::policy_marks::apply_marks(base, &marks)?;
    let body = agent::check_policy_body(plan.body.as_bytes())?;
    let downgrades: Vec<&str> = plan
        .changes
        .iter()
        .filter(|c| !c.prompt)
        .map(|c| c.vault_id.as_str())
        .collect();
    let label = |id: &str| {
        vaults.iter().find(|(v, _, _)| v == id).map_or_else(
            || id.to_owned(),
            |(_, l, _)| crate::policy_marks::named(l, id),
        )
    };
    if plan.changes.is_empty() {
        eprintln!(
            "元のファイルから変える Vault はありません（高機密の設定と毎回の承認はそろっています）。"
        );
    }
    for c in &plan.changes {
        eprintln!(
            "{}: {}",
            if c.prompt {
                "毎回の承認にする"
            } else {
                "毎回の承認をやめる"
            },
            label(&c.vault_id)
        );
    }
    if plan.record.default_prompt {
        eprintln!(
            "default_vault が毎回の承認なので、高機密に設定していない Vault でも、ポリシーの vaults に無いものは毎回の承認のままです。"
        );
    }
    if dry_run {
        println!("{}", plan.pretty()?);
        eprintln!("送っていません（--dry-run）。");
        return Ok(());
    }
    // 毎回の承認を外す変更は、印が意図せず消えたとき（前の版のクライアント、誤操作）にも起きるので、
    // 明示したときだけ送る。印を付け直すなら `serk vault edit <vault> --sensitive`
    anyhow::ensure!(
        downgrades.is_empty() || allow_downgrade,
        "毎回の承認をやめる Vault が {} 個あります（上の一覧）。高機密の設定が意図せず解除されていないかを確認し、\
         解除されていれば `serk vault edit <vault> --sensitive` で設定し直してください。毎回の承認をやめてよければ \
         --allow-downgrade を付けて、もう一度実行してください。送っていません",
        downgrades.len()
    );
    let applied = send_policy_to_service(ctx, body, version)?;
    // 承認を待つあいだにほかの serk が account.json を書き換えていることがあるので、読み直して控えだけを入れる
    let mut account = ctx.home.account()?;
    account.policy_marks = Some(crate::state::PolicyMarks {
        version: applied,
        ..plan.record
    });
    ctx.home.save_account(&account)?;
    println!(
        "高機密の設定からポリシーを作って適用しました（バージョン {applied}）。{} は書き換えていません。",
        path.display()
    );
    eprintln!(
        "作ったポリシーは元のファイルに入っていません。ほかのアカウントや `serk agent set-policy <ファイル>` で \
         送り直すと、この Vault の毎回の承認も元のファイルの値に戻ります。残すときは --dry-run の出力を保存してください。"
    );
    Ok(())
}

/// ファイルや版を受け取らず、対象 Vault の毎回の承認をサービスで有効にする。
pub fn agent_apply_policy_marks(ctx: &Ctx, selected: &[String]) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    anyhow::ensure!(
        account.mode == Mode::Agent,
        "高機密の設定を反映するには、Windows サービス方式でログインしてください"
    );
    let mut link = agent::open_link(ctx.caller.clone(), None, || {
        Err(AgentError::ServiceModeOnly("高機密の設定の反映").into())
    })?;
    let (cache, _) = sync_now(&ctx.home, &account)?;
    let store =
        crate::store::Store::new(cache, open_keys(ctx, &account)?).with_home(ctx.home.clone());
    let vaults = if selected.is_empty() {
        store.cache.vaults.values().cloned().collect::<Vec<_>>()
    } else {
        selected
            .iter()
            .map(|target| store.vault(Some(target)))
            .collect::<anyhow::Result<Vec<_>>>()?
    };
    let mut targets = BTreeMap::new();
    let mut unknown = Vec::new();
    let mut names = BTreeMap::new();
    for vault in vaults {
        let mut mark = store.keys().vault_sensitive(&vault)?;
        if mark.is_none() && !selected.is_empty() {
            // 利用者が選んだ Vault なので、確かめるための承認を求めてよい。
            mark = store
                .keys()
                .confirm_sensitive(&vault)
                .with_context(|| format!("Vault {}: 高機密の設定を確認できません", vault.id))?;
        }
        match mark {
            Some(true) => {
                crate::keys::check_vault_epoch(Some(&ctx.home), &vault)?;
                let target = agent::PolicyMarkVault {
                    vault_id: vault.id.clone(),
                    generation: u64::try_from(vault.generation)?,
                    key_epoch: u64::try_from(vault.key_epoch)?,
                };
                let label = store.vault_label(&vault)?;
                names.insert(
                    vault.id.clone(),
                    crate::policy_marks::named(&label, &vault.id),
                );
                targets.insert(vault.id, target);
            }
            mark if !selected.is_empty() => {
                let problem = if mark.is_none() {
                    "高機密の設定を確認できません"
                } else {
                    "高機密の設定がありません"
                };
                anyhow::bail!("Vault {}: {problem}", vault.id);
            }
            None => unknown.push(vault.id),
            Some(false) => {}
        }
    }
    if !unknown.is_empty() {
        eprintln!(
            "高機密の設定を確認できない Vault が {} 件あります。反映の対象から除外しました。1 つずつ確認できます: {}",
            unknown.len(),
            crate::policy_marks::check_commands(&unknown)
        );
    }
    if targets.is_empty() {
        anyhow::ensure!(unknown.is_empty(), "反映できる Vault がありません");
        println!("高機密に設定した Vault はありません。");
        return Ok(());
    }
    let owner = account.server_account().context(ACCOUNT_UNKNOWN)?;
    let targets: Vec<_> = targets.into_values().collect();
    let mut changed = false;
    let mut confirmed_version = None;
    for (i, batch) in targets.chunks(agent::MAX_POLICY_MARK_VAULTS).enumerate() {
        // 承認の画面には、名前が出ず ID だけのことがある。
        let shown: Vec<_> = batch.iter().map(|v| names[&v.vault_id].as_str()).collect();
        notify(&format!(
            "毎回の承認を設定します: {}（承認ウィンドウが出たら、ID が同じことを確認してください）",
            shown.join("、")
        ));
        let applied = link
            .set_policy_from_marks(&owner, &account.tag, batch)
            .with_context(|| {
                format!("高機密の設定を反映できませんでした（{} 回目の反映）", i + 1)
            })?;
        remember_policy_marks(ctx, &account, batch, &applied)?;
        anyhow::ensure!(
            confirmed_version.is_none_or(|v| v == applied.previous_policy_version),
            "処理中に別の承認ポリシーが適用されました。取り込み前に同じコマンドで全対象を確認してください"
        );
        confirmed_version = Some(applied.policy_version);
        changed |= applied.applied;
    }
    if changed {
        println!(
            "対象の Vault で毎回の承認を確認しました（{} 件）。",
            targets.len()
        );
    } else {
        println!("対象の Vault はすべて毎回の承認になっています。");
    }
    Ok(())
}

fn remember_policy_marks(
    ctx: &Ctx,
    account: &Account,
    targets: &[agent::PolicyMarkVault],
    applied: &agent::AppliedPolicyMarks,
) -> anyhow::Result<()> {
    use crate::policy_marks::{PolicyChange, surviving_record};
    let saved = ctx.home.update_account(|disk| {
        disk.ensure_logged_in()?;
        anyhow::ensure!(
            disk.mode == Mode::Agent
                && disk.tag == account.tag
                && (account.account_id.is_none() || disk.account_id == account.account_id),
            "ログイン先が変わりました"
        );
        let change = PolicyChange::Marks {
            previous: applied.previous_policy_version,
        };
        let mut record = surviving_record(disk.policy_marks.take(), change).unwrap_or_else(|| {
            crate::state::PolicyMarks {
                version: applied.policy_version,
                partial: true,
                inherited_prompt: Default::default(),
                prompt: Default::default(),
                no_prompt: Default::default(),
                default_prompt: false,
            }
        });
        record.version = applied.policy_version;
        for target in targets {
            let id = &target.vault_id;
            record.no_prompt.remove(id);
            if applied.inherited_vaults.contains(id) {
                record.prompt.remove(id);
                record.inherited_prompt.insert(id.clone());
            } else {
                record.inherited_prompt.remove(id);
                record.prompt.insert(id.clone());
            }
        }
        disk.policy_marks = Some(record);
        Ok(())
    })?;
    anyhow::ensure!(saved.is_some(), "ログイン先が変わりました");
    Ok(())
}

/// `serk agent extension-vaults --add <Vault> --remove <Vault>`：ブラウザ拡張に鍵を渡す Vault を
/// 変える（ADR 0014 の 9-3。サービスモードだけ）。
///
/// `--add` の Vault は、ローカルキャッシュから ID・作成世代・鍵の世代・メタデータの暗号文を取る
/// （名前でも ID でも指せる）。`--remove` の Vault は、キャッシュにあれば ID に直し、無ければ指定された
/// 文字列をそのまま ID として送る（削除済みの Vault も外せるようにするため）。反映後のポリシーの
/// 版番号を表示する。
pub fn agent_set_extension_vaults(
    ctx: &Ctx,
    add: &[String],
    remove: &[String],
    json: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !add.is_empty() || !remove.is_empty(),
        "--add か --remove のどちらかを指定してください（拡張機能で使う Vault を追加・解除する）"
    );
    let account = ctx.home.account()?;
    let mut link = agent::open_link(ctx.caller.clone(), None, || {
        Err(AgentError::ServiceModeOnly("拡張機能で使う Vault の変更").into())
    })?;
    let cache = cache_for_read(ctx, &account)?;
    let store =
        crate::store::Store::new(cache, open_keys(ctx, &account)?).with_home(ctx.home.clone());
    let owner = account.server_account();
    anyhow::ensure!(add.is_empty() || owner.is_some(), "{ACCOUNT_UNKNOWN}");
    let mut adds = Vec::with_capacity(add.len());
    for target in add {
        let vault = store.vault(Some(target))?;
        keys::check_vault_epoch(Some(&ctx.home), &vault)?;
        adds.push(agent::ExtensionVaultAddArg {
            vault_id: vault.id.clone(),
            generation: u64::try_from(vault.generation)?,
            key_epoch: u64::try_from(vault.key_epoch)?,
            metadata_ciphertext: vault.encrypted_metadata.clone(),
        });
    }
    let mut removes = Vec::with_capacity(remove.len());
    for target in remove {
        let id = match store.vault(Some(target)) {
            Ok(vault) => vault.id,
            // キャッシュに無い Vault（削除済みなど）は、指定された文字列を ID として送る。
            Err(e)
                if matches!(
                    e.downcast_ref::<crate::store::LookupError>(),
                    Some(crate::store::LookupError::NoVault { .. })
                ) =>
            {
                target.clone()
            }
            Err(e) => return Err(e),
        };
        removes.push(id);
    }
    let result = link.set_extension_vaults(owner.as_ref(), &adds, &removes)?;
    let version = result.policy_version;
    if result.applied {
        drop_outdated_marks(ctx, version)?;
    }
    if json {
        println!("{}", serde_json::json!({ "policy_version": version }));
    } else {
        println!("拡張機能で使う Vault を変更しました（ポリシーのバージョン {version}）。");
    }
    Ok(())
}

/// 印とポリシーのずれを、利用者に出す文にする（[`crate::policy_marks::drift`]）。
fn policy_drift_lines(
    record: Option<&crate::state::PolicyMarks>,
    current: Option<u64>,
    vaults: &[VaultMark],
) -> Vec<String> {
    use crate::policy_marks::{Drift, apply_command, check_commands, named};
    let marks: Vec<(String, Option<bool>)> =
        vaults.iter().map(|(id, _, m)| (id.clone(), *m)).collect();
    let names = |ids: &[String]| {
        ids.iter()
            .map(|id| {
                vaults
                    .iter()
                    .find(|(v, _, _)| v == id)
                    .map_or_else(|| id.clone(), |(_, l, _)| named(l, id))
            })
            .collect::<Vec<_>>()
            .join("、")
    };
    let fix = |ids: &[String]| format!("`{}` を実行してください", apply_command(ids));
    const MAY_BE_OPEN: &str = "警告: 高機密の Vault が守られていない可能性があります";
    crate::policy_marks::drift(record, current, &marks)
        .into_iter()
        .map(|d| match d {
            Drift::NoPolicy(ids) => format!(
                "警告: 高機密の Vault が、承認なしで読める状態です: {}。{}",
                names(&ids),
                fix(&ids)
            ),
            Drift::NotApplied(ids) | Drift::Unverified(ids) => format!(
                "{MAY_BE_OPEN}: {}。毎回の承認を確認していません。{}",
                names(&ids),
                fix(&ids)
            ),
            Drift::PolicyChanged {
                recorded,
                current,
                marked,
            } => {
                let changed = format!(
                    "高機密の設定からポリシーを作ったバージョン {recorded} のあとに、ポリシーが変わりました（今はバージョン {current}）"
                );
                if marked.is_empty() {
                    format!("注意: {changed}")
                } else {
                    format!("{MAY_BE_OPEN}: {}。{changed}。{}", names(&marked), fix(&marked))
                }
            }
            Drift::MarkedButNotPrompted(ids) => format!(
                "警告: 高機密の Vault が、毎回の承認になっていません: {}。{}",
                names(&ids),
                fix(&ids)
            ),
            Drift::PromptedButNotMarked(ids) => format!(
                "注意: 高機密に設定していないのに、ポリシーで毎回の承認にしている Vault があります: {}。\
                 設定が意図せず解除されていれば `serk vault edit <vault> --sensitive` で設定し直してください\
                 （ポリシーは安全側のままです）",
                names(&ids)
            ),
            Drift::UnknownAndUnverified(ids) => format!(
                "警告: 高機密の設定と毎回の承認を確認できない Vault があります。守られていない可能性があります: {}。\
                 高機密の Vault なら、1 つずつ実行してください: {}",
                names(&ids),
                check_commands(&ids)
            ),
            Drift::Unknown(n) => format!(
                "注意: 高機密の設定が分からない Vault が {n} 個あります（毎回の承認にはなっています）"
            ),
        })
        .collect()
}

#[cfg(test)]
pub(crate) fn account_marks_for_tests(ctx: &Ctx) -> anyhow::Result<(Account, Vec<VaultMark>)> {
    account_marks(ctx, false)
}

#[cfg(test)]
pub(crate) fn policy_drift_lines_for_tests(
    record: Option<&crate::state::PolicyMarks>,
    current_version: u64,
    vaults: &[VaultMark],
) -> Vec<String> {
    policy_drift_lines(record, Some(current_version), vaults)
}

/// `serk agent status` に出す、印とポリシーのずれ。
///
/// この端末に鍵を預けていない Vault は、この端末のサービスからは読めないので入れない。
fn policy_drift(ctx: &Ctx, status: &agent::Status) -> anyhow::Result<Vec<String>> {
    let (account, mut vaults) = account_marks(ctx, false)?;
    if let Some(config) = &account.agent {
        vaults.retain(|(id, _, _)| config.stored.contains_key(id));
    }
    Ok(policy_drift_lines(
        account.policy_marks.as_ref(),
        status.applied_policy(),
        &vaults,
    ))
}

#[cfg(test)]
pub(crate) fn policy_drift_for_tests(ctx: &Ctx) -> anyhow::Result<Vec<String>> {
    let status = link_for(ctx, &ctx.home.account()?)?.status()?;
    policy_drift(ctx, &status)
}

/// サービスモードで解錠中なら、印とポリシーのずれを出す（`serk agent status`）。同期はせず、キャッシュと
/// 封印した印だけを見る。確かめられなければ、その旨だけを出して続ける（状態の表示は止めない）。
///
/// ポリシーが未承認のあいだは、エージェントはすべての Vault で毎回の承認を求める（安全側）ので照らさない。
fn print_policy_drift(ctx: &Ctx, link: &Link, status: &agent::Status) {
    if status.policy_version.is_none()
        || !link.is_service()
        || status.locked
        || status.policy_trusted == Some(false)
    {
        return;
    }
    match policy_drift(ctx, status) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
        }
        Err(e) => println!(
            "注意: 高機密の設定を読めないので、ポリシーとのずれを確認していません（{}）",
            e.root_cause()
        ),
    }
}

/// `serk agent status` / `ping` / `approve-policy`。
pub fn agent_command(ctx: &Ctx, what: &str) -> anyhow::Result<()> {
    let account = ctx.home.account()?;
    anyhow::ensure!(
        account.mode == Mode::Agent,
        "このアカウントは Windows サービスを使っていません（Linux の鍵束でロックを解除しています）"
    );
    let mut link = link_for(ctx, &account)?;
    match what {
        "ping" => {
            link.ping()?;
            println!(
                "{}は動いています。",
                if link.is_service() {
                    "Windows サービス"
                } else {
                    "user モードのエージェント"
                }
            );
            println!("{}", mode_line(&link));
        }
        "status" => {
            let s = link.status()?;
            println!(
                "locked={} policy_trusted={} keys={} unrestored={} expires_in_secs={} policy_version={}",
                s.locked,
                s.policy_trusted.map_or("null".into(), |b| b.to_string()),
                s.key_count,
                s.unrestored_keys,
                s.expires_in_secs.map_or("null".into(), |n| n.to_string()),
                s.policy_version.map_or("null".into(), |n| n.to_string())
            );
            println!("{}", mode_line(&link));
            policy_notice(s.policy_trusted);
            print_policy_drift(ctx, &link, &s);
        }
        "approve-policy" => {
            // 一覧に無い Vault を名前で出せるよう、端末鍵で暗号化した名前の一覧を添える
            let device = keys::device_key_id(&account.tag);
            let names = account
                .agent
                .as_ref()
                .and_then(|a| a.sealed_vault_names.as_deref())
                .map(|sealed| (device.as_str(), sealed));
            link.approve_policy(names, &[])?;
            println!("ポリシーを承認しました。");
        }
        _ => anyhow::bail!("不明な操作です"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_safe_browser_url;

    #[test]
    fn safe_browser_url_allows_https_and_loopback_http() {
        // `#` と `&` を含む URL も、ブラウザで開ける。
        assert!(is_safe_browser_url(
            "https://example.com/setup/creator-checkpoint#pair=abc&service=def"
        ));
        assert!(is_safe_browser_url(
            "http://127.0.0.1:8185/setup/creator-checkpoint#request=abc&register=1"
        ));
        assert!(is_safe_browser_url(
            "http://localhost:8185/login/approve#code=ABCD-EFGH"
        ));
        assert!(is_safe_browser_url("http://[::1]:8185/login/approve"));
        // ポートが無くてもよい。
        assert!(is_safe_browser_url("http://127.0.0.1/"));
        assert!(is_safe_browser_url("HTTPS://example.com/"));
    }

    #[test]
    fn safe_browser_url_rejects_other_schemes_hosts_and_characters() {
        // http はループバックだけ。
        assert!(!is_safe_browser_url("http://example.com/setup"));
        assert!(!is_safe_browser_url("http://127.0.0.1.evil.example/setup"));
        assert!(!is_safe_browser_url("http://localhost@evil.example/setup"));
        // 別のスキーム。
        assert!(!is_safe_browser_url("file:///C:/evil.exe"));
        assert!(!is_safe_browser_url("javascript:alert(1)"));
        // 制御文字・空白。
        assert!(!is_safe_browser_url("https://example.com/setup#pair=a b"));
        assert!(!is_safe_browser_url("https://example.com/setup\x1b[2J"));
        assert!(!is_safe_browser_url(
            "http://127.0.0.1:8185/setup\n#pair=abc"
        ));
        // 空やホスト無し。
        assert!(!is_safe_browser_url(""));
        assert!(!is_safe_browser_url("https://"));
        assert!(!is_safe_browser_url("example.com/setup"));
    }
}
