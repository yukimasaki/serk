//! アカウントの操作：`serk account password`・`serk account email`・`serk account delete`
//! （ADR 0016 の 2・3・5、段取り 5）と、解錠のときの `GET /account`（3-3）。
//!
//! どれもマスターパスワード（と、端末に保存していなければ Secret Key）を聞いて、サーバに今の
//! Auth Key を照らし直させる。パスキーを登録したアカウントは、サーバが step-up を求める（403
//! `step_up_required`）。CLI からは step-up できないので、WebUI に案内して止める（5-3）。
//! マスターパスワード・Secret Key・新しいパスワードは、端末に出さずに読み、引数にもエラーにも
//! 出さない。

use anyhow::Context as _;
use serk_core::{FirstStage, MasterKdfParams, SecretKey};
use zeroize::Zeroizing;

use crate::api::{AccountKeyRewrap, ApiError, PasswordChanged, VaultRewrap};
use crate::keyring;
use crate::masterkdf::{self, Masters, WrapKey};
use crate::session::{self, Ctx};
use crate::state::{Account, Cache, Home, KdfCandidate, MasterKdfDto, Mode};

mod restore;
pub use restore::restore_vault_creators;

/// パスキーを登録したアカウントで、サーバが step-up を求めたときの案内（ADR 0016 の 5-3）。
const USE_WEBUI: &str =
    "パスキーを登録したアカウントでは、WebUI のアカウントの設定で行ってください";

/// 前に印刷した緊急キットが古くなったことの案内（ADR 0016 の 4-1）。
const KIT_OUTDATED: &str = "前に印刷した緊急キットは古くなりました。WebUI の設定で新しく印刷し、古いものは処分してください。";

/// 変更をやり直す回数の上限（ほかの端末の変更で 409 になったとき）。
const ROUNDS: usize = 4;

/// エラーが、サーバの決まった応答（状態コードとエラーのコード）か。
fn status_code(e: &anyhow::Error) -> Option<(u16, String)> {
    e.downcast_ref::<ApiError>()
        .and_then(|a| Some((a.status()?, a.code()?.to_owned())))
}

/// 本人の確かめで断られたときの文。ほかのエラーはそのまま返す。
fn reauthentication_error(e: anyhow::Error) -> anyhow::Error {
    match status_code(&e) {
        Some((403, code)) if code == "step_up_required" => anyhow::anyhow!(USE_WEBUI),
        Some((403, code)) if code == "reauthentication_failed" => {
            anyhow::anyhow!("マスターパスワードか Secret Key が違います")
        }
        Some((409, code)) if code == "credentials_changed" => anyhow::anyhow!(
            "ほかの端末でマスターパスワードが変わりました。新しいパスワードでもう一度実行してください"
        ),
        _ => e,
    }
}

/// 結果が分からない失敗（通信の切断・サーバのエラー）か。サーバで変わったかもしれない。
fn uncertain(e: &anyhow::Error) -> bool {
    match e.downcast_ref::<ApiError>() {
        Some(ApiError::Connect { .. }) => true,
        Some(a) => a.status().is_some_and(|s| s >= 500),
        None => false,
    }
}

fn ensure_online(ctx: &Ctx) -> anyhow::Result<()> {
    anyhow::ensure!(!ctx.no_sync, "この操作にはサーバへの接続が要ります");
    Ok(())
}

/// 端末に保存した Secret Key（無ければ聞く）。
fn secret_key(ctx: &Ctx, account: &Account) -> anyhow::Result<SecretKey> {
    // serk-cli の最低の Rust の版（1.85）では let チェーンを使えないので、入れ子にする。
    if account.mode == Mode::Keyring {
        if let Some(bytes) = keyring::get(&keyring::name(&account.tag, session::SECRET))? {
            return SecretKey::from_slice(&bytes)
                .map_err(|_| anyhow::anyhow!("鍵束の Secret Key が不正です"));
        }
    }
    session::read_secret_key(ctx)
}

/// 今のマスターパスワードを聞き、第 1 段・世代ごとの Master Key（キャッシュの Vault の鍵を取り出して
/// 確かめたもの）・Secret Key を返す。エージェントの形では、エージェントに封印した Secret Key を使う。
fn current_keys(
    ctx: &Ctx,
    account: &Account,
    cache: Cache,
) -> anyhow::Result<(FirstStage, Masters, SecretKey, Cache)> {
    match account.mode {
        Mode::Keyring => {
            let password = session::read_password(ctx, false)?;
            let sk = secret_key(ctx, account)?;
            session::masters_from(ctx, account, cache, password, sk)
        }
        Mode::Agent => {
            let mut link = session::link_for(ctx, account)?;
            session::agent_master(ctx, &mut link, account, cache, false)
        }
    }
}

/// サービスの署名公開鍵を登録する。登録する公開鍵は信頼済みのローカル IPC から取得する。
pub fn register_creator(ctx: &Ctx, initialize: bool) -> anyhow::Result<()> {
    update_creator_registry(ctx, Some(initialize), None)
}

/// 失効させる署名鍵と、依存する Vault があっても進めるか。
#[derive(Clone, Copy)]
struct Revoke<'a> {
    signer_id: &'a str,
    force: bool,
}

/// 一覧を更新して署名鍵を失効させる。
///
/// その鍵で作成した Vault が残っていれば、Vault を示して止まる。`force`（鍵が漏れたとき）なら、開けなく
/// なる Vault を示したうえで、本人の承認を新しく求めてから失効させる（ADR 0020）。
pub fn revoke_creator(ctx: &Ctx, signer_id: &str, force: bool) -> anyhow::Result<()> {
    update_creator_registry(ctx, None, Some(Revoke { signer_id, force }))
}

/// 利用者への注意（標準エラー）。
fn notice(text: &str) {
    eprintln!("{text}");
    #[cfg(test)]
    NOTICES.with(|n| n.borrow_mut().push(text.to_owned()));
}

#[cfg(test)]
thread_local! {
    /// [`notice`] が出した文。
    pub(crate) static NOTICES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// 署名鍵 `signer_id` の署名に依存する Vault（ID と、表示する名前）。名前を読めなければ ID を使う。
///
/// 同期した直後のキャッシュを渡す。
fn vaults_signed_by(
    home: &Home,
    masters: &Masters,
    cache: &Cache,
    signer_id: &str,
) -> Vec<(String, String)> {
    cache
        .vaults
        .values()
        .filter(|v| {
            serk_core::creator::SignedVaultWrap::parse(&v.wrapped_key)
                .is_ok_and(|signed| signed.signer_id == signer_id)
        })
        .map(|v| {
            let name = crate::keys::open_vault_key_any(Some(home), masters, v)
                .and_then(|key| crate::keys::decrypt_vault_name(&key, v))
                .ok();
            (v.id.clone(), vault_label(name, &v.id))
        })
        .collect()
}

/// 表示する Vault の名前（制御文字を落とす）と ID。名前を読めなければ ID だけ。
fn vault_label(name: Option<String>, id: &str) -> String {
    let name: String = name
        .iter()
        .flat_map(|name| name.chars())
        .filter(|c| !c.is_control())
        .collect();
    if name.trim().is_empty() {
        id.to_owned()
    } else {
        format!("{name}（{id}）")
    }
}

/// 失効の前の確認。失効を進めてよければ、開けなくなることを利用者が確かめた Vault の ID と、パスキーの
/// 承認で作ったセッション（パスキーのあるアカウント）を返す。
fn confirm_revocation(
    ctx: &Ctx,
    account: &Account,
    first: &FirstStage,
    sk: &SecretKey,
    masters: &Masters,
    revoke: Revoke<'_>,
) -> anyhow::Result<(Vec<String>, Option<session::OneTimeSession>)> {
    let home = &ctx.home;
    let verify = masterkdf::verify_with_first(first);
    let (cache, _) = session::sync_now_with(home, account, Some(&verify))
        .context("同期できないため、署名鍵を失効していません")?;
    let vaults = vaults_signed_by(home, masters, &cache, revoke.signer_id);
    let list: String = vaults
        .iter()
        .map(|(_, label)| format!("\n  - {label}"))
        .collect();
    if !revoke.force {
        // 承認でログインした端末では、CLI からローテーションできない。
        let rotate = if account.approval_login {
            "WebUI"
        } else {
            "`serk vault rotate-key <Vault>`"
        };
        anyhow::ensure!(
            vaults.is_empty(),
            "この署名鍵で作成した Vault が {} 個あります。失効すると開けなくなります。{list}\n\
             先に {rotate} で各 Vault の鍵をローテーションしてから、もう一度実行してください。\n\
             `--force` は、署名鍵が漏れたときだけ使用してください",
            vaults.len()
        );
    }
    if !vaults.is_empty() {
        notice(&format!(
            "警告: 署名鍵を失効すると、次の Vault が開けなくなります。{list}"
        ));
    }
    let approved = approve_registry_change(ctx, account, first, sk, !vaults.is_empty(), &REVOKE)?;
    Ok((vaults.into_iter().map(|(id, _)| id).collect(), approved))
}

/// 承認を求める操作の名前と、承認されなかったときの文。
struct ChangeWords {
    action: &'static str,
    not_done: &'static str,
}

const REVOKE: ChangeWords = ChangeWords {
    action: "失効",
    not_done: "署名鍵を失効していません",
};
const RESTORE: ChangeWords = ChangeWords {
    action: "復元",
    not_done: "署名鍵一覧を戻していません",
};

/// 一覧を変える前の、本人の承認。開けなくなる Vault がある（`loses_vaults`）か、パスキーのあるアカウント
/// なら、新しく求める。パスキーの承認で作ったセッションを返す。
fn approve_registry_change(
    ctx: &Ctx,
    account: &Account,
    first: &FirstStage,
    sk: &SecretKey,
    loses_vaults: bool,
    words: &ChangeWords,
) -> anyhow::Result<Option<session::OneTimeSession>> {
    let ChangeWords { action, not_done } = words;
    // パスキーのあるアカウントでは、サーバも承認を求める。前の承認は使い回さない。
    let passkeys = session::with_api(&ctx.home, account, |api| api.account())?.passkeys;
    if !loses_vaults && passkeys == 0 {
        return Ok(None);
    }
    let not_approved = format!("承認を完了できなかったため、{not_done}");
    if loses_vaults && account.mode == Mode::Agent {
        // 解錠中のエージェントは承認を求めない。ロックしてから解錠し、Windows Hello の承認を出す。
        notice(&format!(
            "{action}を続けるには、Windows Hello で承認してください。"
        ));
        let mut link = session::link_for(ctx, account)?;
        link.lock().context(not_approved.clone())?;
        let unlocked = link.unlock().with_context(|| {
            format!(
                "{not_approved}。\
                 エージェントはロックされています。`serk unlock` で解錠してください"
            )
        })?;
        anyhow::ensure!(!unlocked.already_unlocked, "{not_approved}");
    }
    if passkeys > 0 {
        notice(&format!(
            "{action}を続けるには、承認の画面でパスキーを使って承認してください。"
        ));
        return session::approve_with_passkey(ctx, account, first)
            .context(not_approved)
            .map(Some);
    }
    if account.mode == Mode::Keyring {
        notice(&format!(
            "{action}を続けるには、マスターパスワードをもう一度入力してください。"
        ));
        let password = session::read_password(ctx, false).context(not_approved)?;
        let again = session::first_stage(&account.kdf_params()?, &password, sk)?;
        anyhow::ensure!(
            *session::auth_key_b64(&again)? == *session::auth_key_b64(first)?,
            "マスターパスワードが違うため、{not_done}"
        );
    }
    Ok(None)
}

/// マスターパスワードで開いた Account Key。
struct OpenedAccount {
    first: FirstStage,
    sk: SecretKey,
    /// 開いたあとに読み直した端末の設定。
    current: Account,
    masters: Masters,
}

impl OpenedAccount {
    fn account_id(&self) -> anyhow::Result<&str> {
        self.current
            .account_id
            .as_deref()
            .context("アカウント ID を確認できません")
    }

    /// 今の Account Key の ID と鍵。
    fn account_key(&self) -> anyhow::Result<(&str, &serk_core::AccountKey)> {
        match self
            .masters
            .wrap_key(self.current.newest_known().generation)?
        {
            Some(WrapKey::Account { id, key }) => Ok((id, key)),
            _ => anyhow::bail!("アカウントの鍵を確認できません"),
        }
    }
}

/// マスターパスワードを聞き、Vault を復号せずに、Account Key の認証付きラップを解く。
fn open_account_key(ctx: &Ctx, initial: &Account) -> anyhow::Result<OpenedAccount> {
    let password = session::read_password(ctx, false)?;
    let sk = match initial.mode {
        Mode::Agent => {
            let mut link = session::link_for(ctx, initial)?;
            link.unlock()?;
            session::agent_secret_key(ctx, &mut link, initial, false)?
        }
        Mode::Keyring => secret_key(ctx, initial)?,
    };
    let first = session::first_stage(&initial.kdf_params()?, &password, &sk)?;
    drop(password);
    let verify = masterkdf::verify_with_first(&first);
    session::refresh_master_kdf_with(&ctx.home, Some(&verify))?;
    drop(verify);
    let current = ctx.home.account()?;
    let masters = Masters::derive(&first, &current)?;
    Ok(OpenedAccount {
        first,
        sk,
        current,
        masters,
    })
}

/// 一覧の更新を断られたときの文。`forced` は、開けなくなる Vault を確かめたうえでの失効か。
pub(crate) fn registry_update_error(e: anyhow::Error, forced: bool) -> anyhow::Error {
    match status_code(&e) {
        Some((409, code)) if code == "creator_key_in_use" => e.context(
            "確認のあとに、この署名鍵で Vault が作成されました。署名鍵を失効していません。もう一度実行してください",
        ),
        // `acknowledged_vaults` を知らない古いサーバ。
        Some((400, code)) if forced && code == "invalid_json" => e.context(
            "このサーバは `--force` に対応していません。署名鍵を失効していません。サーバを更新してから実行してください",
        ),
        _ => e,
    }
}

/// サーバを復元したときにすること。
const AFTER_RESTORE: &str = "サーバを復元した場合は、`serk account restore-vault-creators` を実行してください。\n\
     復元していない場合は、サーバの管理者に連絡してください";

/// 検証を断られた一覧が、このアカウントの鍵で認証した、確認値より前（か、復元のあとに別の変更をした
/// 同じ版）のものなら、その理由とすることを示すエラー。エラーの文を選ぶためだけに使う。
///
/// サーバが古い一覧を偽って返したときも、同じ文になる。
pub(crate) fn restored_registry_error(
    registry: &serk_core::creator::CreatorRegistry,
    key: &serk_core::AccountKey,
    pin: &serk_core::creator::CreatorRegistryPin,
) -> Option<anyhow::Error> {
    let own = registry.checkpoint().ok()?;
    registry
        .verify(key, &pin.account_id, &pin.account_key_id, &own)
        .ok()?;
    let reason = match own.version.cmp(&pin.version) {
        std::cmp::Ordering::Less => "より古くなっています",
        std::cmp::Ordering::Equal if own.digest != pin.digest => "と一致しません",
        _ => return None,
    };
    Some(anyhow::anyhow!(
        "サーバの署名鍵一覧（版 {}）が、この端末の確認値（版 {}）{reason}。\n{AFTER_RESTORE}",
        own.version,
        pin.version
    ))
}

/// `copy` で失効しているのに、`next` で失効になっていない（有効か、一覧に無い）署名鍵の ID。
///
/// 正しい更新では起きない。サーバは失効の取り消しと署名鍵の削除を断り、Account Key を作り直すと一覧の
/// Account Key の ID が変わる。
pub(crate) fn lost_revocations<'a>(
    copy: &'a serk_core::creator::CreatorRegistry,
    next: &serk_core::creator::CreatorRegistry,
) -> Vec<&'a str> {
    copy.signers
        .iter()
        .filter(|old| old.revoked)
        .filter(|old| {
            let mut same = next
                .signers
                .iter()
                .filter(|new| new.signer_id == old.signer_id || new.public_key == old.public_key)
                .peekable();
            same.peek().is_none() || same.any(|new| !new.revoked)
        })
        .map(|old| old.signer_id.as_str())
        .collect()
}

/// この端末で確かめた失効が消えた一覧を、版が新しくても受け入れない（#401）。確認値と写しを進める前と、
/// 一覧を使う前に通す。
///
/// 確認値より古い版は、確認値との照合で断る（同期の前のキャッシュのこともある）ので、ここでは見ない。
/// 写しの MAC は見ない。写しは、確認値と同じ中身のときだけ書くが、そのとき MAC を確かめられないことが
/// ある（Account Key が無い）。サーバは MAC だけを変えて返せるので、合わない写しを外すと、検査を通り抜け
/// られる。同じ OS ユーザーのコードが書き換えた写しとは見分けられず、そのときは止まる側に倒れる。写しの版も使わない（大きい版を書くだけで、
/// 検査を外せるため）。
pub(crate) fn ensure_revocations_kept(
    home: &Home,
    registry: &serk_core::creator::CreatorRegistry,
) -> anyhow::Result<()> {
    let Some(copy) = home.last_creator_registry(&registry.account_id, &registry.account_key_id)
    else {
        return Ok(());
    };
    let is_older = home.creator_pin()?.is_some_and(|pin| {
        pin.account_id == registry.account_id
            && pin.account_key_id == registry.account_key_id
            && registry.version < pin.version
    });
    if is_older {
        return Ok(());
    }
    let lost = lost_revocations(&copy, registry);
    anyhow::ensure!(
        lost.is_empty(),
        "サーバの署名鍵一覧（版 {}）で、この端末で失効を確認した署名鍵が、失効になっていません（{}）。\n{AFTER_RESTORE}",
        registry.version,
        lost.join("、")
    );
    Ok(())
}

/// 登録し終えた一覧をキャッシュに入れる。失敗しても、登録は済んでいるので知らせるだけにする。
fn note_registered(home: &Home, registry: &serk_core::creator::CreatorRegistry) {
    if let Err(e) = home.cache_creator_registry(registry) {
        eprintln!(
            "警告: 署名鍵一覧をキャッシュに保存できませんでした（{e:#}）。`serk sync` を実行してください"
        );
    }
}

fn update_creator_registry(
    ctx: &Ctx,
    initialize: Option<bool>,
    revoke: Option<Revoke<'_>>,
) -> anyhow::Result<()> {
    use serk_core::creator::{CreatorRegistry, CreatorSigner, verify_enrollment_proof};

    ensure_online(ctx)?;
    let home = &ctx.home;
    track_account_id(home, false)?;
    let initial = home.account()?;
    initial.ensure_logged_in()?;
    let opened = open_account_key(ctx, &initial)?;
    let account_id = opened.account_id()?;
    let (id, key) = opened.account_key()?;
    let OpenedAccount {
        first,
        sk,
        current,
        masters,
    } = &opened;
    let remote = session::with_api(home, current, |api| api.creator_registry())?;
    let mut registry = match remote {
        Some(registry) => {
            if initialize == Some(true) {
                let pending = home
                    .creator_pending()?
                    .context("署名鍵一覧は登録済みです")?;
                anyhow::ensure!(
                    registry.checkpoint()? == pending,
                    "保留中の署名鍵一覧が一致しません"
                );
                registry.verify(key, account_id, id, &pending)?;
                home.save_creator_pin(&pending, true)?;
                home.remember_creator_registry(&registry);
                home.clear_creator_pending(&pending)?;
                println!("{}", serde_json::to_string(&pending)?);
                return Ok(());
            }
            let pin = home
                .creator_pin()?
                .context("署名鍵一覧の確認値をインポートしてください")?;
            // 常駐サービスの控えが端末の確認値より新しければ、そちらとも照らす。
            if let Some(service) = session::service_creator_checkpoint(ctx, current)? {
                registry
                    .verify(key, account_id, id, &service)
                    .map_err(|e| {
                        let e = restored_registry_error(&registry, key, &service)
                            .unwrap_or_else(|| e.into());
                        if revoke.is_some() {
                            e.context("署名鍵を失効していません")
                        } else {
                            e
                        }
                    })?;
            }
            // このあと止まっても、確かめた版は残す（前の一覧に戻されたことに気づけるように）。
            let verified = registry
                .verify(key, account_id, id, &pin)
                .map_err(|e| {
                    let e =
                        restored_registry_error(&registry, key, &pin).unwrap_or_else(|| e.into());
                    if revoke.is_some() {
                        e.context("署名鍵を失効していません")
                    } else {
                        e
                    }
                })?
                .pin;
            ensure_revocations_kept(home, &registry).map_err(|e| {
                if revoke.is_some() {
                    e.context("署名鍵を失効していません")
                } else {
                    e
                }
            })?;
            home.save_creator_pin(&verified, false)?;
            home.remember_creator_registry(&registry);
            registry
        }
        None => {
            let old = home.creator_pin()?;
            anyhow::ensure!(
                initialize == Some(true)
                    && old
                        .as_ref()
                        .is_none_or(|pin| pin.account_id == account_id && pin.account_key_id != id),
                "サーバに署名鍵一覧がありません。{AFTER_RESTORE}"
            );
            CreatorRegistry {
                account_id: account_id.to_owned(),
                account_key_id: id.to_owned(),
                version: 0,
                signers: Vec::new(),
                mac: String::new(),
            }
        }
    };
    let mut acknowledged = Vec::new();
    let mut approved = None;
    if let Some(revoke) = revoke {
        let known: String = registry
            .signers
            .iter()
            .map(|s| {
                let state = if s.revoked { "（失効済み）" } else { "" };
                format!("\n  - {}{state}", s.signer_id)
            })
            .collect();
        let signer = registry
            .signers
            .iter_mut()
            .find(|entry| entry.signer_id == revoke.signer_id)
            .with_context(|| format!("署名鍵が見つかりません。登録済みの署名鍵:{known}"))?;
        anyhow::ensure!(!signer.revoked, "この署名鍵は失効済みです");
        (acknowledged, approved) = confirm_revocation(ctx, current, first, sk, masters, revoke)?;
        signer.revoked = true;
    } else {
        anyhow::ensure!(
            current.mode == Mode::Agent,
            "署名鍵の登録は Windows 常駐サービスで行います"
        );
        let mut link = session::link_for(ctx, current)?;
        let mut nonce = [0; 32];
        getrandom::getrandom(&mut nonce)
            .map_err(|_| anyhow::anyhow!("乱数の取得に失敗しました"))?;
        let enrolled = link.creator_enrollment(account_id, &nonce)?;
        verify_enrollment_proof(account_id, &nonce, &enrolled.public_key, &enrolled.proof)?;
        let signer = CreatorSigner {
            signer_id: enrolled.signer_id,
            service_id: enrolled.service_id,
            public_key: enrolled.public_key,
            revoked: false,
        };
        registry
            .register(signer)
            .context("署名鍵を登録できません")?;
    }

    registry.version = registry
        .version
        .checked_add(1)
        .context("署名鍵一覧の版が上限に達しました")?;
    let pin = registry.authenticate(key)?;
    let auth = session::auth_key_b64(first)?;
    if initialize == Some(true) {
        home.save_creator_pending(&pin)?;
    }
    let put = |api: &mut crate::api::Authed<'_>| {
        api.put_creator_registry(&registry, &auth, &acknowledged)
    };
    let confirmed = match approved.as_mut() {
        Some(session) => session.call(put),
        None => session::with_api(home, current, put),
    }
    .map_err(|e| registry_update_error(e, !acknowledged.is_empty()))?;
    // 承認で作ったセッションは、更新を終えたらすぐに失効させる。
    drop(approved);
    anyhow::ensure!(confirmed == registry, "登録した署名鍵一覧を確認できません");
    home.save_creator_pin(&pin, initialize == Some(true))?;
    home.remember_creator_registry(&registry);
    note_registered(home, &registry);
    if initialize == Some(true) {
        home.clear_creator_pending(&pin)?;
    }
    println!("{}", serde_json::to_string(&pin)?);
    Ok(())
}

/// `serk account list-vault-creators`：登録済みの署名鍵を、端末の名前・日時・Vault の数と一緒に出す。
///
/// 一覧そのもの（MAC で認証する JSON）は、ローカルの確認値と版・ダイジェストを比べて巻き戻しを
/// 断る。MAC の検証には Account Key が要るので、そちらは失効のコマンドで行う。
pub fn list_creator_keys(ctx: &Ctx, json: bool) -> anyhow::Result<()> {
    let rows = creator_signer_rows(ctx)?;
    if json {
        let list = crate::api::CreatorSignerList { signers: rows };
        println!("{}", serde_json::to_string(&list)?);
        return Ok(());
    }
    if rows.is_empty() {
        eprintln!("署名鍵は登録されていません。");
        return Ok(());
    }
    for s in &rows {
        println!("{}", signer_line(s));
    }
    // 署名鍵の ID・公開鍵・状態は MAC で認証する一覧の内容だが、名前と日時はサーバの記録。
    eprintln!(
        "端末の名前と日時はサーバの記録で、認証されていません。失効のコマンドは署名鍵一覧の MAC を確かめます。"
    );
    Ok(())
}

/// 一覧の 1 行（人が読む形）。
///
/// 端末の名前はサーバの応答なので、制御文字（タブを含む）を落として 1 行に収める。
pub(crate) fn signer_line(s: &crate::api::CreatorSignerInfo) -> String {
    let name: String = s.device_name.chars().filter(|c| !c.is_control()).collect();
    let name = name.trim();
    let name = if name.is_empty() { "不明" } else { name };
    let registered = s
        .registered_at
        .map_or_else(|| "不明".to_owned(), crate::items::format_time);
    let state = match (s.revoked, s.revoked_at) {
        (false, _) => "有効".to_owned(),
        (true, Some(at)) => format!("失効済み（{}）", crate::items::format_time(at)),
        (true, None) => "失効済み".to_owned(),
    };
    format!(
        "{}\t{}\t{}\t{}\tVault {} 件",
        s.signer_id, name, registered, state, s.vault_count
    )
}

/// 一覧の取り寄せ。サーバの一覧を、ローカルの確認値と版・ダイジェストで照らしてから返す。
pub(crate) fn creator_signer_rows(ctx: &Ctx) -> anyhow::Result<Vec<crate::api::CreatorSignerInfo>> {
    ensure_online(ctx)?;
    let home = &ctx.home;
    let account = home.account()?;
    account.ensure_logged_in()?;
    let registry = session::with_api(home, &account, |api| api.creator_registry())?;
    let pin = home.creator_pin()?;
    // 確認値があるのに一覧が無いのは、最も極端な巻き戻し（事実上の版 0）。表示のコマンドでも止める
    // （ADR 0020：既知の版より古い一覧は断る）。
    anyhow::ensure!(
        registry.is_some() || pin.is_none(),
        "署名鍵一覧がサーバにありません。確認値（版 {}）より前の状態に戻されている可能性があります。\n{AFTER_RESTORE}",
        pin.as_ref().map_or(0, |pin| pin.version)
    );
    if let (Some(registry), Some(pin)) = (&registry, &pin) {
        anyhow::ensure!(
            registry.version >= pin.version,
            "署名鍵一覧が、この端末の確認値（版 {}）より古い版（{}）です。\n{AFTER_RESTORE}",
            pin.version,
            registry.version
        );
        if registry.version == pin.version {
            anyhow::ensure!(
                registry.checkpoint()?.digest == pin.digest,
                "署名鍵一覧の内容が、この端末の確認値と一致しません。登録や失効をしないでください。\n{AFTER_RESTORE}"
            );
        }
    }
    if let Some(registry) = &registry {
        ensure_revocations_kept(home, registry)?;
    }
    let list = session::with_api(home, &account, |api| api.creator_signers()).map_err(|e| {
        match status_code(&e) {
            Some((404, _)) => anyhow::anyhow!(
                "このサーバは署名鍵の一覧に対応していません。サーバを更新してください"
            ),
            _ => e,
        }
    })?;
    Ok(list.signers)
}

/// 今のマスターパスワードから作った Auth Key（メールアドレスの変更と削除。照らすのはサーバ）。
fn current_auth_key(ctx: &Ctx, account: &Account) -> anyhow::Result<Zeroizing<String>> {
    let first = match account.mode {
        Mode::Keyring => {
            let password = session::read_password(ctx, false)?;
            let sk = secret_key(ctx, account)?;
            session::first_stage(&account.kdf_params()?, &password, &sk)?
        }
        Mode::Agent => {
            let mut link = session::link_for(ctx, account)?;
            session::agent_master(ctx, &mut link, account, ctx.home.load_cache()?, false)?.0
        }
    };
    session::auth_key_b64(&first)
}

fn read_new_password(ctx: &Ctx) -> anyhow::Result<Zeroizing<String>> {
    let pw = ctx.prompter.hidden("新しいマスターパスワード: ")?;
    anyhow::ensure!(!pw.is_empty(), "マスターパスワードが空です");
    let again = ctx.prompter.hidden("新しいマスターパスワード（確認）: ")?;
    anyhow::ensure!(*pw == *again, "確認のマスターパスワードが一致しません");
    Ok(pw)
}

/// パスワードを変えたあとの第 2 段のコスト（ADR 0016 の 2-2 の表）。目標があれば目標、無ければ
/// 今のコスト、v1 なら `serk-core` の第 2 段の下限。
fn new_master_cost(state: &crate::api::MasterKdfState) -> anyhow::Result<serk_core::KdfCost> {
    let cost = match (&state.master_kdf_target, &state.master_kdf) {
        (Some(target), _) => target.cost(),
        (None, Some(current)) => current.cost(),
        (None, None) => serk_core::kdf::MASTER_COST_MIN,
    };
    masterkdf::check_master(&cost)?;
    Ok(cost)
}

/// パスワードの変更を送る。1 つの本文に収まらなければ、先のまとまりを預けてから確定する。
/// 版 2（`account_key` がある）では Vault のラップが無いので、預けずに確定だけを送る。
fn send_change(
    home: &Home,
    account: &Account,
    keys: (&str, &str),
    expected: i64,
    dto: &MasterKdfDto,
    rewraps: &[VaultRewrap],
    account_key: Option<&AccountKeyRewrap>,
) -> anyhow::Result<PasswordChanged> {
    let chunks = session::split_rewraps(rewraps, session::SWITCH_BODY_LIMIT)?;
    let (last, staged) = chunks.split_last().context("変更の本文を作れません")?;
    for chunk in staged {
        session::with_api(home, account, |api| {
            api.stage_password_vaults(expected, dto, chunk)
        })?;
    }
    session::with_api(home, account, |api| {
        api.change_password(keys.0, keys.1, expected, dto, last, account_key)
    })
}

/// `serk account password`：マスターパスワードを変える（ADR 0016 の 2-6）。
///
/// 1. 最後のページまで同期し、今のパスワードで全 Vault の Vault Key を取り出せることを確かめる
/// 2. 新しいパスワード（2 回）で第 1 段と、2-2 の第 2 段を導出し、全 Vault の Vault Key をラップし直して
///    取り出して確かめる。鍵の階層の版 2 のアカウントでは、Vault のラップは送らず、Account Key を
///    新しい Master Key で包み直して確かめる（ADR 0017 の 1。一時保存は使わない）
/// 3. 新しい第 2 段のパラメータを `kdf_candidate` に書いてから送る（パスワードはどこにも書かない）
/// 4. 成功したら、新しいセッションに入れ替え、候補を `kdf_known` に新しい世代として移す。鍵束には、
///    新しい世代の Master Key を足し、古い世代の Master Key はキャッシュを保存するまで残す。同期して
///    キャッシュを保存できたら、古い世代を消す
/// 5. 409（ほかの端末の変更）なら候補を捨て、同期し直してやり直す。結果が分からなければ候補を残す
pub fn password(ctx: &Ctx) -> anyhow::Result<()> {
    ensure_online(ctx)?;
    let home = &ctx.home;
    let account = home.account()?;
    account.ensure_logged_in()?;
    anyhow::ensure!(!account.approval_login, "{}", session::USE_WEBUI);
    masterkdf::check_base(&account.kdf_params()?)?;
    let mut state = session::refresh_master_kdf(home)?;
    let (cache, _) = session::sync_now(home, &home.account()?)?;
    let account = home.account()?;
    let (first, mut masters, sk, mut cache) = current_keys(ctx, &account, cache)?;
    let new_password = read_new_password(ctx)?;
    let new_first = session::first_stage(&account.kdf_params()?, &new_password, &sk)?;
    drop(new_password);
    let current_auth = session::auth_key_b64(&first)?;
    let new_auth = session::auth_key_b64(&new_first)?;

    for _ in 0..ROUNDS {
        let params = MasterKdfParams::generate(new_master_cost(&state)?)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let new_master = new_first
            .master_key_v2(&params)
            .map_err(|e| anyhow::anyhow!("鍵を導出できません: {e}"))?;
        let expected = state.master_key_generation;
        let (rewraps, account_key) =
            session::rewrap_for_new_master(home, &masters, expected, &new_master, &cache)?;
        // 版 2 では、新しい世代の鍵束に入れる Account Key の写しを、送る前に取っておく（確定のあとに
        // 失敗しないように）。
        let new_account = match (&account_key, masters.wrap_key(expected)?) {
            (Some(_), Some(WrapKey::Account { id, key })) => Some((id.to_owned(), key.clone())),
            _ => None,
        };
        let dto = masterkdf::dto_of(&params);
        // 送る前に候補を書く（送ったあとに落ちても、次の解錠で候補を試せる。ADR 0012 の 6-1）。
        home.update_master_kdf(|a| {
            // 版 2 では、新しい Master Key で包んだ Account Key も控える（応答が届かなくても、オフラインで
            // 新しいパスワードから Account Key を開けるように）。
            a.kdf_candidate = Some(
                KdfCandidate::v1(expected, dto.clone()).with_account_key(account_key.as_ref()),
            );
            Ok(())
        })?;
        let account = home.account()?;
        match send_change(
            home,
            &account,
            (&current_auth, &new_auth),
            expected,
            &dto,
            &rewraps,
            account_key.as_ref(),
        ) {
            Ok(changed) => {
                return finish_password(
                    ctx,
                    &account,
                    changed,
                    expected,
                    dto,
                    account_key,
                    (new_master, new_account),
                    masters,
                    &new_first,
                );
            }
            Err(e) => match status_code(&e) {
                // コミットされなかった。サーバの値を取り直し（候補は捨てる）、同期し直してやり直す。
                Some((409, code))
                    if matches!(
                        code.as_str(),
                        "version_conflict"
                            | "master_key_changed"
                            | "kdf_target_changed"
                            | "key_hierarchy_changed"
                            | "account_key_changed"
                    ) =>
                {
                    state = session::refresh_master_kdf(home)?;
                    cache = session::sync_now(home, &home.account()?)?.0;
                    masters = Masters::derive(&first, &home.account()?)?;
                }
                Some((409, code)) if code == "rotation_pending" => {
                    session::refresh_master_kdf(home)?;
                    return Err(anyhow::anyhow!(
                        "Vault の鍵のローテーションが途中です。`serk vault rotate-key <vault>` で終えるか `--abort` で取りやめてから、パスワードを変えてください"
                    ));
                }
                Some((400..=499, _)) => {
                    // 断られた（コミットされていない）。候補を捨てる。
                    let _ = session::refresh_master_kdf(home);
                    return Err(reauthentication_error(e));
                }
                _ => {
                    // 結果が分からない。候補は残す（次のログインと解錠で、サーバの値と比べて片付ける）。
                    return Err(e.context(
                        "パスワードの変更が済んだか確かめられませんでした。新しいパスワードで `serk login` し、通らなければ変更する前のパスワードでログインしてください",
                    ));
                }
            },
        }
    }
    anyhow::bail!(
        "ほかの端末の変更が続いたので、パスワードを変えられませんでした。もう一度実行してください"
    )
}

/// パスワードの変更が成功したあと（ADR 0016 の 2-6 の 4）。
#[allow(clippy::too_many_arguments)]
fn finish_password(
    ctx: &Ctx,
    account: &Account,
    changed: PasswordChanged,
    expected: i64,
    dto: MasterKdfDto,
    account_key: Option<AccountKeyRewrap>,
    (new_master, new_account): (
        serk_core::MasterKey,
        Option<(String, serk_core::AccountKey)>,
    ),
    old_masters: Masters,
    new_first: &FirstStage,
) -> anyhow::Result<()> {
    let home = &ctx.home;
    // 元のセッションはサーバが失効させた。受け取った新しいセッションに入れ替える。
    home.save_session(&changed.session)?;
    let generation = changed.master_key_generation;
    anyhow::ensure!(
        generation == expected + 1,
        "サーバの応答の世代（{generation}）が、送った世代（{expected}）の次ではありません"
    );
    // 版 2 では、新しい世代の Master Key で包んだ Account Key も控える（オフラインで開くため）。
    let v2 = account_key.is_some();
    home.update_master_kdf(|a| {
        a.kdf_known = a.known_generations();
        a.kdf_known.push(session::new_generation(
            generation,
            dto,
            account_key.as_ref(),
        ));
        a.kdf_known.sort_by_key(|x| std::cmp::Reverse(x.generation));
        a.kdf_candidate = None;
        Ok(())
    })?;
    // 鍵束には、新しい世代の Master Key と、キャッシュを読むための古い世代の Master Key を置く
    // （新しいパスワードから古い Master Key は導出できない）。エージェントに預けた Vault Key は
    // 変わらないので、預け直さない。
    let put = |masters: &Masters| -> anyhow::Result<()> {
        if account.mode == Mode::Keyring {
            keyring::put_master(
                home,
                &account.tag,
                &masters.encode(),
                session::DEFAULT_UNLOCK_SECS,
            )?;
        }
        Ok(())
    };
    put(&old_masters.with_newer(generation, new_master, new_account))?;
    println!("マスターパスワードを変更しました。");
    println!("{KIT_OUTDATED}");
    // 新しいラップのキャッシュを保存し、保存できたら古い世代を消す（`sync_now`）。
    match session::sync_now(home, &home.account()?) {
        Ok(_) => put(&Masters::derive(new_first, &home.account()?)?)?,
        // 版 2 では、Vault のラップは変わらず、新しい世代の控えで Account Key を開けるので、オフラインでも
        // 新しいパスワードで開ける（古い世代の控えが残るあいだは、変更する前のパスワードでも開く）。
        Err(e) if v2 => eprintln!(
            "警告: 変更のあとの同期に失敗しました（{}）。`serk sync` を実行してください",
            e.root_cause()
        ),
        Err(e) => eprintln!(
            "警告: サーバではパスワードを変えました。この端末のキャッシュは、次の同期で新しくなります。それまでオフラインでは変更する前のパスワードで開きます（{}）",
            e.root_cause()
        ),
    }
    Ok(())
}

/// `serk account email <新しいメールアドレス>`（ADR 0016 の 3）。鍵とセッションは変わらない。
pub fn email(ctx: &Ctx, new_email: &str) -> anyhow::Result<()> {
    ensure_online(ctx)?;
    let home = &ctx.home;
    let account = home.account()?;
    account.ensure_logged_in()?;
    anyhow::ensure!(!account.approval_login, "{}", session::USE_WEBUI);
    let auth = current_auth_key(ctx, &account)?;
    let email = session::with_api(home, &account, |api| api.change_email(&auth, new_email))
        .map_err(reauthentication_error)?;
    // `tag`（鍵束とエージェントの鍵の名前）は作り直さない（3-3）。
    home.update_master_kdf(|a| {
        a.email.clone_from(&email);
        Ok(())
    })?;
    println!("メールアドレスを {email} に変更しました。");
    println!("{KIT_OUTDATED}");
    Ok(())
}

/// `serk account delete`（ADR 0016 の 5）。メールアドレスを打たせて確かめてから消す。成功したら、
/// この端末の記録（`account.json`・セッション・キャッシュ・確認済みの版番号・鍵束の鍵・エージェントに
/// 預けた鍵）も消す。
pub fn delete(ctx: &Ctx) -> anyhow::Result<()> {
    ensure_online(ctx)?;
    let home = &ctx.home;
    let account = home.account()?;
    account.ensure_logged_in()?;
    anyhow::ensure!(!account.approval_login, "{}", session::USE_WEBUI);
    eprintln!(
        "アカウント {} と、すべての Vault・アイテム・履歴を削除します。元に戻せません。",
        account.email
    );
    let typed = ctx
        .prompter
        .visible("確認のため、メールアドレスを入力してください: ")?;
    anyhow::ensure!(
        typed.trim().eq_ignore_ascii_case(&account.email),
        "メールアドレスが一致しないので、削除しませんでした"
    );
    let auth = current_auth_key(ctx, &account)?;
    match session::with_api(home, &account, |api| api.delete_account(&auth)) {
        Ok(()) => {
            // サーバのセッションはもう無い。ログアウトを送らずに、端末の記録を消す。
            home.remove_session()?;
            let (_, failed, problems) = session::purge_steps(ctx, true)?;
            println!("アカウントを削除しました。");
            for p in problems.iter().chain(&failed) {
                eprintln!("警告: {p}");
            }
            Ok(())
        }
        Err(e) if uncertain(&e) => Err(e.context(
            "アカウントの削除が済んだか確かめられませんでした。消えていなければ、もう一度 `serk account delete` を実行できます。\
             ログインやこの操作が 401 で断られても、削除が済んだ根拠にはなりません。\
             この端末のセッションと鍵だけを消すには `serk logout` を実行してください（データの巻き戻しを見つける記録は残ります。\
             `serk purge` はその記録も消します）",
        )),
        Err(e) => Err(reauthentication_error(e)),
    }
}

/// オンラインで解錠したときに `GET /account` を呼び、アカウントの ID を `account.json` に控え、
/// メールアドレスが変わっていれば書き換える（ADR 0016 の 3-3）。
///
/// - 控えが無ければ控える。`fresh` なら（ログインの直後）、控えを今の値に置き換える
/// - 控えと違う ID が返ったら、同期を止める（サーバが別のアカウントを返している。巻き戻しを
///   見逃さないため）
/// - `GET /account` の無い古いサーバ（404）では、何もしない
pub fn track_account_id(home: &Home, fresh: bool) -> anyhow::Result<()> {
    let account = home.account()?;
    let info = match session::with_api(home, &account, |api| api.account()) {
        Ok(info) => info,
        Err(e) if matches!(status_code(&e), Some((404, _))) => return Ok(()),
        // 一時的な失敗では止めない（違う ID が返ったときだけ止める）。
        Err(e) => {
            eprintln!(
                "警告: サーバのアカウントの情報を取れませんでした（{}）",
                e.root_cause()
            );
            return Ok(());
        }
    };
    note_account(home, info, fresh, None).map(drop)
}

/// 鍵を預ける前の確かめで、応答を待つ時間の上限。
#[cfg(not(test))]
const CONFIRM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg(test)]
const CONFIRM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// アカウントの ID を取れなかったので、鍵を 1 つも預けていない（[`confirm_account_id`] のエラーの文）。
#[derive(Debug)]
pub(crate) struct Unconfirmed(&'static str);

impl std::fmt::Display for Unconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// エージェントに `account` の鍵を預ける前の確かめ。[`track_account_id`] と違い、取れなければ（古いサーバの
/// 404 も）止める。端末の設定が `account` のものでなくなっていても止める。確かめた ID を返す。
pub(crate) fn confirm_account_id(home: &Home, account: &Account) -> anyhow::Result<String> {
    ensure_unchanged(&home.account()?, account)?;
    let client = crate::api::Client::with_timeout(&account.server, CONFIRM_TIMEOUT);
    let info = session::with_api_client(home, &client, |api| api.account()).map_err(|e| {
        if matches!(status_code(&e), Some((404, _))) {
            // API の共通のヒント（ほかの端末で削除された、など）は当てはまらないので、付けない
            return anyhow::anyhow!("GET /account が 404 を返しました").context(Unconfirmed(
                "サーバでアカウントを確かめられないので、鍵を預けませんでした。サーバの serk を更新してください",
            ));
        }
        e.context(Unconfirmed(
            "アカウントを確かめられないので、鍵を預けませんでした。サーバへの接続を確かめてください",
        ))
    })?;
    note_account(home, info, false, Some(account))
}

/// ディスクの設定が、今も `account` のもので、ログイン中か。
fn ensure_unchanged(disk: &Account, account: &Account) -> anyhow::Result<()> {
    anyhow::ensure!(
        disk.tag == account.tag && disk.server == account.server && !disk.logged_out,
        "端末の設定が変わったので、鍵を預けませんでした。もう一度実行してください"
    );
    Ok(())
}

/// サーバの返したアカウントの情報を控える。違う ID なら（`fresh` でなければ）止める。`expected` があれば、
/// 端末の設定がそのアカウントのもののときだけ控える。ID を返す。
fn note_account(
    home: &Home,
    info: crate::api::AccountInfo,
    fresh: bool,
    expected: Option<&Account>,
) -> anyhow::Result<String> {
    let (_, notify) = home.update_master_kdf(|a| {
        if let Some(expected) = expected {
            ensure_unchanged(a, expected)?;
        }
        match &a.account_id {
            Some(id) if !fresh && *id != info.account_id => anyhow::bail!(
                "このサーバのアカウントが、前にログインしたものと違います（アカウントの ID が変わりました）。同期を止めました。\
                 アカウントを作り直したのなら、もう一度 `serk login` を実行してください。\
                 心当たりが無ければ、ログインし直す前に、サーバの管理者に確かめてください\
                 （違うアカウントにログインすると、この端末に預けた前のアカウントの鍵を引き継ぎません）"
            ),
            _ => a.set_account_id(info.account_id.clone()),
        }
        if a.email != info.email {
            a.email.clone_from(&info.email);
        }
        // まだこの端末で知らせていない、復旧キーでの再設定（ADR 0018 の 6）。
        let at = info
            .recovery_used_at
            .filter(|at| (0..=crate::api::MAX_TIME_MS).contains(at))
            .filter(|at| a.recovery_notified.get(&info.account_id) < Some(at));
        if let Some(at) = at {
            a.recovery_notified.insert(info.account_id.clone(), at);
        }
        Ok(at)
    })?;
    if let Some(at) = notify {
        session::notify(&recovery_notice(at, info.recovery_used_device.as_deref()));
    }
    Ok(info.account_id)
}

/// 復旧キーで再設定されたことの知らせ（WebUI と同じ文言）。端末の名前はサーバが返す値なので、制御文字を
/// 落として出す。
fn recovery_notice(at: i64, device: Option<&str>) -> String {
    let at = crate::items::format_time(at);
    let device: String = device
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let device = device.trim();
    if device.is_empty() {
        format!("{at} に、復旧キーでマスターパスワードが再設定されました。")
    } else {
        format!("{at} に {device} から、復旧キーでマスターパスワードが再設定されました。")
    }
}

#[cfg(test)]
thread_local! {
    /// テストだけ：Account Key の作り直しで、この数の Vault をローテーションしたら止める（途中で止まった）。
    pub(crate) static STOP_ROTATION_AFTER: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
    /// テストだけ：作り直しの確定の応答を捨てる（1 = 捨てて状態は取り直せる、2 = 取り直しも失敗する）。
    pub(crate) static LOSE_FINALIZE: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// `serk account rotate-key`：Account Key を作り直す（ADR 0019）。`abort` なら取りやめる。
///
/// 1. 始める：新しい Account Key（保留）を今の Master Key で包んで送る。本人の確かめに今の Auth Key を
///    送る。パスキーのあるアカウントは step-up が要るので、WebUI に案内して止める（ADR 0016 の 5-3）
/// 2. 全 Vault の鍵をローテーションし（ADR 0013）、新しい Vault Key を保留の Account Key で包む。Vault
///    ごとの保留中のローテーションは続きから行う
/// 3. 確定する。確定で世代が進むので、新しい世代の控えに移り、キャッシュを保存したら古い控えを消す
///
/// 途中で止まったら、次の実行で `GET /account/master-kdf` の保留の欄から続ける。
pub fn rotate_key(ctx: &Ctx, abort: bool) -> anyhow::Result<()> {
    ensure_online(ctx)?;
    let home = &ctx.home;
    let account = home.account()?;
    account.ensure_logged_in()?;
    anyhow::ensure!(abort || !account.approval_login, "{}", session::USE_WEBUI);
    masterkdf::check_base(&account.kdf_params()?)?;
    // ほかの端末が作り直した Account Key は、パスワードから導出した鍵で確かめてから取り込むので、ここでは
    // サーバの状態を読むだけにする。
    let state = session::with_api(home, &account, |api| api.master_kdf())?;
    anyhow::ensure!(
        state.key_hierarchy == Some(2),
        "このアカウントはまだ Account Key を使っていません"
    );
    if abort {
        let id = state
            .pending_account_key_id
            .context("Account Key の作り直しは途中ではありません")?;
        session::with_api(home, &account, |api| api.abort_account_key_rotation(&id)).map_err(
            |e| match status_code(&e) {
                Some((409, code)) if code == "account_key_rotation_started" => anyhow::anyhow!(
                    "Vault の切り替えが始まっているので取りやめられません。`serk account rotate-key` で最後まで進めてください"
                ),
                _ => e,
            },
        )?;
        // 取りやめた保留の Account Key を、手元に保留の控えが無くても、捨てた ID に控える（サーバが出し
        // 直しても受け付けない）。
        home.update_master_kdf(|a| a.discard_account_key(&id))?;
        session::refresh_master_kdf(home)?;
        println!("Account Key の作り直しを取りやめました。");
        return Ok(());
    }
    let finalizing = account.finalizing_account_key_id.clone();
    let finished = finalizing.is_some() && state.account_key_id == finalizing;
    // 始めるときは、パスワードを聞く前に、パスキーの有無（WebUI に案内する）を確かめる。
    if !finished && state.pending_account_key_id.is_none() {
        let info = session::with_api(home, &account, |api| api.account())?;
        anyhow::ensure!(info.passkeys == 0, USE_WEBUI);
    }
    if !finished {
        let webui = session::with_api(home, &account, |api| {
            api.account_key_rotation_requires_webui()
        })?;
        anyhow::ensure!(
            !webui,
            "WebUI の［アカウントの鍵］から作り直しを開始・再開してください"
        );
    }
    let (first, _, _, _) = current_keys(ctx, &account, home.load_cache()?)?;
    let verify = masterkdf::verify_with_first(&first);
    let state = session::refresh_master_kdf_with(home, Some(&verify))?;
    // 前の実行で確定を送ったが、結果を確かめられなかった。サーバの今の Account Key がその ID なら確定して
    // いるので、手元の状態の更新だけで終える（ほかの端末がもう次の作り直しを始めていても、それは進めない）。
    if finalizing.is_some() {
        if state.account_key_id == finalizing {
            finish_rotation(ctx, &first)?;
            println!("Account Key を作り直しました。");
            return Ok(());
        }
        home.update_master_kdf(|a| {
            a.finalizing_account_key_id = None;
            Ok(())
        })?;
    }
    let (cache, _) = session::sync_now_with(home, &home.account()?, Some(&verify))?;
    let account = home.account()?;
    // エージェントの方式では、Vault ごとのローテーションを、単独の Vault のローテーションと同じく
    // 書き込みとして承認させる（拒否されたら止める）。
    let mut approver = match account.mode {
        Mode::Agent => Some(session::open_keys(ctx, &account)?),
        Mode::Keyring => None,
    };
    let mut approved = None;
    let state = match state.pending_account_key_id {
        Some(_) => {
            eprintln!("途中で止まった Account Key の作り直しを続けます。");
            state
        }
        None => {
            // 始める API は取り消せないこと（ほかの端末のログアウト、PRF・復旧キーのラップの削除）を
            // 起こすので、送る前に承認を取る。エージェントの方式では、最初の Vault の書き込みの承認も先に取る。
            let info = session::with_api(home, &account, |api| api.account())?;
            anyhow::ensure!(info.passkeys == 0, USE_WEBUI);
            confirm_rotation(ctx)?;
            if let (Some(keys), Some(v)) = (approver.as_mut(), cache.vaults.values().next()) {
                keys.authorize_new_vault(&v.id)?;
                approved = Some(v.id.clone());
            }
            begin_rotation(ctx, &first, &state)?
        }
    };
    let pending = state
        .pending_account_key_id
        .clone()
        .context("サーバに保留の Account Key がありません")?;
    let generation = state.master_key_generation;
    // 保留の Account Key は、今の世代の控え（`account.json`）から開く。
    let masters = Masters::derive(&first, &home.account()?)?;
    let wrap = masters
        .pending_key(generation)
        .filter(|w| matches!(w, WrapKey::Account { id, .. } if *id == pending))
        .context("保留の Account Key を開けません")?;
    let mut done = None;
    #[cfg(test)]
    let mut rotated = 0usize;
    for _ in 0..ROUNDS {
        let (cache, _) = session::sync_now(home, &home.account()?)?;
        let account = home.account()?;
        for v in cache.vaults.values() {
            let rotating = session::with_api(home, &account, |api| api.rotation(&v.id))?;
            if v.account_key_id.as_deref() == Some(pending.as_str()) && rotating.is_none() {
                continue;
            }
            #[cfg(test)]
            if STOP_ROTATION_AFTER.with(std::cell::Cell::get) == Some(rotated) {
                anyhow::bail!("テストで止めた");
            }
            // 始める前に承認を取った Vault は、もう一度は聞かない。
            if approved.as_deref() == Some(v.id.as_str()) {
                approved = None;
            } else if let Some(keys) = approver.as_mut() {
                keys.authorize_new_vault(&v.id)?;
            }
            let old = crate::keys::open_vault_key_any(Some(home), &masters, v)?;
            crate::items::rotate_vault(ctx, &account, wrap, v, &old)?;
            // 切り替えた Vault をキャッシュに入れる（途中で止まっても、オフラインで新しい鍵を開ける）。
            session::sync_now(home, &account)?;
            #[cfg(test)]
            {
                rotated += 1;
            }
        }
        // 確定を送る前に、確定する ID を控える（応答も状態の取り直しも届かなかったときに、次の実行で
        // 確定していたかを見分ける）。
        home.update_master_kdf(|a| {
            a.finalizing_account_key_id = Some(pending.clone());
            Ok(())
        })?;
        let finalized = session::with_api(home, &account, |api| {
            api.finalize_account_key_rotation(&pending, generation)
        });
        #[cfg(test)]
        let finalized = match (finalized, LOSE_FINALIZE.with(std::cell::Cell::get)) {
            (Ok(_), 1 | 2) => Err(anyhow::Error::new(ApiError::Connect {
                server: account.server.clone(),
                reason: "テストで応答を捨てた".into(),
            })),
            (r, _) => r,
        };
        match finalized {
            Ok(g) => {
                done = Some(g);
                break;
            }
            // 切り替えのあいだに、ほかの端末が Vault を足した・ローテーションを始めた。残りを進める。
            Err(e) if matches!(status_code(&e), Some((409, c)) if c == "account_key_rotation_incomplete") =>
                {}
            Err(e) if uncertain(&e) => {
                // 応答が届かなかった。サーバの今の Account Key が保留の ID なら確定している。
                #[cfg(test)]
                if LOSE_FINALIZE.with(std::cell::Cell::get) == 2 {
                    return Err(e);
                }
                let s = session::refresh_master_kdf_with(home, Some(&verify)).map_err(|_| e)?;
                anyhow::ensure!(
                    s.account_key_id.as_deref() == Some(pending.as_str()),
                    "Account Key の作り直しを確定できませんでした。もう一度実行してください"
                );
                done = Some(s.master_key_generation);
                break;
            }
            Err(e) if matches!(status_code(&e), Some((409, c)) if c == "account_encryption_rotation_unsupported") =>
            {
                anyhow::bail!("WebUI の［アカウントの鍵］から作り直しを再開してください");
            }
            Err(e) => return Err(e),
        }
    }
    done.context(
        "ほかの端末の変更が続いたので、Account Key の作り直しを確定できませんでした。もう一度実行してください（続きから行います）",
    )?;
    finish_rotation(ctx, &first)?;
    println!("Account Key を作り直しました。");
    Ok(())
}

/// 作り直しを始める前に、起きることを示して確かめる。
fn confirm_rotation(ctx: &Ctx) -> anyhow::Result<()> {
    eprintln!(
        "作り直しを始めると、ほかの端末はログアウトし、パスキーでのロック解除と復旧キーは使えなくなります。"
    );
    let answer = ctx.prompter.visible("続けますか？ (y/N): ")?;
    anyhow::ensure!(
        matches!(answer.trim(), "y" | "Y" | "yes"),
        "作り直しを始めませんでした"
    );
    Ok(())
}

/// 作り直しを始める（ADR 0019 の 2）。新しい Account Key を今の世代の Master Key で包み、開いて確かめてから
/// 送る。サーバはこの端末のセッションも失効させるので、応答の新しいセッションに入れ替える。サーバの状態
/// （保留の欄を含む）を取り込んで返す。
fn begin_rotation(
    ctx: &Ctx,
    first: &FirstStage,
    state: &crate::api::MasterKdfState,
) -> anyhow::Result<crate::api::MasterKdfState> {
    let home = &ctx.home;
    let generation = state.master_key_generation;
    let current = state
        .account_key_id
        .as_deref()
        .context("サーバの応答に Account Key の ID がありません")?;
    let masters = Masters::derive(first, &home.account()?)?;
    let master = masters
        .get(generation)
        .context("今の世代の鍵がありません。`serk unlock` で解錠し直してください")?;
    let key = serk_core::generate_account_key().map_err(|e| anyhow::anyhow!("{e}"))?;
    let id = serk_core::generate_key_id().map_err(|e| anyhow::anyhow!("{e}"))?;
    let pending = masterkdf::rewrap_account_key(master, &id, &key)?;
    drop(key);
    let auth = session::auth_key_b64(first)?;
    let account = home.account()?;
    let started = session::with_api(home, &account, |api| {
        api.begin_account_key_rotation(&auth, current, generation, &pending)
    })
    .map_err(|e| match status_code(&e) {
        Some((409, code)) if code == "account_encryption_rotation_unsupported" => anyhow::anyhow!(
            "公開鍵ラップを確認できる WebUI の［アカウントの鍵］から作り直しを開始してください"
        ),
        Some((409, code)) if code == "rotation_pending" => anyhow::anyhow!(
            "Vault の鍵のローテーションが途中です。`serk vault rotate-key <vault>` で終えるか `--abort` で取りやめてから、もう一度実行してください"
        ),
        _ if uncertain(&e) => e.context(
            "作り直しを始められたか確かめられませんでした。`serk login` でログインし直してから、もう一度実行してください（続きから行います）",
        ),
        _ => reauthentication_error(e),
    })?;
    // 元のセッションはサーバが失効させた。受け取った新しいセッションに入れ替える。
    home.save_session(&started.session)?;
    anyhow::ensure!(
        started.pending_account_key_id == id,
        "サーバの応答の保留の Account Key の ID が、送ったものと違います"
    );
    eprintln!("Account Key の作り直しを始めました。ほかの端末はログインし直しになります。");
    session::refresh_master_kdf(home)
}

/// 作り直しの確定のあと：新しい世代の控えを取り込み、キャッシュを保存して古い世代の控えを消す。鍵束には
/// 新しい世代の鍵を置き、エージェントの方式では新しい Vault Key を預け直す。
fn finish_rotation(ctx: &Ctx, first: &FirstStage) -> anyhow::Result<()> {
    let home = &ctx.home;
    let verify = masterkdf::verify_with_first(first);
    session::refresh_master_kdf_with(home, Some(&verify))?;
    let (cache, _) = session::sync_now_with(home, &home.account()?, Some(&verify))?;
    let mut account = home.account()?;
    let masters = Masters::derive(first, &account)?;
    match account.mode {
        Mode::Keyring => keyring::put_master(
            home,
            &account.tag,
            &masters.encode(),
            session::DEFAULT_UNLOCK_SECS,
        )?,
        Mode::Agent => session::deposit_vault_keys(ctx, &mut account, &masters, &cache).context(
            "Account Key は作り直しましたが、エージェントに鍵を預けていません。もう一度 `serk account rotate-key` を実行してください",
        )?,
    }
    // 終えたので、確定の控えは要らない（ここまでに止まれば、次の実行で続きを済ませる）。
    home.update_master_kdf(|a| {
        a.finalizing_account_key_id = None;
        Ok(())
    })?;
    Ok(())
}
