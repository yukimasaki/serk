//! 鍵の階層の版 1 から版 2 への切り替え（ADR 0017 の 1）。
//!
//! パスワードでログイン・解錠した CLI が、初回の同期のあとに自動で行う（ADR 0012 の 6-2 の第 2 段の
//! 切り替えと同じ時機）。版 2 は第 2 段の上にだけ置くので、切り替えの第 2 段にはその時の目標のコストを
//! 使い、第 2 段の切り替えも 1 回にまとめる。
//!
//! 1. 鍵を導出する前に、切り替えられるかをサーバに照らさせる（空の一時保存。無効なサーバは 409
//!    `key_hierarchy_disabled` を返すので、何もせず、案内も出さない）
//! 2. 最後のページまで同期し、全 Vault の Vault Key を開く（開けない Vault があれば切り替えない）
//! 3. Account Key と ID を作り、全 Vault の Vault Key を Account Key でラップし直し、新しい第 2 段の
//!    Master Key で Account Key を包む。どれも送る前に開いて確かめる
//! 4. 候補（第 2 段のパラメータと、包んだ Account Key）を `account.json` に書いてから送る
//! 5. 409 `key_hierarchy_changed`（ほかの端末が先に切り替えた）なら、自分の Account Key を捨て、サーバの
//!    値を取り込んで勝った端末の Account Key を開く。保留中のローテーション（409 `rotation_pending`）なら
//!    見送って案内する
//! 6. 応答が届かなければ `GET /account/master-kdf` を取り直し、`account_key_id` が自分のものなら確定と
//!    して採り、違えば捨てる（[`masterkdf::reconcile`]）。取れなければ候補を残し、オフラインでも候補の
//!    Account Key で開く

use anyhow::Context as _;
use serk_core::{FirstStage, MasterKdfParams, MasterKey};

use crate::api::{AccountKeyRewrap, ApiError, MasterKdfState, VaultRewrap};
use crate::masterkdf::{self, Masters, WrapKey};
use crate::session::{self, Ctx};
use crate::state::{Account, Cache, Home, KdfCandidate, KnownMasterKdf, MasterKdfDto};

/// 切り替えの結果。
pub(crate) enum Outcome {
    /// 版 2 に切り替えた（第 2 段も目標になった）。
    Switched,
    /// 切り替えなかった（無効なサーバ・もう版 2・版を知らないサーバ）。今のサーバの状態を返す。
    Skipped(MasterKdfState),
}

/// やり直す回数の上限（ほかの端末の変更で 409 になったとき）。
const ROUNDS: usize = 4;

#[cfg(test)]
thread_local! {
    /// テストだけ：切り替えを送る直前に呼ぶ（ほかの端末が先に切り替えた、を起こす）。
    pub(crate) static BEFORE_SEND: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
    /// テストだけ：確定の応答を捨てる（1 = 捨てて `GET /account/master-kdf` は取る、2 = それも取れない）。
    pub(crate) static LOSE_RESPONSE: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

/// 切り替えの第 2 段のコスト（ADR 0017 の 1。パスワードの変更と同じ表）：目標があれば目標、無ければ
/// 今のコスト、v1 なら `serk-core` の第 2 段の下限。サーバの今のコストか、`account.json` に控えた今のコスト
/// より低ければ `None`（切り替えない。第 2 段の切り替えと同じ守り。ADR 0012 の 4）。
pub(crate) fn target_cost(
    state: &MasterKdfState,
    account: &Account,
) -> anyhow::Result<Option<serk_core::KdfCost>> {
    let cost = match (&state.master_kdf_target, &state.master_kdf) {
        (Some(target), _) => target.cost(),
        (None, Some(current)) => current.cost(),
        (None, None) => serk_core::kdf::MASTER_COST_MIN,
    };
    masterkdf::check_master(&cost)?;
    let local = account.newest_known().master_kdf;
    let lower = [state.master_kdf.as_ref(), local.as_ref()]
        .into_iter()
        .flatten()
        .any(|c| !cost.at_least(&c.cost()));
    Ok((!lower).then_some(cost))
}

/// 切り替えの第 2 段のパラメータ。今のパラメータがもう目標のコストなら、それをそのまま使う（Master Key
/// は変わらない）。2 つ目は、今のパラメータを使うか。目標が今のコストより低ければ `None`。
fn switch_params(
    state: &MasterKdfState,
    account: &Account,
) -> anyhow::Result<Option<(MasterKdfParams, bool)>> {
    let Some(cost) = target_cost(state, account)? else {
        return Ok(None);
    };
    Ok(Some(match &state.master_kdf {
        Some(current) if current.cost() == cost => (masterkdf::params_of(current)?, true),
        _ => (
            MasterKdfParams::generate(cost).map_err(|e| anyhow::anyhow!("{e}"))?,
            false,
        ),
    }))
}

fn conflict_code(e: &anyhow::Error) -> Option<String> {
    e.downcast_ref::<ApiError>()
        .filter(|a| a.status() == Some(409))
        .and_then(|a| a.code().map(str::to_owned))
}

/// 鍵を導出する前に、切り替えられるかをサーバに照らさせる（空の一時保存。何も預けない）。
fn probe(
    home: &Home,
    account: &Account,
    state: &MasterKdfState,
    dto: &MasterKdfDto,
) -> anyhow::Result<()> {
    let attempt = serk_core::generate_key_id().map_err(|e| anyhow::anyhow!("{e}"))?;
    session::with_api(home, account, |api| {
        api.stage_key_hierarchy_vaults(state.master_key_generation, dto, &attempt, &[])
    })
}

/// 版 1 のアカウントで、版 2 に切り替えられるか（パスワードを聞く前。エージェントの方式の解錠で、
/// パスワードを聞くかを決める）。保留中のローテーションがあれば案内して `false`。
pub(crate) fn can_switch(home: &Home, account: &Account, state: &MasterKdfState) -> bool {
    if state.key_hierarchy != Some(1) {
        return false;
    }
    let Ok(Some((params, _))) = switch_params(state, account) else {
        return false;
    };
    match probe(home, account, state, &masterkdf::dto_of(&params)) {
        Ok(()) => true,
        Err(e) if conflict_code(&e).as_deref() == Some("rotation_pending") => {
            eprintln!("警告: {:#}", rotation_pending(home, account));
            false
        }
        Err(_) => false,
    }
}

/// 保留中の Vault Key のローテーションがあるので、切り替えを見送ったことの案内。
fn rotation_pending(home: &Home, account: &Account) -> anyhow::Error {
    let cache = home.load_cache().unwrap_or_default();
    session::pending_rotations_error(home, account, &cache, "鍵の階層の切り替え")
}

/// マスターパスワードを入力したあと（ログイン・解錠）に、版 1 のアカウントを版 2 に切り替える。
pub(crate) fn switch_after_password(
    ctx: &Ctx,
    first: &FirstStage,
    mut state: MasterKdfState,
) -> anyhow::Result<Outcome> {
    let home = &ctx.home;
    for _ in 0..ROUNDS {
        if state.key_hierarchy != Some(1) {
            return Ok(Outcome::Skipped(state));
        }
        // 目標が今のコストより低ければ切り替えない（第 2 段の切り替えの側で案内する）。
        let Some((params, reuse)) = switch_params(&state, &home.account()?)? else {
            return Ok(Outcome::Skipped(state));
        };
        let dto = masterkdf::dto_of(&params);
        let expected = state.master_key_generation;
        match probe(home, &home.account()?, &state, &dto) {
            Ok(()) => {}
            Err(e) => match conflict_code(&e).as_deref() {
                Some("key_hierarchy_disabled") => return Ok(Outcome::Skipped(state)),
                Some("rotation_pending") => return Err(rotation_pending(home, &home.account()?)),
                Some(
                    "master_key_changed"
                    | "kdf_target_changed"
                    | "key_hierarchy_changed"
                    | "version_conflict",
                ) => {
                    state = session::refresh_master_kdf(home)?;
                    continue;
                }
                _ => return Err(e),
            },
        }
        let (cache, synced) = session::sync_now(home, &home.account()?)?;
        if synced.master_key_generation != Some(expected) {
            state = session::refresh_master_kdf(home)?;
            continue;
        }
        let account = home.account()?;
        let masters = Masters::derive(first, &account)?;
        let new_master = if reuse {
            masters
                .get(expected)
                .cloned()
                .context("今の世代の鍵がありません。`serk unlock` で解錠し直してください")?
        } else {
            first
                .master_key_v2(&params)
                .map_err(|e| anyhow::anyhow!("鍵を導出できません: {e}"))?
        };
        let (account_key, rewraps) = prepare(home, &masters, &new_master, &cache)?;
        // 送る前に候補を書く（送ったあとに落ちても、次の解錠で候補の Account Key を試せる）。
        home.update_master_kdf(|a| {
            a.kdf_candidate =
                Some(KdfCandidate::v1(expected, dto.clone()).with_account_key(Some(&account_key)));
            Ok(())
        })?;
        #[cfg(test)]
        if let Some(hook) = BEFORE_SEND.with(|h| h.borrow_mut().take()) {
            hook();
        }
        let sent = send(home, &account, expected, &dto, &account_key, &rewraps);
        #[cfg(test)]
        let sent = match (sent, LOSE_RESPONSE.with(std::cell::Cell::get)) {
            (Ok(_), 1 | 2) => Err(anyhow::Error::new(ApiError::Connect {
                server: account.server.clone(),
                reason: "テストで応答を捨てた".into(),
            })),
            (sent, _) => sent,
        };
        match sent {
            Ok(generation) => {
                anyhow::ensure!(
                    generation == expected + 1,
                    "サーバの切り替えの応答の世代（{generation}）が、送った世代（{expected}）の次ではありません"
                );
                home.update_master_kdf(|a| {
                    a.kdf_known = a.known_generations();
                    a.kdf_known.push(KnownMasterKdf::v2(
                        generation,
                        dto.clone(),
                        account_key.account_key_id.clone(),
                        account_key.wrapped_account_key.clone(),
                    ));
                    a.kdf_known.sort_by_key(|x| std::cmp::Reverse(x.generation));
                    a.kdf_candidate = None;
                    Ok(())
                })?;
                eprintln!("鍵の階層を版 2 に切り替えました。");
                // 新しいラップの入ったキャッシュを保存し、保存できたら旧い世代を消す（`sync_now`）。
                if let Err(e) = session::sync_now(home, &home.account()?) {
                    eprintln!(
                        "警告: 切り替えのあとの同期に失敗しました（{}）。`serk sync` を実行してください",
                        e.root_cause()
                    );
                }
                return Ok(Outcome::Switched);
            }
            Err(e) => {
                let code = conflict_code(&e);
                if code.is_some() {
                    // コミットされなかった。預けた分を片付ける（ほかの端末の試みは残る）。
                    let _ = session::with_api(home, &account, |api| {
                        api.clear_key_hierarchy_attempt(&account_key.account_key_id)
                    });
                }
                match code.as_deref() {
                    Some("key_hierarchy_disabled") => {
                        state = session::refresh_master_kdf(home)?;
                        return Ok(Outcome::Skipped(state));
                    }
                    Some("rotation_pending") => {
                        session::refresh_master_kdf(home)?;
                        return Err(rotation_pending(home, &account));
                    }
                    // ほかの端末が先に切り替えた・鍵導出が変わった。自分の Account Key は捨て、サーバの値を
                    // 取り込む（候補は捨てる。勝った端末の Account Key は、取り込んだ控えから開く）。
                    Some(
                        "key_hierarchy_changed"
                        | "master_key_changed"
                        | "kdf_target_changed"
                        | "version_conflict",
                    ) => {
                        state = session::refresh_master_kdf(home)?;
                    }
                    _ => {
                        // 結果が分からない。サーバの値を取れれば、自分の Account Key の ID なら確定として
                        // 採り、違えば捨てる（`reconcile`）。取れなければ候補を残す。
                        #[cfg(test)]
                        let lose_get = LOSE_RESPONSE.with(std::cell::Cell::get) == 2;
                        #[cfg(not(test))]
                        let lose_get = false;
                        if !lose_get {
                            if let Ok(s) = session::with_api(home, &account, |api| api.master_kdf())
                            {
                                let _ = masterkdf::reconcile(home, &s);
                            }
                        }
                        return Err(e);
                    }
                }
            }
        }
    }
    anyhow::bail!("ほかの端末の変更が続いたので、鍵の階層を切り替えられませんでした")
}

/// 新しい Account Key を作って `new_master` で包み、全 Vault の Vault Key を Account Key でラップし直す。
/// どれも送る前に開いて確かめる。開けない Vault があればエラー（切り替えない）。
fn prepare(
    home: &Home,
    masters: &Masters,
    new_master: &MasterKey,
    cache: &Cache,
) -> anyhow::Result<(AccountKeyRewrap, Vec<VaultRewrap>)> {
    let key = serk_core::generate_account_key().map_err(|e| anyhow::anyhow!("{e}"))?;
    let id = serk_core::generate_key_id().map_err(|e| anyhow::anyhow!("{e}"))?;
    let wrapped = masterkdf::rewrap_account_key(new_master, &id, &key)?;
    let wrap = WrapKey::Account { id: &id, key: &key };
    let rewraps = session::rewrap_vaults_with(home, masters, wrap, cache)?;
    Ok((wrapped, rewraps))
}

/// 切り替えを送る。1 つの本文に収まらなければ、先のまとまりを試みに預けてから、最後のまとまりで確定する。
fn send(
    home: &Home,
    account: &Account,
    expected: i64,
    dto: &MasterKdfDto,
    account_key: &AccountKeyRewrap,
    rewraps: &[VaultRewrap],
) -> anyhow::Result<i64> {
    let chunks = session::split_rewraps(rewraps, session::SWITCH_BODY_LIMIT)?;
    let (last, staged) = chunks.split_last().context("切り替えの本文を作れません")?;
    for chunk in staged {
        session::with_api(home, account, |api| {
            api.stage_key_hierarchy_vaults(expected, dto, &account_key.account_key_id, chunk)
        })?;
    }
    session::with_api(home, account, |api| {
        api.switch_key_hierarchy(expected, dto, account_key, last)
    })
}
