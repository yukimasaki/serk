//! `serk account restore-vault-creators`：サーバを復元したあと、復元の前の署名鍵一覧を戻す（ADR 0019 の 7-2）。
//!
//! 端末の確認値は下げない。確認値と同じ内容の写しをサーバの一覧と合わせ、確認値以上の版まで 1 版ずつ登録
//! し直す。署名鍵は和集合、失効はどちらかで失効なら失効にするので、サーバが古い一覧を偽って返しても、写しに
//! ある失効は取り消されない。

use std::collections::{BTreeMap, BTreeSet};

use serk_core::creator::{CreatorRegistry, CreatorSigner, SignedVaultWrap};

use super::*;

/// 1 回に登録し直す版の数の上限。版は登録と失効のたびに 1 つ進むだけなので、ふつうは数個。
const MAX_STEPS: u64 = 100;

const NO_COPY: &str = "この端末に復元の前の署名鍵一覧がないため、戻せません。\n\
     署名鍵を失効し直すには、docs/agents/creator-key-revocation.md の「サーバを復元したあとに失効し直す」の手順を実行してください";

/// 登録し直す中身と、版の範囲。
#[derive(Debug)]
struct Plan {
    signers: Vec<CreatorSigner>,
    /// サーバの今の版（一覧が無ければ 0）。
    from: u64,
    to: u64,
}

/// 写し `copy` とサーバの一覧を合わせ、`revoke` を失効させる。サーバの一覧の MAC は確かめてあること。
///
/// `authentic` は、写しの MAC が合うか。合わなければ、写しからは失効だけを使い、サーバの版の次で終える。
/// 写しと確認値は同じ OS ユーザーのコードが書き換えられるので、有効な署名鍵に新しい MAC を付けることも、
/// 書かれた版まで上げて古い一覧を全端末に広げることもしない。
///
/// サーバの一覧が写しと同じか、写しより新しくて失効が 1 つも消えていなければ `None`（戻すものは無い）。
fn plan(
    copy: &CreatorRegistry,
    server: Option<&CreatorRegistry>,
    revoke: &[String],
    authentic: bool,
) -> anyhow::Result<Option<Plan>> {
    let from = server.map_or(0, |s| s.version);
    if ((from > copy.version || !authentic)
        && server.is_some_and(|s| lost_revocations(copy, s).is_empty()))
        || server.is_some_and(|s| s.signers == copy.signers && from == copy.version)
    {
        return Ok(None);
    }
    let mut signers: BTreeMap<&str, CreatorSigner> = BTreeMap::new();
    let mut ids: BTreeMap<&str, &str> = BTreeMap::new();
    for signer in copy
        .signers
        .iter()
        .filter(|signer| authentic || signer.revoked)
        .chain(server.iter().flat_map(|s| &s.signers))
    {
        let known = signers
            .entry(&signer.signer_id)
            .or_insert_with(|| signer.clone());
        anyhow::ensure!(
            known.public_key == signer.public_key
                && known.service_id == signer.service_id
                && *ids.entry(&signer.public_key).or_insert(&signer.signer_id) == signer.signer_id,
            "サーバの署名鍵一覧に、この端末の一覧と食い違う署名鍵（{}）があります。サーバの管理者に連絡してください",
            signer.signer_id
        );
        known.revoked |= signer.revoked;
    }
    for id in revoke {
        signers
            .get_mut(id.as_str())
            .with_context(|| format!("署名鍵 {id} が見つかりません"))?
            .revoked = true;
    }
    let signers: Vec<_> = signers.into_values().collect();
    // 復元の前と同じ内容なら、同じ版で終える。その版を控えたほかの端末は、何もしなくてよい。
    let to = if authentic && from < copy.version && signers == copy.signers {
        copy.version
    } else {
        let above = if authentic {
            from.max(copy.version)
        } else {
            from
        };
        above
            .checked_add(1)
            .context("署名鍵一覧の版が上限に達しました")?
    };
    anyhow::ensure!(
        to - from <= MAX_STEPS,
        "サーバの署名鍵一覧（版 {from}）が古すぎるため、戻せません（この端末の確認値は版 {}）",
        copy.version
    );
    Ok(Some(Plan { signers, from, to }))
}

/// サーバは「今の版 + 1」だけを受け付けるので、1 版ずつ登録する。失効は最初の版から入れるので、途中で
/// 止まっても、失効した署名鍵は有効に戻らない。もう一度実行すると、続きから進む。
///
/// `put` の 2 つ目は、最初の登録か。
fn publish(
    plan: Plan,
    account_id: &str,
    account_key_id: &str,
    key: &serk_core::AccountKey,
    mut put: impl FnMut(&CreatorRegistry, bool) -> anyhow::Result<CreatorRegistry>,
) -> anyhow::Result<CreatorRegistry> {
    let mut registry = CreatorRegistry {
        account_id: account_id.to_owned(),
        account_key_id: account_key_id.to_owned(),
        version: plan.from,
        signers: plan.signers,
        mac: String::new(),
    };
    for version in plan.from + 1..=plan.to {
        registry.version = version;
        registry.authenticate(key)?;
        let first = version == plan.from + 1;
        let confirmed = put(&registry, first).map_err(|e| {
            if first {
                e
            } else {
                e.context("署名鍵一覧を途中まで戻しました。もう一度実行すると、続きから戻します")
            }
        })?;
        anyhow::ensure!(confirmed == registry, "登録した署名鍵一覧を確認できません");
    }
    Ok(registry)
}

/// サーバでは有効で、`next` で失効する署名鍵の ID。
fn newly_revoked<'a>(
    server: Option<&'a CreatorRegistry>,
    next: &[CreatorSigner],
) -> BTreeSet<&'a str> {
    server
        .iter()
        .flat_map(|s| &s.signers)
        .filter(|old| !old.revoked)
        .filter(|old| {
            next.iter()
                .any(|new| new.signer_id == old.signer_id && new.revoked)
        })
        .map(|old| old.signer_id.as_str())
        .collect()
}

/// 失効すると開けなくなる Vault（ID と、表示する名前）。
///
/// 復元のあとの同期は巻き戻しの疑いで止まることがあるので、同期せずに一覧だけを読む。キャッシュと確認済みの
/// 版は変えない。
fn vaults_signed_by_any(
    home: &Home,
    account: &Account,
    masters: &Masters,
    server: Option<&CreatorRegistry>,
    revoked: &BTreeSet<&str>,
) -> anyhow::Result<Vec<(String, String)>> {
    if revoked.is_empty() {
        return Ok(Vec::new());
    }
    let (vaults, encryption) = session::with_api(home, account, |api| {
        Ok((api.vaults()?, api.account_encryption()?))
    })
    .context("Vault の一覧を取得できないため、署名鍵一覧を戻していません")?;
    let encryption = std::sync::Arc::new(encryption);
    let registry = server.cloned().map(std::sync::Arc::new);
    Ok(vaults
        .into_iter()
        .map(crate::state::CachedVault::from)
        .filter(|v| {
            SignedVaultWrap::parse(&v.wrapped_key).is_ok_and(|s| revoked.contains(s.signer_id))
        })
        .map(|mut v| {
            v.account_encryption = Some(encryption.clone());
            v.creator_registry.clone_from(&registry);
            let name = crate::keys::public_vault_label(masters, &v);
            let label = vault_label(name, &v.id);
            (v.id, label)
        })
        .collect())
}

/// 確認の画面に出す、サーバの一覧から変わる所。
fn changes(server: Option<&CreatorRegistry>, next: &[CreatorSigner]) -> String {
    let mut lines = String::new();
    for new in next {
        let old = server
            .iter()
            .flat_map(|s| &s.signers)
            .find(|old| old.signer_id == new.signer_id);
        let what = match (old, new.revoked) {
            (None, false) => "登録",
            (None, true) => "登録（失効済み）",
            (Some(old), true) if !old.revoked => "失効",
            _ => continue,
        };
        lines.push_str(&format!("\n  - {what} {}", new.signer_id));
    }
    if lines.is_empty() {
        lines.push_str("\n  - 版だけ");
    }
    lines
}

/// サーバを復元したあと、復元の前の署名鍵一覧を戻す。`revoke` の署名鍵は、同時に失効させる。
///
/// 復元したことを利用者が制御端末で確認し、マスターパスワードでサーバの一覧を確かめたときだけ進む。
pub fn restore_vault_creators(ctx: &Ctx, revoke: &[String], force: bool) -> anyhow::Result<()> {
    ensure_online(ctx)?;
    let home = &ctx.home;
    track_account_id(home, false)?;
    let initial = home.account()?;
    initial.ensure_logged_in()?;
    let pin = home
        .creator_pin()?
        .context("署名鍵一覧の確認値がありません。`serk trust-creator-checkpoint --local` を実行してください")?;
    let copy = home
        .last_creator_registry(&pin.account_id, &pin.account_key_id)
        .context(NO_COPY)?;

    let opened = open_account_key(ctx, &initial)?;
    let current = &opened.current;
    let (id, key) = opened.account_key()?;
    let account_id = opened.account_id()?;
    anyhow::ensure!(
        pin.account_id == account_id && pin.account_key_id == id,
        NO_COPY
    );
    anyhow::ensure!(
        current.newest_known().pending_account_key()?.is_none(),
        "アカウントの鍵の作り直しが途中です。終えるか取りやめてから、もう一度実行してください"
    );
    let own = copy.checkpoint()?;
    let authentic = copy.verify(key, account_id, id, &own).is_ok();
    let server = session::with_api(home, current, |api| api.creator_registry())?;
    if let Some(server) = &server {
        server
            .verify(key, account_id, id, &server.checkpoint()?)
            .context("サーバの署名鍵一覧を確認できません")?;
    }
    let served = server
        .as_ref()
        .map(CreatorRegistry::checkpoint)
        .transpose()?;
    // 端末の確認値と常駐サービスの控えのどちらについても、手元の写しかサーバの一覧が、それと同じか
    // 新しくなければ、戻さない。MAC の合わない写しの版は信用しない。知らない失効が消えた一覧を、新しい版で広げるため。
    let service = session::service_creator_checkpoint(ctx, current)?;
    for known in std::iter::once(&pin).chain(&service) {
        anyhow::ensure!(
            (authentic && (own == *known || own.version > known.version))
                || served
                    .as_ref()
                    .is_some_and(|served| served == known || served.version > known.version),
            NO_COPY
        );
    }
    let Some(plan) = plan(&copy, server.as_ref(), revoke, authentic)? else {
        anyhow::ensure!(
            revoke.is_empty(),
            "サーバの署名鍵一覧に、戻すものはありません。`serk account revoke-creator-key` で失効してください"
        );
        println!("サーバの署名鍵一覧に、戻すものはありません。");
        return Ok(());
    };

    let revoked = newly_revoked(server.as_ref(), &plan.signers);
    let vaults = vaults_signed_by_any(home, current, &opened.masters, server.as_ref(), &revoked)?;
    let list: String = vaults
        .iter()
        .map(|(_, label)| format!("\n  - {label}"))
        .collect();
    anyhow::ensure!(
        vaults.is_empty() || force,
        "失効した署名鍵で作成した Vault が {} 個あります。署名鍵一覧を戻すと開けなくなります。{list}\n\
         先に WebUI で復元を確認し、各 Vault の鍵をローテーションしてから、もう一度実行してください。\n\
         `--force` は、署名鍵が漏れたときだけ使用してください",
        vaults.len()
    );
    let lost = if vaults.is_empty() {
        String::new()
    } else {
        format!("\n開けなくなる Vault:{list}")
    };
    let state = match plan.from.cmp(&pin.version) {
        std::cmp::Ordering::Less => format!(
            "サーバの署名鍵一覧（版 {}）は、この端末の確認値（版 {}）より前の状態です。",
            plan.from, pin.version
        ),
        std::cmp::Ordering::Equal if served.as_ref() != Some(&pin) => format!(
            "サーバの署名鍵一覧（版 {}）の内容が、この端末の確認値（版 {}）と一致しません。",
            plan.from, pin.version
        ),
        _ => format!(
            "サーバの署名鍵一覧（版 {}）で、この端末で失効を確認した署名鍵が、失効になっていません。",
            plan.from
        ),
    };
    let answer = ctx.prompter.visible(&format!(
        "{state}\n\
         サーバに戻す内容:{}{lost}\n\
         復元していない場合は、続けずにサーバの管理者に連絡してください。\n\
         サーバをバックアップから復元しましたか [y/N]: ",
        changes(server.as_ref(), &plan.signers),
    ))?;
    anyhow::ensure!(
        matches!(answer.trim(), "y" | "Y" | "yes"),
        "取りやめました。署名鍵一覧は変えていません"
    );
    let mut approved = approve_registry_change(
        ctx,
        current,
        &opened.first,
        &opened.sk,
        !vaults.is_empty(),
        &RESTORE,
    )?;

    let acknowledged: Vec<String> = vaults.into_iter().map(|(id, _)| id).collect();
    let auth = session::auth_key_b64(&opened.first)?;
    let restored = publish(plan, account_id, id, key, |registry, first| {
        let acknowledged = if first { &*acknowledged } else { &[] };
        let put = |api: &mut crate::api::Authed<'_>| {
            api.put_creator_registry(registry, &auth, acknowledged)
        };
        match approved.as_mut() {
            Some(session) => session.call(put),
            None => session::with_api(home, current, put),
        }
        .map_err(|e| match status_code(&e) {
            Some((409, code)) if code == "creator_registry_changed" => {
                e.context("ほかの端末が署名鍵一覧を変えました。もう一度実行してください")
            }
            _ => registry_update_error(e, !acknowledged.is_empty()),
        })
    })?;
    drop(approved);
    let next = restored.checkpoint()?;
    home.save_creator_pin(&next, false)?;
    home.remember_creator_registry(&restored);
    note_registered(home, &restored);
    println!(
        "署名鍵一覧を戻しました（版 {}）。失効した署名鍵は、`serk account list-vault-creators` で確認してください。",
        next.version
    );
    if service.is_some_and(|service| service != next) {
        println!(
            "Windows サービスの確認値を更新するには、`serk trust-creator-checkpoint --local` を実行してください。"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serk_core::AccountKey;
    use serk_core::creator::CreatorSigningKey;

    use super::*;

    const ACCOUNT: &str = "account";
    const KEY_ID: &str = "0123456789abcdef0123456789abcdef";

    fn signer(seed: u8, revoked: bool) -> CreatorSigner {
        let key = CreatorSigningKey::from_slice(&[seed; 32]).unwrap();
        CreatorSigner {
            signer_id: key.signer_id(),
            service_id: "1".repeat(32),
            public_key: key.public_key(),
            revoked,
        }
    }

    fn registry(version: u64, mut signers: Vec<CreatorSigner>) -> CreatorRegistry {
        signers.sort_by(|a, b| a.signer_id.cmp(&b.signer_id));
        CreatorRegistry {
            account_id: ACCOUNT.into(),
            account_key_id: KEY_ID.into(),
            version,
            signers,
            mac: String::new(),
        }
    }

    /// `plan` のとおりに登録し、サーバが受け取った一覧をすべて返す。`stop` 回目の登録は失敗させる。
    fn published(plan: Plan, stop: Option<usize>) -> (Vec<CreatorRegistry>, bool) {
        let key = AccountKey::from_slice(&[7; 32]).unwrap();
        let mut seen = Vec::new();
        let result = publish(plan, ACCOUNT, KEY_ID, &key, |registry, first| {
            assert_eq!(first, seen.is_empty());
            anyhow::ensure!(stop != Some(seen.len()), "止めた");
            seen.push(registry.clone());
            Ok(registry.clone())
        });
        (seen, result.is_ok())
    }

    fn revoked(registry: &CreatorRegistry, seed: u8) -> bool {
        let id = signer(seed, false).signer_id;
        let found = registry.signers.iter().find(|s| s.signer_id == id);
        found.unwrap().revoked
    }

    #[test]
    fn the_same_content_ends_at_the_same_version() {
        let copy = registry(5, vec![signer(1, false), signer(2, true), signer(3, false)]);
        for server in [
            Some(registry(2, vec![signer(1, false), signer(2, false)])),
            Some(registry(4, vec![signer(1, false)])),
            None,
        ] {
            let from = server.as_ref().map_or(0, |s| s.version);
            let plan = plan(&copy, server.as_ref(), &[], true).unwrap().unwrap();
            assert_eq!((plan.from, plan.to), (from, 5));
            let (seen, done) = published(plan, None);
            assert!(done);
            let versions: Vec<_> = seen.iter().map(|r| r.version).collect();
            assert_eq!(versions, (from + 1..=5).collect::<Vec<_>>());
            // どの版でも、失効は有効に戻らない。
            assert!(seen.iter().all(|r| revoked(r, 2)));
            let last = seen.last().unwrap();
            assert_eq!(last.checkpoint().unwrap(), copy.checkpoint().unwrap());
        }
    }

    #[test]
    fn a_stopped_restore_keeps_the_revocations_and_resumes() {
        let copy = registry(5, vec![signer(1, false), signer(2, true)]);
        let server = registry(2, vec![signer(1, false), signer(2, false)]);
        let extra = [signer(1, false).signer_id];
        for revoke in [&[][..], &extra] {
            let first = plan(&copy, Some(&server), revoke, true).unwrap().unwrap();
            let (seen, done) = published(first, Some(1));
            assert!(!done);
            let stopped = seen.last().unwrap();
            assert_eq!(stopped.version, 3);
            assert!(revoked(stopped, 2));
            assert_eq!(revoked(stopped, 1), !revoke.is_empty());
            // `--revoke` を付けずに流し直しても、足した失効は残る。
            let again = plan(&copy, Some(stopped), &[], true).unwrap().unwrap();
            assert_eq!(again.to, if revoke.is_empty() { 5 } else { 6 });
            let (seen, done) = published(again, None);
            assert!(done);
            assert!(seen.iter().all(|r| revoked(r, 2)));
            assert_eq!(revoked(seen.last().unwrap(), 1), !revoke.is_empty());
        }
    }

    #[test]
    fn changes_made_after_the_restore_are_kept_above_the_checkpoint() {
        let copy = registry(5, vec![signer(1, false), signer(2, true)]);
        // 復元のあとに、別の署名鍵を登録し、1 を失効させた。版が確認値と同じでも合わせる。
        for version in [3, 5] {
            let signers = vec![signer(1, true), signer(2, false), signer(3, false)];
            let server = registry(version, signers);
            let plan = plan(&copy, Some(&server), &[], true).unwrap().unwrap();
            assert_eq!(plan.to, 6);
            let (seen, _) = published(plan, None);
            let last = seen.last().unwrap();
            assert!(revoked(last, 1) && revoked(last, 2) && !revoked(last, 3));
        }
    }

    /// 版が新しくても、失効が消えていれば戻し、サーバの次の版で終える。
    #[test]
    fn lost_revocations_are_restored_above_the_server() {
        let copy = registry(5, vec![signer(1, false), signer(2, true)]);
        let same_key = CreatorSigner {
            signer_id: signer(3, false).signer_id,
            ..signer(2, false)
        };
        assert_eq!(
            lost_revocations(&copy, &registry(8, vec![signer(2, true), same_key])),
            [signer(2, true).signer_id]
        );
        assert_eq!(lost_revocations(&copy, &copy), [""; 0]);
        for signers in [
            vec![signer(2, false), signer(4, false)],
            vec![signer(4, false)],
        ] {
            let server = registry(8, signers);
            assert_eq!(
                lost_revocations(&copy, &server),
                [signer(2, true).signer_id]
            );
            let plan = plan(&copy, Some(&server), &[], true).unwrap().unwrap();
            assert_eq!((plan.from, plan.to), (8, 9));
            let (seen, done) = published(plan, None);
            assert!(done && revoked(&seen[0], 2) && !revoked(&seen[0], 4));
        }
    }

    /// MAC の合わない写しからは、失効だけを使う。書かれた版によらず、サーバの版の次で終える。
    #[test]
    fn only_revocations_are_taken_from_an_unauthenticated_copy() {
        let server = registry(4, vec![signer(1, false), signer(2, false)]);
        for version in [2, 4, 5, 9, MAX_STEPS + 50] {
            let copy = registry(
                version,
                vec![signer(1, false), signer(2, true), signer(3, false)],
            );
            let restored = plan(&copy, Some(&server), &[], false).unwrap().unwrap();
            assert_eq!((restored.from, restored.to), (4, 5));
            assert_eq!(restored.signers.len(), 2);
            let (seen, _) = published(restored, None);
            assert!(seen.iter().all(|r| revoked(r, 2) && !revoked(r, 1)));
            // 失効が消えていなければ、版だけを上げない。
            let copy = registry(version, vec![signer(1, false), signer(3, false)]);
            assert!(plan(&copy, Some(&server), &[], false).unwrap().is_none());
        }
    }

    #[test]
    fn nothing_is_restored_when_the_server_is_not_older() {
        let copy = registry(5, vec![signer(1, false), signer(2, true)]);
        assert!(plan(&copy, Some(&copy), &[], true).unwrap().is_none());
        let newer = registry(6, vec![signer(1, true), signer(2, true), signer(3, false)]);
        assert!(plan(&copy, Some(&newer), &[], true).unwrap().is_none());
    }

    #[test]
    fn conflicting_unknown_and_too_old_registries_are_refused() {
        let copy = registry(5, vec![signer(1, false), signer(2, true)]);
        let id = |seed| signer(seed, false).signer_id;
        let other_key = CreatorSigner {
            public_key: signer(3, false).public_key,
            ..signer(1, false)
        };
        let other_service = CreatorSigner {
            service_id: "2".repeat(32),
            ..signer(1, false)
        };
        // 失効した署名鍵を、別の ID で有効に見せる。
        let other_id = CreatorSigner {
            signer_id: id(3),
            ..signer(2, false)
        };
        for conflict in [other_key, other_service, other_id] {
            plan(&copy, Some(&registry(2, vec![conflict])), &[], true).unwrap_err();
        }
        plan(&copy, None, &[id(9)], true).unwrap_err();
        let far = registry(MAX_STEPS + 2, copy.signers.clone());
        plan(&far, Some(&registry(1, vec![signer(1, false)])), &[], true).unwrap_err();
    }
}
