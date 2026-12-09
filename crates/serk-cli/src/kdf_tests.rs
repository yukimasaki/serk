//! 鍵導出の第 2 段の切り替え（ADR 0012 の段取り 3、#55）の通しのテスト。実際のサーバ
//! （インメモリ DB）を、目標（`SERK_KDF_TARGET`）を上げて起動し直して確かめる。

use std::rc::Rc;

use serk_server::config::Argon2Cost;

use crate::api::MasterKdfState;
use crate::items;
use crate::masterkdf::{self, Masters};
use crate::session::{self, Ctx, LoginArgs};
use crate::state::{Home, KdfCandidate, KnownMasterKdf, Mode};
use crate::testing::{EMAIL, Fixture, PASSWORD, Scripted, TempDir};

/// テストの目標（テストのサーバの範囲に収まる小さなコスト）。
const TARGET: Argon2Cost = Argon2Cost {
    memory_kib: 128,
    iterations: 1,
    parallelism: 1,
};

fn target_cost() -> serk_core::KdfCost {
    serk_core::KdfCost {
        memory_kib: TARGET.memory_kib,
        iterations: TARGET.iterations,
        parallelism: TARGET.parallelism,
    }
}

fn args(url: &str) -> LoginArgs {
    LoginArgs {
        server: url.to_owned(),
        email: Some(EMAIL.into()),
        device_name: None,
        no_agent: true,
        timeout: 300,
    }
}

/// 同じアカウントの別の端末（状態のフォルダが別）。
fn device(f: &Fixture, name: &str, answers: &[&str]) -> Ctx {
    Ctx {
        home: Home::new(f.dir.path().join(name)),
        caller: Default::default(),
        no_sync: false,
        prompter: Box::new(Scripted::new(answers)),
    }
}

fn server_state(_f: &Fixture, home: &Home) -> MasterKdfState {
    let account = home.account().unwrap();
    session::with_api(home, &account, |api| api.master_kdf()).unwrap()
}

/// 復号して、アイテムのタイトルを返す。
fn read_title(ctx: &Ctx, vault: &str, item: &str) -> anyhow::Result<String> {
    let (_, store) = items::open_store(ctx)?;
    let v = store.vault(Some(vault))?;
    Ok(store.item(&v, item, false)?.payload.title.clone())
}

fn first_stage(f: &Fixture) -> serk_core::FirstStage {
    serk_core::derive_first_stage(
        PASSWORD.as_bytes(),
        &f.sk,
        &f.home.account().unwrap().kdf_params().unwrap(),
    )
    .unwrap()
}

/// 合格ライン 1：何も操作せずに、ログインで目標のコストへ切り替わり、そのまま読める。
/// 旧い世代は、新しいラップのキャッシュを保存してから消える。
#[test]
fn login_switches_to_the_target_and_items_stay_readable() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    let before = f.server_state().vaults[&vid].clone();
    f.raise_target(TARGET);

    let sk = f.sk_text();
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &sk]));
    session::login(&ctx, args(&f.server.url)).unwrap();

    let state = server_state(&f, &f.home);
    assert_eq!(state.master_key_generation, 1);
    let master_kdf = state.master_kdf.clone().unwrap();
    assert_eq!(master_kdf.cost(), target_cost());
    let account = f.home.account().unwrap();
    assert_eq!(
        account.kdf_known,
        vec![KnownMasterKdf {
            generation: 1,
            master_kdf: Some(master_kdf.clone()),
        }],
        "新しいキャッシュを保存したので、旧い世代は消える"
    );
    assert_eq!(account.kdf_candidate, None);

    // Vault Key は変えず、ラップだけを新しい Master Key で置き換えた。
    let after = f.home.load_cache().unwrap().vaults[&vid].clone();
    assert_ne!(after.wrapped_key, before.wrapped_key);
    assert_eq!(after.key_epoch, before.key_epoch);
    assert!(crate::keys::unwrap_vault_key_unchecked(&f.master, &after).is_err());
    let first = first_stage(&f);
    let v2 = masterkdf::master_for(&first, Some(&master_kdf)).unwrap();
    assert_eq!(
        crate::keys::unwrap_vault_key_unchecked(&v2, &after).unwrap(),
        crate::keys::unwrap_vault_key_unchecked(&f.master, &before).unwrap()
    );
    assert_eq!(read_title(&ctx, "dev", &iid).unwrap(), "api");

    // もう一度ログインしても、目標に届いているので切り替えない。
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &sk]));
    session::login(&ctx, args(&f.server.url)).unwrap();
    assert_eq!(server_state(&f, &f.home).master_key_generation, 1);
}

/// 合格ライン：別の端末が先に切り替えても、エラーで止まらずに追従する。
#[test]
fn other_device_follows_a_switch_without_errors() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    f.unlock_keyring();
    f.raise_target(TARGET);

    // 端末 B がログインして切り替える。
    let sk = f.sk_text();
    let b = device(&f, "b", &[PASSWORD, &sk]);
    session::login(&b, args(&f.server.url)).unwrap();
    assert_eq!(server_state(&f, &b.home).master_key_generation, 1);

    // 端末 A は、同期で新しい世代を取り込む。鍵束の Master Key は旧い世代なので、解錠し直すよう案内する。
    let a = f.ctx(Scripted::new(&[PASSWORD]));
    session::sync_now(&f.home, &f.account).unwrap();
    let known = f.home.account().unwrap().known_generations();
    assert_eq!(known.len(), 1, "{known:?}");
    assert_eq!(known[0].generation, 1);
    let err = read_title(&a, "dev", &iid).unwrap_err();
    assert!(format!("{err:#}").contains("serk unlock"), "{err:#}");

    // 解錠し直せば読める（切り替えはしない）。
    session::unlock(&a, 300, false).unwrap();
    assert_eq!(read_title(&a, "dev", &iid).unwrap(), "api");
    assert_eq!(server_state(&f, &f.home).master_key_generation, 1);
}

/// 2 つの端末が同時に切り替えると、後から送った端末は 409 で負け、候補を捨てて勝った端末の
/// パラメータに追従する。キャッシュを開ける旧い世代は残る（ADR 0012 の 6・6-1）。
#[test]
fn losing_a_concurrent_switch_follows_the_winner() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    f.raise_target(TARGET);
    let sk = f.sk_text();

    // 端末 A が送る直前に、端末 B がログインして先に切り替える。
    let b = device(&f, "b", &[PASSWORD, &sk]);
    let url = f.server.url.clone();
    let b_home = b.home.clone();
    session::BEFORE_SWITCH.with(|h| {
        *h.borrow_mut() = Some(Box::new(move || {
            session::login(&b, args(&url)).unwrap();
        }));
    });
    let a = f.ctx(Scripted::new(&[PASSWORD, &sk]));
    session::login(&a, args(&f.server.url)).unwrap();
    assert!(
        session::BEFORE_SWITCH.with(|h| h.borrow().is_none()),
        "A は切り替えを送ろうとした"
    );

    // 勝ったのは B のパラメータ（ソルト）。A はそれを取り込み、候補を捨てた。
    let state = server_state(&f, &f.home);
    assert_eq!(state.master_key_generation, 1);
    let b_known = b_home.account().unwrap().newest_known();
    assert_eq!(b_known.master_kdf, state.master_kdf);
    let account = f.home.account().unwrap();
    assert_eq!(account.kdf_candidate, None);
    assert_eq!(account.newest_known().master_kdf, state.master_kdf);
    assert_eq!(read_title(&a, "dev", &iid).unwrap(), "api");
}

/// 合格ライン：切り替えの途中で落ちても、次の起動で開ける。サーバはコミットしたが、端末が
/// 結果を受け取る前に落ちた。キャッシュに新しいラップが入っていても、オフラインで候補を試して開け、
/// オンラインになったら候補を `kdf_known` に移す。
#[test]
fn committed_candidate_opens_the_cache_offline_after_a_crash() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    f.raise_target(TARGET);

    // 切り替えの手順 5・6 の途中まで：候補を書いて送り、コミットされた。結果は受け取っていない。
    let first = first_stage(&f);
    let masters = Masters::derive(&first, &f.account).unwrap();
    let params = serk_core::MasterKdfParams::generate(target_cost()).unwrap();
    let new_master = first.master_key_v2(&params).unwrap();
    let cache = f.home.load_cache().unwrap();
    let rewraps = session::rewrap_vaults(&f.home, &masters, &new_master, &cache).unwrap();
    let dto = masterkdf::dto_of(&params);
    f.home
        .update_master_kdf(|a| {
            a.kdf_candidate = Some(KdfCandidate {
                expected_generation: 0,
                master_kdf: dto.clone(),
            });
            Ok(())
        })
        .unwrap();
    session::with_api(&f.home, &f.account, |api| {
        api.switch_master_kdf(0, &dto, &rewraps)
    })
    .unwrap();
    // ほかのプロセスが、世代を取り込まずに新しいラップのキャッシュを保存した。
    let mut cache = f.home.load_cache().unwrap();
    let mut known = f.home.load_known().unwrap();
    session::with_api(&f.home, &f.account, |api| {
        crate::sync::sync(api, &mut cache, &mut known)
    })
    .unwrap();
    f.home.save_cache(&cache).unwrap();

    // 次の起動（オフライン）：控えた世代 0 では開けず、候補で開ける。
    let mut offline = f.ctx(Scripted::new(&[PASSWORD, &f.sk_text()]));
    offline.no_sync = true;
    session::unlock(&offline, 300, false).unwrap();
    assert_eq!(read_title(&offline, "dev", &iid).unwrap(), "api");
    assert_eq!(
        f.home
            .account()
            .unwrap()
            .kdf_candidate
            .as_ref()
            .map(|c| &c.master_kdf),
        Some(&dto),
        "オフラインでは候補を残す"
    );

    // オンラインで同期すると、サーバの値（ソルトを含む）が候補と同じなので、候補を世代 1 に移す。
    session::sync_now(&f.home, &f.account).unwrap();
    let account = f.home.account().unwrap();
    assert_eq!(account.kdf_candidate, None);
    assert_eq!(
        account.known_generations(),
        vec![KnownMasterKdf {
            generation: 1,
            master_kdf: Some(dto),
        }]
    );
}

/// 送る前に落ちた（コミットされなかった）候補は、サーバの値と違うので捨てる。旧い世代で開ける。
#[test]
fn uncommitted_candidate_is_dropped_and_the_old_generation_still_opens() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    let params = serk_core::MasterKdfParams::generate(target_cost()).unwrap();
    f.home
        .update_master_kdf(|a| {
            a.kdf_candidate = Some(KdfCandidate {
                expected_generation: 0,
                master_kdf: masterkdf::dto_of(&params),
            });
            Ok(())
        })
        .unwrap();
    // 目標が無いサーバ：解錠はオンラインでサーバの値を取り、候補を捨てる。
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &f.sk_text()]));
    session::unlock(&ctx, 300, false).unwrap();
    assert_eq!(f.home.account().unwrap().kdf_candidate, None);
    assert_eq!(read_title(&ctx, "dev", &iid).unwrap(), "api");
}

/// サーバが返した第 1 段のコストが範囲の外なら、パスワードを聞く前に止める（ADR 0012 の 4 節）。
#[test]
fn out_of_range_first_stage_is_refused_before_the_password() {
    let f = Fixture::new(Mode::Keyring);
    f.server.exec("UPDATE users SET kdf_memory_kib = 4", &[]);
    let p = Scripted::new(&[PASSWORD, &f.sk_text()]);
    let ctx = f.ctx(p.clone());
    let err = session::login(&ctx, args(&f.server.url)).unwrap_err();
    assert!(format!("{err:#}").contains("範囲の外"), "{err:#}");
    assert!(
        p.asked.borrow().iter().all(|q| !q.contains("パスワード")),
        "{:?}",
        p.asked.borrow()
    );
}

/// 第 2 段の目標が範囲の外なら、切り替えずに今の値のまま使う。手元より低いコスト・古い世代・
/// 範囲の外の第 2 段のパラメータは受け付けない。
#[test]
fn master_kdf_values_are_checked_before_use() {
    let f = Fixture::new(Mode::Keyring);
    let base = |generation, memory_kib| MasterKdfState {
        master_key_generation: generation,
        master_kdf: Some(crate::state::MasterKdfDto {
            memory_kib,
            iterations: 1,
            parallelism: 1,
            salt: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        }),
        master_kdf_target: None,
    };
    masterkdf::reconcile(&f.home, &base(2, 256)).unwrap();
    let known = f.home.account().unwrap().known_generations();
    assert_eq!(
        known.iter().map(|k| k.generation).collect::<Vec<_>>(),
        [2, 0],
        "旧い世代は残す"
    );

    let check = |state: MasterKdfState, what: &str| {
        let err = masterkdf::reconcile(&f.home, &state).unwrap_err();
        assert!(format!("{err:#}").contains(what), "{err:#}");
        assert_eq!(f.home.account().unwrap().known_generations(), known);
    };
    check(base(3, 128), "低い");
    check(base(1, 512), "古い");
    check(base(2, 512), "同じ世代");
    check(base(3, 4), "範囲の外");
    check(
        base(3, serk_core::kdf::MASTER_COST_MAX.memory_kib + 1),
        "範囲の外",
    );
    check(
        MasterKdfState {
            master_key_generation: 3,
            master_kdf: None,
            master_kdf_target: None,
        },
        "不正",
    );
    let mut short = base(3, 512);
    short.master_kdf.as_mut().unwrap().salt = "AAAA".into();
    check(short, "16 バイト");
}

/// 範囲の外の目標では切り替えない（今の値のまま使う）。
#[test]
fn out_of_range_target_is_not_used_for_a_switch() {
    let mut f = Fixture::new(Mode::Keyring);
    f.create_vault("dev");
    let first = first_stage(&f);
    let ctx = f.ctx(Scripted::new(&[]));
    let state = MasterKdfState {
        master_key_generation: 0,
        master_kdf: None,
        master_kdf_target: Some(crate::api::CostDto {
            memory_kib: serk_core::kdf::MASTER_COST_MAX.memory_kib * 2,
            iterations: 1,
            parallelism: 1,
        }),
    };
    let out =
        session::upgrade_master_kdf(&ctx, &first, state, None, session::SWITCH_BODY_LIMIT).unwrap();
    assert!(out.is_none());
    f.reload();
    assert_eq!(f.account.kdf_candidate, None);
    assert_eq!(
        f.server.scalar("SELECT master_key_generation FROM users"),
        0
    );
}

/// 旧い世代は、最後のページの世代が最も新しい世代と同じキャッシュを保存したときだけ消す。
#[test]
fn old_generations_are_pruned_only_for_the_newest_generation() {
    let f = Fixture::new(Mode::Keyring);
    let dto = |m| crate::state::MasterKdfDto {
        memory_kib: m,
        iterations: 1,
        parallelism: 1,
        salt: "AAAAAAAAAAAAAAAAAAAAAA".into(),
    };
    f.home
        .update_master_kdf(|a| {
            a.kdf_known = vec![
                KnownMasterKdf {
                    generation: 2,
                    master_kdf: Some(dto(256)),
                },
                KnownMasterKdf {
                    generation: 1,
                    master_kdf: Some(dto(128)),
                },
                KnownMasterKdf {
                    generation: 0,
                    master_kdf: None,
                },
            ];
            Ok(())
        })
        .unwrap();
    // 最も新しい世代ではないキャッシュ（世代 1）を保存しただけでは、どの世代も消さない。
    masterkdf::prune_after_save(&f.home, 1).unwrap();
    assert_eq!(f.home.account().unwrap().kdf_known.len(), 3);
    masterkdf::prune_after_save(&f.home, 2).unwrap();
    assert_eq!(
        f.home
            .account()
            .unwrap()
            .kdf_known
            .iter()
            .map(|k| k.generation)
            .collect::<Vec<_>>(),
        [2]
    );
}

/// `account.json` を古い写しで保存しても、ほかの処理が足した世代を消さない。
#[test]
fn saving_a_stale_account_keeps_the_generations_on_disk() {
    let f = Fixture::new(Mode::Keyring);
    let stale = f.home.account().unwrap();
    masterkdf::reconcile(
        &f.home,
        &MasterKdfState {
            master_key_generation: 1,
            master_kdf: Some(crate::state::MasterKdfDto {
                memory_kib: 128,
                iterations: 1,
                parallelism: 1,
                salt: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            }),
            master_kdf_target: None,
        },
    )
    .unwrap();
    f.home.save_account(&stale).unwrap();
    assert_eq!(f.home.account().unwrap().newest_known().generation, 1);
}

/// 全 Vault のラップが 1 つの本文に収まらなければ、分けて預けてから確定する。
#[test]
fn large_switches_are_staged_in_batches() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let ids: Vec<String> = (0..4).map(|i| f.create_vault(&format!("v{i}"))).collect();
    let (iid, _) = f.create_item(&ids[3], "api");
    f.raise_target(TARGET);
    let first = first_stage(&f);
    let ctx = f.ctx(Scripted::new(&[]));
    let state = session::fetch_master_kdf(&f.home, &f.account)
        .unwrap()
        .unwrap();
    let rewraps = session::rewrap_vaults(
        &f.home,
        &f.masters(),
        &f.master,
        &f.home.load_cache().unwrap(),
    )
    .unwrap();
    let one = serde_json::to_vec(&rewraps[0]).unwrap().len();
    let limit = 1024 + one * 2 + 2;
    assert!(session::split_rewraps(&rewraps, limit).unwrap().len() >= 2);

    let cache = session::upgrade_master_kdf(&ctx, &first, state, None, limit)
        .unwrap()
        .unwrap();
    assert_eq!(
        f.server.scalar("SELECT master_key_generation FROM users"),
        1
    );
    assert_eq!(
        f.server
            .scalar("SELECT count(*) FROM master_kdf_staged_vaults"),
        0
    );
    let masters = Masters::derive(&first, &f.home.account().unwrap()).unwrap();
    for id in &ids {
        crate::keys::open_vault_key_any(None, &masters, &cache.vaults[id]).unwrap();
    }
    session::keyring_unlock(&f.account, &masters, &f.sk, 300).unwrap();
    assert_eq!(read_title(&ctx, "v3", &iid).unwrap(), "api");
}

#[test]
fn split_rewraps_keeps_each_body_under_the_limit() {
    let r = |i: usize| crate::api::VaultRewrap {
        vault_id: format!("vault-{i}"),
        generation: 1,
        version: 1,
        key_epoch: 1,
        wrapped_key: "x".repeat(120),
    };
    let rewraps: Vec<_> = (0..10).map(r).collect();
    let one = serde_json::to_vec(&rewraps[0]).unwrap().len() + 1;
    let limit = 1024 + one * 3;
    let chunks = session::split_rewraps(&rewraps, limit).unwrap();
    assert_eq!(chunks.iter().map(Vec::len).sum::<usize>(), 10);
    assert!(chunks.iter().all(|c| !c.is_empty() && c.len() <= 3));
    // 空でも、確定のための 1 つのまとまりを返す。
    assert_eq!(session::split_rewraps(&[], limit).unwrap().len(), 1);
}

/// 保留中の Vault Key のローテーションがあれば、終えてから切り替える（サーバは保留中のあいだ断る）。
#[test]
fn pending_rotation_is_finished_before_the_switch() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    let pending = crate::flow_tests::begin_pending_rotation(&f, &vid).0;
    f.raise_target(TARGET);

    let sk = f.sk_text();
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &sk]));
    session::login(&ctx, args(&f.server.url)).unwrap();

    assert_eq!(
        f.server.scalar("SELECT master_key_generation FROM users"),
        1
    );
    assert_eq!(f.server.scalar("SELECT count(*) FROM vault_rotations"), 0);
    let v = f.home.load_cache().unwrap().vaults[&vid].clone();
    assert_eq!(v.key_epoch, 2, "保留中のローテーションを終えた");
    let first = first_stage(&f);
    let masters = Masters::derive(&first, &f.home.account().unwrap()).unwrap();
    let key = crate::keys::open_vault_key_any(None, &masters, &v).unwrap();
    assert_eq!(key, pending);
    assert_eq!(read_title(&ctx, "dev", &iid).unwrap(), "api");
}

/// 続けられないローテーション（始めたあとに Vault が変わった）は取りやめてから切り替える。
#[test]
fn stale_pending_rotation_is_aborted_before_the_switch() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    crate::flow_tests::begin_pending_rotation(&f, &vid);
    // 始めたあとに Vault の版が進んだ（名前の変更など）。
    f.server.exec(
        "UPDATE vaults SET version = (SELECT sync_seq + 1 FROM users), \
         sync_cursor = (SELECT sync_seq + 1 FROM users) WHERE id = ?",
        &[&vid],
    );
    f.server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    f.raise_target(TARGET);

    let ctx = f.ctx(Scripted::new(&[PASSWORD, &f.sk_text()]));
    session::login(&ctx, args(&f.server.url)).unwrap();
    assert_eq!(
        f.server.scalar("SELECT master_key_generation FROM users"),
        1
    );
    assert_eq!(f.server.scalar("SELECT count(*) FROM vault_rotations"), 0);
    assert_eq!(f.home.load_cache().unwrap().vaults[&vid].key_epoch, 1);
}

/// エージェントの方式：パスワードを入れた解錠で切り替わり、預けた Vault Key は変わらないので、
/// 切り替えで `version` だけが進んだ Vault の預け直しを求めない（ADR 0012 の 6 節）。
#[test]
fn agent_mode_switches_and_does_not_ask_to_redeposit() {
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let fake = f.use_fake_agent();
    let before = f.home.account().unwrap().agent.unwrap().stored[&vid].clone();
    f.raise_target(TARGET);

    // 別の端末（鍵束）が切り替えても、この端末のエージェントの鍵は古くならない。
    let sk = f.sk_text();
    let b = device(&f, "b", &[PASSWORD, &sk]);
    if !crate::keyring::keyring_unavailable() {
        session::login(&b, args(&f.server.url)).unwrap();
        let (cache, _) = session::sync_now(&f.home, &f.account).unwrap();
        assert!(cache.vaults[&vid].version > before.version);
        let cfg = f.home.account().unwrap().agent.unwrap();
        assert!(cfg.stale_vaults(&cache).is_empty());
    }

    // この端末がパスワードを入れて解錠すると、目標に届いていなければ切り替える（届いていれば何もしない）。
    fake.clear_log();
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &sk]));
    session::unlock(&ctx, 300, true).unwrap();
    assert_eq!(
        f.server.scalar("SELECT master_key_generation FROM users"),
        1
    );
    let cache = f.home.load_cache().unwrap();
    let cfg = f.home.account().unwrap().agent.unwrap();
    assert!(cfg.stale_vaults(&cache).is_empty());
    assert!(
        fake.log().iter().any(|l| l.starts_with("store_key")),
        "{:?}",
        fake.log()
    );
}

/// エージェントの方式で、この端末が最初に切り替える。預けた鍵が古くなくても、目標に届いていなければ
/// マスターパスワードを聞いて切り替える（Secret Key は端末鍵で戻す）。
#[test]
fn agent_mode_unlock_asks_the_password_to_switch_first() {
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let _fake = f.use_fake_agent();
    f.raise_target(TARGET);
    let p = Scripted::new(&[PASSWORD]);
    let ctx = f.ctx(p.clone());
    session::unlock(&ctx, 300, false).unwrap();
    assert_eq!(p.asked.borrow().len(), 1, "{:?}", p.asked.borrow());
    assert_eq!(
        f.server.scalar("SELECT master_key_generation FROM users"),
        1
    );
    let account = f.home.account().unwrap();
    assert_eq!(account.newest_known().generation, 1);
    let cache = f.home.load_cache().unwrap();
    assert!(account.agent.unwrap().stale_vaults(&cache).is_empty());
    let first = first_stage(&f);
    let masters = Masters::derive(&first, &f.home.account().unwrap()).unwrap();
    crate::keys::open_vault_key_any(None, &masters, &cache.vaults[&vid]).unwrap();
}

/// 目標があるサーバでは、最初から目標のコストで登録する（世代 1）。
#[test]
fn register_uses_the_target_from_the_start() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut server = crate::testing::TestServer::start();
    let mut settings = serk_server::config::Settings::for_tests();
    settings.kdf_target = Some(TARGET);
    server.restart_with(settings);
    let dir = TempDir::new();
    let p = Rc::new(RegisterPrompter::default());
    let ctx = Ctx {
        home: Home::new(dir.path().join("home")),
        caller: Default::default(),
        no_sync: false,
        prompter: Box::new(p.clone()),
    };
    session::register(&ctx, args(&server.url)).unwrap();
    let account = ctx.home.account().unwrap();
    let newest = account.newest_known();
    assert_eq!(newest.generation, 1);
    assert_eq!(newest.master_kdf.unwrap().cost(), target_cost());
    items::vault_create(&ctx, "dev", "").unwrap();
    assert_eq!(server.scalar("SELECT master_key_generation FROM users"), 1);
    assert_eq!(server.scalar("SELECT count(*) FROM vaults"), 1);
}

/// 登録の対話：パスワードを 2 回答え、表示した Secret Key をそのまま打ち返す。
#[derive(Default)]
struct RegisterPrompter {
    shown: std::cell::RefCell<String>,
}

impl crate::prompt::Prompter for Rc<RegisterPrompter> {
    fn hidden(
        &self,
        prompt: &str,
    ) -> Result<zeroize::Zeroizing<String>, crate::prompt::PromptError> {
        if prompt.contains("Secret Key") {
            let shown = self.shown.borrow();
            let key = shown
                .split_whitespace()
                .find(|w| w.matches('-').count() == 5)
                .unwrap_or_default();
            return Ok(zeroize::Zeroizing::new(key.to_owned()));
        }
        Ok(zeroize::Zeroizing::new(PASSWORD.to_owned()))
    }

    fn visible(&self, _: &str) -> Result<String, crate::prompt::PromptError> {
        Err(crate::prompt::PromptError::Cancelled)
    }

    fn show_secret(&self, text: &str) -> Result<(), crate::prompt::PromptError> {
        *self.shown.borrow_mut() = text.to_owned();
        Ok(())
    }
}

/// Codex レビュー 1 回目 P1：ほかの端末が切り替えたあとの同期で、新しい世代のパラメータを取り込め
/// なければ、新しいラップのキャッシュを保存しない（前のキャッシュを開けるまま残す）。
#[test]
fn cache_is_not_replaced_when_the_new_generation_cannot_be_taken() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.raise_target(TARGET);
    let before = f.home.load_cache().unwrap();
    let b = device(&f, "b", &[PASSWORD, &f.sk_text()]);
    session::login(&b, args(&f.server.url)).unwrap();
    // サーバが範囲の外のパラメータを返す（取り込めない）。
    f.server
        .exec("UPDATE users SET master_kdf_memory_kib = 4", &[]);
    let err = session::sync_now(&f.home, &f.account).unwrap_err();
    assert!(
        format!("{err:#}").contains("キャッシュを更新しませんでした"),
        "{err:#}"
    );
    let after = f.home.load_cache().unwrap();
    assert_eq!(
        after.vaults[&vid].wrapped_key,
        before.vaults[&vid].wrapped_key
    );
    assert_eq!(f.home.account().unwrap().newest_known().generation, 0);
    crate::keys::open_vault_key_any(None, &f.masters(), &after.vaults[&vid]).unwrap();
}

/// Codex レビュー 1 回目 P1：切り替えの中の同期で、ほかの端末の切り替えに追従したら、ディスクの
/// 新しいキャッシュと、それを開ける鍵を組にして返す。
#[test]
fn upgrade_returns_the_cache_that_matches_the_keys() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.raise_target(TARGET);
    let stale_cache = f.home.load_cache().unwrap();
    let state = session::fetch_master_kdf(&f.home, &f.account)
        .unwrap()
        .unwrap();
    // 状態を取ったあとに、端末 B が切り替えた。
    let b = device(&f, "b", &[PASSWORD, &f.sk_text()]);
    session::login(&b, args(&f.server.url)).unwrap();

    let first = first_stage(&f);
    let masters = f.masters();
    let ctx = f.ctx(Scripted::new(&[]));
    let (masters, cache) =
        session::upgrade_after_password(&ctx, &first, None, Some(state), stale_cache, masters);
    crate::keys::open_vault_key_any(None, &masters, &cache.vaults[&vid]).unwrap();
    assert_eq!(
        f.server.scalar("SELECT master_key_generation FROM users"),
        1
    );
}

/// Codex レビュー 1 回目 P2：ダイジェストの無い古いエージェントの記録でも、ほかの端末の切り替えで
/// 版だけが進んだ Vault の預け直しを求めない。
#[test]
fn legacy_agent_records_do_not_ask_to_redeposit_after_a_switch() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let _fake = f.use_fake_agent();
    let mut account = f.home.account().unwrap();
    for s in account.agent.as_mut().unwrap().stored.values_mut() {
        s.metadata = None;
    }
    f.home.save_account(&account).unwrap();
    f.raise_target(TARGET);
    let b = device(&f, "b", &[PASSWORD, &f.sk_text()]);
    session::login(&b, args(&f.server.url)).unwrap();

    let (cache, _) = session::sync_now(&f.home, &f.account).unwrap();
    let cfg = f.home.account().unwrap().agent.unwrap();
    assert!(cfg.stored[&vid].metadata.is_some());
    assert!(cfg.stale_vaults(&cache).is_empty());
}

/// Codex レビュー 2 回目 P2：同期したページの世代のパラメータが手元に無ければ（サーバを古い
/// バックアップに戻した）、開けないキャッシュを保存しない。
#[test]
fn cache_of_an_unknown_older_generation_is_not_saved() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.raise_target(TARGET);
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &f.sk_text()]));
    session::login(&ctx, args(&f.server.url)).unwrap();
    f.reload();
    let before = f.home.load_cache().unwrap();
    f.server
        .exec("UPDATE users SET master_key_generation = 0", &[]);
    let err = session::sync_now(&f.home, &f.account).unwrap_err();
    assert!(
        format!("{err:#}").contains("キャッシュを更新しませんでした"),
        "{err:#}"
    );
    assert_eq!(
        f.home.load_cache().unwrap().vaults[&vid].wrapped_key,
        before.vaults[&vid].wrapped_key
    );
}

/// Codex レビュー 2 回目 P2：切り替えの同期のあとに、ほかの端末が新しい版からローテーションを
/// 始めても、古いキャッシュを根拠に取りやめず、最新の Vault と照らして終える。
#[test]
fn rotation_begun_after_the_sync_is_not_aborted() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.raise_target(TARGET);
    // 送る直前に、ほかの端末が Vault の版を進め、その版からローテーションを始めた。
    let server = f.server.handle();
    let (home, account, master) = (f.home.clone(), f.account.clone(), f.master.clone());
    let v2 = vid.clone();
    session::BEFORE_SWITCH.with(|h| {
        *h.borrow_mut() = Some(Box::new(move || {
            server.exec(
                "UPDATE vaults SET version = (SELECT sync_seq + 1 FROM users), \
                 sync_cursor = (SELECT sync_seq + 1 FROM users) WHERE id = ?",
                &[&v2],
            );
            server.exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
            let mut cache = crate::state::Cache::default();
            let mut known = crate::state::KnownRevisions::default();
            session::with_api(&home, &account, |api| {
                crate::sync::sync(api, &mut cache, &mut known)
            })
            .unwrap();
            let v = cache.vaults[&v2].clone();
            let vk = crate::keys::unwrap_vault_key_unchecked(&master, &v).unwrap();
            let pending = serk_core::generate_vault_key().unwrap();
            let wrapped = serk_core::wrap_vault_key(&master, &v2, 2, &pending).unwrap();
            let meta: serk_core::Envelope = v.encrypted_metadata.parse().unwrap();
            let meta = serk_core::decrypt_vault_metadata(&vk, &v2, &meta).unwrap();
            let meta = serk_core::encrypt_vault_metadata(&pending, &v2, &meta).unwrap();
            session::with_api(&home, &account, |api| {
                api.begin_rotation(
                    &v2,
                    v.version,
                    2,
                    &wrapped.to_string(),
                    &meta.to_string(),
                    0,
                )
            })
            .unwrap();
        }));
    });
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &f.sk_text()]));
    session::login(&ctx, args(&f.server.url)).unwrap();
    assert_eq!(
        f.server.scalar("SELECT master_key_generation FROM users"),
        1
    );
    assert_eq!(
        f.home.load_cache().unwrap().vaults[&vid].key_epoch,
        2,
        "取りやめずに終えた"
    );
}

/// Codex レビュー 2 回目 P2：鍵を導出したあとに、ほかのプロセスが新しい世代を同期していたら、
/// 導出し直して、キャッシュと同じ世代の鍵を返す。
#[test]
fn keys_are_rederived_when_another_process_took_a_new_generation() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.raise_target(TARGET);
    let first = first_stage(&f);
    let masters = Masters::derive(&first, &f.home.account().unwrap()).unwrap();
    let b = device(&f, "b", &[PASSWORD, &f.sk_text()]);
    session::login(&b, args(&f.server.url)).unwrap();
    // ほかのプロセスが同期して、世代 1 を取り込み、新しいキャッシュを保存した。
    let (cache, _) = session::sync_now(&f.home, &f.account).unwrap();
    let state = session::fetch_master_kdf(&f.home, &f.account)
        .unwrap()
        .unwrap();
    let ctx = f.ctx(Scripted::new(&[]));
    let (masters, cache) =
        session::upgrade_after_password(&ctx, &first, None, Some(state), cache, masters);
    crate::keys::open_vault_key_any(None, &masters, &cache.vaults[&vid]).unwrap();
}

/// Codex レビュー 2 回目 P3：同期で補ったエージェントの記録を、同じコマンドで使う。
#[test]
fn agent_keys_use_the_records_updated_by_the_sync() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let fake = f.use_fake_agent();
    fake.set_plaintext(
        crate::keys::SEALED_VAULT_NAMES,
        &serde_json::to_vec(&serde_json::json!({ vid.clone(): "dev" })).unwrap(),
    );
    let mut account = f.home.account().unwrap();
    {
        let cfg = account.agent.as_mut().unwrap();
        cfg.sealed_vault_names = Some("sealed".into());
        for s in cfg.stored.values_mut() {
            s.metadata = None;
        }
    }
    f.home.save_account(&account).unwrap();
    f.raise_target(TARGET);
    let b = device(&f, "b", &[PASSWORD, &f.sk_text()]);
    session::login(&b, args(&f.server.url)).unwrap();

    // 同期の前に読んだ `account` のまま、鍵を開く。
    let stale = f.home.account().unwrap();
    let (cache, _) = session::sync_now(&f.home, &stale).unwrap();
    let ctx = f.ctx(Scripted::new(&[]));
    let mut keys = session::open_keys(&ctx, &stale).unwrap();
    assert_eq!(
        keys.vault_name(&cache.vaults[&vid]).unwrap().as_deref(),
        Some("dev")
    );
}
