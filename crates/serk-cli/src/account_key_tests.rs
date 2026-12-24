//! 版 1 から版 2 への自動の切り替え（ADR 0017 の 1）と、Account Key の作り直し（ADR 0019）の通しのテスト。
//! 実際のサーバ（インメモリ DB）を、版 2 への切り替えを有効にして起動し直して使う。

use serk_server::config::Argon2Cost;

use crate::api::MasterKdfState;
use crate::masterkdf::{Masters, WrapKey};
use crate::session::{self, Ctx, LoginArgs};
use crate::state::{Account, Home, Mode};
use crate::testing::{EMAIL, Fixture, PASSWORD, Scripted};
use crate::{account, items, key_hierarchy};

/// テストの目標（テストのサーバの範囲に収まる小さなコスト）。
const TARGET: Argon2Cost = Argon2Cost {
    memory_kib: 128,
    iterations: 1,
    parallelism: 1,
};

/// 鍵束で解錠した端末。`v2` なら版 2 への切り替えを有効にしたサーバ、そうでなければ目標だけを
/// 上げたサーバ。鍵束が使えなければ `None`。
fn fixture(v2: bool) -> Option<Fixture> {
    if crate::keyring::keyring_unavailable() {
        return None;
    }
    let mut f = Fixture::new(Mode::Keyring);
    if v2 {
        f.enable_key_hierarchy_v2(TARGET);
    } else {
        f.raise_target(TARGET);
    }
    f.unlock_keyring();
    Some(f)
}

fn ctx(f: &Fixture, answers: &[&str], no_sync: bool) -> Ctx {
    Ctx {
        home: f.home.clone(),
        caller: Default::default(),
        no_sync,
        prompter: Box::new(Scripted::new(answers)),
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

fn args(url: &str) -> LoginArgs {
    LoginArgs {
        server: url.to_owned(),
        email: Some(EMAIL.into()),
        device_name: None,
        no_agent: true,
        timeout: 300,
        recovery_code: false,
    }
}

fn read_title(ctx: &Ctx, vault: &str, item: &str) -> anyhow::Result<String> {
    let (_, store) = items::open_store(ctx)?;
    let v = store.vault(Some(vault))?;
    Ok(store.item(&v, item, false)?.payload.title.clone())
}

fn server_state(home: &Home) -> MasterKdfState {
    let account = home.account().unwrap();
    session::with_api(home, &account, |api| api.master_kdf()).unwrap()
}

/// 2 つの Vault（`dev`・`ops`）と、それぞれのアイテム 1 つ（ID を返す）。
fn two_vaults(f: &Fixture) -> [(String, String); 2] {
    ["dev", "ops"].map(|name| {
        let vid = f.create_vault(name);
        let (iid, _) = f.create_item(&vid, name);
        (vid, iid)
    })
}

/// 2 つの Vault のアイテムを読める。
fn assert_readable(ctx: &Ctx, items: &[(String, String); 2]) {
    for ((_, iid), name) in items.iter().zip(["dev", "ops"]) {
        assert_eq!(read_title(ctx, name, iid).unwrap(), name);
    }
}

fn first_stage(f: &Fixture, account: &Account) -> serk_core::FirstStage {
    serk_core::derive_first_stage(PASSWORD.as_bytes(), &f.sk, &account.kdf_params().unwrap())
        .unwrap()
}

/// その世代の今の Account Key（ID と鍵）。
fn current_account_key(f: &Fixture, generation: i64) -> (String, serk_core::AccountKey) {
    let account = f.home.account().unwrap();
    let masters = Masters::derive(&first_stage(f, &account), &account).unwrap();
    match masters.wrap_key(generation).unwrap() {
        Some(WrapKey::Account { id, key }) => (id.to_owned(), key.clone()),
        _ => panic!("版 2 の世代ではありません"),
    }
}

/// サーバの Vault を差分同期の 1 ページ目から取る（キャッシュには入れない）。
fn server_vaults(home: &Home) -> Vec<crate::state::CachedVault> {
    let account = home.account().unwrap();
    session::with_api(home, &account, |api| api.sync(0, None))
        .unwrap()
        .vaults
        .into_iter()
        .map(Into::into)
        .collect()
}

/// 版 1 のアカウントは、パスワードで解錠したあとに自動で版 2 になる。第 2 段も目標になり、全 Vault は
/// Account Key でラップし直され、オンラインでもオフラインでも開ける。
#[test]
fn v1_account_switches_to_v2_after_the_password() {
    let Some(f) = fixture(true) else { return };
    let items = two_vaults(&f);
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();

    let state = server_state(&f.home);
    assert_eq!(state.key_hierarchy, Some(2));
    assert_eq!(state.master_key_generation, 1);
    assert_eq!(
        state.master_kdf.as_ref().unwrap().memory_kib,
        TARGET.memory_kib
    );
    let id = state.account_key_id.clone().unwrap();
    let account = f.home.account().unwrap();
    assert_eq!(account.kdf_candidate, None);
    assert_eq!(account.kdf_known.len(), 1, "旧い世代は消す");
    let newest = account.newest_known();
    assert_eq!(newest.generation, 1);
    assert_eq!(newest.account_key_id.as_deref(), Some(id.as_str()));
    assert_eq!(newest.wrapped_account_key, state.wrapped_account_key);
    assert_eq!(
        f.server
            .scalar("SELECT COUNT(*) FROM master_kdf_staged_vaults"),
        0
    );
    // 全 Vault が Account Key でラップしてあり、v1 の Master Key では開けない。
    let (_, key) = current_account_key(&f, 1);
    for v in f.home.load_cache().unwrap().vaults.values() {
        assert_eq!(v.account_key_id.as_deref(), Some(id.as_str()));
        crate::keys::unwrap_vault_key_with_account_key_unchecked(&id, &key, v).unwrap();
        assert!(crate::keys::unwrap_vault_key_unchecked(&f.master, v).is_err());
    }

    assert_readable(&ctx(&f, &[], false), &items);
    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[PASSWORD], true), 300, false).unwrap();
    assert_readable(&ctx(&f, &[], true), &items);

    // もう版 2 なので、次の解錠では切り替えない。
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    assert_eq!(server_state(&f.home).master_key_generation, 1);
}

/// 版 2 への切り替えが無効なサーバでは、鍵の階層は変わらない（第 2 段の切り替えは今までどおり）。
#[test]
fn disabled_server_keeps_version_1() {
    let Some(f) = fixture(false) else { return };
    let items = two_vaults(&f);
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();

    let state = server_state(&f.home);
    assert_eq!(state.key_hierarchy, Some(1));
    assert_eq!(state.account_key_id, None);
    assert_eq!(state.master_key_generation, 1, "第 2 段は目標に切り替える");
    let account = f.home.account().unwrap();
    assert_eq!(account.kdf_candidate, None);
    assert_eq!(account.newest_known().key_hierarchy, 1);
    assert_eq!(
        f.server
            .scalar("SELECT COUNT(*) FROM master_kdf_staged_vaults"),
        0
    );
    assert!(
        f.home
            .load_cache()
            .unwrap()
            .vaults
            .values()
            .all(|v| v.account_key_id.is_none())
    );
    assert_readable(&ctx(&f, &[], false), &items);
}

/// 2 台が同時に切り替えると、後から送った端末は 409 で負け、自分の Account Key を捨てて、勝った端末の
/// Account Key で開く。
#[test]
fn losing_a_concurrent_switch_opens_the_winners_account_key() {
    let Some(f) = fixture(true) else { return };
    let items = two_vaults(&f);
    let sk = f.sk_text();
    // 端末 A が送る直前に、端末 B がログインして先に切り替える。
    let b = device(&f, "b", &[PASSWORD, &sk]);
    let url = f.server.url.clone();
    let b_home = b.home.clone();
    key_hierarchy::BEFORE_SEND.with(|h| {
        *h.borrow_mut() = Some(Box::new(move || {
            session::login(&b, args(&url)).unwrap();
        }));
    });
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    assert!(
        key_hierarchy::BEFORE_SEND.with(|h| h.borrow().is_none()),
        "A は切り替えを送ろうとした"
    );

    let state = server_state(&f.home);
    assert_eq!(state.key_hierarchy, Some(2));
    assert_eq!(state.master_key_generation, 1);
    let winner = b_home.account().unwrap().newest_known();
    assert_eq!(winner.account_key_id, state.account_key_id);
    let account = f.home.account().unwrap();
    assert_eq!(account.kdf_candidate, None);
    assert_eq!(account.newest_known().account_key_id, state.account_key_id);
    assert_eq!(
        f.server
            .scalar("SELECT COUNT(*) FROM master_kdf_staged_vaults"),
        0
    );
    assert_readable(&ctx(&f, &[], false), &items);
    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[PASSWORD], true), 300, false).unwrap();
    assert_readable(&ctx(&f, &[], true), &items);
}

/// 確定の応答が届かなくても、`GET /account/master-kdf` の Account Key の ID が自分のものなら確定として採る。
#[test]
fn lost_response_is_taken_when_the_server_has_our_account_key() {
    let Some(f) = fixture(true) else { return };
    let items = two_vaults(&f);
    key_hierarchy::LOSE_RESPONSE.with(|c| c.set(1));
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    key_hierarchy::LOSE_RESPONSE.with(|c| c.set(0));

    let state = server_state(&f.home);
    assert_eq!(state.key_hierarchy, Some(2));
    let account = f.home.account().unwrap();
    assert_eq!(account.kdf_candidate, None);
    assert_eq!(account.newest_known().generation, 1);
    assert_eq!(account.newest_known().account_key_id, state.account_key_id);
    assert_readable(&ctx(&f, &[], false), &items);
}

/// 確定の応答も、サーバの状態も取れなかったときは、候補（第 2 段と包んだ Account Key）を残す。候補の
/// Account Key で、サーバが切り替えた Vault Key をオフラインでも開け、オンラインになったら確定として採る。
#[test]
fn lost_response_keeps_the_candidate_with_the_account_key() {
    let Some(f) = fixture(true) else { return };
    let items = two_vaults(&f);
    key_hierarchy::LOSE_RESPONSE.with(|c| c.set(2));
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    key_hierarchy::LOSE_RESPONSE.with(|c| c.set(0));

    let state = server_state(&f.home);
    assert_eq!(state.key_hierarchy, Some(2));
    let account = f.home.account().unwrap();
    assert_eq!(account.newest_known().generation, 0, "まだ取り込んでいない");
    let candidate = account.kdf_candidate.clone().unwrap();
    assert_eq!(candidate.account_key_id, state.account_key_id);
    // 候補の Account Key で、サーバの（版 2 の）ラップを開ける。
    let masters = Masters::derive(&first_stage(&f, &account), &account).unwrap();
    for v in server_vaults(&f.home) {
        crate::keys::open_vault_key_any(None, &masters, &v).unwrap();
    }
    // 手元のキャッシュ（版 1 のラップ）も、オフラインで開ける。
    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[PASSWORD], true), 300, false).unwrap();
    assert_readable(&ctx(&f, &[], true), &items);

    // オンラインになると、サーバの Account Key の ID が候補と同じなので、確定として採る。
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    let account = f.home.account().unwrap();
    assert_eq!(account.kdf_candidate, None);
    assert_eq!(account.newest_known().account_key_id, state.account_key_id);
    assert_readable(&ctx(&f, &[], false), &items);
}

/// 保留中の Vault Key のローテーションがあれば、切り替えを見送る（解錠は通る）。
#[test]
fn pending_rotation_postpones_the_switch() {
    let Some(f) = fixture(true) else { return };
    let items = two_vaults(&f);
    let v = f.home.load_cache().unwrap().vaults[&items[0].0].clone();
    let key = serk_core::generate_vault_key().unwrap();
    let wrapped = serk_core::wrap_vault_key(&f.master, &v.id, 2, &key).unwrap();
    session::with_api(&f.home, &f.account, |api| {
        api.begin_rotation(
            &v.id,
            v.version,
            2,
            &wrapped.to_string(),
            &v.encrypted_metadata,
            &crate::api::WrapBinding::Master { generation: 0 },
        )
    })
    .unwrap();

    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    let state = server_state(&f.home);
    assert_eq!(state.key_hierarchy, Some(1));
    assert_eq!(state.master_key_generation, 0);
    assert_eq!(f.server.scalar("SELECT COUNT(*) FROM vault_rotations"), 1);
    assert_eq!(f.home.account().unwrap().kdf_candidate, None);
    assert_readable(&ctx(&f, &[], false), &items);
}

/// 版 2 になった端末（自動の切り替えのあと）。
fn v2_fixture() -> Option<(Fixture, [(String, String); 2])> {
    let f = fixture(true)?;
    let items = two_vaults(&f);
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    assert_eq!(server_state(&f.home).key_hierarchy, Some(2));
    Some((f, items))
}

/// 作り直したあとのサーバと端末：新しい Account Key で全 Vault をラップし、古い Account Key では開けない。
fn assert_rotated(f: &Fixture, old: &(String, serk_core::AccountKey), generation: i64) {
    let state = server_state(&f.home);
    assert_eq!(state.master_key_generation, generation);
    assert_eq!(state.pending_account_key_id, None);
    let id = state.account_key_id.clone().unwrap();
    assert_ne!(id, old.0);
    let account = f.home.account().unwrap();
    assert_eq!(account.kdf_known.len(), 1, "古い世代の控えは消す");
    assert_eq!(account.newest_known().generation, generation);
    assert_eq!(
        account.newest_known().account_key_id.as_deref(),
        Some(id.as_str())
    );
    assert_eq!(account.newest_known().pending_account_key_id, None);
    let (_, key) = current_account_key(f, generation);
    for v in f.home.load_cache().unwrap().vaults.values() {
        assert_eq!(v.account_key_id.as_deref(), Some(id.as_str()));
        assert_eq!(v.key_epoch, 2);
        crate::keys::unwrap_vault_key_with_account_key_unchecked(&id, &key, v).unwrap();
        assert!(
            crate::keys::unwrap_vault_key_with_account_key_unchecked(&old.0, &old.1, v).is_err()
        );
    }
    assert_eq!(f.server.scalar("SELECT COUNT(*) FROM vault_rotations"), 0);
}

/// 作り直し：始める → 全 Vault のローテーション → 確定。確定で世代が進み、古い控えは消える。
#[test]
fn rotate_key_replaces_the_account_key() {
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    let old = current_account_key(&f, 1);
    account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).unwrap();
    assert_rotated(&f, &old, 2);
    // 鍵束はそのまま使え、ロックしてからオフラインで解錠できる。
    assert_readable(&ctx(&f, &[], false), &items);
    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[PASSWORD], true), 300, false).unwrap();
    assert_readable(&ctx(&f, &[], true), &items);
}

/// 途中で止まっても、作り直しのあいだはオンラインでもオフラインでも開け（Vault ごとに今か保留の
/// Account Key を選ぶ）、次の実行で続きから行う。
#[test]
fn interrupted_rotation_opens_offline_and_resumes() {
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    let old = current_account_key(&f, 1);
    account::STOP_ROTATION_AFTER.with(|c| c.set(Some(1)));
    let err = account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).unwrap_err();
    account::STOP_ROTATION_AFTER.with(|c| c.set(None));
    assert!(format!("{err:#}").contains("テストで止めた"), "{err:#}");

    let state = server_state(&f.home);
    let pending = state.pending_account_key_id.clone().unwrap();
    assert_eq!(state.account_key_id.as_deref(), Some(old.0.as_str()));
    let account = f.home.account().unwrap();
    assert_eq!(
        account.newest_known().pending_account_key_id.as_deref(),
        Some(pending.as_str())
    );
    let cache = f.home.load_cache().unwrap();
    let mut ids: Vec<_> = cache
        .vaults
        .values()
        .map(|v| v.account_key_id.clone().unwrap())
        .collect();
    ids.sort_unstable();
    let mut want = vec![old.0.clone(), pending.clone()];
    want.sort_unstable();
    assert_eq!(
        ids, want,
        "1 つは保留の Account Key、もう 1 つは今の Account Key"
    );

    // 作り直しのあいだ：鍵束のまま読め、ロックしてからオフラインで解錠して読める。
    assert_readable(&ctx(&f, &[], false), &items);
    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[PASSWORD], true), 300, false).unwrap();
    assert_readable(&ctx(&f, &[], true), &items);
    // 作り直しのあいだの解錠（オンライン）でも、第 2 段の切り替えや版の切り替えはしない。
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    assert_eq!(server_state(&f.home).master_key_generation, 1);

    // 続きから行い、確定する。
    account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).unwrap();
    assert_rotated(&f, &old, 2);
    assert_eq!(
        server_state(&f.home).account_key_id.as_deref(),
        Some(pending.as_str())
    );
    assert_readable(&ctx(&f, &[], false), &items);
}

/// 1 つも Vault を切り替える前なら、取りやめられる。
#[test]
fn rotation_can_be_aborted_before_any_vault() {
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    let old = current_account_key(&f, 1);
    account::STOP_ROTATION_AFTER.with(|c| c.set(Some(0)));
    assert!(account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).is_err());
    account::STOP_ROTATION_AFTER.with(|c| c.set(None));
    assert!(server_state(&f.home).pending_account_key_id.is_some());

    account::rotate_key(&ctx(&f, &[], false), true).unwrap();
    let state = server_state(&f.home);
    assert_eq!(state.pending_account_key_id, None);
    assert_eq!(state.account_key_id.as_deref(), Some(old.0.as_str()));
    assert_eq!(
        f.home
            .account()
            .unwrap()
            .newest_known()
            .pending_account_key_id,
        None
    );
    assert_readable(&ctx(&f, &[], false), &items);
}

/// パスキーのあるアカウントでは、CLI から step-up できないので WebUI に案内して止める（パスワードも聞かない）。
#[test]
fn passkey_account_is_sent_to_the_webui() {
    let Some((f, _)) = v2_fixture() else {
        return;
    };
    f.server.exec(
        "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
         SELECT id, randomblob(16), '{}', 'key', 0 FROM users",
        &[],
    );
    let err = account::rotate_key(&ctx(&f, &[], false), false).unwrap_err();
    assert!(format!("{err:#}").contains("WebUI"), "{err:#}");
    assert_eq!(server_state(&f.home).pending_account_key_id, None);
}

/// 版 2 のパスワードの変更で応答が届かなかったとき：候補に新しい Master Key で包んだ Account Key を控えて
/// あるので、オフラインでも新しいパスワードで開ける。オンラインになったら確定として採る。
#[test]
fn v2_password_change_candidate_opens_offline_with_the_new_password() {
    const NEW_PASSWORD: &str = "a brand new passphrase";
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    let account = f.home.account().unwrap();
    let (id, key) = current_account_key(&f, 1);
    let new_first = serk_core::derive_first_stage(
        NEW_PASSWORD.as_bytes(),
        &f.sk,
        &account.kdf_params().unwrap(),
    )
    .unwrap();
    let params = serk_core::MasterKdfParams::generate(serk_core::KdfCost {
        memory_kib: TARGET.memory_kib,
        iterations: TARGET.iterations,
        parallelism: TARGET.parallelism,
    })
    .unwrap();
    let new_master = new_first.master_key_v2(&params).unwrap();
    let rewrap = crate::masterkdf::rewrap_account_key(&new_master, &id, &key).unwrap();
    let dto = crate::masterkdf::dto_of(&params);
    // `serk account password` の手順 3・4 の途中まで：候補を書いて送り、確定した。結果は受け取っていない。
    f.home
        .update_master_kdf(|a| {
            a.kdf_candidate = Some(
                crate::state::KdfCandidate::v1(1, dto.clone()).with_account_key(Some(&rewrap)),
            );
            Ok(())
        })
        .unwrap();
    let old_auth = session::auth_key_b64(&first_stage(&f, &account)).unwrap();
    let new_auth = session::auth_key_b64(&new_first).unwrap();
    let changed = session::with_api(&f.home, &account, |api| {
        api.change_password(&old_auth, &new_auth, 1, &dto, &[], Some(&rewrap))
    })
    .unwrap();
    f.home.save_session(&changed.session).unwrap();

    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[NEW_PASSWORD], true), 300, false).unwrap();
    assert_readable(&ctx(&f, &[], true), &items);

    session::unlock(&ctx(&f, &[NEW_PASSWORD], false), 300, false).unwrap();
    let account = f.home.account().unwrap();
    assert_eq!(account.kdf_candidate, None);
    assert_eq!(account.newest_known().generation, 2);
    assert_readable(&ctx(&f, &[], false), &items);
}

/// エージェントの方式でも、版 1 のアカウントで切り替えられるサーバなら、解錠でパスワードを聞いて版 2 に
/// 切り替える。Vault Key は変わらないので、預けた鍵はそのまま使う。
#[test]
fn agent_mode_unlock_switches_to_v2() {
    let Some(mut f) = fixture(true) else { return };
    let items = two_vaults(&f);
    let fake = f.use_fake_agent();
    fake.clear_log();
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    assert_eq!(server_state(&f.home).key_hierarchy, Some(2));
    assert!(
        !fake.key_log().iter().any(|l| l.starts_with("store_key")),
        "{:?}",
        fake.key_log()
    );
    let account = f.home.account().unwrap();
    let cache = f.home.load_cache().unwrap();
    assert!(account.agent.unwrap().stale_vaults(&cache).is_empty());
    assert_eq!(cache.vaults.len(), items.len());
}

/// サーバの目標が、サーバの今のコストか手元に控えた今のコストより低ければ、版 2 に切り替えない
/// （第 2 段を下げない。テストのサーバは目標を下げて起動できないので、応答を作って確かめる）。
#[test]
fn lower_target_does_not_switch_to_v2() {
    let Some(f) = fixture(false) else { return };
    two_vaults(&f);
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    let account = f.home.account().unwrap();
    let state = server_state(&f.home);
    assert_eq!(
        state.master_kdf.as_ref().unwrap().memory_kib,
        TARGET.memory_kib
    );
    let cost = |memory_kib| crate::api::CostDto {
        memory_kib,
        iterations: 1,
        parallelism: 1,
    };
    let lower = MasterKdfState {
        master_kdf_target: Some(cost(64)),
        ..state.clone()
    };
    assert!(
        key_hierarchy::target_cost(&lower, &account)
            .unwrap()
            .is_none()
    );
    // サーバが今のコストを返さなくても、手元に控えたコストより低ければ切り替えない。
    let hidden = MasterKdfState {
        master_kdf: None,
        ..lower
    };
    assert!(
        key_hierarchy::target_cost(&hidden, &account)
            .unwrap()
            .is_none()
    );
    let higher = MasterKdfState {
        master_kdf_target: Some(cost(256)),
        ..state
    };
    assert_eq!(
        key_hierarchy::target_cost(&higher, &account)
            .unwrap()
            .unwrap()
            .memory_kib,
        256
    );
}

/// 作り直しの確定の応答が届かなくても、サーバの今の Account Key が保留の ID なら確定として済ませる。
#[test]
fn lost_finalize_response_is_taken_from_the_server() {
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    let old = current_account_key(&f, 1);
    account::LOSE_FINALIZE.with(|c| c.set(1));
    let r = account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false);
    account::LOSE_FINALIZE.with(|c| c.set(0));
    r.unwrap();
    assert_rotated(&f, &old, 2);
    assert_eq!(f.home.account().unwrap().finalizing_account_key_id, None);
    assert_readable(&ctx(&f, &[], false), &items);
}

/// 確定の応答も、状態の取り直しも届かなかったときは、確定した ID の控えから、次の実行で作り直しを
/// 始め直さずに、同期と手元の鍵の更新だけを済ませる。
#[test]
fn lost_finalize_and_refresh_is_finished_on_the_next_run() {
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    let old = current_account_key(&f, 1);
    account::LOSE_FINALIZE.with(|c| c.set(2));
    let r = account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false);
    account::LOSE_FINALIZE.with(|c| c.set(0));
    assert!(r.is_err());
    let finalized = server_state(&f.home).account_key_id.unwrap();
    assert_eq!(
        f.home
            .account()
            .unwrap()
            .finalizing_account_key_id
            .as_deref(),
        Some(finalized.as_str())
    );

    account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).unwrap();
    assert_rotated(&f, &old, 2);
    let state = server_state(&f.home);
    assert_eq!(state.account_key_id.as_deref(), Some(finalized.as_str()));
    assert_eq!(f.home.account().unwrap().finalizing_account_key_id, None);
    assert_readable(&ctx(&f, &[], false), &items);
    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[PASSWORD], true), 300, false).unwrap();
    assert_readable(&ctx(&f, &[], true), &items);
}

/// エージェントの方式では、作り直しの Vault ごとのローテーションを、書き込みとして承認させる。拒否
/// されたら止め、承認されれば続きから行う。
#[test]
fn agent_mode_rotation_asks_for_approval_per_vault() {
    let Some((mut f, items)) = v2_fixture() else {
        return;
    };
    let old = current_account_key(&f, 1);
    let fake = f.use_fake_agent();
    fake.deny(true);
    let err = account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).unwrap_err();
    assert!(
        format!("{err:#}").contains("承認されませんでした"),
        "{err:#}"
    );
    assert_eq!(
        server_state(&f.home).pending_account_key_id,
        None,
        "始める前に承認を取る"
    );
    assert!(
        f.home
            .load_cache()
            .unwrap()
            .vaults
            .values()
            .all(|v| v.account_key_id.as_deref() == Some(old.0.as_str())),
        "拒否されたら Vault をローテーションしない"
    );
    fake.deny(false);
    fake.clear_log();
    account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).unwrap();
    let approvals = fake
        .log()
        .iter()
        .filter(|l| l.starts_with("authorize"))
        .count();
    assert_eq!(approvals, items.len());
    assert_rotated(&f, &old, 2);
}

/// 保留の Account Key に切り替えた唯一の Vault をほかの端末が消し、作り直しを取りやめて同じ世代で始め
/// 直しても、消す前のキャッシュが残る端末は同期でき、続きから作り直しを終えられる。古い保留の鍵の
/// 控えは、削除を当てたキャッシュを保存するまで残す。
#[test]
fn restarted_rotation_after_deleting_the_moved_vault_keeps_syncing() {
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    let old = current_account_key(&f, 1);
    account::STOP_ROTATION_AFTER.with(|c| c.set(Some(1)));
    assert!(account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).is_err());
    account::STOP_ROTATION_AFTER.with(|c| c.set(None));
    let p1 = server_state(&f.home).pending_account_key_id.unwrap();
    let cache = f.home.load_cache().unwrap();
    let moved = cache
        .vaults
        .values()
        .find(|v| v.account_key_id.as_deref() == Some(p1.as_str()))
        .unwrap()
        .clone();
    let (kept_vault, kept_item) = items
        .iter()
        .find(|(vid, _)| *vid != moved.id)
        .unwrap()
        .clone();
    let kept_name = if kept_vault == items[0].0 {
        "dev"
    } else {
        "ops"
    };

    // 端末 B：ログインし、切り替えた Vault を消し、取りやめて始め直す（Vault は切り替えない）。
    let sk = f.sk_text();
    let b = device(&f, "b", &[PASSWORD, &sk]);
    session::login(&b, args(&f.server.url)).unwrap();
    let b_moved = b.home.load_cache().unwrap().vaults[&moved.id].clone();
    session::with_api(&b.home, &b.home.account().unwrap(), |api| {
        api.delete_vault(&b_moved.id, b_moved.version, b_moved.sync_cursor)
    })
    .unwrap();
    account::rotate_key(&device(&f, "b", &[]), true).unwrap();
    account::STOP_ROTATION_AFTER.with(|c| c.set(Some(0)));
    assert!(account::rotate_key(&device(&f, "b", &[PASSWORD, "y"]), false).is_err());
    account::STOP_ROTATION_AFTER.with(|c| c.set(None));
    let p2 = server_state(&b.home).pending_account_key_id.unwrap();
    assert_ne!(p1, p2);

    // 端末 A：B の開始でセッションが失効したので、キャッシュを残したままセッションだけ取り直す。
    fresh_session(&f);

    // 消す前のキャッシュのまま状態を取り込める。古い保留の鍵は、キャッシュが使うので控えに残す。
    crate::masterkdf::reconcile(&f.home, &server_state(&f.home)).unwrap();
    let newest = f.home.account().unwrap().newest_known();
    assert_eq!(newest.pending_account_key_id.as_deref(), Some(p2.as_str()));
    assert_eq!(newest.retired_account_keys.len(), 1);
    assert_eq!(newest.retired_account_keys[0].id, p1);
    // 同期で削除を当てたキャッシュを保存したら、古い保留の鍵の控えを消す。
    session::sync_now(&f.home, &f.home.account().unwrap()).unwrap();
    assert!(
        f.home
            .account()
            .unwrap()
            .newest_known()
            .retired_account_keys
            .is_empty()
    );
    assert_eq!(
        read_title(&ctx(&f, &[], false), kept_name, &kept_item).unwrap(),
        kept_name
    );

    // 続きから作り直しを終えられる。
    account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).unwrap();
    let state = server_state(&f.home);
    assert_eq!(state.account_key_id.as_deref(), Some(p2.as_str()));
    assert_eq!(state.pending_account_key_id, None);
    assert_ne!(p2, old.0);
    assert_eq!(
        read_title(&ctx(&f, &[], false), kept_name, &kept_item).unwrap(),
        kept_name
    );
}

/// キャッシュを残したまま、この端末のセッションだけを取り直す（ほかの端末が作り直しを始めて失効した）。
fn fresh_session(f: &Fixture) {
    let account = f.home.account().unwrap();
    let auth = session::auth_key_b64(&first_stage(f, &account)).unwrap();
    let crate::api::LoginOutcome::Signed(s) = crate::api::Client::new(&f.server.url)
        .login(EMAIL, &auth, "test")
        .unwrap()
    else {
        panic!("パスキーの無いアカウントのログインで 202 が返った");
    };
    f.home.save_session(&s).unwrap();
}

/// 確定の応答も状態の取り直しも届かなかったあと、ほかの端末が次の作り直しを始めていても、再実行では
/// 手元の状態の更新だけで終え、ほかの端末の作り直しは進めない。
#[test]
fn finished_rotation_does_not_advance_the_next_one() {
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    account::LOSE_FINALIZE.with(|c| c.set(2));
    let r = account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false);
    account::LOSE_FINALIZE.with(|c| c.set(0));
    assert!(r.is_err());
    let finalized = server_state(&f.home).account_key_id.unwrap();

    // 端末 B が次の作り直しを始める（Vault は切り替えない）。
    let sk = f.sk_text();
    let b = device(&f, "b", &[PASSWORD, &sk]);
    session::login(&b, args(&f.server.url)).unwrap();
    account::STOP_ROTATION_AFTER.with(|c| c.set(Some(0)));
    assert!(account::rotate_key(&device(&f, "b", &[PASSWORD, "y"]), false).is_err());
    account::STOP_ROTATION_AFTER.with(|c| c.set(None));
    let next = server_state(&b.home).pending_account_key_id.unwrap();

    fresh_session(&f);
    account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).unwrap();
    let state = server_state(&f.home);
    assert_eq!(state.account_key_id.as_deref(), Some(finalized.as_str()));
    assert_eq!(state.pending_account_key_id.as_deref(), Some(next.as_str()));
    assert_eq!(state.master_key_generation, 2);
    assert_eq!(f.server.scalar("SELECT COUNT(*) FROM vault_rotations"), 0);
    let account = f.home.account().unwrap();
    assert_eq!(account.finalizing_account_key_id, None);
    assert_eq!(account.newest_known().generation, 2);
    for v in f.home.load_cache().unwrap().vaults.values() {
        assert_eq!(v.account_key_id.as_deref(), Some(finalized.as_str()));
    }
    assert_readable(&ctx(&f, &[], false), &items);
}

/// 消えた保留の鍵の控えは、オフラインで手元のキャッシュを開くためだけに使う。同期で受け取ったキャッシュに、
/// 消えた保留の鍵を指す Vault が残っていれば（サーバを削除の前のバックアップに戻したなど）、キャッシュを
/// 更新せずに同期を止める。
#[test]
fn synced_vault_on_a_retired_key_stops_the_sync() {
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    account::STOP_ROTATION_AFTER.with(|c| c.set(Some(1)));
    assert!(account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).is_err());
    account::STOP_ROTATION_AFTER.with(|c| c.set(None));
    let p1 = server_state(&f.home).pending_account_key_id.unwrap();

    // サーバの保留を、別の鍵に替える（切り替えた Vault は p1 のまま残る）。
    let account = f.home.account().unwrap();
    let masters = Masters::derive(&first_stage(&f, &account), &account).unwrap();
    let p2 = serk_core::generate_key_id().unwrap();
    let key = serk_core::generate_account_key().unwrap();
    let wrapped = crate::masterkdf::rewrap_account_key(masters.get(1).unwrap(), &p2, &key).unwrap();
    f.server.exec(
        "UPDATE users SET pending_account_key_id = ?, pending_wrapped_account_key = ?",
        &[&p2, &wrapped.wrapped_account_key],
    );

    crate::masterkdf::reconcile(&f.home, &server_state(&f.home)).unwrap();
    let newest = f.home.account().unwrap().newest_known();
    assert_eq!(newest.retired_account_keys.len(), 1);
    assert_eq!(newest.retired_account_keys[0].id, p1);
    let before = f.home.load_cache().unwrap();
    let err = session::sync_now(&f.home, &f.home.account().unwrap()).unwrap_err();
    assert!(
        format!("{err:#}").contains("キャッシュを更新しませんでした"),
        "{err:#}"
    );
    assert_eq!(f.home.load_cache().unwrap(), before);
    // 手元のキャッシュは、オフラインで開ける。
    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[PASSWORD], true), 300, false).unwrap();
    assert_readable(&ctx(&f, &[], true), &items);
}

/// 作り直しを始める前に確かめ、断られたら始めない。
#[test]
fn declined_confirmation_does_not_begin() {
    let Some((f, _)) = v2_fixture() else {
        return;
    };
    let err = account::rotate_key(&ctx(&f, &[PASSWORD, "n"], false), false).unwrap_err();
    assert!(format!("{err:#}").contains("始めませんでした"), "{err:#}");
    assert_eq!(server_state(&f.home).pending_account_key_id, None);
}

/// 版 2 で世代が進んで Account Key の ID が変わる応答は、新しい Account Key をその世代の Master Key で
/// 開けたときだけ受け付ける。開けない応答と、確かめる鍵が無いときは断り、控えを置き換えない。
#[test]
fn new_account_key_is_taken_only_when_it_opens() {
    let Some((f, _)) = v2_fixture() else {
        return;
    };
    let good = server_state(&f.home);
    let account = f.home.account().unwrap();
    let first = first_stage(&f, &account);
    let masters = Masters::derive(&first, &account).unwrap();
    let id = serk_core::generate_key_id().unwrap();
    let key = serk_core::generate_account_key().unwrap();
    let opens = crate::masterkdf::rewrap_account_key(masters.get(1).unwrap(), &id, &key).unwrap();
    // サーバが作った鍵（この端末の Master Key では開けない）。
    let other = serk_core::MasterKey::from_bytes([7; 32]);
    let forged = crate::masterkdf::rewrap_account_key(&other, &id, &key).unwrap();
    let state = |wrapped: &str| MasterKdfState {
        master_key_generation: 2,
        account_key_id: Some(id.clone()),
        wrapped_account_key: Some(wrapped.to_owned()),
        ..good.clone()
    };
    let verify = crate::masterkdf::verify_with_first(&first);
    let before = f.home.account().unwrap().kdf_known;
    let cases: [(MasterKdfState, Option<crate::masterkdf::Verify<'_>>); 2] = [
        (state(&forged.wrapped_account_key), Some(&verify)),
        (state(&opens.wrapped_account_key), None),
    ];
    for (s, v) in cases {
        let err = crate::masterkdf::reconcile_with(&f.home, &s, v).unwrap_err();
        assert!(crate::masterkdf::is_unverified(&err), "{err:#}");
        assert_eq!(f.home.account().unwrap().kdf_known, before);
    }
    crate::masterkdf::reconcile_with(&f.home, &state(&opens.wrapped_account_key), Some(&verify))
        .unwrap();
    let newest = f.home.account().unwrap().newest_known();
    assert_eq!(newest.generation, 2);
    assert_eq!(newest.account_key_id.as_deref(), Some(id.as_str()));
}

/// ほかの端末が作り直しを確定したあと、ロックした端末は、解錠でパスワードを入れてから新しい Account Key を
/// 確かめて取り込み、開ける。
#[test]
fn locked_device_follows_a_rotation_by_another_device() {
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    let old = current_account_key(&f, 1);
    session::lock(&ctx(&f, &[], true)).unwrap();
    let sk = f.sk_text();
    let b = device(&f, "b", &[PASSWORD, &sk]);
    session::login(&b, args(&f.server.url)).unwrap();
    account::rotate_key(&device(&f, "b", &[PASSWORD, "y"]), false).unwrap();

    fresh_session(&f);
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    assert_rotated(&f, &old, 2);
    assert_readable(&ctx(&f, &[], false), &items);
}

/// 作り直しで捨てた Account Key（ID とラップの組）を、サーバが新しい世代として出し直しても受け付けない
/// （今の Master Key で開けても、巻き戻し）。捨てた ID の控えは、世代を片付けても残る。
#[test]
fn discarded_account_key_is_not_taken_back() {
    let Some((f, _)) = v2_fixture() else {
        return;
    };
    let old_state = server_state(&f.home);
    let old_id = old_state.account_key_id.clone().unwrap();
    account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).unwrap();
    let account = f.home.account().unwrap();
    assert_eq!(account.kdf_known.len(), 1, "古い世代は片付けた");
    assert!(account.discarded_account_key_ids.contains(&old_id));

    let replay = MasterKdfState {
        master_key_generation: 3,
        ..old_state
    };
    let first = first_stage(&f, &account);
    let verify = crate::masterkdf::verify_with_first(&first);
    assert!(verify(&account.newest_known()), "確かめる鍵はある");
    let before = account.kdf_known.clone();
    let err = crate::masterkdf::reconcile_with(&f.home, &replay, Some(&verify)).unwrap_err();
    assert!(
        format!("{err:#}").contains("破棄したアカウントの鍵"),
        "{err:#}"
    );
    assert_eq!(f.home.account().unwrap().kdf_known, before);
}

/// 取りやめた保留の Account Key を、サーバが保留や新しい今の鍵として出し直しても受け付けない。
#[test]
fn aborted_pending_account_key_is_not_taken_back() {
    let Some((f, _)) = v2_fixture() else {
        return;
    };
    account::STOP_ROTATION_AFTER.with(|c| c.set(Some(0)));
    assert!(account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).is_err());
    account::STOP_ROTATION_AFTER.with(|c| c.set(None));
    let started = server_state(&f.home);
    let p1 = started.pending_account_key_id.clone().unwrap();
    account::rotate_key(&ctx(&f, &[], false), true).unwrap();
    let account = f.home.account().unwrap();
    assert!(account.discarded_account_key_ids.contains(&p1));
    let before = account.kdf_known.clone();

    let first = first_stage(&f, &account);
    let verify = crate::masterkdf::verify_with_first(&first);
    // 同じ世代の保留として出し直す。
    let err = crate::masterkdf::reconcile_with(&f.home, &started, Some(&verify)).unwrap_err();
    assert!(
        format!("{err:#}").contains("破棄したアカウントの鍵"),
        "{err:#}"
    );
    // 新しい世代の今の鍵として出し直す。
    let promoted = MasterKdfState {
        master_key_generation: started.master_key_generation + 1,
        account_key_id: started.pending_account_key_id.clone(),
        wrapped_account_key: started.pending_wrapped_account_key.clone(),
        pending_account_key_id: None,
        pending_wrapped_account_key: None,
        ..started
    };
    let err = crate::masterkdf::reconcile_with(&f.home, &promoted, Some(&verify)).unwrap_err();
    assert!(
        format!("{err:#}").contains("破棄したアカウントの鍵"),
        "{err:#}"
    );
    assert_eq!(f.home.account().unwrap().kdf_known, before);
}

/// 同じ端末で、状態を取ってから取り込むまでのあいだに、並んだ `serk account rotate-key` が作り直しを始めて
/// 保留の Account Key を控えても、古い（保留の無い）応答でその鍵を捨てない。状態を取り直して取り込む。
#[test]
fn stale_state_does_not_discard_a_pending_key_saved_meanwhile() {
    let Some((f, items)) = v2_fixture() else {
        return;
    };
    let home = f.home.clone();
    session::BEFORE_RECONCILE.with(|h| {
        *h.borrow_mut() = Some(Box::new(move || {
            let ctx = Ctx {
                home,
                caller: Default::default(),
                no_sync: false,
                prompter: Box::new(Scripted::new(&[PASSWORD, "y"])),
            };
            account::STOP_ROTATION_AFTER.with(|c| c.set(Some(0)));
            assert!(account::rotate_key(&ctx, false).is_err());
            account::STOP_ROTATION_AFTER.with(|c| c.set(None));
        }));
    });
    let state = session::refresh_master_kdf(&f.home).unwrap();
    assert!(
        session::BEFORE_RECONCILE.with(|h| h.borrow().is_none()),
        "並んだ作り直しを始めた"
    );
    let pending = server_state(&f.home).pending_account_key_id.unwrap();
    assert_eq!(
        state.pending_account_key_id.as_deref(),
        Some(pending.as_str())
    );
    let account = f.home.account().unwrap();
    assert!(!account.discarded_account_key_ids.contains(&pending));
    assert_eq!(
        account.newest_known().pending_account_key_id.as_deref(),
        Some(pending.as_str())
    );
    // 続きから作り直しを終えられる。
    account::rotate_key(&ctx(&f, &[PASSWORD], false), false).unwrap();
    assert_eq!(
        server_state(&f.home).account_key_id.as_deref(),
        Some(pending.as_str())
    );
    assert_readable(&ctx(&f, &[], false), &items);
}

/// 取りやめに成功したら、手元に保留の控えが無くても、取りやめた保留の ID を捨てた ID に控える。
#[test]
fn abort_discards_the_pending_id_without_a_local_copy() {
    let Some((f, _)) = v2_fixture() else {
        return;
    };
    account::STOP_ROTATION_AFTER.with(|c| c.set(Some(0)));
    assert!(account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false).is_err());
    account::STOP_ROTATION_AFTER.with(|c| c.set(None));
    let started = server_state(&f.home);
    let p1 = started.pending_account_key_id.clone().unwrap();
    // 始めたあとの状態の取り直しに失敗した端末（保留の控えが無い）。
    f.home
        .update_master_kdf(|a| {
            a.kdf_known = a.known_generations();
            for k in &mut a.kdf_known {
                k.pending_account_key_id = None;
                k.pending_wrapped_account_key = None;
            }
            Ok(())
        })
        .unwrap();
    account::rotate_key(&ctx(&f, &[], false), true).unwrap();
    let account = f.home.account().unwrap();
    assert!(account.discarded_account_key_ids.contains(&p1));
    let err = crate::masterkdf::reconcile(&f.home, &started).unwrap_err();
    assert!(
        format!("{err:#}").contains("破棄したアカウントの鍵"),
        "{err:#}"
    );
}

/// ふだんの解錠とログインでは、`GET /account/master-kdf` を 1 回だけ取る（取る前の控えと照らして取り込む）。
#[test]
fn unlock_and_login_fetch_the_master_kdf_once() {
    let Some((f, _)) = v2_fixture() else {
        return;
    };
    let calls = || crate::api::MASTER_KDF_CALLS.with(std::cell::Cell::get);
    let before = calls();
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    assert_eq!(calls() - before, 1, "ロック解除");

    let sk = f.sk_text();
    let b = device(&f, "b", &[PASSWORD, &sk]);
    let before = calls();
    session::login(&b, args(&f.server.url)).unwrap();
    assert_eq!(calls() - before, 1, "ログイン");
}

#[test]
fn cli_sync_and_offline_open_validate_public_vault_wraps() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serk_core::account_encryption::{
        AccountEncryptionBinding, AccountEncryptionSecret, PublicVaultKeyBinding, wrap_vault_key,
    };

    let mut f = Fixture::new(Mode::Keyring);
    let legacy = f.create_vault("legacy");
    let public = f.create_vault("public");
    let (item_id, _) = f.create_item(&public, "public item");
    let before = f.home.load_cache().unwrap();
    let vault_key =
        crate::keys::unwrap_vault_key_unchecked(&f.master, &before.vaults[&public]).unwrap();
    f.enable_key_hierarchy_v2(TARGET);
    let keys = f.switch_to_v2(TARGET);
    account::track_account_id(&f.home, false).unwrap();
    let account = f.home.account().unwrap();
    let account_id = account.account_id.as_deref().unwrap();
    let recipient_id = serk_core::generate_key_id().unwrap();
    let binding = AccountEncryptionBinding {
        account_id,
        key_id: &recipient_id,
        generation: 1,
    };
    let secret = AccountEncryptionSecret::generate().unwrap();
    let public_key = secret.public_key();
    let sealed = secret.seal(&keys.account_key, &binding).unwrap();
    let mac = secret
        .authenticate_public_key(&keys.account_key, &binding)
        .unwrap();
    f.server
        .exec("UPDATE users SET account_encryption_generation = 1", &[]);
    f.server.exec(
        "INSERT INTO account_encryption_keys
         (user_id, account_key_id, key_id, generation, public_key, wrapped_private_key, public_key_mac)
         SELECT id, ?, ?, 1, ?, ?, ? FROM users",
        &[&keys.account_key_id, &recipient_id, &URL_SAFE_NO_PAD.encode(public_key), &sealed, &mac],
    );
    let wrapped_key = wrap_vault_key(
        &public_key,
        &vault_key,
        &PublicVaultKeyBinding {
            recipient: binding,
            vault_id: &public,
            key_epoch: 1,
        },
    )
    .unwrap();
    use serk_core::creator::{CreatorRegistry, CreatorSigner, CreatorSigningKey};
    let creator = CreatorSigningKey::generate().unwrap();
    let vault_binding = PublicVaultKeyBinding {
        recipient: binding,
        vault_id: &public,
        key_epoch: 1,
    };
    let wrapped_key = creator
        .sign_vault_wrap(
            &creator.signer_id(),
            &keys.account_key_id,
            &vault_binding,
            &wrapped_key,
        )
        .unwrap();
    let mut registry = CreatorRegistry {
        account_id: account_id.into(),
        account_key_id: keys.account_key_id.clone(),
        version: 1,
        signers: vec![CreatorSigner {
            signer_id: creator.signer_id(),
            service_id: recipient_id.clone(),
            public_key: creator.public_key(),
            revoked: false,
        }],
        mac: String::new(),
    };
    let pin = registry.authenticate(&keys.account_key).unwrap();
    f.home.save_creator_pin(&pin, true).unwrap();
    f.server.exec(
        "INSERT INTO creator_registries (user_id, account_key_id, version, registry_json)
         SELECT id, ?, 1, ? FROM users",
        &[
            &keys.account_key_id,
            &serde_json::to_string(&registry).unwrap(),
        ],
    );
    f.server.exec(
        "UPDATE vaults SET wrapped_key = ?, key_wrap_kind = 'hpke', recipient_key_id = ?,
            recipient_key_generation = 1, sync_cursor = (SELECT sync_seq + 1 FROM users)
         WHERE id = ?",
        &[&wrapped_key, &recipient_id, &public],
    );
    f.server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);

    session::sync_now(&f.home, &account).unwrap();
    let cache = f.home.load_cache().unwrap();
    let synced = f.home.account().unwrap();
    let load = |a: &Account| Masters::derive(&first_stage(&f, a), a).unwrap();
    let mut local = crate::keys::Keys::Local(
        crate::keys::LocalKeys::from_masters(load(&synced)).with_home(f.home.clone()),
    );
    assert_eq!(
        local.vault_name(&cache.vaults[&legacy]).unwrap().as_deref(),
        Some("legacy")
    );
    let vault = &cache.vaults[&public];
    let item = cache.item(&public, &item_id).unwrap();
    assert_eq!(
        local
            .decrypt_item(
                vault,
                &item_id,
                u64::try_from(item.revision).unwrap(),
                &item.encrypted_payload
            )
            .unwrap()
            .title,
        "public item"
    );

    let owner = f.home.account().unwrap().server_account().unwrap();
    let mut stale = vault.clone();
    stale.wrapping.recipient_key_generation = Some(2);
    assert!(local.vault_name(&stale).is_err());
    assert!(!crate::state::StoredVault::of(vault, &owner).same_key(&stale));

    let mut wrong = cache.clone();
    wrong.account_encryption.as_mut().unwrap().account_id = "other-account".to_owned();
    wrong.attach_account_encryption();
    assert!(
        crate::keys::open_vault_key_any(Some(&f.home), &load(&synced), &wrong.vaults[&public])
            .is_err()
    );
    let mut wrong = cache.clone();
    wrong
        .account_encryption
        .as_mut()
        .unwrap()
        .key
        .as_mut()
        .unwrap()
        .public_key_mac = "wrong-mac".into();
    wrong.attach_account_encryption();
    assert!(
        crate::keys::open_vault_key_any(Some(&f.home), &load(&synced), &wrong.vaults[&public])
            .is_err()
    );

    f.server.exec(
        "UPDATE vaults SET recipient_key_generation = 2, sync_cursor = (SELECT sync_seq + 1 FROM users)
         WHERE id = ?",
        &[&public],
    );
    f.server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    assert!(session::sync_now(&f.home, &synced).is_err());
    assert_eq!(f.home.load_cache().unwrap(), cache);

    // Vault 側の受取先が同じなら、公開鍵レコードを取得できないときにも、手元の控えで同期できる。
    f.server.exec(
        "UPDATE vaults SET recipient_key_generation = 1 WHERE id = ?",
        &[&public],
    );
    f.server.exec("DELETE FROM account_encryption_keys", &[]);
    let (updated, _) = session::sync_now(&f.home, &synced).unwrap();
    assert_eq!(updated.account_encryption, cache.account_encryption);
    assert_eq!(
        crate::keys::open_vault_key_any(Some(&f.home), &load(&synced), &updated.vaults[&public])
            .unwrap(),
        vault_key
    );

    // AAD と暗号文が同じでも、失効を検証したあとは旧一覧を使えない。
    registry.version = 2;
    registry.signers[0].revoked = true;
    registry.authenticate(&keys.account_key).unwrap();
    f.server.exec(
        "UPDATE creator_registries SET version = 2, registry_json = ?",
        &[&serde_json::to_string(&registry).unwrap()],
    );
    let (revoked, _) = session::sync_now(&f.home, &synced).unwrap();
    assert!(
        crate::keys::open_vault_key_any(Some(&f.home), &load(&synced), &revoked.vaults[&public])
            .is_err()
    );
    assert!(!crate::state::StoredVault::of(vault, &owner).same_key(&revoked.vaults[&public]));
    assert_eq!(f.home.creator_pin().unwrap().unwrap().version, 2);
    assert!(crate::keys::open_vault_key_any(Some(&f.home), &load(&synced), vault).is_err());

    f.server.exec("DELETE FROM creator_registries", &[]);
    let (without_registry, _) = session::sync_now(&f.home, &synced).unwrap();
    assert!(without_registry.creator_registry.is_none());
    assert!(
        crate::keys::open_vault_key_any(
            Some(&f.home),
            &load(&synced),
            &without_registry.vaults[&public]
        )
        .is_err()
    );
    assert!(
        crate::keys::open_vault_key_any(
            Some(&f.home),
            &load(&synced),
            &without_registry.vaults[&legacy]
        )
        .is_ok()
    );
}

/// 作り直しの最後の預け直しで止まったら、もう一度作り直しを実行するよう案内する。そのとおりにすると終わり、
/// 確定の控えを残さない。
#[test]
fn a_rotation_stopped_at_the_deposit_is_finished_as_guided() {
    let Some((mut f, _)) = v2_fixture() else {
        return;
    };
    let old = current_account_key(&f, 1);
    let fake = f.use_fake_agent();
    let rotate = || account::rotate_key(&ctx(&f, &[PASSWORD, "y"], false), false);
    fake.fail("user", "store_key", Some("denied"));
    let error = format!("{:#}", rotate().unwrap_err());
    fake.fail("user", "store_key", None);
    assert!(
        error.contains("`serk account rotate-key`") && !error.contains("`serk unlock`"),
        "{error}"
    );
    let finalized = server_state(&f.home).account_key_id;
    let kept = || f.home.account().unwrap().finalizing_account_key_id;
    assert_eq!(kept(), finalized);

    rotate().unwrap();
    assert_eq!(kept(), None);
    assert_eq!(server_state(&f.home).account_key_id, finalized);
    assert_ne!(finalized, Some(old.0));
}
