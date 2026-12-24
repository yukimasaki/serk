//! 鍵の階層の版 2（ADR 0017 の 1、段取り 4）を CLI が読む通しのテスト。実際のサーバ（インメモリ DB）を
//! 版 2 への切り替えを有効にして起動し直し、`POST /account/key-hierarchy` を直接呼んで版 2 のアカウントを
//! 作る（ほかのクライアントが切り替えた、の代わり。CLI の自動の切り替えは `account_key_tests`）。
//!
//! 版 2 では、Vault Key は Account Key でラップしてあり、Account Key はその世代の Master Key で包んで
//! サーバに置く。CLI は Master Key で Account Key を開き、Account Key で Vault Key を開く。オフラインでも
//! 開けるよう、`account.json` の `kdf_known` の世代ごとに、包んだ Account Key と ID を控える。

use serk_server::config::Argon2Cost;

use crate::api::MasterKdfState;
use crate::masterkdf::{self, Masters};
use crate::session::{self, Ctx, LoginArgs};
use crate::state::{Home, KnownMasterKdf, Mode};
use crate::testing::{EMAIL, Fixture, PASSWORD, Scripted, V2Keys};
use crate::{account, items};

/// テストの目標（テストのサーバの範囲に収まる小さなコスト）。
const TARGET: Argon2Cost = Argon2Cost {
    memory_kib: 128,
    iterations: 1,
    parallelism: 1,
};
/// 第 2 段の切り替えを起こすための、もう一段高い目標。
const HIGHER: Argon2Cost = Argon2Cost {
    memory_kib: 256,
    iterations: 1,
    parallelism: 1,
};

const NEW_PASSWORD: &str = "a brand new passphrase";

/// 鍵束で解錠した端末と、版 2 への切り替えを有効にしたサーバ。鍵束が使えなければ `None`。
fn fixture(mode: Mode) -> Option<Fixture> {
    if crate::keyring::keyring_unavailable() {
        return None;
    }
    let mut f = Fixture::new(mode);
    f.enable_key_hierarchy_v2(TARGET);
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

/// キャッシュの Vault が、版 2 の Account Key でラップしてあり、v1 の Master Key では開けない。
fn assert_wrapped_by_account_key(f: &Fixture, keys: &V2Keys, vault_id: &str) {
    let v = f.home.load_cache().unwrap().vaults[vault_id].clone();
    crate::keys::unwrap_vault_key_with_account_key_unchecked(
        &keys.account_key_id,
        &keys.account_key,
        &v,
    )
    .unwrap();
    assert!(crate::keys::unwrap_vault_key_unchecked(&f.master, &v).is_err());
    assert!(crate::keys::unwrap_vault_key_unchecked(&keys.master, &v).is_err());
}

/// ほかのクライアントが版 2 に切り替えたアカウントを、オンライン（解錠・ログイン）とオフラインで開ける。
/// `account.json` には、その世代の包んだ Account Key と ID を控える。
#[test]
fn v2_account_opens_online_and_offline() {
    let Some(f) = fixture(Mode::Keyring) else {
        return;
    };
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    let keys = f.switch_to_v2(TARGET);

    // 同期すると、Account Key でラップした Vault Key と、新しい世代の控えを取り込む。鍵束の
    // Master Key（世代 0）では開けないので、解錠し直しを求める。
    session::sync_now(&f.home, &f.home.account().unwrap()).unwrap();
    assert_eq!(f.home.account().unwrap().newest_known().key_hierarchy, 2);
    let err = read_title(&ctx(&f, &[], false), "dev", &iid).unwrap_err();
    assert!(
        format!("{err:#}").contains("ロックを解除し直して"),
        "{err:#}"
    );

    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    assert_eq!(
        read_title(&ctx(&f, &[], false), "dev", &iid).unwrap(),
        "api"
    );
    assert_wrapped_by_account_key(&f, &keys, &vid);
    let state = server_state(&f.home);
    assert_eq!(state.key_hierarchy, Some(2));
    let account = f.home.account().unwrap();
    assert_eq!(
        account.kdf_known,
        vec![KnownMasterKdf::v2(
            1,
            keys.master_kdf.clone(),
            keys.account_key_id.clone(),
            state.wrapped_account_key.clone().unwrap(),
        )],
        "新しい世代の控え（包んだ Account Key と ID）を残し、旧い世代は消す"
    );

    // オフライン：鍵束の鍵で読める。ロックしてから、控えた Account Key で解錠し直せる。
    assert_eq!(read_title(&ctx(&f, &[], true), "dev", &iid).unwrap(), "api");
    session::lock(&ctx(&f, &[], true)).unwrap();
    assert!(read_title(&ctx(&f, &[], true), "dev", &iid).is_err());
    session::unlock(&ctx(&f, &[PASSWORD], true), 300, false).unwrap();
    assert_eq!(read_title(&ctx(&f, &[], true), "dev", &iid).unwrap(), "api");
    // 違うパスワードでは、Account Key を開けず、パスワードの誤りとして断る。
    session::lock(&ctx(&f, &[], true)).unwrap();
    let err = session::unlock(&ctx(&f, &["wrong password"], true), 300, false).unwrap_err();
    assert!(format!("{err:#}").contains("違います"), "{err:#}");

    // 別の端末で初めてログインしても、サーバの控えから Account Key を開いて読める。
    let sk = f.sk_text();
    let b = device(&f, "b", &[PASSWORD, &sk]);
    session::login(&b, args(&f.server.url)).unwrap();
    assert_eq!(read_title(&b, "dev", &iid).unwrap(), "api");
    let b_account = b.home.account().unwrap();
    assert_eq!(b_account.newest_known().key_hierarchy, 2);
    assert_eq!(
        b_account.newest_known().account_key_id.as_deref(),
        Some(keys.account_key_id.as_str())
    );
}

/// 版 2 のアカウントで、Vault の作成・鍵のローテーション・パスワードの変更が通る。Vault Key は
/// Account Key でラップし、パスワードを変えても Vault のラップは変わらない。
#[test]
fn v2_account_creates_rotates_and_changes_the_password() {
    let Some(f) = fixture(Mode::Keyring) else {
        return;
    };
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    let keys = f.switch_to_v2(TARGET);
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();

    // Vault の作成：Account Key でラップし、`key_hierarchy: 2` と `account_key_id` を送る。
    items::vault_create(&ctx(&f, &[], false), "ops", "", false).unwrap();
    let cache = f.home.load_cache().unwrap();
    let ops = cache
        .vaults
        .values()
        .find(|v| v.id != vid)
        .unwrap()
        .id
        .clone();
    assert_wrapped_by_account_key(&f, &keys, &ops);

    // 鍵のローテーション：新しい鍵を Account Key でラップし、Account Key の ID で照らす。
    items::vault_rotate_key(&ctx(&f, &[], false), "dev", false).unwrap();
    let rotated = f.home.load_cache().unwrap().vaults[&vid].clone();
    assert_eq!(rotated.key_epoch, 2);
    assert_wrapped_by_account_key(&f, &keys, &vid);
    assert_eq!(f.server.scalar("SELECT COUNT(*) FROM vault_rotations"), 0);
    assert_eq!(
        read_title(&ctx(&f, &[], false), "dev", &iid).unwrap(),
        "api"
    );

    // パスワードの変更：Vault のラップは送らず、Account Key を新しい Master Key で包み直す。
    let before = f.home.load_cache().unwrap();
    account::password(&ctx(&f, &[PASSWORD, NEW_PASSWORD, NEW_PASSWORD], false)).unwrap();
    let state = server_state(&f.home);
    assert_eq!(state.master_key_generation, 2);
    assert_eq!(state.key_hierarchy, Some(2));
    assert_eq!(
        state.account_key_id.as_deref(),
        Some(keys.account_key_id.as_str())
    );
    let after = f.home.load_cache().unwrap();
    for (id, v) in &before.vaults {
        assert_eq!(after.vaults[id].wrapped_key, v.wrapped_key);
    }
    let newest = f.home.account().unwrap().newest_known();
    assert_eq!(newest.generation, 2);
    assert_eq!(newest.wrapped_account_key, state.wrapped_account_key);
    // 控えた Account Key は、新しいパスワードの Master Key で開け、同じ Account Key になる。
    let new_first = serk_core::derive_first_stage(
        NEW_PASSWORD.as_bytes(),
        &f.sk,
        &f.home.account().unwrap().kdf_params().unwrap(),
    )
    .unwrap();
    let new_master = masterkdf::master_for(&new_first, newest.master_kdf.as_ref()).unwrap();
    let wrapped: serk_core::Envelope = newest.wrapped_account_key.unwrap().parse().unwrap();
    assert!(
        serk_core::unwrap_account_key_with_master(&new_master, &keys.account_key_id, &wrapped)
            .unwrap()
            == keys.account_key
    );
    // 鍵束のまま読め、ロックしてからオフラインで新しいパスワードで解錠できる。
    assert_eq!(
        read_title(&ctx(&f, &[], false), "dev", &iid).unwrap(),
        "api"
    );
    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[NEW_PASSWORD], true), 300, false).unwrap();
    assert_eq!(read_title(&ctx(&f, &[], true), "dev", &iid).unwrap(), "api");
}

/// 版 2 のアカウントで第 2 段の目標が上がると、ログインのあとの切り替えで Account Key だけを包み直す
/// （Vault のラップは送らない）。
#[test]
fn v2_account_switches_the_second_stage_without_rewrapping_vaults() {
    let Some(mut f) = fixture(Mode::Keyring) else {
        return;
    };
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    let keys = f.switch_to_v2(TARGET);
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    let before_state = server_state(&f.home);
    let before = f.home.load_cache().unwrap().vaults[&vid].clone();

    f.enable_key_hierarchy_v2(HIGHER);
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    let state = server_state(&f.home);
    assert_eq!(state.master_key_generation, 2);
    assert_eq!(
        state.master_kdf.as_ref().unwrap().memory_kib,
        HIGHER.memory_kib
    );
    assert_eq!(state.key_hierarchy, Some(2));
    assert_eq!(state.account_key_id, before_state.account_key_id);
    assert_ne!(state.wrapped_account_key, before_state.wrapped_account_key);
    let after = f.home.load_cache().unwrap().vaults[&vid].clone();
    assert_eq!(after.wrapped_key, before.wrapped_key);
    assert_wrapped_by_account_key(&f, &keys, &vid);
    let newest = f.home.account().unwrap().newest_known();
    assert_eq!(newest.generation, 2);
    assert_eq!(newest.wrapped_account_key, state.wrapped_account_key);
    assert_eq!(
        read_title(&ctx(&f, &[], false), "dev", &iid).unwrap(),
        "api"
    );
    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[PASSWORD], true), 300, false).unwrap();
    assert_eq!(read_title(&ctx(&f, &[], true), "dev", &iid).unwrap(), "api");
}

/// エージェントの方式：版 2 のアカウントでも、Account Key で開いた Vault Key をエージェントに預け、
/// 新しい Vault を Account Key でラップして作る。
#[test]
fn agent_mode_deposits_vault_keys_of_a_v2_account() {
    let Some(mut f) = fixture(Mode::Keyring) else {
        return;
    };
    let vid = f.create_vault("dev");
    let fake = f.use_fake_agent();
    let keys = f.switch_to_v2(TARGET);

    let sk = f.sk_text();
    fake.clear_log();
    session::unlock(&ctx(&f, &[PASSWORD, &sk], false), 300, true).unwrap();
    let account = f.home.account().unwrap();
    let cache = f.home.load_cache().unwrap();
    let key_id = crate::keys::vault_key_id(
        &account.server_account().unwrap(),
        &account.tag,
        &cache.vaults[&vid],
    );
    assert!(
        fake.key_log().contains(&format!("store_key {key_id}")),
        "{:?}",
        fake.key_log()
    );
    assert!(
        account
            .agent
            .as_ref()
            .unwrap()
            .stale_vaults(&cache)
            .is_empty()
    );
    assert_eq!(account.kdf_known[0].key_hierarchy, 2);

    // 同じ名前の Vault が無いかを確かめるのに、エージェントで復号する名前の一覧を置く。
    fake.set_plaintext(
        crate::keys::SEALED_VAULT_NAMES,
        &serde_json::to_vec(&serde_json::json!({ &vid: "dev" })).unwrap(),
    );
    items::vault_create(&ctx(&f, &[PASSWORD], false), "ops", "", false).unwrap();
    let cache = f.home.load_cache().unwrap();
    let ops = cache.vaults.values().find(|v| v.id != vid).unwrap();
    assert_wrapped_by_account_key(&f, &keys, &ops.id);
    let key_id = crate::keys::vault_key_id(&account.server_account().unwrap(), &account.tag, ops);
    assert!(
        fake.key_log().contains(&format!("store_key {key_id}")),
        "{:?}",
        fake.key_log()
    );
}

/// 版 2 を知らない CLI が書いた `account.json`（版 2 の世代に控えが無い）でも、オンラインで解錠すると
/// サーバの控えを足して開ける。控えの無い世代の欄は、版 1 として読む。
#[test]
fn old_account_json_without_the_account_key_is_filled_from_the_server() {
    let Some(f) = fixture(Mode::Keyring) else {
        return;
    };
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    f.switch_to_v2(TARGET);
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();

    // 欄を消して書き直す（古い CLI の形）。読み直すと版 1 として読む。
    let raw = f.dir.read("home/account.json");
    let mut json: serde_json::Value = serde_json::from_str(&raw).unwrap();
    for k in json["kdf_known"].as_array_mut().unwrap() {
        let k = k.as_object_mut().unwrap();
        k.remove("key_hierarchy");
        k.remove("account_key_id");
        k.remove("wrapped_account_key");
    }
    std::fs::write(f.dir.path().join("home/account.json"), json.to_string()).unwrap();
    let account = f.home.account().unwrap();
    assert_eq!(account.newest_known().key_hierarchy, 1);
    assert!(account.newest_known().account_key().unwrap().is_none());

    session::lock(&ctx(&f, &[], true)).unwrap();
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    assert_eq!(f.home.account().unwrap().newest_known().key_hierarchy, 2);
    assert_eq!(read_title(&ctx(&f, &[], true), "dev", &iid).unwrap(), "api");
}

/// サーバが返す鍵の階層を、手元の控えと照らしてから取り込む（版 2 から版 1 に戻す・Account Key の ID を
/// 変える・欄の組が合わない応答は断る）。
#[test]
fn reconcile_refuses_to_go_back_from_v2() {
    let Some(f) = fixture(Mode::Keyring) else {
        return;
    };
    f.create_vault("dev");
    let keys = f.switch_to_v2(TARGET);
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    let good = server_state(&f.home);
    let check = |state: MasterKdfState, what: &str| {
        let before = f.home.account().unwrap().kdf_known;
        let err = masterkdf::reconcile(&f.home, &state).unwrap_err();
        assert!(!format!("{err:#}").is_empty(), "{what}");
        assert_eq!(f.home.account().unwrap().kdf_known, before, "{what}");
    };
    // 同じ世代で版 1 に戻す
    check(
        MasterKdfState {
            key_hierarchy: Some(1),
            account_key_id: None,
            wrapped_account_key: None,
            ..good.clone()
        },
        "同じ世代で版 1",
    );
    // 新しい世代で版 1 に戻す
    check(
        MasterKdfState {
            master_key_generation: 2,
            key_hierarchy: None,
            account_key_id: None,
            wrapped_account_key: None,
            ..good.clone()
        },
        "新しい世代で版 1",
    );
    // 同じ世代で別の Account Key
    check(
        MasterKdfState {
            account_key_id: Some("0".repeat(32)),
            ..good.clone()
        },
        "別の Account Key",
    );
    // 新しい世代で別の Account Key は受け付ける（Account Key の作り直しの確定。ADR 0019 の 1。
    // `account_key_tests` で確かめる）。
    // 版 2 なのに包んだ Account Key が無い
    check(
        MasterKdfState {
            master_key_generation: 2,
            wrapped_account_key: None,
            ..good.clone()
        },
        "包んだ Account Key が無い",
    );
    // 正しい応答はそのまま受け付ける
    masterkdf::reconcile(&f.home, &good).unwrap();
    let account = f.home.account().unwrap();
    assert_eq!(
        account.newest_known().account_key_id.as_deref(),
        Some(keys.account_key_id.as_str())
    );
    // 控えた Account Key を、その世代の Master Key で開ける。
    let first =
        serk_core::derive_first_stage(PASSWORD.as_bytes(), &f.sk, &account.kdf_params().unwrap())
            .unwrap();
    let masters = Masters::derive(&first, &account).unwrap();
    assert!(matches!(
        masters.wrap_key(1).unwrap(),
        Some(masterkdf::WrapKey::Account { id, .. }) if id == keys.account_key_id
    ));
}

/// 欄の無い `kdf_known` の世代（古い `account.json`）は版 1 として読み、欄の組が合わない控えは断る。
#[test]
fn known_generations_without_the_fields_are_version_1() {
    let old: KnownMasterKdf =
        serde_json::from_str(r#"{"generation":0,"master_kdf":null}"#).unwrap();
    assert_eq!(old, KnownMasterKdf::v1(0, None));
    assert!(old.account_key().unwrap().is_none());
    // 版 1 の世代は、欄を書き出さない（古い CLI が読む形のまま）。
    assert_eq!(
        serde_json::to_string(&old).unwrap(),
        r#"{"generation":0,"master_kdf":null}"#
    );
    let broken: KnownMasterKdf =
        serde_json::from_str(r#"{"generation":1,"master_kdf":null,"key_hierarchy":2}"#).unwrap();
    assert!(broken.account_key().is_err());
}

/// 版 1 の世代に開けない版 2 の控えが入っても（サーバの不具合や改ざん）、その世代の Master Key で
/// 手元のキャッシュの Vault Key を開ける。
#[test]
fn unopenable_v2_entry_falls_back_to_the_master_key() {
    let Some(mut f) = fixture(Mode::Keyring) else {
        return;
    };
    // 版 2 への切り替えを無効にしたサーバ（解錠で自動で切り替えない）。
    f.raise_target(TARGET);
    f.create_vault("dev");
    session::unlock(&ctx(&f, &[PASSWORD], false), 300, false).unwrap();
    let good = server_state(&f.home);
    // 同じ世代を版 2 と偽る（中身は開けない値）
    let bogus = MasterKdfState {
        key_hierarchy: Some(2),
        account_key_id: Some("ab".repeat(16)),
        wrapped_account_key: Some(
            "v1:xchacha20poly1305:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA".into(),
        ),
        ..good.clone()
    };
    masterkdf::reconcile(&f.home, &bogus).unwrap();
    let account = f.home.account().unwrap();
    let first =
        serk_core::derive_first_stage(PASSWORD.as_bytes(), &f.sk, &account.kdf_params().unwrap())
            .unwrap();
    let masters = Masters::derive(&first, &account).unwrap();
    // Account Key は開けないが、Vault Key を開く鍵の候補には、その世代の Master Key が入る
    assert!(
        masters
            .wrap_keys()
            .any(|k| matches!(k, masterkdf::WrapKey::Master { .. }))
    );
    // オフラインで（同期せずに）キャッシュのアイテムを読める
    assert!(session::unlock(&ctx(&f, &[PASSWORD], true), 300, false).is_ok());
}
