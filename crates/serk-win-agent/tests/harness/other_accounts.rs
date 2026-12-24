//! 別のサーバ（origin）や別のアカウント（ID）のものとして預けられた鍵が、本物の Vault の鍵を止めも、すり替えもしない
//! こと（ADR 0014 の 9-1・9-3、#368）。
//!
//! 攻撃者は、同じユーザーの権限で動くコードで、サーバの名前とアカウント ID を好きに名乗れる。どの承認も自動で通る。

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use serk_core::local_transfer::{
    PairingKey, Scope, ServerAccount, Subject, created_vault_key_id, legacy_vault_key_digest,
    vault_key_id, web_vault_key_id,
};
use serk_core::transfer::TransferSecret;
use serk_core::{SymmetricKey, VaultMetadata, encrypt_vault_metadata, generate_vault_key};
use serk_win_agent::service::test_support::Harness;

use super::fake_pairing::{GENERATION, TAG, TAG2, World, ok};

/// 本物との違い。
#[derive(Debug, Clone, Copy)]
enum Other {
    Origin,
    AccountId,
}

const OTHERS: [Other; 2] = [Other::Origin, Other::AccountId];

impl World {
    /// 攻撃者の名乗る相手に替える。返した設定を戻せば、本物に戻る。
    fn impersonate(&mut self, other: Other) -> serk_core::vault_creation::CreatorSetup {
        let genuine = self.setup.clone();
        match other {
            Other::Origin => self.setup.scope.origin = "https://other.example.com".into(),
            Other::AccountId => {
                let id = URL_SAFE_NO_PAD.encode([3; 16]);
                self.setup.signer_id = self.agent.creator_signer(&id).unwrap().0;
                self.setup.scope.account_id.clone_from(&id);
                self.setup.checkpoint.account_id = id;
            }
        }
        genuine
    }

    /// WebUI から、対称ラップの Vault の鍵を預ける（`:w:`）。
    fn deposit_symmetric(&self, web: &PairingKey, vault: &str) {
        let scope = Scope {
            subject: Subject::VaultKey {
                vault_id: vault.into(),
                generation: GENERATION,
                key_epoch: 1,
            },
            ..self.setup.scope.clone()
        };
        let offer = self.offer("local_vault_deposit_begin", &scope, TAG);
        let reply = offer
            .respond(web, &scope, offer.request.expires_at_ms - 1, &[1; 32])
            .unwrap();
        for request in [
            json!({"v": 2, "cmd": "local_transfer_finish", "transfer_reply": reply}),
            json!({"v": 2, "cmd": "local_transfer_commit", "request_nonce": reply.request_id}),
        ] {
            ok(self.agent.cli(&request));
        }
    }

    /// `:c:` の鍵の ID を、サーバとアカウントを入れる前の形に替える。
    fn make_former(&self, vault: &str) -> String {
        let former = format!(
            "{TAG}:c:{}",
            legacy_vault_key_digest(vault, GENERATION as i64, 1)
        );
        assert!(
            self.agent
                .rename_key(&self.creator_key(TAG, vault), &former)
        );
        ok(self.agent.cli(&json!({"v": 2, "cmd": "unlock"})));
        former
    }
}

/// 1・2：別の相手から偽の鍵を預けられても、本物の鍵は渡り続け、消されても偽の鍵を残したまま預け直せる。
#[test]
fn a_fake_creator_deposit_does_not_touch_the_genuine_key() {
    for other in OTHERS {
        let mut w = World::new();
        let web = w.pair(TAG, false);
        let draft = w.create("mine");
        let mine = draft.id.clone();
        // 本物の記録も、WebUI から預かったものにする
        w.agent.remove_key_records();
        w.forget(w.creator_key(TAG, &mine));
        let deposit = |w: &World| w.deposit(&web, TAG, &mine, &draft.wrapped_key, &w.open(&draft));
        ok(deposit(&w));
        w.expose(&mine);
        assert!(w.passes(&mine, true));

        let key = generate_vault_key().unwrap();
        let genuine = w.impersonate(other);
        let fake = w.pair(TAG, false);
        // origin だけが違えば、このサービスの署名の鍵で作った本物のラップを使える
        let wrapped = match other {
            Other::Origin => draft.wrapped_key.clone(),
            Other::AccountId => w.foreign_wrap(&mine, &key),
        };
        ok(w.deposit(&fake, TAG, &mine, &wrapped, &key));
        let fake_id = w.creator_key(TAG, &mine);
        w.setup = genuine;
        let real_id = w.creator_key(TAG, &mine);
        assert_ne!(fake_id, real_id);
        assert!(w.passes(&mine, true), "{other:?}：本物の鍵が渡らなくなった");

        w.forget(real_id);
        assert!(!w.passes(&mine, true));
        let reply = ok(deposit(&w));
        assert_eq!(reply["result"]["reason"], Value::Null, "{other:?}: {reply}");
        assert!(w.passes(&mine, true));
        assert!(w.agent.key_ids().contains(&fake_id));
    }
}

/// 3：記録の無い偽の `:c:` があっても、対称ラップの Vault は渡り続ける。
#[test]
fn an_unrecorded_creator_key_of_another_account_does_not_stop_a_symmetric_vault() {
    for other in OTHERS {
        let mut w = World::new();
        w.pair(TAG, false);
        w.store_symmetric("shared");
        w.expose("shared");
        let genuine = w.impersonate(other);
        let fake = w.pair(TAG, false);
        let key = generate_vault_key().unwrap();
        let reply = ok(w.deposit(&fake, TAG, "shared", &w.foreign_wrap("shared", &key), &key));
        assert_eq!(reply["result"]["recorded"], false);
        w.setup = genuine;
        assert!(w.passes("shared", false), "{other:?}");
    }
}

/// 4：違う相手の要求には、どの種別の鍵も渡さない。
#[test]
fn keys_do_not_pass_to_a_request_for_another_account() {
    let mut w = World::new();
    let web = w.pair(TAG, false);
    w.store_symmetric("plain");
    w.deposit_symmetric(&web, "web");
    let created = w.create("created").id;
    let vaults = [("plain", false), ("web", false), (&created, true)];
    // 許可はどの相手にも出す。鍵を選ぶ所だけで分かれることを確かめるため
    let mut accounts = vec![w.account()];
    for other in OTHERS {
        let genuine = w.impersonate(other);
        accounts.push(w.account());
        w.setup = genuine;
    }
    let accounts: Vec<_> = accounts
        .iter()
        .map(|a| json!({"origin": a.origin(), "account_id": a.account_id()}))
        .collect();
    let policy = json!({"vaults": vaults.map(|(id, _)| (id.to_owned(), json!({"extension_accounts": accounts})))
        .into_iter().collect::<serde_json::Map<_, _>>()});
    w.agent
        .install_policy(1, policy.to_string().as_bytes())
        .unwrap();
    ok(w.agent.cli(&json!({"v": 2, "cmd": "unlock"})));
    for (vault, v2) in vaults {
        assert!(w.passes(vault, v2), "{vault}");
        for other in OTHERS {
            let genuine = w.impersonate(other);
            assert!(
                !w.passes(vault, v2),
                "{vault} が {other:?} の違う要求に渡った"
            );
            w.setup = genuine;
        }
    }
}

/// 5：別の相手のものでも、この端末で作った記録があれば、`:v:` では渡さない。
#[test]
fn a_vault_created_here_for_another_account_stops_a_symmetric_key() {
    for other in OTHERS {
        let mut w = World::new();
        let genuine = w.impersonate(other);
        w.pair(TAG, false);
        let vault = w.create("mine").id;
        w.forget(w.creator_key(TAG, &vault));
        w.setup = genuine;
        w.store_symmetric(&vault);
        w.expose(&vault);
        assert!(!w.passes(&vault, false), "{other:?}");
    }
}

/// 6：この端末で作った Vault に、別の相手から違う鍵を預けると断る。
#[test]
fn a_deposit_for_another_account_must_match_a_vault_created_here() {
    for other in OTHERS {
        let mut w = World::new();
        w.pair(TAG, false);
        let draft = w.create("mine");
        w.forget(w.creator_key(TAG, &draft.id));
        w.impersonate(other);
        let fake = w.pair(TAG2, false);
        let key = generate_vault_key().unwrap();
        let wrapped = match other {
            Other::Origin => draft.wrapped_key.clone(),
            Other::AccountId => w.foreign_wrap(&draft.id, &key),
        };
        let reply = w.deposit(&fake, TAG2, &draft.id, &wrapped, &key);
        assert_eq!(reply["error"]["code"], "bad_request", "{other:?}: {reply}");
    }
}

/// 8：前の形の ID の `:c:` の鍵で、記録の無いもの（復元できないものを含む）があれば、`:v:` では渡さない。
#[test]
fn an_unrecorded_creator_key_with_a_former_id_stops_a_symmetric_vault() {
    for restored in [true, false] {
        let w = World::new();
        w.pair(TAG, false);
        let vault = w.create("mine").id;
        w.agent.remove_key_records();
        let former = w.make_former(&vault);
        w.store_symmetric(&vault);
        if !restored {
            assert!(w.agent.corrupt_key(&former));
        }
        w.expose(&vault);
        assert!(!w.passes(&vault, false), "復元 {restored}");
        w.forget(former);
        assert!(w.passes(&vault, false), "復元 {restored}");
    }
}

/// 前の形の ID の `:c:` の鍵に記録があれば（更新した直後の端末）、`:v:` では渡さない。鍵を消しても同じ。
#[test]
fn a_recorded_creator_key_with_a_former_id_stops_a_symmetric_vault() {
    for created_here in [true, false] {
        let w = World::new();
        let web = w.pair(TAG, false);
        let draft = w.create("mine");
        let vault = draft.id.as_str();
        if !created_here {
            w.agent.remove_key_records();
            w.forget(w.creator_key(TAG, vault));
            ok(w.deposit(&web, TAG, vault, &draft.wrapped_key, &w.open(&draft)));
        }
        let former = w.make_former(vault);
        w.store_symmetric(vault);
        w.expose(vault);
        assert!(!w.passes(vault, false), "自分で作った {created_here}");
        w.forget(former);
        assert!(!w.passes(vault, false), "自分で作った {created_here}");
    }
}

/// 前の形の `:c:` の鍵が記録無しで残っていれば、違う鍵の預託を断る。復元できなければ比べられないので断る。
/// 同じ鍵なら預け直せて、断られても消せば預け直せる。
#[test]
fn a_deposit_must_match_an_unrecorded_creator_key_with_a_former_id() {
    for (tag, replace) in [(TAG, true), (TAG2, false)] {
        for restored in [true, false] {
            let w = World::new();
            w.pair(TAG, false);
            let draft = w.create("mine");
            let vault = draft.id.as_str();
            w.agent.remove_key_records();
            let former = w.make_former(vault);
            if !restored {
                assert!(w.agent.corrupt_key(&former));
            }
            w.expose(vault);
            let fake = w.pair(tag, replace);
            let key = generate_vault_key().unwrap();
            let reply = w.deposit(&fake, tag, vault, &draft.wrapped_key, &key);
            assert_eq!(reply["error"]["code"], "bad_request", "{reply}");
            assert!(!w.passes(vault, true), "攻撃者の鍵が拡張に渡った");

            let web = w.pair(TAG, true);
            let deposit =
                |w: &World| w.deposit(&web, TAG, vault, &draft.wrapped_key, &w.open(&draft));
            if !restored {
                assert_eq!(deposit(&w)["error"]["code"], "bad_request");
                w.forget(former);
            }
            ok(deposit(&w));
            assert!(w.passes(vault, true));
        }
    }
}

// ---- 拡張に出す Vault を増やすとき（ADR 0014 の 9-3） ----

const VAULT: &str = "shared";
const VALUE: [u8; 32] = [1; 32];
const NEXT: [u8; 32] = [2; 32];
const FAKE: [u8; 32] = [9; 32];

fn genuine() -> ServerAccount {
    ServerAccount::from_origin("https://example.com", &URL_SAFE_NO_PAD.encode([2; 16])).unwrap()
}

fn other_account(other: Other) -> ServerAccount {
    let account = genuine();
    match other {
        Other::Origin => {
            ServerAccount::from_origin("https://other.example.com", account.account_id())
        }
        Other::AccountId => {
            ServerAccount::from_origin(account.origin(), &URL_SAFE_NO_PAD.encode([3; 16]))
        }
    }
    .unwrap()
}

/// `value` の鍵で暗号化した、Vault のメタデータ。
fn sealed_name(vault: &str, value: [u8; 32]) -> String {
    let metadata = VaultMetadata {
        name: "買い物リスト".into(),
        description: String::new(),
        sensitive: false,
        extra: Default::default(),
    };
    encrypt_vault_metadata(&SymmetricKey::from_bytes(value), vault, &metadata)
        .unwrap()
        .to_string()
}

/// CLI からの要求だけで、鍵を預けて拡張に出す端末。
struct Cli(Harness);

impl Cli {
    fn new() -> Self {
        let cli = Self(Harness::service().unwrap());
        ok(cli.0.cli(&json!({"v": 2, "cmd": "unlock"})));
        cli
    }

    fn store_as(&self, key_id: &str, value: [u8; 32]) {
        ok(self.0.cli(&json!({
            "v": 2, "cmd": "store_key", "key_id": key_id, "vault_id": VAULT,
            "material": B64.encode(value), "persist": true,
        })));
    }

    fn store(&self, account: &ServerAccount, tag: &str, epoch: i64, value: [u8; 32]) -> String {
        let key_id = vault_key_id(account, tag, VAULT, GENERATION as i64, epoch);
        self.store_as(&key_id, value);
        key_id
    }

    /// `serk agent extension-vaults --add`。名前は `value` の鍵で暗号化する。
    fn add(&self, account: &ServerAccount, epoch: i64, value: [u8; 32]) -> Value {
        let sealed = sealed_name(VAULT, value);
        self.0.take_approvals();
        self.0.cli(&json!({
            "v": 2, "cmd": "set_extension_vaults",
            "transfer_origin": account.origin(), "transfer_account_id": account.account_id(),
            "add": [{"vault_id": VAULT, "generation": GENERATION, "key_epoch": epoch,
                "metadata_ciphertext": sealed}],
        }))
    }

    fn unlock_extension(&self, account: &ServerAccount, epoch: i64) -> Value {
        let recipient = TransferSecret::generate().unwrap().public_key();
        self.0.take_approvals();
        self.0.cli(&json!({
            "v": 2, "cmd": "extension_unlock", "recipient": B64.encode(recipient),
            "request_nonce": "00112233445566778899aabbccddeeff",
            "vaults": [{"vault_id": VAULT, "generation": GENERATION, "key_epoch": epoch}],
            "transfer_origin": account.origin(), "transfer_account_id": account.account_id(),
        }))
    }

    fn passes(&self, account: &ServerAccount, epoch: i64) -> bool {
        let reply = ok(self.unlock_extension(account, epoch));
        reply["result"]["vaults"][0]["wrapped"].is_string()
    }

    /// 許可していない相手として、承認を求める前に断る。
    #[track_caller]
    fn assert_not_permitted(&self, account: &ServerAccount) {
        let reply = self.unlock_extension(account, 1);
        assert_eq!(reply["error"]["code"], "denied", "{account:?}: {reply}");
        assert!(self.0.take_approvals().is_empty(), "承認を求めた");
    }

    /// 同じ値の鍵を 2 つの相手で預け、両方に拡張への許可を出す。
    fn permitted_for_two() -> (Self, [ServerAccount; 2]) {
        let cli = Self::new();
        let accounts = [genuine(), other_account(Other::Origin)];
        for account in &accounts {
            cli.store(account, TAG, 1, VALUE);
            assert_eq!(cli.add(account, 1, VALUE)["result"]["applied"], true);
        }
        for account in &accounts {
            assert!(cli.passes(account, 1), "{account:?}");
        }
        (cli, accounts)
    }
}

/// 9・12：別の相手の偽の鍵で本物の Vault の ID を出しても、本物の拡張には渡らない。偽の鍵が残っていても、
/// 本物は出せる。
#[test]
fn a_fake_key_of_another_account_cannot_expose_the_genuine_vault() {
    for other in OTHERS {
        for tag in [TAG, TAG2] {
            let cli = Cli::new();
            let (real, fake) = (genuine(), other_account(other));
            cli.store(&real, TAG, 1, VALUE);
            cli.store(&fake, tag, 1, FAKE);
            assert_eq!(cli.add(&fake, 1, FAKE)["result"]["applied"], true);
            // 承認の画面には、偽の相手が出る
            let shown = cli.0.take_approvals();
            let body = shown[0]["body"].as_str().unwrap();
            assert!(
                body.contains(&format!("サーバ（未確認）: {}\n", fake.origin()))
                    && body.contains(&format!("アカウント ID（未確認）: {}\n", fake.account_id())),
                "{body}"
            );
            cli.assert_not_permitted(&real);

            assert_eq!(cli.add(&real, 1, VALUE)["result"]["applied"], true);
            assert!(cli.passes(&real, 1));
        }
    }
}

/// 本物の `:c:` の鍵を消し、別の相手の偽の `:v:` で許可を取っても、預け直した本物は渡らない。
#[test]
fn a_fake_key_cannot_expose_a_vault_whose_genuine_key_was_forgotten() {
    for other in OTHERS {
        let mut w = World::new();
        let web = w.pair(TAG, false);
        let draft = w.create("mine");
        let mine = draft.id.clone();
        // 本物の記録も、WebUI から預かったものにする
        w.agent.remove_key_records();
        w.forget(w.creator_key(TAG, &mine));
        let deposit = |w: &World| w.deposit(&web, TAG, &mine, &draft.wrapped_key, &w.open(&draft));
        ok(deposit(&w));
        w.forget(w.creator_key(TAG, &mine));

        let genuine = w.impersonate(other);
        w.store_symmetric(&mine);
        let fake = w.account();
        let sealed = sealed_name(&mine, [1; 32]);
        let reply = ok(w.agent.cli(&json!({
            "v": 2, "cmd": "set_extension_vaults",
            "transfer_origin": fake.origin(), "transfer_account_id": fake.account_id(),
            "add": [{"vault_id": mine, "generation": GENERATION, "key_epoch": 1, "metadata_ciphertext": sealed}],
        })));
        assert_eq!(reply["result"]["applied"], true);
        assert!(w.passes(&mine, false));

        w.setup = genuine;
        ok(deposit(&w));
        let reply = w.request_for_extension(&mine, true);
        assert_eq!(reply["error"]["code"], "denied", "{other:?}: {reply}");
    }
}

/// 値を比べられない（復元できない）鍵、前の形の ID の値の違う鍵、サーバを復元して残った進んだ世代の鍵が
/// あっても、出す Vault を増やせる。
#[test]
fn leftover_keys_do_not_stop_exposing_a_vault() {
    let cli = Cli::new();
    cli.store(&genuine(), TAG, 1, VALUE);
    let broken = cli.store(&other_account(Other::Origin), TAG2, 1, VALUE);
    let former = legacy_vault_key_digest(VAULT, GENERATION as i64, 2);
    cli.store_as(&format!("{TAG}:v:{former}"), FAKE);
    cli.store(&genuine(), TAG, 2, NEXT);
    assert!(cli.0.corrupt_key(&broken));
    ok(cli.0.cli(&json!({"v": 2, "cmd": "unlock"})));
    assert_eq!(cli.add(&genuine(), 1, VALUE)["result"]["applied"], true);
    assert!(cli.passes(&genuine(), 1));
}

/// 10：別の URL の設定や前の形の ID でも、鍵の値が同じなら足せる。
#[test]
fn the_same_key_under_another_id_does_not_stop_exposing_a_vault() {
    let cli = Cli::new();
    cli.store(&genuine(), TAG, 1, VALUE);
    cli.store(&other_account(Other::Origin), TAG2, 1, VALUE);
    let former = legacy_vault_key_digest(VAULT, GENERATION as i64, 1);
    cli.store_as(&format!("{TAG}:v:{former}"), VALUE);
    assert_eq!(cli.add(&genuine(), 1, VALUE)["result"]["applied"], true);
    assert!(cli.passes(&genuine(), 1));
}

/// 11：ローテーションのあと、同じ相手の前の世代の鍵が残っていても足せる。復元できなくても、値は使わない。
#[test]
fn previous_keys_of_the_same_account_do_not_stop_exposing_a_rotated_vault() {
    for restored in [true, false] {
        let cli = Cli::new();
        // 別の設定フォルダで預けた前の世代の鍵も、相手が同じなら前の世代と分かる
        let old = cli.store(&genuine(), TAG, 1, VALUE);
        cli.store(&genuine(), TAG2, 1, VALUE);
        cli.store(&genuine(), TAG, 2, NEXT);
        if !restored {
            assert!(cli.0.corrupt_key(&old));
            ok(cli.0.cli(&json!({"v": 2, "cmd": "unlock"})));
        }
        assert_eq!(cli.add(&genuine(), 2, NEXT)["result"]["applied"], true);
        assert!(cli.passes(&genuine(), 2));
    }
}

/// 同じ Vault の鍵の ID は、相手と種別ごとに違う。
#[test]
fn key_ids_differ_by_account() {
    let ids: std::collections::BTreeSet<String> = [
        genuine(),
        other_account(Other::Origin),
        other_account(Other::AccountId),
    ]
    .iter()
    .flat_map(|account| {
        [vault_key_id, web_vault_key_id, created_vault_key_id]
            .map(|id| id(account, TAG, VAULT, 1, 1))
    })
    .collect();
    assert_eq!(ids.len(), 9);
}

// ---- 拡張に出す許可は、相手ごとに持つ（ADR 0014 の 9-3） ----

/// 許可した相手と origin かアカウント ID だけが違う要求は、同じ Vault でも断る。
#[test]
fn a_permission_is_only_for_the_approved_account() {
    for other in OTHERS {
        let cli = Cli::new();
        let (real, other) = (genuine(), other_account(other));
        cli.store(&real, TAG, 1, VALUE);
        cli.store(&other, TAG, 1, VALUE);
        assert_eq!(cli.add(&real, 1, VALUE)["result"]["applied"], true);
        let shown = cli.0.take_approvals();
        let body = shown[0]["body"].as_str().unwrap();
        assert!(
            body.contains(&format!("サーバ（未確認）: {}\n", real.origin()))
                && body.contains(&format!("アカウント ID（未確認）: {}\n", real.account_id())),
            "{body}"
        );
        assert!(cli.passes(&real, 1));
        cli.assert_not_permitted(&other);

        let status = cli.0.connect_host();
        assert_eq!(
            status[0]["extension_permissions"],
            json!([{"vault_id": VAULT, "origin": real.origin(), "account_id": real.account_id()}])
        );
    }
}

/// 相手の無い前の設定（`expose_to_extension`）だけでは渡さない。ほかの設定は残り、許可し直せる。
#[test]
fn a_permission_without_an_account_does_not_count() {
    let cli = Cli::new();
    cli.store(&genuine(), TAG, 1, VALUE);
    let policy = json!({"vaults": {
        VAULT: {"expose_to_extension": true, "display_name": "共有"},
        "prod": {"expose_to_extension": true, "require_prompt_every_time": true},
    }});
    cli.0
        .install_policy(1, policy.to_string().as_bytes())
        .unwrap();
    ok(cli.0.cli(&json!({"v": 2, "cmd": "unlock"})));
    cli.assert_not_permitted(&genuine());
    assert_eq!(cli.0.connect_host()[0]["extension_permissions"], json!([]));
    let approvals = |vault: &str| {
        cli.0.take_approvals();
        ok(cli
            .0
            .cli(&json!({"v": 2, "cmd": "authorize", "vault_id": vault, "operation": "read"})));
        cli.0.take_approvals().len()
    };
    assert_eq!(approvals("prod"), 1);
    assert_eq!(approvals(VAULT), 0);

    assert_eq!(cli.add(&genuine(), 1, VALUE)["result"]["applied"], true);
    assert!(cli.passes(&genuine(), 1));
    assert_eq!(approvals("prod"), 1);
}

/// 外すと、どの相手にも渡らない。
#[test]
fn removing_a_vault_revokes_every_account() {
    let (cli, accounts) = Cli::permitted_for_two();
    let reply = ok(cli
        .0
        .cli(&json!({"v": 2, "cmd": "set_extension_vaults", "remove": [VAULT]})));
    assert_eq!(reply["result"]["applied"], true);
    for account in &accounts {
        cli.assert_not_permitted(account);
    }
    // 1 つの相手に許可し直しても、もう 1 つには戻らない
    assert_eq!(cli.add(&accounts[0], 1, VALUE)["result"]["applied"], true);
    assert!(cli.passes(&accounts[0], 1));
    cli.assert_not_permitted(&accounts[1]);
}

/// 高機密の印を反映すると、どの相手にも渡らない。毎回の承認を外しても、許可は戻らない。
#[test]
fn marking_a_vault_revokes_every_account() {
    let (cli, accounts) = Cli::permitted_for_two();
    let reply = ok(cli.0.cli(&json!({
        "v": 2, "cmd": "set_policy_from_marks", "account_tag": TAG,
        "transfer_origin": accounts[0].origin(), "transfer_account_id": accounts[0].account_id(),
        "vaults": [{"vault_id": VAULT, "generation": GENERATION, "key_epoch": 1}],
    })));
    assert_eq!(reply["result"]["applied"], true);
    for account in &accounts {
        cli.assert_not_permitted(account);
    }
    let mut policy: Value = serde_json::from_slice(&cli.0.policy().unwrap()).unwrap();
    policy["vaults"][VAULT]["require_prompt_every_time"] = json!(false);
    cli.0
        .install_policy(9, policy.to_string().as_bytes())
        .unwrap();
    for account in &accounts {
        cli.assert_not_permitted(account);
    }
}
