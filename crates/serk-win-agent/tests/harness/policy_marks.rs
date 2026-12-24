//! 高機密の印の反映（`set_policy_from_marks`）が、鍵の預け方によらず使え、鍵を取り違えないこと（#364）。
//!
//! 鍵は、製品と同じ要求で預ける。`:v:` は `store_key`、`:w:` は WebUI からの預託、`:c:` は Vault の作成。

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use serk_core::account_encryption::AccountEncryptionSecret;
use serk_core::creator::{CreatorRegistry, CreatorSigner};
use serk_core::local_transfer::{
    Offer, PairingKey, Scope, ServerAccount, Subject, created_vault_key_id,
    legacy_vault_key_digest, vault_key_id, web_vault_key_id,
};
use serk_core::vault_creation::{CreatedVault, CreatorSetup, VaultReceiptKey, VaultRecipient};
use serk_core::{SymmetricKey, VaultMetadata, encrypt_vault_metadata};
use serk_win_agent::native_host::resend_with_proof;
use serk_win_agent::service::test_support::{Harness, SERVICE_ID};

const ORIGIN: &str = "https://example.com";
const TAG: &str = "aabbccddeeff";
const OTHER_TAG: &str = "112233445566";
const GENERATION: i64 = 42;
const VALUE: [u8; 32] = [1; 32];
const OTHER_VALUE: [u8; 32] = [2; 32];
const CLI: u32 = 7;

struct Agent {
    harness: Harness,
    pairing: PairingKey,
    /// 対象の Vault の ID。Windows Hello で作ると、サービスが決めた ID に替わる。
    vault: std::cell::RefCell<String>,
    /// 預けた鍵の ID と、その鍵で作った Vault のメタデータ（暗号化の要求に付ける）。
    metadata: std::cell::RefCell<BTreeMap<String, String>>,
}

fn account_id() -> String {
    URL_SAFE_NO_PAD.encode([2; 16])
}

fn account() -> ServerAccount {
    ServerAccount::from_origin(ORIGIN, &account_id()).unwrap()
}

fn scope(subject: Subject) -> Scope {
    Scope {
        origin: ORIGIN.into(),
        account_id: account_id(),
        account_key_id: "11".repeat(16),
        subject,
    }
}

impl Agent {
    fn new() -> Self {
        let agent = Self {
            harness: Harness::service().unwrap(),
            pairing: PairingKey::generate().unwrap(),
            vault: "prod".to_owned().into(),
            metadata: Default::default(),
        };
        agent.unlock();
        agent.ok(json!({
            "cmd": "local_pair", "transfer_origin": ORIGIN, "transfer_account_id": account_id(),
            "transfer_account_tag": TAG, "material": B64.encode(agent.pairing.as_bytes()),
        }));
        agent
    }

    fn vault(&self) -> String {
        self.vault.borrow().clone()
    }

    fn remember_metadata(&self, key_id: &str, value: [u8; 32]) {
        let metadata = VaultMetadata {
            name: "本番".into(),
            description: String::new(),
            sensitive: true,
            extra: Default::default(),
        };
        let key = SymmetricKey::from_bytes(value);
        let envelope = encrypt_vault_metadata(&key, &self.vault(), &metadata).unwrap();
        self.metadata
            .borrow_mut()
            .insert(key_id.to_owned(), envelope.to_string());
    }

    fn unlock(&self) {
        self.ok(json!({"cmd": "unlock"}));
    }

    fn send(&self, mut request: Value) -> Value {
        request["v"] = json!(2);
        self.harness.cli(&request)
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.send(request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    /// パスワードで開いた鍵を CLI が預ける（`:v:`）。
    fn store(&self, tag: &str, epoch: i64, value: [u8; 32]) -> String {
        let key_id = vault_key_id(&account(), tag, &self.vault(), GENERATION, epoch);
        self.ok(json!({
            "cmd": "store_key", "key_id": key_id, "vault_id": self.vault(),
            "material": B64.encode(value), "persist": true,
        }));
        self.remember_metadata(&key_id, value);
        key_id
    }

    /// WebUI から預ける（`:w:`）。
    fn deposit(&self, epoch: i64, value: [u8; 32]) -> String {
        let scope = scope(Subject::VaultKey {
            vault_id: self.vault(),
            generation: GENERATION as u64,
            key_epoch: epoch as u64,
        });
        let begun = self.ok(json!({
            "cmd": "local_vault_deposit_begin", "transfer_scope": scope, "transfer_account_tag": TAG,
        }));
        let offer: Offer = serde_json::from_value(begun["offer"].clone()).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let reply = offer.respond(&self.pairing, &scope, now, &value).unwrap();
        self.ok(json!({"cmd": "local_transfer_finish", "transfer_reply": reply}));
        self.ok(json!({"cmd": "local_transfer_commit", "request_nonce": reply.request_id}));
        let key_id = web_vault_key_id(&account(), TAG, &self.vault(), GENERATION, epoch);
        assert!(self.harness.key_ids().contains(&key_id));
        self.remember_metadata(&key_id, value);
        key_id
    }

    /// Windows Hello で作る（`:c:`。鍵の世代は 1）。
    fn create(&self) -> String {
        let (signer_id, public_key) = self.harness.creator_signer(&account_id()).unwrap();
        let scope = scope(Subject::CreatorCheckpoint);
        let checkpoint = CreatorRegistry {
            account_id: account_id(),
            account_key_id: scope.account_key_id.clone(),
            version: 1,
            signers: vec![CreatorSigner {
                service_id: SERVICE_ID.into(),
                signer_id: signer_id.clone(),
                public_key,
                revoked: false,
            }],
            mac: String::new(),
        }
        .authenticate(&serk_core::AccountKey::from_bytes([3; 32]))
        .unwrap();
        let server = VaultReceiptKey::derive(&[9; 32]).unwrap();
        let recipient = AccountEncryptionSecret::generate().unwrap();
        let setup = CreatorSetup {
            scope,
            account_tag: TAG.into(),
            recipient: VaultRecipient {
                key_id: "22".repeat(16),
                generation: 1,
                public_key: URL_SAFE_NO_PAD.encode(recipient.public_key()),
            },
            checkpoint,
            signer_id,
            receipt_public_key: server.public_key(),
        };
        self.harness.install_creator_setup(&setup).unwrap();
        let draft: CreatedVault = serde_json::from_value(self.ok(json!({
            "cmd": "begin_vault_creation",
            "vault_creation": {"setup": setup, "request_id": "request", "name": "本番", "description": ""},
        })))
        .unwrap();
        self.vault.replace(draft.id.clone());
        let receipt = server.issue(&account_id(), GENERATION, &draft).unwrap();
        self.ok(json!({
            "cmd": "commit_vault_creation", "creator_account": setup.service_account(),
            "created_vault": draft, "server_generation": GENERATION, "vault_receipt": receipt,
        }));
        let key_id = created_vault_key_id(&account(), TAG, &self.vault(), GENERATION, 1);
        assert!(self.harness.key_ids().contains(&key_id));
        self.metadata
            .borrow_mut()
            .insert(key_id.clone(), draft.encrypted_metadata);
        key_id
    }

    fn marks(&self, epoch: i64) -> Value {
        json!({
            "v": 2, "cmd": "set_policy_from_marks", "account_tag": TAG,
            "transfer_origin": ORIGIN, "transfer_account_id": account_id(),
            "vaults": [{"vault_id": self.vault(), "generation": GENERATION, "key_epoch": epoch}],
        })
    }

    fn apply(&self, epoch: i64) -> Value {
        self.harness.take_approvals();
        self.send(self.marks(epoch))
    }

    /// 預けた鍵を使う（アイテムの暗号化）。承認を求められた回数を返す。
    fn approvals_to_use(&self, key_id: &str) -> usize {
        self.harness.take_approvals();
        self.ok(json!({
            "cmd": "encrypt", "key_id": key_id, "item_id": "item", "revision": 1,
            "plaintext": B64.encode(b"value"), "current_metadata": self.metadata.borrow()[key_id],
        }));
        self.harness.take_approvals().len()
    }

    fn policy_version(&self) -> Value {
        self.ok(json!({"cmd": "status"}))["policy_version"].clone()
    }

    /// 承認 1 回で設定でき、そのあとは `key_id` を使うたびに承認が要る。
    #[track_caller]
    fn assert_applies(&self, epoch: i64, key_id: &str) {
        assert_eq!(self.approvals_to_use(key_id), 0, "印だけでは承認を求めない");
        let reply = self.apply(epoch);
        assert_eq!(reply["result"]["applied"], true, "{reply}");
        let approvals = self.harness.take_approvals();
        assert_eq!(approvals.len(), 1, "{approvals:?}");
        let body = approvals[0]["body"].as_str().unwrap();
        assert!(
            body.contains(&self.vault()) && body.contains("毎回の承認を必須にする"),
            "{body}"
        );
        assert_eq!(self.approvals_to_use(key_id), 1);
        assert_eq!(self.approvals_to_use(key_id), 1);
    }

    /// 承認の画面を出さずに断り、ポリシーを変えない。断りの文を返す。
    #[track_caller]
    fn assert_refused(&self, epoch: i64) -> String {
        let version = self.policy_version();
        let reply = self.apply(epoch);
        assert_eq!(reply["ok"], false, "{reply}");
        assert!(self.harness.take_approvals().is_empty());
        assert_eq!(self.policy_version(), version);
        reply["error"]["message"].as_str().unwrap().to_owned()
    }
}

#[test]
fn marks_apply_to_a_password_deposited_vault() {
    let agent = Agent::new();
    let key_id = agent.store(TAG, 1, VALUE);
    agent.assert_applies(1, &key_id);
}

#[test]
fn marks_apply_to_a_webui_deposited_vault() {
    let agent = Agent::new();
    let key_id = agent.deposit(1, VALUE);
    agent.assert_applies(1, &key_id);
}

/// 記録の無い `:c:`（記録を作る前の版で作った Vault）にも設定できる。
#[test]
fn marks_apply_to_a_created_vault_with_or_without_a_record() {
    for keep_records in [true, false] {
        let agent = Agent::new();
        let key_id = agent.create();
        if !keep_records {
            agent.harness.remove_key_records();
        }
        agent.assert_applies(1, &key_id);
    }
}

#[test]
fn marks_apply_when_the_same_key_is_deposited_in_two_ways() {
    let agent = Agent::new();
    let password = agent.store(TAG, 1, VALUE);
    let webui = agent.deposit(1, VALUE);
    agent.assert_applies(1, &webui);
    assert_eq!(agent.approvals_to_use(&password), 1);
}

/// 同じアカウントの別の状態フォルダは、同じ鍵を持っていれば同じ Vault とみなす。
#[test]
fn marks_apply_when_another_profile_holds_the_same_key() {
    let agent = Agent::new();
    agent.store(OTHER_TAG, 1, VALUE);
    let key_id = agent.deposit(1, VALUE);
    agent.assert_applies(1, &key_id);
}

/// Windows Hello で作った Vault を WebUI でローテーションし、預け直した状態。
#[test]
fn marks_apply_after_a_created_vault_is_rotated() {
    let agent = Agent::new();
    let created = agent.create();
    let rotated = agent.deposit(2, VALUE);
    agent.assert_applies(2, &rotated);
    assert_eq!(agent.approvals_to_use(&created), 1);
}

/// 前に出した時間付きの許可・待っている承認・拡張への公開が、WebUI から預けた Vault でも外れる。
#[test]
fn marks_revoke_grants_pending_approvals_and_extension_access() {
    let agent = Agent::new();
    let key_id = agent.deposit(1, VALUE);
    let install = |version, prompt: bool| {
        let policy = json!({"vaults": {agent.vault(): {
            "require_prompt_every_time": prompt, "allow_timed_grant": true,
            "extension_accounts": [{"origin": ORIGIN, "account_id": account_id()}],
        }}});
        agent
            .harness
            .install_policy(version, policy.to_string().as_bytes())
            .unwrap();
    };
    let recipient = serk_core::transfer::TransferSecret::generate()
        .unwrap()
        .public_key();
    let hand_over = json!({
        "v": 2, "cmd": "extension_unlock", "recipient": B64.encode(recipient),
        "request_nonce": "00112233445566778899aabbccddeeff",
        "vaults": [{"vault_id": agent.vault(), "generation": GENERATION, "key_epoch": 1}],
        "transfer_origin": ORIGIN, "transfer_account_id": account_id(),
    });

    // 拡張に公開している Vault。
    install(1, false);
    let before = agent.harness.connect_host();
    assert_eq!(
        before[0]["extension_permissions"][0]["vault_id"],
        agent.vault()
    );
    let line = hand_over.to_string();
    let pending = agent.harness.bridge(line.as_bytes(), CLI);
    let pending = resend_with_proof(line.as_bytes(), &pending).unwrap();
    let handed = agent.ok(hand_over.clone());
    assert!(handed["vaults"][0]["wrapped"].is_string(), "{handed}");

    let reply = agent.apply(1);
    assert_eq!(reply["result"]["applied"], true, "{reply}");
    let shown = agent.harness.take_approvals();
    let body = shown[0]["body"].as_str().unwrap();
    assert!(
        body.contains("時間付きの許可を無効にする")
            && body.contains("拡張機能での使用を解除する"),
        "{body}"
    );
    let after = agent.harness.poll_host();
    assert_eq!(after[0]["extension_permissions"], json!([]));
    assert_ne!(after[0]["policy_version"], before[0]["policy_version"]);
    let late: Value = serde_json::from_slice(&agent.harness.bridge(&pending, CLI)).unwrap();
    assert_eq!(late["ok"], false, "{late}");
    let refused = agent.send(hand_over);
    assert!(
        refused["result"]["vaults"][0]["wrapped"].is_null(),
        "{refused}"
    );

    // 時間付きの許可を認めていた高機密の Vault。
    install(3, true);
    let timed = json!({"v": 2, "cmd": "authorize", "vault_id": agent.vault(), "operation": "write", "grant_secs": 60});
    let line = timed.to_string();
    let old = agent.harness.bridge(line.as_bytes(), CLI);
    let old = resend_with_proof(line.as_bytes(), &old).unwrap();
    let reply = agent.apply(1);
    assert_eq!(reply["result"]["applied"], true, "{reply}");
    let late: Value = serde_json::from_slice(&agent.harness.bridge(&old, CLI)).unwrap();
    assert_eq!(late["ok"], false, "{late}");
    let allowed = agent.ok(timed);
    assert!(allowed["grant_expires_in_secs"].is_null(), "{allowed}");
    assert_eq!(agent.approvals_to_use(&key_id), 1);
}

/// 承認を待つあいだに預かる鍵が変わったら、前の承認では適用しない。
#[test]
fn marks_are_bound_to_the_deposited_keys() {
    let agent = Agent::new();
    agent.deposit(1, VALUE);
    let line = agent.marks(1).to_string();
    let asked = agent.harness.bridge(line.as_bytes(), CLI);
    let signed =
        resend_with_proof(line.as_bytes(), &asked).expect("WebUI から預けた鍵でも承認を求める");
    agent.store(TAG, 1, VALUE);
    let late: Value = serde_json::from_slice(&agent.harness.bridge(&signed, CLI)).unwrap();
    assert_eq!(late["ok"], false, "{late}");
    assert_eq!(agent.policy_version(), 0);
}

/// 鍵を取り違えるおそれがあるときは、これまでどおり断る。
#[test]
fn marks_stay_refused_when_the_vault_is_ambiguous() {
    // 同じアカウントの、値の違う鍵。
    let agent = Agent::new();
    agent.store(TAG, 1, OTHER_VALUE);
    agent.deposit(1, VALUE);
    agent.assert_refused(1);

    // 別のアカウントの、同じ ID の Vault。世代が同じでも違っても断る。
    for epoch in [1, 5] {
        let agent = Agent::new();
        agent.deposit(1, VALUE);
        agent.store(OTHER_TAG, epoch, OTHER_VALUE);
        agent.assert_refused(1);
    }

    // 別のアカウントの鍵だけ、前の世代の鍵だけ。
    let agent = Agent::new();
    agent.store(OTHER_TAG, 1, VALUE);
    agent.assert_refused(1);
    let agent = Agent::new();
    agent.deposit(1, VALUE);
    agent.assert_refused(2);
}

/// サーバの URL が違う設定と、前の形の ID の鍵は、値が同じなら同じ Vault とみなし、違えば断る（#368）。
#[test]
fn marks_compare_keys_of_other_urls_and_former_ids() {
    let elsewhere = ServerAccount::from_origin("https://other.example.com", &account_id()).unwrap();
    let ids = |vault: &str| {
        let former = legacy_vault_key_digest(vault, GENERATION, 1);
        [
            vault_key_id(&elsewhere, OTHER_TAG, vault, GENERATION, 1),
            format!("{OTHER_TAG}:v:{former}"),
            format!("{TAG}:v:{former}"),
        ]
    };
    let store = |agent: &Agent, i: usize, value: [u8; 32]| {
        agent.ok(json!({
            "cmd": "store_key", "key_id": ids(&agent.vault())[i], "vault_id": agent.vault(),
            "material": B64.encode(value), "persist": true,
        }));
    };
    for i in 0..3 {
        for (value, applies) in [(VALUE, true), (OTHER_VALUE, false)] {
            let agent = Agent::new();
            let key_id = agent.store(TAG, 1, VALUE);
            store(&agent, i, value);
            if applies {
                agent.assert_applies(1, &key_id);
            } else {
                agent.assert_refused(1);
            }
        }
    }
    // 前の形の鍵だけでは、預けたとみなさない
    let agent = Agent::new();
    store(&agent, 2, VALUE);
    agent.assert_refused(1);
}

/// ローテーションのあと、サーバの URL が違う設定にも前の世代の鍵が残っていても、今の鍵があれば設定できる。
/// 前の世代の鍵しか無ければ、同じ Vault か見分けられないので断る（#368）。
#[test]
fn marks_apply_after_a_rotation_with_a_profile_of_another_url() {
    let elsewhere = ServerAccount::from_origin("https://other.example.com", &account_id()).unwrap();
    for (epochs, applies) in [(&[1, 2][..], true), (&[1][..], false)] {
        let agent = Agent::new();
        agent.store(TAG, 1, OTHER_VALUE);
        let key_id = agent.store(TAG, 2, VALUE);
        for &epoch in epochs {
            let value = if epoch == 1 { OTHER_VALUE } else { VALUE };
            agent.ok(json!({
                "cmd": "store_key", "vault_id": agent.vault(), "persist": true,
                "key_id": vault_key_id(&elsewhere, OTHER_TAG, &agent.vault(), GENERATION, epoch),
                "material": B64.encode(value),
            }));
        }
        if applies {
            agent.assert_applies(2, &key_id);
        } else {
            agent.assert_refused(2);
        }
    }
}

/// 値を比べられない鍵が残っていれば断る。
#[test]
fn marks_stay_refused_when_a_current_key_is_not_restored() {
    let agent = Agent::new();
    agent.store(TAG, 1, VALUE);
    let webui = agent.deposit(1, VALUE);
    assert!(agent.harness.corrupt_key(&webui));
    agent.unlock();
    agent.assert_refused(1);

    // 別の識別子の、前の世代の鍵。復元できなくても、別のアカウントの Vault かもしれない。
    let agent = Agent::new();
    agent.deposit(2, VALUE);
    let other = agent.store(OTHER_TAG, 1, VALUE);
    assert!(agent.harness.corrupt_key(&other));
    agent.unlock();
    agent.assert_refused(2);
}

/// 断りの文は、どの Vault を、なぜ設定できないかを伝え、直らない `--rekey` を勧めない。
#[test]
fn refusals_name_the_vault_and_the_reason() {
    let missing = Agent::new();
    let mixed = Agent::new();
    mixed.store(TAG, 1, OTHER_VALUE);
    mixed.deposit(1, VALUE);
    let other_account = Agent::new();
    other_account.deposit(1, VALUE);
    other_account.store(OTHER_TAG, 1, OTHER_VALUE);
    let broken = Agent::new();
    let webui = broken.deposit(1, VALUE);
    broken.harness.corrupt_key(&webui);
    broken.unlock();
    let broken_elsewhere = Agent::new();
    broken_elsewhere.deposit(1, VALUE);
    let other = broken_elsewhere.store(OTHER_TAG, 1, VALUE);
    broken_elsewhere.harness.corrupt_key(&other);
    broken_elsewhere.unlock();

    let mut wrong = Vec::new();
    for (agent, reason) in [
        (&missing, "今の世代の鍵が保存されていません"),
        (&mixed, "保存されている鍵の値が一致しません"),
        (
            &other_account,
            "別のアカウントか、別の SERK_HOME にもあります",
        ),
        (&broken, "復元できない鍵があります"),
        (
            &broken_elsewhere,
            "別のアカウントか、別の SERK_HOME の鍵を復元できません",
        ),
    ] {
        let message = agent.assert_refused(1);
        if !message.contains(&format!("Vault {}: ", agent.vault()))
            || !message.contains(reason)
            || message.contains("--rekey")
        {
            wrong.push(format!("{reason} → {message}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// 1 つでも設定できない Vault があれば、全部を適用しない。理由は 2 件までと、残りの件数を伝える。
#[test]
fn one_refused_vault_leaves_the_whole_policy_unchanged() {
    let agent = Agent::new();
    let key_id = agent.deposit(1, VALUE);
    let mut request = agent.marks(1);
    for id in ["lost-1", "lost-2", "lost-3"] {
        let vault = json!({"vault_id": id, "generation": 1, "key_epoch": 1});
        request["vaults"].as_array_mut().unwrap().push(vault);
    }
    agent.harness.take_approvals();
    let reply = agent.send(request);
    let message = reply["error"]["message"].as_str().unwrap();
    for part in [
        "Vault lost-1: ",
        "Vault lost-2: ",
        "ほか 1 件",
        "ポリシーは変えていません",
    ] {
        assert!(message.contains(part), "{message}");
    }
    assert!(
        !message.contains(&format!("Vault {}: ", agent.vault())),
        "{message}"
    );
    assert!(agent.harness.take_approvals().is_empty());
    assert_eq!(agent.policy_version(), 0);
    assert_eq!(agent.approvals_to_use(&key_id), 0);
}

/// CLI は断りの文を 300 文字で切る。UUID の形の ID でも全文が収まり、それより長い ID で切れても、
/// 結果と 1 件目の理由は残る。
#[test]
fn a_refusal_fits_in_the_message_the_cli_shows() {
    let refusal = |id_chars: usize| {
        let vaults: Vec<_> = (0..5)
            .map(|i| json!({"vault_id": format!("{i:0>id_chars$}"), "generation": 1, "key_epoch": 1}))
            .collect();
        let agent = Agent::new();
        let mut request = agent.marks(1);
        request["vaults"] = json!(vaults);
        let reply = agent.send(request);
        reply["error"]["message"].as_str().unwrap().to_owned()
    };
    let uuid = refusal(36);
    assert!(uuid.chars().count() <= 300, "{uuid}");
    assert_eq!(uuid.matches("deposit-vault").count(), 1, "{uuid}");
    assert!(uuid.contains("ほか 3 件"), "{uuid}");

    // 次の操作が 2 種類とも出る、いちばん長い組み合わせ。
    let agent = Agent::new();
    agent.vault.replace("a".repeat(36));
    let broken = agent.deposit(1, VALUE);
    agent.harness.corrupt_key(&broken);
    agent.unlock();
    let mut request = agent.marks(1);
    for i in 0..18 {
        let vault = json!({"vault_id": format!("{i:0>36}"), "generation": 1, "key_epoch": 1});
        request["vaults"].as_array_mut().unwrap().push(vault);
    }
    let reply = agent.send(request);
    let both = reply["error"]["message"].as_str().unwrap();
    assert!(both.chars().count() <= 300, "{both}");
    assert!(
        both.contains("deposit-vault <Vault ID>") && both.contains("forget --vault <Vault ID>"),
        "{both}"
    );

    let cut: String = refusal(128).chars().take(300).collect();
    assert!(
        cut.contains("ポリシーは変えていません。Vault ")
            && cut.contains("今の世代の鍵が保存されていません"),
        "{cut}"
    );
}
