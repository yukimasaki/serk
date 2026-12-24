//! 利用者が、偽のペアリングと偽の預託の承認に応じたときに、拡張へ渡る鍵が変わらないこと（ADR 0020 の
//! 「偽のペアリングでできること」）。
//!
//! 攻撃者は、同じユーザーの権限で動くコード（サービスに要求を送る）と、偽の WebUI（登録されたペアリング鍵で
//! 応答を作る）を持つ。どの承認も自動で通る。

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use serk_core::account_encryption::{
    AccountEncryptionBinding, AccountEncryptionSecret, PublicVaultKeyBinding, wrap_vault_key,
};
use serk_core::creator::{CreatorRegistryPin, CreatorSigningKey, SignedVaultWrap};
use serk_core::local_transfer::{
    CreatedVaultDeposit, Offer, PairingKey, Scope, ServerAccount, Subject, created_vault_key_id,
    vault_key_id, wrapped_key_digest,
};
use serk_core::transfer::TransferSecret;
use serk_core::vault_creation::{CreatedVault, CreatorSetup, VaultReceiptKey, VaultRecipient};
use serk_core::{SymmetricKey, generate_vault_key};
use serk_win_agent::service::test_support::{Harness, SERVICE_ID};

pub(super) const TAG: &str = "001122334455";
pub(super) const TAG2: &str = "aabbccddeeff";
pub(super) const GENERATION: u64 = 42;

/// 利用者の端末と、受取先の秘密鍵・サーバの証跡の鍵。
pub(super) struct World {
    pub(super) agent: Harness,
    pub(super) setup: CreatorSetup,
    recipient: AccountEncryptionSecret,
    server: VaultReceiptKey,
}

impl World {
    pub(super) fn new() -> Self {
        let agent = Harness::service().unwrap();
        ok(agent.cli(&json!({"v": 2, "cmd": "unlock"})));
        let account_id = URL_SAFE_NO_PAD.encode([2; 16]);
        let account_key_id = "11".repeat(16);
        let (signer_id, _) = agent.creator_signer(&account_id).unwrap();
        let recipient = AccountEncryptionSecret::generate().unwrap();
        let server = VaultReceiptKey::derive(&[9; 32]).unwrap();
        let setup = CreatorSetup {
            scope: Scope {
                origin: "https://example.com".into(),
                account_id: account_id.clone(),
                account_key_id: account_key_id.clone(),
                subject: Subject::CreatorCheckpoint,
            },
            account_tag: TAG.into(),
            recipient: VaultRecipient {
                key_id: "22".repeat(16),
                generation: 2,
                public_key: URL_SAFE_NO_PAD.encode(recipient.public_key()),
            },
            checkpoint: CreatorRegistryPin {
                account_id,
                account_key_id,
                version: 3,
                digest: URL_SAFE_NO_PAD.encode([5; 32]),
            },
            signer_id,
            receipt_public_key: server.public_key(),
        };
        Self {
            agent,
            setup,
            recipient,
            server,
        }
    }

    // ---- WebUI（正しいものと偽のもの） ----

    /// `tag` の識別子でペアリングし、受取先を登録する。
    pub(super) fn pair(&self, tag: &str, replace: bool) -> PairingKey {
        let pairing = PairingKey::generate().unwrap();
        ok(self.agent.cli(&json!({
            "v": 2, "cmd": "local_pair", "transfer_origin": self.setup.scope.origin,
            "transfer_account_id": self.setup.scope.account_id, "transfer_account_tag": tag,
            "material": B64.encode(pairing.as_bytes()), "replace_web_pairing": replace,
        })));
        let setup = self.setup_for(tag);
        let (signer_id, public_key) = self
            .agent
            .creator_signer(&self.setup.scope.account_id)
            .unwrap();
        let scope = Scope {
            subject: Subject::CreatorRegistration {
                account_tag: tag.into(),
                signer_id,
                service_id: SERVICE_ID.into(),
                public_key,
                initialize: true,
            },
            ..setup.scope.clone()
        };
        let offer = self.offer("local_transfer_begin", &scope, tag);
        let body = serde_json::to_vec(&setup).unwrap();
        let reply = offer
            .respond(&pairing, &scope, offer.request.expires_at_ms - 1, &body)
            .unwrap();
        ok(self.agent.cli(&json!({
            "v": 2, "cmd": "local_checkpoint_finish", "transfer_origin": setup.scope.origin,
            "transfer_reply": reply,
        })));
        pairing
    }

    fn setup_for(&self, tag: &str) -> CreatorSetup {
        CreatorSetup {
            account_tag: tag.into(),
            ..self.setup.clone()
        }
    }

    pub(super) fn offer(&self, cmd: &str, scope: &Scope, tag: &str) -> Offer {
        let begun = self.agent.cli(&json!({
            "v": 2, "cmd": cmd, "transfer_scope": scope, "transfer_account_tag": tag,
        }));
        serde_json::from_value(begun["result"]["offer"].clone())
            .unwrap_or_else(|_| panic!("{begun}"))
    }

    /// WebUI が、ラップと鍵を `:c:` の預託で届ける。鍵がラップの中身かは、サービスには分からない。
    pub(super) fn deposit(
        &self,
        web: &PairingKey,
        tag: &str,
        vault: &str,
        wrapped: &str,
        key: &SymmetricKey,
    ) -> Value {
        let signer = SignedVaultWrap::parse(wrapped).unwrap().signer_id;
        let scope = Scope {
            subject: Subject::CreatedVaultKey {
                vault_id: vault.into(),
                generation: GENERATION,
                key_epoch: 1,
                recipient_key_id: self.setup.recipient.key_id.clone(),
                recipient_generation: self.setup.recipient.generation,
                signer_id: signer.into(),
                wrapped_key_sha256: wrapped_key_digest(wrapped),
                extension: signer == self.setup.signer_id,
            },
            ..self.setup.scope.clone()
        };
        let begun = self.agent.cli(&json!({
            "v": 2, "cmd": "local_vault_deposit_begin", "transfer_scope": scope,
            "transfer_account_tag": tag,
        }));
        let Ok(offer) = serde_json::from_value::<Offer>(begun["result"]["offer"].clone()) else {
            return begun;
        };
        // 拡張に出せるかは、サービスが決めた値を使う
        let scope = offer.request.scope.clone();
        let body = CreatedVaultDeposit::new(key, wrapped.into(), self.setup.checkpoint.clone())
            .to_vec()
            .unwrap();
        let reply = offer
            .respond(web, &scope, offer.request.expires_at_ms - 1, &body)
            .unwrap();
        let approved = self
            .agent
            .cli(&json!({"v": 2, "cmd": "local_transfer_finish", "transfer_reply": reply}));
        if approved["ok"] != true {
            return approved;
        }
        self.agent.cli(
            &json!({"v": 2, "cmd": "local_transfer_commit", "request_nonce": reply.request_id}),
        )
    }

    fn binding<'a>(&'a self, vault: &'a str) -> PublicVaultKeyBinding<'a> {
        PublicVaultKeyBinding {
            recipient: AccountEncryptionBinding {
                account_id: &self.setup.scope.account_id,
                key_id: &self.setup.recipient.key_id,
                generation: self.setup.recipient.generation,
            },
            vault_id: vault,
            key_epoch: 1,
        }
    }

    /// 攻撃者が、自分で作った署名の鍵で作るラップ。
    pub(super) fn foreign_wrap(&self, vault: &str, key: &SymmetricKey) -> String {
        let signer = CreatorSigningKey::generate().unwrap();
        let binding = self.binding(vault);
        let wrapped = wrap_vault_key(&self.recipient.public_key(), key, &binding).unwrap();
        let account_key_id = &self.setup.scope.account_key_id;
        signer
            .sign_vault_wrap(&signer.signer_id(), account_key_id, &binding, &wrapped)
            .unwrap()
    }

    /// 正しい WebUI が、ラップから開いた鍵。
    pub(super) fn open(&self, draft: &CreatedVault) -> SymmetricKey {
        let signed = SignedVaultWrap::parse(&draft.wrapped_key).unwrap();
        self.recipient
            .open_vault_key(signed.wrapped, &self.binding(&draft.id))
            .unwrap()
    }

    // ---- 同じユーザーの権限で動くコード（CLI と攻撃者のどちらも送れる要求） ----

    fn begin(&self, vault: &str) -> Value {
        self.agent.cli(
            &json!({"v": 2, "cmd": "begin_vault_creation", "vault_creation": {
                "setup": self.setup, "request_id": vault, "name": "Development", "description": "",
            }}),
        )
    }

    /// Windows Hello で Vault を作る。
    pub(super) fn create(&self, vault: &str) -> CreatedVault {
        let draft: CreatedVault =
            serde_json::from_value(self.begin(vault)["result"].clone()).unwrap();
        let receipt = self
            .server
            .issue(&self.setup.scope.account_id, GENERATION as i64, &draft)
            .unwrap();
        let reply = ok(self.agent.cli(&json!({
            "v": 2, "cmd": "commit_vault_creation", "creator_account": self.setup.service_account(),
            "created_vault": draft, "server_generation": GENERATION, "vault_receipt": receipt,
        })));
        assert_eq!(reply["result"]["recorded"], true);
        draft
    }

    /// CLI が、対称ラップの Vault の鍵を預ける。
    pub(super) fn store_symmetric(&self, vault: &str) {
        ok(self.agent.cli(&json!({
            "v": 2, "cmd": "store_key", "key_id": self.plain_key(vault),
            "vault_id": vault, "material": B64.encode([1; 32]), "persist": true,
        })));
    }

    pub(super) fn account(&self) -> ServerAccount {
        let scope = &self.setup.scope;
        ServerAccount::from_origin(&scope.origin, &scope.account_id).unwrap()
    }

    /// 今の設定のサーバとアカウントの、`:v:` の鍵の ID。
    pub(super) fn plain_key(&self, vault: &str) -> String {
        vault_key_id(&self.account(), TAG, vault, GENERATION as i64, 1)
    }

    /// 今の設定のサーバとアカウントの、`:c:` の鍵の ID。
    pub(super) fn creator_key(&self, tag: &str, vault: &str) -> String {
        created_vault_key_id(&self.account(), tag, vault, GENERATION as i64, 1)
    }

    pub(super) fn forget(&self, key_id: String) {
        let reply = self
            .agent
            .cli(&json!({"v": 2, "cmd": "forget_keys", "key_ids": [key_id]}));
        assert_eq!(reply["result"]["forgotten"], 1, "{reply}");
    }

    pub(super) fn expose(&self, vault: &str) {
        let account = self.account();
        let policy = json!({"vaults": {vault: {"extension_accounts": [
            {"origin": account.origin(), "account_id": account.account_id()},
        ]}}});
        self.agent
            .install_policy(1, policy.to_string().as_bytes())
            .unwrap();
        ok(self.agent.cli(&json!({"v": 2, "cmd": "unlock"})));
    }

    /// 拡張が Vault の鍵を求めたときに、何か渡るか。`v2` は、サーバが公開鍵ラップだと答えた Vault。
    pub(super) fn passes(&self, vault: &str, v2: bool) -> bool {
        let reply = ok(self.request_for_extension(vault, v2));
        reply["result"]["vaults"][0]["wrapped"].is_string()
    }

    pub(super) fn request_for_extension(&self, vault: &str, v2: bool) -> Value {
        let recipient = TransferSecret::generate().unwrap().public_key();
        let mut line = json!({
            "v": 2, "cmd": "extension_unlock", "recipient": B64.encode(recipient),
            "request_nonce": "00112233445566778899aabbccddeeff",
            "vaults": [{"vault_id": vault, "generation": GENERATION, "key_epoch": 1}],
            "transfer_origin": self.setup.scope.origin,
            "transfer_account_id": self.setup.scope.account_id,
        });
        if v2 {
            line["v2_vault_ids"] = json!([vault]);
        }
        self.agent.cli(&line)
    }
}

pub(super) fn ok(reply: Value) -> Value {
    assert_eq!(reply["ok"], true, "{reply}");
    reply
}

/// 妨害 1：対称ラップの Vault に、攻撃者の署名の鍵のラップを預ける。ペアリングをやり直して鍵を消せば戻る。
#[test]
fn a_foreign_wrap_cannot_keep_a_symmetric_vault_from_the_extension() {
    let w = World::new();
    w.pair(TAG, false);
    w.store_symmetric("shared");
    w.expose("shared");
    assert!(w.passes("shared", false));

    let fake = w.pair(TAG, true);
    let key = generate_vault_key().unwrap();
    let wrapped = w.foreign_wrap("shared", &key);
    ok(w.deposit(&fake, TAG, "shared", &wrapped, &key));
    // 偽のペアリングが有効なあいだの妨害は残る
    assert!(!w.passes("shared", false));

    w.pair(TAG, true);
    w.forget(w.creator_key(TAG, "shared"));
    assert!(
        w.passes("shared", false),
        "妨害が、ペアリングのやり直しと鍵の削除のあとも残っている"
    );
}

/// 差し替え 1：本物の鍵を消してから、攻撃者の署名の鍵のラップと、攻撃者の鍵を預ける。
#[test]
fn a_foreign_wrap_cannot_replace_a_vault_created_here() {
    let w = World::new();
    w.pair(TAG, false);
    let mine = w.create("mine").id;
    w.expose(&mine);
    assert!(w.passes(&mine, true));

    let fake = w.pair(TAG, true);
    w.forget(w.creator_key(TAG, &mine));
    let key = generate_vault_key().unwrap();
    let reply = w.deposit(&fake, TAG, &mine, &w.foreign_wrap(&mine, &key), &key);
    assert!(!w.passes(&mine, true), "攻撃者の鍵が拡張に渡った: {reply}");
    assert_eq!(reply["error"]["code"], "bad_request", "{reply}");
}

/// 妨害 2：既にある Vault の ID で作成を始めさせても、その Vault のラップには署名しない。
#[test]
fn the_service_does_not_sign_a_wrap_for_an_existing_vault() {
    let w = World::new();
    w.pair(TAG, false);
    w.store_symmetric("shared");
    w.expose("shared");

    let fake = w.pair(TAG, true);
    w.forget(w.plain_key("shared"));
    let draft: CreatedVault = serde_json::from_value(w.begin("shared")["result"].clone()).unwrap();
    assert_ne!(draft.id, "shared");
    let key = generate_vault_key().unwrap();
    let reply = w.deposit(&fake, TAG, "shared", &draft.wrapped_key, &key);
    assert_eq!(reply["error"]["code"], "bad_request", "{reply}");
    w.store_symmetric("shared");
    assert!(w.passes("shared", false));
}

/// 攻撃者が決めた受取先と証跡の鍵の登録（別の識別子）。
fn fake_registration(w: &mut World) -> impl FnOnce(&mut World) + use<> {
    let recipient = AccountEncryptionSecret::generate().unwrap();
    let server = VaultReceiptKey::derive(&[7; 32]).unwrap();
    let genuine = w.setup.clone();
    w.setup.account_tag = TAG2.into();
    w.setup.recipient.public_key = URL_SAFE_NO_PAD.encode(recipient.public_key());
    w.setup.receipt_public_key = server.public_key();
    let recipient = std::mem::replace(&mut w.recipient, recipient);
    let server = std::mem::replace(&mut w.server, server);
    move |w| {
        w.setup = genuine;
        w.recipient = recipient;
        w.server = server;
    }
}

/// 妨害 3：偽の証跡で作成を確定しても、対称ラップの Vault に「自分で作った」記録は残らない。
#[test]
fn a_creation_with_a_forged_receipt_cannot_keep_a_symmetric_vault_from_the_extension() {
    let mut w = World::new();
    w.pair(TAG, false);
    w.store_symmetric("shared");
    w.expose("shared");
    assert!(w.passes("shared", false));

    let restore = fake_registration(&mut w);
    w.pair(TAG2, false);
    w.forget(w.plain_key("shared"));
    assert_ne!(w.create("shared").id, "shared");
    restore(&mut w);
    w.store_symmetric("shared");
    assert!(w.passes("shared", false));
    w.pair(TAG, true);
    assert!(w.passes("shared", false));
}

/// 妨害 4：偽の証跡で作成を確定しても、別の端末で作った Vault の正しい預託は断られない。
#[test]
fn a_creation_with_a_forged_receipt_cannot_block_a_genuine_deposit() {
    let mut w = World::new();
    w.pair(TAG, false);
    let restore = fake_registration(&mut w);
    w.pair(TAG2, false);
    assert_ne!(w.create("elsewhere").id, "elsewhere");
    restore(&mut w);
    let web = w.pair(TAG, true);
    let key = generate_vault_key().unwrap();
    ok(w.deposit(
        &web,
        TAG,
        "elsewhere",
        &w.foreign_wrap("elsewhere", &key),
        &key,
    ));
}

/// 差し替え 2：本物の鍵を消してから、サービスが署名した本物のラップと、攻撃者の鍵を預ける。
/// ペアリングをやり直す形と、別の識別子で足す形の両方で試す。
#[test]
fn a_genuine_wrap_cannot_carry_another_key() {
    for (tag, replace) in [(TAG, true), (TAG2, false)] {
        let w = World::new();
        w.pair(TAG, false);
        let draft = w.create("mine");
        let mine = draft.id.as_str();
        w.expose(mine);

        let fake = w.pair(tag, replace);
        w.forget(w.creator_key(TAG, mine));
        let key = generate_vault_key().unwrap();
        let reply = w.deposit(&fake, tag, mine, &draft.wrapped_key, &key);
        assert!(
            !w.passes(mine, true),
            "攻撃者の鍵が拡張に渡った（識別子 {tag}）: {reply}"
        );
        assert_eq!(reply["error"]["code"], "bad_request", "{reply}");

        // 正しい鍵なら、ペアリングをやり直したあとに預け直せる
        let web = w.pair(TAG, true);
        let reply = ok(w.deposit(&web, TAG, mine, &draft.wrapped_key, &w.open(&draft)));
        assert_eq!(reply["result"]["recorded"], true);
        assert!(w.passes(mine, true));
    }
}

/// 失効しているかを確かめられない正しい記録は、攻撃者が別の Account Key の ID で登録しても、数えられ続ける。
#[test]
fn a_registration_of_another_account_key_does_not_drop_the_guard() {
    let mut w = World::new();
    let web = w.pair(TAG, false);
    let draft = w.create("mine");
    let mine = draft.id.clone();
    w.agent.remove_key_records();
    ok(w.deposit(&web, TAG, &mine, &draft.wrapped_key, &w.open(&draft)));
    w.expose(&mine);
    // 一覧の版が進む（失効など）
    w.setup.checkpoint.version += 1;
    w.pair(TAG, true);
    w.forget(w.creator_key(TAG, &mine));
    w.store_symmetric(&mine);
    assert!(!w.passes(&mine, false));

    let genuine = w.setup.clone();
    w.setup.account_tag = TAG2.into();
    w.setup.scope.account_key_id = "99".repeat(16);
    w.setup.checkpoint.account_key_id = "99".repeat(16);
    for replace in [false, true] {
        w.pair(TAG2, replace);
        assert!(
            !w.passes(&mine, false),
            "偽の登録（やり直し {replace}）で守りが外れた"
        );
    }
    w.setup = genuine;
    w.pair(TAG, true);
    assert!(!w.passes(&mine, false));
}

/// 別の origin の偽のペアリングで、本物のラップと違う鍵を預けられても、正しい預け直しは通る。
#[test]
fn a_deposit_from_another_origin_does_not_block_a_genuine_deposit() {
    for tag in [TAG2, TAG] {
        let mut w = World::new();
        w.pair(TAG, false);
        // 記録が入る前の版で作った Vault
        let draft = w.create("mine");
        let mine = draft.id.clone();
        w.agent.remove_key_records();
        w.expose(&mine);
        w.forget(w.creator_key(TAG, &mine));

        let genuine = w.setup.clone();
        w.setup.scope.origin = "https://other.example.com".into();
        let fake = w.pair(tag, false);
        let wrong = generate_vault_key().unwrap();
        ok(w.deposit(&fake, tag, &mine, &draft.wrapped_key, &wrong));
        w.setup = genuine;
        let web = w.pair(TAG, true);
        // 偽の鍵を消さなくても、正しい鍵を預け直せて、拡張に渡る
        let reply = ok(w.deposit(&web, TAG, &mine, &draft.wrapped_key, &w.open(&draft)));
        assert_eq!(reply["result"]["recorded"], true, "{reply}");
        assert_eq!(reply["result"]["reason"], Value::Null, "{reply}");
        assert!(w.passes(&mine, true));
    }
}

/// 自分で作った記録とは、別の origin からの預託でも比べる。
#[test]
fn a_deposit_from_another_origin_must_match_a_vault_created_here() {
    let mut w = World::new();
    w.pair(TAG, false);
    let draft = w.create("mine");
    w.forget(w.creator_key(TAG, &draft.id));
    w.setup.scope.origin = "https://other.example.com".into();
    let fake = w.pair(TAG2, false);
    let wrong = generate_vault_key().unwrap();
    let reply = w.deposit(&fake, TAG2, &draft.id, &draft.wrapped_key, &wrong);
    assert_eq!(reply["error"]["code"], "bad_request", "{reply}");
}
