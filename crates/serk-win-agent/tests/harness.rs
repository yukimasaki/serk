//! テストの部品（`service::test_support`）が、ほかの crate から使え、製品と同じ判定を通ること。

#![allow(clippy::unwrap_used)]

#[path = "harness/batch_query.rs"]
mod batch_query;
#[path = "harness/fake_pairing.rs"]
mod fake_pairing;
#[path = "harness/other_accounts.rs"]
mod other_accounts;
#[path = "harness/policy_marks.rs"]
mod policy_marks;

use serde_json::{Value, json};
use serk_win_agent::native_host::resend_with_proof;
use serk_win_agent::service::test_support::{Harness, Store};

const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

fn store(key_id: &str) -> Value {
    json!({"v": 2, "cmd": "store_key", "key_id": key_id, "vault_id": "dev", "material": KEY, "persist": true})
}

fn unlocked() -> Harness {
    let agent = Harness::service().unwrap();
    assert_eq!(agent.cli(&json!({"v": 2, "cmd": "unlock"}))["ok"], true);
    agent
}

#[test]
fn service_requires_a_signed_approval_and_keeps_keys() {
    let agent = unlocked();
    assert_eq!(agent.take_approvals().len(), 1);
    assert_eq!(agent.log(), ["unlock", "approved unlock"]);

    assert_eq!(agent.cli(&store("acc:v:1"))["result"]["stored"], true);
    assert_eq!(agent.key_ids(), ["acc:v:1"]);
    // 製品の判定がそのまま効く
    assert_eq!(agent.cli(&store("acc:c:1"))["error"]["code"], "bad_request");

    // 1 行のバイト列で渡すと、ブリッジと同じく、承認ヘルパーの署名を添えた応答が返る（送り直しはしない）
    agent.lock();
    let reply = agent.bridge(br#"{"v":2,"id":5,"cmd":"unlock"}"#, 42);
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["error"]["code"], "approval_required");
    assert!(reply["error"]["approval"]["proof"]["signature"].is_string());
    let check = json!({"v": 2, "cmd": "check_keys", "key_ids": ["acc:v:1"]});
    assert_eq!(agent.cli(&check)["error"]["code"], "locked");
}

#[test]
fn a_lost_key_a_refused_request_and_failed_saves_can_be_staged() {
    let agent = unlocked();
    agent.cli(&store("acc:v:1"));
    agent.cli(&store("acc:v:2"));

    agent.refuse(Some("store_key acc:v:3"));
    assert_eq!(agent.cli(&store("acc:v:3"))["error"]["code"], "internal");
    assert_eq!(agent.cli(&store("acc:v:4"))["ok"], true);
    agent.refuse(None);
    assert_eq!(agent.cli(&store("acc:v:3"))["ok"], true);

    agent.fail_saves(Store::Keys, true);
    assert_eq!(agent.cli(&store("acc:v:5"))["error"]["code"], "internal");
    agent.fail_saves(Store::Keys, false);

    assert!(agent.remove_key("acc:v:1"));
    assert!(!agent.remove_key("acc:v:1"));
    agent.cli(&json!({"v": 2, "cmd": "unlock"}));
    let check = |id: &str| {
        agent.cli(&json!({"v": 2, "cmd": "check_keys", "key_ids": [id]}))["result"]["available"]
            .clone()
    };
    assert_eq!(check("acc:v:1"), false);
    assert_eq!(check("acc:v:2"), true);
}

#[test]
fn an_installed_policy_is_applied_by_the_service() {
    let agent = unlocked();
    agent
        .install_policy(3, br#"{"vaults":{"dev":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}]}}}"#)
        .unwrap();
    let status = agent.connect_host();
    assert_eq!(status[0]["policy_version"], 3);
    assert_eq!(status[0]["extension_permissions"][0]["vault_id"], "dev");
    assert!(agent.install_policy(4, b"nope").is_err());
}

#[test]
fn user_mode_speaks_the_first_protocol_with_a_trusted_policy() {
    let agent = Harness::user();
    let unlock = agent.request(br#"{"v":1,"cmd":"unlock"}"#, 9);
    let unlock: Value = serde_json::from_slice(&unlock).unwrap();
    assert_eq!(unlock["result"]["policy_trusted"], true, "{unlock}");
    let mut line = store("acc:v:1");
    line["v"] = json!(1);
    assert_eq!(agent.cli(&line)["ok"], true);
    assert_eq!(agent.key_ids(), ["acc:v:1"]);
    assert!(agent.install_policy(1, br#"{"vaults":{}}"#).is_err());
}

/// 製品と同じく、ポリシーを変えると、前のポリシーで作った承認の要求は使えない。
#[test]
fn installing_a_policy_discards_pending_approvals() {
    const POLICY: &[u8] = br#"{"vaults":{"dev":{"extension_accounts":[{"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}]}}}"#;
    let recipient = serk_core::transfer::TransferSecret::generate()
        .unwrap()
        .public_key();
    let line = json!({
        "v": 2, "id": 5, "cmd": "extension_unlock",
        "recipient": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, recipient),
        "request_nonce": "00112233445566778899aabbccddeeff",
        "vaults": [{"vault_id": "dev", "generation": 1, "key_epoch": 1}],
        "transfer_origin": "https://example.com", "transfer_account_id": "AQEBAQEBAQEBAQEBAQEBAQ",
    })
    .to_string();
    let resend = |change_policy: bool| -> Value {
        let agent = Harness::service().unwrap();
        agent.install_policy(1, POLICY).unwrap();
        let reply = agent.bridge(line.as_bytes(), 8);
        if change_policy {
            agent.install_policy(2, POLICY).unwrap();
        }
        let signed = resend_with_proof(line.as_bytes(), &reply).unwrap();
        serde_json::from_slice(&agent.bridge(&signed, 8)).unwrap()
    };
    assert_eq!(resend(false)["ok"], true);
    assert_eq!(resend(true)["error"]["code"], "denied");
}
