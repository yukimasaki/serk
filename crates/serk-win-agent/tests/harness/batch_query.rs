//! 200 件のバッチと 2 MiB 超の Vault が 1 回の承認で処理され、ページングと既存 `decrypt` との併用が通ること。

#![allow(clippy::unwrap_used)]

use base64::Engine as _;
use serde_json::{Value, json};
use serk_core::{Aad, SymmetricKey};
use serk_win_agent::approval::payload_digest;
use serk_win_agent::protocol::{MAX_CHUNK_ITEMS, MAX_ENVELOPE_LEN, MAX_PAGE_ENTRIES};
use serk_win_agent::service::test_support::Harness;

const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

struct Items {
    entries: Vec<(String, String, String)>,
    target: Vec<u8>,
}

fn item_payload(title: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema_version": 1,
        "kind": "login",
        "title": title,
        "tags": ["tag"],
        "notes": "secret-note",
        "sections": [{"name": "s", "fields": [{"name": "password", "value": "secret-field"}]}],
    }))
    .unwrap()
}

fn make_items(count: usize, vault: &str) -> Items {
    let key = SymmetricKey::from_bytes([1u8; 32]);
    let target = item_payload("target-title");
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let item_id = format!("item-{i:03}");
        let pt = if i == count / 2 {
            target.clone()
        } else {
            item_payload(&format!("other-{i}"))
        };
        let env = serk_core::encrypt(&key, &pt, &Aad::item(vault, &item_id, 1))
            .unwrap()
            .to_string();
        let sha = payload_digest("envelope", env.as_bytes());
        entries.push((item_id, env, sha));
    }
    Items { entries, target }
}

/// `batch_begin` から `batch_result` の最終ページまでを通し、全ページを返す。
#[allow(clippy::too_many_arguments)]
fn run_batch(
    agent: &Harness,
    v: u32,
    key_id: &str,
    vault: &str,
    mode: &str,
    target: Option<&str>,
    items: &[(String, String, String)],
    chunk_size: usize,
) -> Vec<Value> {
    let begin = agent.cli(&json!({
        "v": v, "cmd": "batch_begin", "key_id": key_id, "vault_id": vault,
        "batch_mode": mode, "target_title": target, "item_count": items.len(),
    }));
    assert_eq!(begin["ok"], true, "{begin}");
    let id = begin["result"]["batch_id"].as_str().unwrap().to_string();
    assert_eq!(begin["result"]["item_count"], items.len());

    for (chunk, part) in items.chunks(chunk_size).enumerate() {
        let entries: Vec<Value> = part
            .iter()
            .map(|(item_id, _, sha)| json!({"item_id": item_id, "revision": 1, "sha256": sha}))
            .collect();
        let r = agent.cli(&json!({
            "v": v, "cmd": "batch_manifest", "batch_id": id,
            "chunk_index": chunk, "entries": entries,
        }));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(
            r["result"]["ready"],
            (chunk + 1) * chunk_size >= items.len()
        );
    }

    let approved = agent.cli(&json!({
        "v": v, "cmd": "batch_approve", "batch_id": id,
        "declared_caller": {"pid": 42, "command": "serk item get target-title"},
    }));
    assert_eq!(approved["ok"], true, "{approved}");
    assert_eq!(approved["result"]["status"], "approved");

    for (chunk, part) in items.chunks(chunk_size).enumerate() {
        let entries: Vec<Value> = part
            .iter()
            .map(|(item_id, env, _)| json!({"item_id": item_id, "revision": 1, "envelope": env}))
            .collect();
        let r = agent.cli(&json!({
            "v": v, "cmd": "batch_chunks", "batch_id": id,
            "chunk_index": chunk, "entries": entries,
        }));
        assert_eq!(r["ok"], true, "{r}");
    }

    let mut pages = Vec::new();
    let mut offset = 0;
    loop {
        let r = agent.cli(&json!({
            "v": v, "cmd": "batch_result", "batch_id": id, "offset": offset,
        }));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["result"]["offset"], offset);
        let done = r["result"]["done"].as_bool().unwrap();
        let len = if mode == "list_metadata" {
            r["result"]["items"].as_array().unwrap().len()
        } else {
            1
        };
        pages.push(r);
        if done {
            break;
        }
        offset += len;
    }
    pages
}

#[test]
fn service_mode_batch_find_by_title_is_one_approval_and_coexists_with_decrypt() {
    let agent = Harness::service().unwrap();
    agent
        .install_policy(
            1,
            br#"{"vaults":{"dev":{"require_prompt_every_time":true}}}"#,
        )
        .unwrap();
    assert_eq!(agent.cli(&json!({"v": 2, "cmd": "unlock"}))["ok"], true);
    agent.take_approvals();
    assert_eq!(agent.cli(&store_v2("acc:v:1"))["ok"], true);
    agent.take_approvals();
    let ping = agent.cli(&json!({"v": 2, "cmd": "ping"}));
    assert_eq!(ping["result"]["batch_query"], true);

    let items = make_items(200, "dev");
    let pages = run_batch(
        &agent,
        2,
        "acc:v:1",
        "dev",
        "find_by_title",
        Some("target-title"),
        &items.entries,
        70,
    );
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0]["result"]["found"]["item_id"], "item-100");
    assert_eq!(
        pages[0]["result"]["found"]["plaintext"],
        B64.encode(&items.target)
    );
    let approvals = agent.take_approvals();
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert_eq!(approvals[0]["heading"], "アイテムの検索");
    let body = approvals[0]["body"].as_str().unwrap();
    assert!(body.contains("target-title"), "{body}");
    assert!(body.contains("200 件"), "{body}");
    assert!(body.contains("一致した 1 件（重複時は ID のみ）"), "{body}");

    // 既存の 1 件の decrypt も引き続き通る（こちらは別途 1 回の承認）
    let env = &items.entries[100].1;
    let r = agent.cli(&json!({
        "v": 2, "cmd": "decrypt", "key_id": "acc:v:1", "item_id": "item-100",
        "record_kind": "item", "revision": 1, "envelope": env,
    }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["result"]["plaintext"], B64.encode(&items.target));
    assert_eq!(agent.take_approvals().len(), 1);
}

#[test]
fn service_mode_list_metadata_paging_is_one_approval() {
    let agent = Harness::service().unwrap();
    agent
        .install_policy(
            1,
            br#"{"vaults":{"dev":{"require_prompt_every_time":true}}}"#,
        )
        .unwrap();
    assert_eq!(agent.cli(&json!({"v": 2, "cmd": "unlock"}))["ok"], true);
    agent.take_approvals();
    assert_eq!(agent.cli(&store_v2("acc:v:1"))["ok"], true);
    agent.take_approvals();

    let items = make_items(MAX_PAGE_ENTRIES + 20, "dev");
    let pages = run_batch(
        &agent,
        2,
        "acc:v:1",
        "dev",
        "list_metadata",
        None,
        &items.entries,
        200,
    );
    assert_eq!(pages.len(), 2);
    assert_eq!(pages[0]["result"]["done"], false);
    assert_eq!(
        pages[0]["result"]["items"].as_array().unwrap().len(),
        MAX_PAGE_ENTRIES
    );
    assert_eq!(pages[1]["result"]["done"], true);
    assert_eq!(pages[1]["result"]["items"].as_array().unwrap().len(), 20);
    for page in &pages {
        let text = page.to_string();
        assert!(!text.contains("secret-note"), "{text}");
        assert!(!text.contains("secret-field"), "{text}");
        for item in page["result"]["items"].as_array().unwrap() {
            let keys: Vec<&str> = item
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(keys, ["item_id", "kind", "tags", "title"]);
        }
    }
    let approvals = agent.take_approvals();
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert_eq!(approvals[0]["heading"], "アイテムの一覧取得");
    assert!(
        approvals[0]["body"]
            .as_str()
            .unwrap()
            .contains("ID・タイトル・種別・タグ")
    );
}

#[test]
fn user_mode_batch_query_works_without_signatures() {
    let agent = Harness::user();
    assert_eq!(agent.cli(&json!({"v": 1, "cmd": "unlock"}))["ok"], true);
    let mut store = store_v2("acc:v:1");
    store["v"] = json!(1);
    assert_eq!(agent.cli(&store)["ok"], true);
    assert_eq!(
        agent.cli(&json!({"v": 1, "cmd": "ping"}))["result"]["batch_query"],
        true
    );

    let items = make_items(200, "dev");
    let pages = run_batch(
        &agent,
        1,
        "acc:v:1",
        "dev",
        "find_by_title",
        Some("target-title"),
        &items.entries,
        70,
    );
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0]["result"]["found"]["item_id"], "item-100");
    assert_eq!(
        pages[0]["result"]["found"]["plaintext"],
        B64.encode(&items.target)
    );
    assert!(agent.take_approvals().is_empty());
}

fn store_v2(key_id: &str) -> Value {
    json!({"v": 2, "cmd": "store_key", "key_id": key_id, "vault_id": "dev", "material": KEY, "persist": true})
}

const MAX_BATCH_LINE: usize = 1_587_200;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

fn large_item_payload(title: &str, note_len: usize) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema_version": 1,
        "kind": "login",
        "title": title,
        "tags": ["tag"],
        "notes": "n".repeat(note_len),
        "sections": [{"name": "s", "fields": [{"name": "password", "value": "secret-field"}]}],
    }))
    .unwrap()
}

fn make_large_items(count: usize, vault: &str, note_len: usize) -> Items {
    let key = SymmetricKey::from_bytes([1u8; 32]);
    let target = large_item_payload("target-title", note_len);
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let item_id = format!("item-{i:04}");
        let pt = if i == count / 2 {
            target.clone()
        } else {
            large_item_payload(&format!("other-{i}"), note_len)
        };
        let env = serk_core::encrypt(&key, &pt, &Aad::item(vault, &item_id, 1))
            .unwrap()
            .to_string();
        let sha = payload_digest("envelope", env.as_bytes());
        entries.push((item_id, env, sha));
    }
    Items { entries, target }
}

/// 1 行とチャンクの上限に収まる連続区間に分ける。
fn chunk_ranges(
    count: usize,
    entry_lines: &[usize],
    entry_bytes: &[usize],
    max_bytes: usize,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0;
    while start < count {
        let mut end = start;
        let mut line = 4096usize;
        let mut bytes = 0usize;
        while end < count && end - start < MAX_CHUNK_ITEMS {
            let next_line = line
                .saturating_add(usize::from(end > start))
                .saturating_add(entry_lines[end]);
            let next_bytes = bytes.saturating_add(entry_bytes[end]);
            if next_line > MAX_BATCH_LINE || next_bytes > max_bytes {
                break;
            }
            line = next_line;
            bytes = next_bytes;
            end += 1;
        }
        assert!(end > start, "1 件がチャンクの上限を超えています");
        ranges.push((start, end));
        start = end;
    }
    ranges
}

/// 実バイト制限に従って分割し、1 回の承認で最後のページまで返す。
fn run_large_batch(
    agent: &Harness,
    v: u32,
    key_id: &str,
    vault: &str,
    mode: &str,
    target: Option<&str>,
    items: &[(String, String, String)],
) -> Vec<Value> {
    let begin = agent.cli(&json!({
        "v": v, "cmd": "batch_begin", "key_id": key_id, "vault_id": vault,
        "batch_mode": mode, "target_title": target, "item_count": items.len(),
    }));
    assert_eq!(begin["ok"], true, "{begin}");
    let id = begin["result"]["batch_id"].as_str().unwrap().to_string();

    let manifest_lines: Vec<usize> = items
        .iter()
        .map(|(item_id, _, sha)| {
            json!({"item_id": item_id, "revision": 1, "sha256": sha})
                .to_string()
                .len()
        })
        .collect();
    let manifest_bytes: Vec<usize> = items
        .iter()
        .map(|(item_id, _, sha)| item_id.len() + sha.len() + 48)
        .collect();
    let m_ranges = chunk_ranges(
        items.len(),
        &manifest_lines,
        &manifest_bytes,
        MAX_MANIFEST_BYTES,
    );
    for (chunk, (start, end)) in m_ranges.iter().enumerate() {
        let entries: Vec<Value> = items[*start..*end]
            .iter()
            .map(|(item_id, _, sha)| json!({"item_id": item_id, "revision": 1, "sha256": sha}))
            .collect();
        let r = agent.cli(&json!({
            "v": v, "cmd": "batch_manifest", "batch_id": id,
            "chunk_index": chunk, "entries": entries,
        }));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["result"]["received"], *end);
        assert_eq!(r["result"]["ready"], *end == items.len());
    }

    let approved = agent.cli(&json!({
        "v": v, "cmd": "batch_approve", "batch_id": id,
    }));
    assert_eq!(approved["ok"], true, "{approved}");
    assert_eq!(approved["result"]["status"], "approved");

    let chunk_lines: Vec<usize> = items
        .iter()
        .map(|(item_id, env, _)| {
            json!({"item_id": item_id, "revision": 1, "envelope": env})
                .to_string()
                .len()
        })
        .collect();
    let chunk_bytes: Vec<usize> = items.iter().map(|(_, env, _)| env.len()).collect();
    let c_ranges = chunk_ranges(items.len(), &chunk_lines, &chunk_bytes, MAX_ENVELOPE_LEN);
    for (chunk, (start, end)) in c_ranges.iter().enumerate() {
        let entries: Vec<Value> = items[*start..*end]
            .iter()
            .map(|(item_id, env, _)| json!({"item_id": item_id, "revision": 1, "envelope": env}))
            .collect();
        let req = json!({
            "v": v, "cmd": "batch_chunks", "batch_id": id,
            "chunk_index": chunk, "entries": entries,
        });
        assert!(req.to_string().len() <= MAX_BATCH_LINE);
        let r = agent.cli(&req);
        assert_eq!(r["ok"], true, "{r}");
    }

    let mut pages = Vec::new();
    let mut offset = 0;
    loop {
        let r = agent.cli(&json!({
            "v": v, "cmd": "batch_result", "batch_id": id, "offset": offset,
        }));
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["result"]["offset"], offset);
        let done = r["result"]["done"].as_bool().unwrap();
        let len = if mode == "list_metadata" {
            r["result"]["items"].as_array().unwrap().len()
        } else {
            1
        };
        pages.push(r);
        if done {
            break;
        }
        offset += len;
    }
    pages
}

#[test]
fn large_vault_uses_multiple_chunks_and_pages_with_one_approval() {
    let agent = Harness::service().unwrap();
    agent
        .install_policy(
            1,
            br#"{"vaults":{"dev":{"require_prompt_every_time":true}}}"#,
        )
        .unwrap();
    assert_eq!(agent.cli(&json!({"v": 2, "cmd": "unlock"}))["ok"], true);
    agent.take_approvals();
    assert_eq!(agent.cli(&store_v2("acc:v:1"))["ok"], true);
    agent.take_approvals();

    let items = make_large_items(600, "dev", 4000);
    let total: usize = items.entries.iter().map(|(_, env, _)| env.len()).sum();
    assert!(total > 2 * 1024 * 1024, "{total}");

    let before = agent.log().len();
    let pages = run_large_batch(
        &agent,
        2,
        "acc:v:1",
        "dev",
        "list_metadata",
        None,
        &items.entries,
    );
    assert_eq!(pages.len(), 2);
    assert_eq!(pages[0]["result"]["done"], false);
    assert_eq!(
        pages[0]["result"]["items"].as_array().unwrap().len(),
        MAX_PAGE_ENTRIES
    );
    assert_eq!(pages[1]["result"]["done"], true);
    assert_eq!(pages[1]["result"]["items"].as_array().unwrap().len(), 88);
    assert_eq!(
        pages
            .iter()
            .flat_map(|p| p["result"]["items"].as_array().unwrap())
            .count(),
        600
    );
    assert_eq!(agent.take_approvals().len(), 1);
    let log = &agent.log()[before..];
    assert!(
        log.iter()
            .filter(|l| l.starts_with("batch_manifest"))
            .count()
            >= 2,
        "{log:?}"
    );
    assert!(
        log.iter().filter(|l| l.starts_with("batch_chunks")).count() >= 2,
        "{log:?}"
    );
    assert!(
        log.iter().filter(|l| l.starts_with("batch_result")).count() >= 2,
        "{log:?}"
    );

    let pages = run_large_batch(
        &agent,
        2,
        "acc:v:1",
        "dev",
        "find_by_title",
        Some("target-title"),
        &items.entries,
    );
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0]["result"]["found"]["item_id"], "item-0300");
    assert_eq!(
        pages[0]["result"]["found"]["plaintext"],
        B64.encode(&items.target)
    );
    assert_eq!(agent.take_approvals().len(), 1);
}
