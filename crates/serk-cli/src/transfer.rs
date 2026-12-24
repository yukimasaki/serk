//! `serk vault copy-items` / `serk vault move-items`：Vault の中身を、まとめて別の Vault へ
//! コピー・移動する（#284。ADR 0020 の「違う公開鍵に封じた Vault の片付け」で使う）。
//!
//! - 元のアイテムを 1 件ずつ復号し、移行先の Vault Key で暗号化し直して作る。平文は件ごとに捨てる
//!   （[`crate::store::Store::decrypt_once`]）。
//! - 移行先のアイテムは、元と同じ ID で作る。ID は Vault の中でだけ一意なので、別の Vault でも
//!   同じ ID を使える。流し直すと、作ったものは ID で分かるので飛ばす（状態を別に記録しなくても、
//!   どこで止まっても続きから）。
//! - 秘密の値は出さない（タイトル・ID・件数・理由だけ）。
//! - `move-items` は、移行先にあることを確かめられたアイテムだけ、元のアイテムをゴミ箱へ移す
//!   （完全削除はしない。移せなかったものは元に残る）。

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::items::{after_write, check_revision, open_for_write};
use crate::session::{self, Ctx};
use crate::state::{CachedItem, Verified};

/// 確認済みの版番号をまとめて保存する単位（1 件ごとに全件を書き直さない）。
const VERIFIED_BATCH: usize = 100;

/// 移行の指定。
#[derive(Debug, Clone, Copy)]
pub struct TransferOptions {
    /// 書き込まずに、することを表示する。
    pub dry_run: bool,
    /// ゴミ箱のアイテムも移す（移行先のゴミ箱に入れる）。
    pub include_trash: bool,
}

/// 飛ばした・移せなかったアイテムの 1 件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferNote {
    pub id: String,
    /// 分かるときだけ（復号できたとき）。
    pub title: Option<String>,
    pub reason: String,
}

/// 移行の結果。件数は、dry run では「するはずの件数」。
#[derive(Debug)]
pub struct TransferSummary {
    pub from_id: String,
    pub from_label: String,
    pub to_id: String,
    pub to_label: String,
    /// `move-items` か。
    pub moving: bool,
    pub dry_run: bool,
    pub include_trash: bool,
    /// 作った件数。
    pub copied: usize,
    pub skipped: Vec<TransferNote>,
    pub failed: Vec<TransferNote>,
    /// 元の Vault でゴミ箱へ移した件数（move だけ）。
    pub trashed: usize,
    /// 元の Vault の現行のアイテムの件数。
    pub source_items: usize,
    /// `--include-trash` を付けなかったので移さなかったゴミ箱の件数。
    pub trash_skipped: usize,
    /// 移行先にあることを確かめたか（`None` は確かめていない）。
    pub verified: Option<bool>,
    /// 途中で止まった原因（あれば）。
    pub failure: Option<anyhow::Error>,
}

fn note_json(n: &TransferNote) -> serde_json::Value {
    let mut v = json!({ "id": n.id, "reason": n.reason });
    if let Some(t) = &n.title {
        v["title"] = json!(t);
    }
    v
}

fn notes_json(notes: &[TransferNote]) -> Vec<serde_json::Value> {
    notes.iter().map(note_json).collect()
}

impl TransferSummary {
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "from": { "id": self.from_id, "name": self.from_label },
            "to": { "id": self.to_id, "name": self.to_label },
            "move": self.moving,
            "dry_run": self.dry_run,
            "include_trash": self.include_trash,
            "copied": self.copied,
            "skipped": notes_json(&self.skipped),
            "failed": notes_json(&self.failed),
            "trashed": self.trashed,
            "source_items": self.source_items,
            "trash_skipped": self.trash_skipped,
            "verified": self.verified,
        })
    }

    /// 結果を端末に出す（秘密の値は出さない）。
    pub fn print(&self, json: bool) {
        if json {
            println!("{}", self.to_json());
            return;
        }
        if self.dry_run {
            println!("（dry run：書き込みません）");
        }
        let action = match (self.moving, self.dry_run) {
            (true, true) => "移す",
            (true, false) => "移しました",
            (false, true) => "コピーする",
            (false, false) => "コピーしました",
        };
        println!(
            "Vault {}（{}）から {}（{}）へ{action}: {} 件",
            self.from_label, self.from_id, self.to_label, self.to_id, self.copied
        );
        if !self.skipped.is_empty() {
            println!("スキップしました: {} 件", self.skipped.len());
            for n in &self.skipped {
                match &n.title {
                    Some(t) => println!("  {}（{t}）: {}", n.id, n.reason),
                    None => println!("  {}: {}", n.id, n.reason),
                }
            }
        }
        if !self.failed.is_empty() {
            println!("移せませんでした: {} 件", self.failed.len());
            for n in &self.failed {
                match &n.title {
                    Some(t) => println!("  {}（{t}）: {}", n.id, n.reason),
                    None => println!("  {}: {}", n.id, n.reason),
                }
            }
        }
        if self.trash_skipped > 0 {
            println!(
                "ゴミ箱のアイテム: {} 件は移していません（--include-trash で移せます）",
                self.trash_skipped
            );
        }
        match self.verified {
            Some(true) if !self.dry_run => println!("移行先にあることを確認しました。"),
            Some(false) if !self.dry_run => {
                println!("移行先にあることを確認できないアイテムがあります。")
            }
            _ => {}
        }
        if self.trashed > 0 {
            println!(
                "元の Vault のアイテムをゴミ箱へ移しました: {} 件",
                self.trashed
            );
        }
        if self.moving && !self.dry_run {
            let remaining = self.source_items.saturating_sub(self.trashed);
            if remaining > 0 {
                println!("元の Vault に残っているアイテム: {remaining} 件");
            }
        }
    }
}

/// エラーの連なりから、サーバが返した状態コードと `error` のコードを読む。
fn api_status(e: &anyhow::Error) -> Option<u16> {
    e.chain().find_map(|c| {
        c.downcast_ref::<crate::api::ApiError>()
            .and_then(crate::api::ApiError::status)
    })
}

fn api_code(e: &anyhow::Error) -> Option<&str> {
    e.chain().find_map(|c| {
        c.downcast_ref::<crate::api::ApiError>()
            .and_then(crate::api::ApiError::code)
    })
}

/// そのアイテムだけの問題では済まず、続けても同じ失敗になるか（セッション切れ・つながらない・
/// Vault が変わった など）。
fn is_fatal(e: &anyhow::Error) -> bool {
    matches!(api_status(e), Some(401 | 403))
        || matches!(
            e.downcast_ref::<crate::api::ApiError>(),
            Some(crate::api::ApiError::Connect { .. } | crate::api::ApiError::SessionExpired)
        )
        || e.chain()
            .any(|c| matches!(c.downcast_ref::<crate::api::ApiError>(), Some(crate::api::ApiError::SessionRevoked { .. })))
        // 移行先の鍵が入れ替わっている。
        || matches!(
            e.downcast_ref::<crate::agent::AgentError>(),
            Some(crate::agent::AgentError::VaultKeyMismatch)
        )
        // 鍵の世代・Vault の世代が合わない（同期し直せば直る）も、全件同じになる。
        || matches!(api_code(e), Some("vault_generation_mismatch" | "vault_key_changed"))
}

/// 中身を比べるためのダイジェスト。平文は残さず、同じか違うかだけを後で比べられるようにする。
fn payload_digest(payload: &serk_core::ItemPayload) -> anyhow::Result<[u8; 32]> {
    let json = serk_core::json::to_vec_zeroizing(payload)
        .map_err(|_| anyhow::anyhow!("アイテムを書き出せません"))?;
    let digest = Sha256::digest(&json);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn flush(home: &crate::state::Home, verified: &mut Vec<Verified>) -> anyhow::Result<()> {
    if verified.is_empty() {
        return Ok(());
    }
    home.note_verified(verified)?;
    verified.clear();
    Ok(())
}

/// Vault `from` の中身を Vault `to` へコピーする（`moving` なら、確かめられたアイテムの元を
/// ゴミ箱へ移す）。
///
/// セットアップの失敗（Vault が見つからない・同じ Vault など）は `Err`。アイテムごとの失敗は
/// 結果に集め、続けられない失敗のときは `failure` に残して止まる。
pub fn vault_transfer(
    ctx: &Ctx,
    from: &str,
    to: &str,
    opts: TransferOptions,
    moving: bool,
) -> anyhow::Result<TransferSummary> {
    let (account, store) = open_for_write(ctx)?;
    let from_v = store.vault(Some(from))?;
    let to_v = store.vault(Some(to))?;
    anyhow::ensure!(
        from_v.id != to_v.id,
        "コピー元とコピー先が同じ Vault です（{}）",
        from_v.id
    );
    let from_label = store.vault_label(&from_v)?;
    let to_label = store.vault_label(&to_v)?;

    // 元のアイテム（キャッシュは ID の順）。現行を先、ゴミ箱を後に扱う。
    let mut live: Vec<CachedItem> = Vec::new();
    let mut trash: Vec<CachedItem> = Vec::new();
    for item in store.cache.items_in(&from_v.id, true) {
        if item.deleted_at.is_some() {
            trash.push(item.clone());
        } else {
            live.push(item.clone());
        }
    }
    let trash_skipped = if opts.include_trash { 0 } else { trash.len() };
    if !opts.include_trash {
        trash.clear();
    }

    // 移行先にある ID（ゴミ箱も含む）と、現行のアイテムのタイトル（重なりを断るため）。
    // タイトルは 1 件ずつ復号して控え、平文は残さない。
    let mut present: BTreeSet<String> = store
        .cache
        .items_in(&to_v.id, true)
        .map(|i| i.id.clone())
        .collect();
    let target_items: Vec<CachedItem> = store.cache.items_in(&to_v.id, false).cloned().collect();
    let mut target_titles: BTreeMap<String, String> = BTreeMap::new();
    // 移行先の現行アイテムの中身のダイジェスト（同じ ID のコピーが今の元と同じかを比べる）。
    let mut target_digests: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    for item in &target_items {
        let payload = store.decrypt_once(&to_v, item)?;
        target_titles
            .entry(payload.title.clone())
            .or_insert(item.id.clone());
        target_digests.insert(item.id.clone(), payload_digest(&payload)?);
    }

    let mut warned = false;
    let mut summary = TransferSummary {
        from_id: from_v.id.clone(),
        from_label,
        to_id: to_v.id.clone(),
        to_label,
        moving,
        dry_run: opts.dry_run,
        include_trash: opts.include_trash,
        copied: 0,
        skipped: Vec::new(),
        failed: Vec::new(),
        trashed: 0,
        source_items: live.len(),
        trash_skipped,
        verified: None,
        failure: None,
    };
    let mut verified: Vec<Verified> = Vec::new();
    // この実行で作った、同じ実行の中のタイトル（元に同じタイトルが複数あるとき、2 件目を断る）。
    let mut planned_titles: BTreeSet<String> = BTreeSet::new();
    // 移行先にあるはずの ID（作ったものと、移し済みだったもの）。最後に確かめる。
    let mut expected: BTreeSet<String> = BTreeSet::new();
    // 最終同期で、移行先に現行としてあると確かめられた ID（move で元をゴミ箱へ移してよいもの）。
    let mut confirmed: BTreeSet<String> = BTreeSet::new();
    let mut wrote = false;

    for item in live.iter().chain(trash.iter()) {
        let in_trash = item.deleted_at.is_some();
        if present.contains(&item.id) {
            // 移行先の同じ ID のアイテムがゴミ箱にあるなら、現行のアイテムの代わりにならない。
            if !in_trash
                && store
                    .cache
                    .item(&to_v.id, &item.id)
                    .is_some_and(|i| i.deleted_at.is_some())
            {
                summary.skipped.push(TransferNote {
                    id: item.id.clone(),
                    title: None,
                    reason: "移行先のゴミ箱に同じ ID のアイテムがあります（戻すか完全削除してから実行してください）"
                        .to_owned(),
                });
                continue;
            }
            // move は、移行先のコピーが今の元の中身と同じと確かめられたものだけ「移し済み」に
            // する（古いコピーを残したまま元をゴミ箱へ移さない）。
            if moving && !in_trash {
                match store.decrypt_once(&from_v, item) {
                    Ok(payload) => {
                        let same = payload_digest(&payload)
                            .is_ok_and(|d| target_digests.get(&item.id) == Some(&d));
                        if !same {
                            summary.failed.push(TransferNote {
                                id: item.id.clone(),
                                title: Some(payload.title.clone()),
                                reason: "移行先のコピーが古いか、中身を確認できません（元の Vault に残します）"
                                    .to_owned(),
                            });
                            continue;
                        }
                    }
                    Err(e) => {
                        summary.failed.push(TransferNote {
                            id: item.id.clone(),
                            title: None,
                            reason: format!("復号できません（{e:#}）"),
                        });
                        if is_fatal(&e) {
                            summary.failure = Some(e);
                            break;
                        }
                        continue;
                    }
                }
            }
            expected.insert(item.id.clone());
            summary.skipped.push(TransferNote {
                id: item.id.clone(),
                title: None,
                reason: "移行先に同じ ID のアイテムがあります（移し済み）".to_owned(),
            });
            continue;
        }
        let payload = match store.decrypt_once(&from_v, item) {
            Ok(p) => p,
            Err(e) => {
                summary.failed.push(TransferNote {
                    id: item.id.clone(),
                    title: None,
                    reason: format!("復号できません（{e:#}）"),
                });
                if is_fatal(&e) {
                    summary.failure = Some(e);
                    break;
                }
                continue;
            }
        };
        // 現行のアイテムは、移行先のタイトルと重ならないようにする（serk:// の参照が曖昧になる）。
        // ゴミ箱のアイテムは、名前で引かないので重なってよい。
        if !in_trash {
            if let Some(other) = target_titles.get(&payload.title) {
                summary.skipped.push(TransferNote {
                    id: item.id.clone(),
                    title: Some(payload.title.clone()),
                    reason: format!("移行先に同じタイトルのアイテムがあります（{other}）"),
                });
                continue;
            }
            if !planned_titles.insert(payload.title.clone()) {
                summary.skipped.push(TransferNote {
                    id: item.id.clone(),
                    title: Some(payload.title.clone()),
                    reason: "元の Vault に同じタイトルのアイテムが複数あります".to_owned(),
                });
                continue;
            }
        }
        if opts.dry_run {
            summary.copied += 1;
            continue;
        }
        // タイトルは秘密の値ではない（`serk item list` も出す）ので、平文を捨てる前に控える。
        let title = payload.title.clone();
        // move のあとに、移行先のコピーが同じ中身かを比べられるように、ダイジェストも控える。
        let digest = if moving {
            payload_digest(&payload).ok()
        } else {
            None
        };
        let env = match store.keys().encrypt_item(&to_v, &item.id, 1, &payload) {
            Ok(env) => env,
            Err(e) => {
                summary.failed.push(TransferNote {
                    id: item.id.clone(),
                    title: Some(title),
                    reason: format!("暗号化できません（{e:#}）"),
                });
                if is_fatal(&e) {
                    summary.failure = Some(e);
                    break;
                }
                continue;
            }
        };
        // 平文はもう要らない（次のアイテムへ行く前に捨てる）。
        drop(payload);
        if !std::mem::replace(&mut warned, true) {
            crate::policy_marks::warn_unprotected(ctx, &store, &to_v);
        }
        // サーバとエージェントの上限（1 件の暗号文の大きさ）を超えるなら、送らずに記録する。
        if env.len() > crate::agent::MAX_ENVELOPE {
            summary.failed.push(TransferNote {
                id: item.id.clone(),
                title: Some(title),
                reason: format!(
                    "大きすぎて移せません（暗号文が {} バイトまで）",
                    crate::agent::MAX_ENVELOPE
                ),
            });
            continue;
        }
        let created = session::with_api(&ctx.home, &account, |api| {
            api.create_item(&to_v.id, &item.id, &env, to_v.generation, to_v.key_epoch)
        });
        let created = match created {
            Ok(c) => c,
            Err(e) if api_code(&e) == Some("item_exists") => {
                // move は、移行先の同じ ID が現行で、中身も同じと確かめられたときだけ
                // 「移し済み」にする（確かめられないまま元をゴミ箱へ移さない）。
                if moving {
                    let live = store
                        .cache
                        .item(&to_v.id, &item.id)
                        .is_some_and(|i| i.deleted_at.is_none());
                    let same =
                        live && digest.is_some_and(|d| target_digests.get(&item.id) == Some(&d));
                    if !same {
                        summary.failed.push(TransferNote {
                            id: item.id.clone(),
                            title: Some(title),
                            reason: "移行先に同じ ID のアイテムがありますが、現行か中身を確認できないので、元の Vault に残します"
                                .to_owned(),
                        });
                        continue;
                    }
                }
                summary.skipped.push(TransferNote {
                    id: item.id.clone(),
                    title: None,
                    reason: "移行先に同じ ID のアイテムがあります（移し済み）".to_owned(),
                });
                present.insert(item.id.clone());
                expected.insert(item.id.clone());
                continue;
            }
            Err(e) if api_status(&e) == Some(413) => {
                summary.failed.push(TransferNote {
                    id: item.id.clone(),
                    title: Some(title),
                    reason: "大きすぎて移せません（サーバの上限）".to_owned(),
                });
                continue;
            }
            Err(e) if api_code(&e) == Some("storage_limit_exceeded") => {
                summary.failed.push(TransferNote {
                    id: item.id.clone(),
                    title: Some(title),
                    reason: "アカウントの保存容量の上限に達しました".to_owned(),
                });
                continue;
            }
            Err(e) => {
                summary.failed.push(TransferNote {
                    id: item.id.clone(),
                    title: Some(title),
                    reason: format!("作成できません（{e:#}）"),
                });
                summary.failure = Some(e);
                break;
            }
        };
        match check_revision(1, &created) {
            Ok(v) => verified.push(v),
            Err(e) => {
                summary.failure = Some(e);
                break;
            }
        }
        summary.copied += 1;
        wrote = true;
        present.insert(item.id.clone());
        expected.insert(item.id.clone());
        if in_trash {
            // ゴミ箱のアイテムは、作ってからゴミ箱へ移す（削除した時刻は移せない）。
            match session::with_api(&ctx.home, &account, |api| {
                api.delete_item(&to_v.id, &item.id, created.version, false)
            }) {
                Ok(Some(t)) => match check_revision(1, &t) {
                    Ok(v) => verified.push(v),
                    Err(e) => {
                        summary.failure = Some(e);
                        break;
                    }
                },
                Ok(None) => {}
                Err(e) => summary.failed.push(TransferNote {
                    id: item.id.clone(),
                    title: None,
                    reason: format!("移行先でゴミ箱へ移せません（{e:#}）"),
                }),
            }
        }
        if verified.len() >= VERIFIED_BATCH {
            if let Err(e) = flush(&ctx.home, &mut verified) {
                summary.failure = Some(e);
                break;
            }
        }
    }

    // 移行先にあることを確かめる（move は、確かめてからでないと元をゴミ箱へ移さない）。
    if !opts.dry_run && summary.failure.is_none() && !expected.is_empty() {
        match session::sync_now(&ctx.home, &account) {
            Ok((cache, _)) => {
                let mut missing = Vec::new();
                for item in live.iter().chain(trash.iter()) {
                    if !expected.contains(&item.id) {
                        continue;
                    }
                    let found = cache.items.get(&to_v.id).and_then(|m| m.get(&item.id));
                    let ok = match found {
                        // 現行のアイテムは、移行先でも現行でないと（ゴミ箱に入っていたら）駄目。
                        Some(t) if item.deleted_at.is_none() => t.deleted_at.is_none(),
                        Some(_) => true,
                        None => false,
                    };
                    if ok {
                        // 元が現行で、移行先でも現行と確かめられたものだけ、元をゴミ箱へ移してよい。
                        if item.deleted_at.is_none() {
                            confirmed.insert(item.id.clone());
                        }
                    } else {
                        missing.push(item.id.clone());
                    }
                }
                summary.verified = Some(missing.is_empty());
                for id in missing {
                    summary.failed.push(TransferNote {
                        id,
                        title: None,
                        reason: "移行先で確認できません（同期の結果にありません）".to_owned(),
                    });
                }
            }
            Err(e) => {
                summary.failure =
                    Some(e.context("移行先にあることを確認するための同期に失敗しました"));
            }
        }
    }

    // move：移行先に現行としてあると最終確認できた ID だけ、元をゴミ箱へ移す（完全削除はしない）。
    // 移せなかったアイテムは元の Vault に残す。
    if moving && !opts.dry_run && summary.failure.is_none() {
        for item in &live {
            if !confirmed.contains(&item.id) {
                continue;
            }
            if let Err(e) = store.keys().authorize_write(&from_v, &item.id) {
                summary.failed.push(TransferNote {
                    id: item.id.clone(),
                    title: None,
                    reason: format!("元の Vault への書き込みが承認されませんでした（{e:#}）"),
                });
                summary.failure = Some(e);
                break;
            }
            match session::with_api(&ctx.home, &account, |api| {
                api.delete_item(&from_v.id, &item.id, item.version, false)
            }) {
                Ok(Some(t)) => match check_revision(item.revision, &t) {
                    Ok(v) => {
                        verified.push(v);
                        summary.trashed += 1;
                        wrote = true;
                    }
                    Err(e) => {
                        summary.failure = Some(e);
                        break;
                    }
                },
                Ok(None) => {}
                Err(e) => {
                    summary.failed.push(TransferNote {
                        id: item.id.clone(),
                        title: None,
                        reason: format!("元の Vault でゴミ箱へ移せません（{e:#}）"),
                    });
                    if is_fatal(&e) {
                        summary.failure = Some(e);
                        break;
                    }
                }
            }
        }
    }

    if let Err(e) = flush(&ctx.home, &mut verified) {
        if summary.failure.is_none() {
            summary.failure = Some(e);
        }
    }
    if wrote {
        after_write(ctx, &account);
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Mode;
    use crate::testing::{Fixture, Scripted};

    /// 鍵束を使える環境だけ、解錠した Fixture を返す。
    fn fixture() -> Option<Fixture> {
        if crate::keyring::keyring_unavailable() {
            return None;
        }
        let f = Fixture::new(Mode::Keyring);
        f.unlock_keyring();
        Some(f)
    }

    fn opts(dry_run: bool, include_trash: bool) -> TransferOptions {
        TransferOptions {
            dry_run,
            include_trash,
        }
    }

    /// サーバにあるアイテムを、Vault の鍵で復号する。
    fn payload_of(f: &Fixture, vault_id: &str, item_id: &str) -> serk_core::ItemPayload {
        let state = f.server_state();
        let v = &state.vaults[vault_id];
        let item = state.item(vault_id, item_id).unwrap();
        let mut keys = crate::keys::Keys::Local(crate::keys::LocalKeys::new(f.master.clone()));
        keys.decrypt_item(
            v,
            item_id,
            u64::try_from(item.revision).unwrap(),
            &item.encrypted_payload,
        )
        .unwrap()
    }

    #[test]
    fn copies_items_and_leaves_the_source() {
        let Some(f) = fixture() else { return };
        let from = f.create_vault("old");
        let to = f.create_vault("new");
        let (a, pa) = f.create_item(&from, "api key");
        let (b, pb) = f.create_item(&from, "db");
        let ctx = f.ctx(Scripted::new(&[]));

        let s = vault_transfer(&ctx, "old", "new", opts(false, false), false).unwrap();
        assert_eq!(s.copied, 2);
        assert!(s.skipped.is_empty(), "{:?}", s.skipped);
        assert!(s.failed.is_empty(), "{:?}", s.failed);
        assert_eq!(s.verified, Some(true));

        // 元の Vault はそのまま。
        let state = f.server_state();
        assert!(state.item(&from, &a).unwrap().deleted_at.is_none());
        assert!(state.item(&from, &b).unwrap().deleted_at.is_none());
        // 移行先には同じ ID で、中身も同じアイテムがある。
        assert_eq!(payload_of(&f, &to, &a), pa);
        assert_eq!(payload_of(&f, &to, &b), pb);
        // 出力に秘密の値は無い。
        let text = s.to_json().to_string();
        assert!(!text.contains("api key-token"), "{text}");
        assert!(!text.contains("db-token"), "{text}");
    }

    #[test]
    fn rerun_skips_already_copied_items() {
        let Some(f) = fixture() else { return };
        let from = f.create_vault("old");
        let to = f.create_vault("new");
        f.create_item(&from, "a");
        f.create_item(&from, "b");
        let ctx = f.ctx(Scripted::new(&[]));

        vault_transfer(&ctx, "old", "new", opts(false, false), false).unwrap();
        let s = vault_transfer(&ctx, "old", "new", opts(false, false), false).unwrap();
        assert_eq!(s.copied, 0);
        assert_eq!(s.skipped.len(), 2);
        assert!(s.failed.is_empty(), "{:?}", s.failed);
        assert_eq!(s.verified, Some(true));
        assert_eq!(f.server_state().items[&to].len(), 2);
    }

    #[test]
    fn move_trashes_the_source_after_copying() {
        let Some(f) = fixture() else { return };
        let from = f.create_vault("old");
        let to = f.create_vault("new");
        let (a, _) = f.create_item(&from, "a");
        let (b, _) = f.create_item(&from, "b");
        let ctx = f.ctx(Scripted::new(&[]));

        let s = vault_transfer(&ctx, "old", "new", opts(false, false), true).unwrap();
        assert_eq!(s.copied, 2);
        assert_eq!(s.trashed, 2);
        assert!(s.failed.is_empty(), "{:?}", s.failed);
        let state = f.server_state();
        assert!(state.item(&from, &a).unwrap().deleted_at.is_some());
        assert!(state.item(&from, &b).unwrap().deleted_at.is_some());
        assert!(state.item(&to, &a).unwrap().deleted_at.is_none());
        assert!(state.item(&to, &b).unwrap().deleted_at.is_none());
    }

    #[test]
    fn title_conflict_is_skipped_and_not_trashed_by_move() {
        let Some(f) = fixture() else { return };
        let from = f.create_vault("old");
        let to = f.create_vault("new");
        let (a, _) = f.create_item(&from, "api");
        let (existing, _) = f.create_item(&to, "api");
        let (b, _) = f.create_item(&from, "db");
        let ctx = f.ctx(Scripted::new(&[]));

        let s = vault_transfer(&ctx, "old", "new", opts(false, false), true).unwrap();
        assert_eq!(s.copied, 1);
        assert_eq!(s.skipped.len(), 1);
        assert_eq!(s.skipped[0].id, a);
        assert!(s.skipped[0].reason.contains(&existing));
        // 移せなかったアイテムは元の Vault に残す。
        assert_eq!(s.trashed, 1);
        let state = f.server_state();
        assert!(state.item(&from, &a).unwrap().deleted_at.is_none());
        assert!(state.item(&from, &b).unwrap().deleted_at.is_some());
        assert!(state.item(&to, &a).is_none());
    }

    #[test]
    fn move_does_not_trash_the_source_when_the_target_copy_is_in_trash() {
        let Some(f) = fixture() else { return };
        let from = f.create_vault("old");
        let to = f.create_vault("new");
        let (a, _) = f.create_item(&from, "api");
        let ctx = f.ctx(Scripted::new(&[]));
        // 先にコピーして、移行先のコピーだけをゴミ箱へ入れる。
        vault_transfer(&ctx, "old", "new", opts(false, false), false).unwrap();
        crate::items::item_delete(&ctx, Some(&to), &a, false).unwrap();

        let s = vault_transfer(&ctx, "old", "new", opts(false, false), true).unwrap();
        assert_eq!(s.copied, 0);
        assert_eq!(s.trashed, 0, "{s:?}");
        assert!(
            s.skipped
                .iter()
                .any(|n| n.id == a && n.reason.contains("ゴミ箱")),
            "{:?}",
            s.skipped
        );
        let state = f.server_state();
        assert!(state.item(&from, &a).unwrap().deleted_at.is_none());
        assert!(state.item(&to, &a).unwrap().deleted_at.is_some());
    }

    #[test]
    fn move_does_not_trash_the_source_when_the_target_copy_is_stale() {
        let Some(f) = fixture() else { return };
        let from = f.create_vault("old");
        let to = f.create_vault("new");
        let (a, _) = f.create_item(&from, "api");
        let ctx = f.ctx(Scripted::new(&[]));
        vault_transfer(&ctx, "old", "new", opts(false, false), false).unwrap();
        // 元だけを変える（移行先のコピーは前の中身のまま）。
        crate::items::item_edit(
            &ctx,
            Some(&from),
            &a,
            &crate::items::EditOptions {
                fields: vec![],
                generate: vec![],
                remove: vec![],
                title: Some("api2".into()),
                kind: None,
                tags: None,
            },
        )
        .unwrap();

        let s = vault_transfer(&ctx, "old", "new", opts(false, false), true).unwrap();
        assert_eq!(s.trashed, 0, "{s:?}");
        assert!(
            s.failed
                .iter()
                .any(|n| n.id == a && n.reason.contains("古い")),
            "{:?}",
            s.failed
        );
        let state = f.server_state();
        assert!(state.item(&from, &a).unwrap().deleted_at.is_none());
        assert!(state.item(&to, &a).unwrap().deleted_at.is_none());
    }

    #[test]
    fn trash_is_copied_only_with_include_trash() {
        let Some(f) = fixture() else { return };
        let from = f.create_vault("old");
        let to = f.create_vault("new");
        let (a, _) = f.create_item(&from, "old item");
        let ctx = f.ctx(Scripted::new(&[]));
        crate::items::item_delete(&ctx, Some(&from), &a, false).unwrap();

        let s = vault_transfer(&ctx, "old", "new", opts(false, false), false).unwrap();
        assert_eq!(s.copied, 0);
        assert_eq!(s.trash_skipped, 1);
        assert!(f.server_state().item(&to, &a).is_none());

        let s = vault_transfer(&ctx, "old", "new", opts(false, true), false).unwrap();
        assert_eq!(s.copied, 1);
        assert_eq!(s.trash_skipped, 0);
        assert!(f.server_state().item(&to, &a).unwrap().deleted_at.is_some());
    }

    #[test]
    fn dry_run_writes_nothing() {
        let Some(f) = fixture() else { return };
        let from = f.create_vault("old");
        let to = f.create_vault("new");
        f.create_item(&from, "a");
        f.create_item(&from, "b");
        let ctx = f.ctx(Scripted::new(&[]));

        let s = vault_transfer(&ctx, "old", "new", opts(true, false), true).unwrap();
        assert_eq!(s.copied, 2);
        assert_eq!(s.trashed, 0);
        assert!(s.verified.is_none());
        let state = f.server_state();
        assert!(state.items.get(&to).is_none_or(|m| m.is_empty()));
        assert!(state.items[&from].values().all(|i| i.deleted_at.is_none()));
    }

    #[test]
    fn refuses_the_same_vault() {
        let Some(f) = fixture() else { return };
        let v = f.create_vault("dev");
        let ctx = f.ctx(Scripted::new(&[]));
        let err = vault_transfer(&ctx, "dev", &v, opts(false, false), false).unwrap_err();
        assert!(format!("{err:#}").contains("同じ Vault"), "{err:#}");
    }
}
