//! 差分同期（ADR 0009）。
//!
//! `GET /sync?since=<cursor>` を `has_more` が `false` になるまで呼び、各ページで
//! `deleted` → `vaults` → `items` の順に当てる。サーバが 410（`cursor_ahead`、キャッシュの
//! カーソルがサーバより先）を返したら、キャッシュを空にして全件を取り直す。
//!
//! キャッシュの保存は、最後のページまで取り終えてから 1 回だけ行う。途中で失敗したら、
//! 前回の同期の状態のまま残る。

use crate::api::{ApiError, Authed, SyncPage};
use crate::state::{Cache, CachedVault};

/// 同期の結果。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    pub pages: usize,
    pub changed_vaults: usize,
    pub changed_items: usize,
    pub deleted: usize,
    /// 410 のため全件を取り直した。
    pub full_resync: bool,
}

/// 1 ページ分の変更をキャッシュに当てる。
pub fn apply_page(cache: &mut Cache, page: SyncPage, outcome: &mut SyncOutcome) {
    for d in page.deleted {
        match d.item_id {
            None => {
                cache.vaults.remove(&d.vault_id);
                cache.items.remove(&d.vault_id);
            }
            Some(item_id) => {
                if let Some(items) = cache.items.get_mut(&d.vault_id) {
                    items.remove(&item_id);
                }
            }
        }
        outcome.deleted += 1;
    }
    for v in page.vaults {
        cache.vaults.insert(v.id.clone(), CachedVault::from(v));
        outcome.changed_vaults += 1;
    }
    for i in page.items {
        cache.upsert_item(i.into());
        outcome.changed_items += 1;
    }
    cache.cursor = page.cursor;
}

/// サーバから差分を取り、キャッシュを更新する（保存は呼び出し側）。
pub fn sync(api: &mut Authed<'_>, cache: &mut Cache) -> Result<SyncOutcome, ApiError> {
    let mut outcome = SyncOutcome::default();
    let mut work = cache.clone();
    loop {
        let page = match api.sync(work.cursor) {
            Err(ApiError::Status { status: 410, .. }) if !outcome.full_resync => {
                work = Cache::default();
                outcome = SyncOutcome {
                    full_resync: true,
                    ..SyncOutcome::default()
                };
                continue;
            }
            other => other?,
        };
        let more = page.has_more;
        apply_page(&mut work, page, &mut outcome);
        outcome.pages += 1;
        if !more {
            break;
        }
    }
    work.synced_at = Some(crate::api::now_ms());
    *cache = work;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{DeletedDto, ItemDto, VaultDto};

    fn vault(id: &str, seq: i64) -> VaultDto {
        VaultDto {
            id: id.into(),
            encrypted_metadata: format!("meta-{seq}"),
            wrapped_key: "wrapped".into(),
            generation: seq,
            version: seq,
            sync_cursor: seq,
        }
    }

    fn item(vault: &str, id: &str, seq: i64) -> ItemDto {
        ItemDto {
            id: id.into(),
            vault_id: vault.into(),
            encrypted_payload: format!("payload-{seq}"),
            version: seq,
            created_at: 0,
            updated_at: 0,
            deleted_at: None,
        }
    }

    fn page(cursor: i64) -> SyncPage {
        SyncPage {
            cursor,
            has_more: false,
            vaults: vec![],
            items: vec![],
            deleted: vec![],
        }
    }

    #[test]
    fn deletions_are_applied_before_upserts() {
        let mut cache = Cache::default();
        let mut out = SyncOutcome::default();
        let mut p = page(2);
        p.vaults.push(vault("v", 1));
        p.items.push(item("v", "a", 2));
        apply_page(&mut cache, p, &mut out);
        assert_eq!(cache.cursor, 2);
        assert!(cache.item("v", "a").is_some());

        // Vault ごと消して、同じ ID で作り直した。同じページの deleted が先に当たる。
        let mut p = page(5);
        p.deleted.push(DeletedDto {
            vault_id: "v".into(),
            item_id: None,
        });
        p.vaults.push(vault("v", 4));
        p.items.push(item("v", "b", 5));
        apply_page(&mut cache, p, &mut out);
        assert!(cache.item("v", "a").is_none());
        assert_eq!(cache.item("v", "b").unwrap().version, 5);
        assert_eq!(cache.vaults["v"].generation, 4);

        // アイテムだけの削除。
        let mut p = page(6);
        p.deleted.push(DeletedDto {
            vault_id: "v".into(),
            item_id: Some("b".into()),
        });
        apply_page(&mut cache, p, &mut out);
        assert!(cache.item("v", "b").is_none());
        assert!(cache.vaults.contains_key("v"));
        assert_eq!(out.deleted, 2);
    }

    #[test]
    fn later_versions_overwrite_and_soft_deletes_stay_in_cache() {
        let mut cache = Cache::default();
        let mut out = SyncOutcome::default();
        let mut p = page(3);
        p.vaults.push(vault("v", 1));
        p.items.push(item("v", "a", 2));
        let mut trashed = item("v", "a", 3);
        trashed.deleted_at = Some(10);
        p.items.push(trashed);
        apply_page(&mut cache, p, &mut out);
        let a = cache.item("v", "a").unwrap();
        assert_eq!((a.version, a.deleted_at), (3, Some(10)));
        assert_eq!(cache.items_in("v", false).count(), 0);
        assert_eq!(cache.items_in("v", true).count(), 1);
    }
}
