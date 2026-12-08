//! 差分同期（ADR 0009）。
//!
//! `GET /sync?since=<cursor>` を `has_more` が `false` になるまで呼び、各ページで
//! `deleted` → `vaults` → `items` の順に当てる。サーバが 410（`cursor_ahead`、キャッシュの
//! カーソルがサーバより先）を返したら、キャッシュを空にして全件を取り直す。
//!
//! キャッシュの保存は、最後のページまで取り終えてから 1 回だけ行う。途中で失敗したら、
//! 前回の同期の状態のまま残る。
//!
//! 手元のキャッシュより古い版番号（`revision`）のアイテムを受け取ったら、サーバによる巻き戻しの
//! 疑いとして同期を止める（ADR 0006 / 0008）。古い暗号文を新しい版番号で返されたときは、
//! 復号のときに AAD が合わずに失敗する。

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
///
/// 手元より古い版番号のアイテムがあれば [`ApiError::RolledBack`] を返す（キャッシュは途中まで
/// 変わるので、呼び出し側は捨てること）。
pub fn apply_page(
    cache: &mut Cache,
    page: SyncPage,
    outcome: &mut SyncOutcome,
) -> Result<(), ApiError> {
    for d in page.deleted {
        cache.remove(&d.vault_id, d.item_id.as_deref());
        outcome.deleted += 1;
    }
    for v in page.vaults {
        cache.vaults.insert(v.id.clone(), CachedVault::from(v));
        outcome.changed_vaults += 1;
    }
    for i in page.items {
        if let Some(known) = cache.known_revision(&i.vault_id, &i.id) {
            if i.revision < known {
                return Err(ApiError::RolledBack {
                    vault_id: i.vault_id,
                    item_id: i.id,
                    known,
                    received: i.revision,
                });
            }
        }
        cache.upsert_item(i.into());
        outcome.changed_items += 1;
    }
    cache.cursor = page.cursor;
    Ok(())
}

/// サーバから差分を取り、キャッシュを更新する（保存は呼び出し側）。
pub fn sync(api: &mut Authed<'_>, cache: &mut Cache) -> Result<SyncOutcome, ApiError> {
    let mut outcome = SyncOutcome::default();
    let mut work = cache.clone();
    loop {
        let page = match api.sync(work.cursor) {
            Err(ApiError::Status { status: 410, .. }) if !outcome.full_resync => {
                // キャッシュは空にするが、確認済みの版番号は比較の基準として引き継ぐ。
                // サーバの DB を古いバックアップに戻した場合も、巻き戻しを検知するため。
                work = cache.emptied();
                outcome = SyncOutcome {
                    full_resync: true,
                    ..SyncOutcome::default()
                };
                continue;
            }
            other => other?,
        };
        let more = page.has_more;
        apply_page(&mut work, page, &mut outcome)?;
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

    #[test]
    fn older_revision_than_the_cache_stops_the_sync() {
        let mut cache = Cache::default();
        let mut out = SyncOutcome::default();
        let mut p = page(3);
        p.vaults.push(vault("v", 1));
        let mut a = item("v", "a", 3);
        a.revision = 2;
        p.items.push(a);
        apply_page(&mut cache, p, &mut out).unwrap();

        // 同じ版番号（ゴミ箱への移動など）は受け取る。
        let mut p = page(4);
        let mut same = item("v", "a", 4);
        same.revision = 2;
        p.items.push(same);
        apply_page(&mut cache, p, &mut out).unwrap();

        // 版番号 1 に戻されたら止める。
        let mut p = page(5);
        let mut old = item("v", "a", 5);
        old.revision = 1;
        p.items.push(old);
        let err = apply_page(&mut cache, p, &mut out).unwrap_err();
        assert!(matches!(
            err,
            ApiError::RolledBack {
                known: 2,
                received: 1,
                ..
            }
        ));
        assert!(err.to_string().contains("巻き戻し"));

        // 完全削除して作り直した（削除の記録が先にある）なら、版番号 1 からでよい。
        let mut p = page(7);
        p.deleted.push(DeletedDto {
            vault_id: "v".into(),
            item_id: Some("a".into()),
        });
        let mut recreated = item("v", "a", 7);
        recreated.revision = 1;
        p.items.push(recreated);
        apply_page(&mut cache, p, &mut out).unwrap();
        assert_eq!(cache.item("v", "a").unwrap().revision, 1);
    }

    #[test]
    fn full_resync_keeps_known_revisions() {
        let mut cache = Cache::default();
        let mut out = SyncOutcome::default();
        let mut p = page(3);
        p.vaults.push(vault("v", 1));
        let mut a = item("v", "a", 3);
        a.revision = 2;
        p.items.push(a);
        apply_page(&mut cache, p, &mut out).unwrap();

        // 410 で空にしても、版番号の基準は残る。古い版は全件再同期でも断る。
        let mut work = cache.emptied();
        assert!(work.item("v", "a").is_none());
        let mut p = page(2);
        p.vaults.push(vault("v", 1));
        let mut old = item("v", "a", 2);
        old.revision = 1;
        p.items.push(old);
        let err = apply_page(&mut work, p, &mut out).unwrap_err();
        assert!(matches!(err, ApiError::RolledBack { known: 2, .. }));

        // 削除の記録を当てたあとは基準も消える（Vault ごとの削除も同じ）。
        let mut p = page(4);
        p.deleted.push(DeletedDto {
            vault_id: "v".into(),
            item_id: None,
        });
        apply_page(&mut cache, p, &mut out).unwrap();
        assert_eq!(cache.known_revision("v", "a"), None);
    }

    fn item(vault: &str, id: &str, seq: i64) -> ItemDto {
        ItemDto {
            id: id.into(),
            vault_id: vault.into(),
            encrypted_payload: format!("payload-{seq}"),
            version: seq,
            revision: 1,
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
        apply_page(&mut cache, p, &mut out).unwrap();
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
        apply_page(&mut cache, p, &mut out).unwrap();
        assert!(cache.item("v", "a").is_none());
        assert_eq!(cache.item("v", "b").unwrap().version, 5);
        assert_eq!(cache.vaults["v"].generation, 4);

        // アイテムだけの削除。
        let mut p = page(6);
        p.deleted.push(DeletedDto {
            vault_id: "v".into(),
            item_id: Some("b".into()),
        });
        apply_page(&mut cache, p, &mut out).unwrap();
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
        apply_page(&mut cache, p, &mut out).unwrap();
        let a = cache.item("v", "a").unwrap();
        assert_eq!((a.version, a.deleted_at), (3, Some(10)));
        assert_eq!(cache.items_in("v", false).count(), 0);
        assert_eq!(cache.items_in("v", true).count(), 1);
    }
}
