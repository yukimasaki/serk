//! 差分同期（ADR 0009）。
//!
//! `GET /sync?since=<cursor>` を `has_more` が `false` になるまで呼び、各ページで
//! `deleted` → `vaults` → `items` の順に当てる。サーバが 410（`cursor_ahead`、キャッシュの
//! カーソルがサーバより先）を返したら、キャッシュを空にして全件を取り直す。
//!
//! キャッシュの保存は、最後のページまで取り終えてから 1 回だけ行う。途中で失敗したら、
//! 前回の同期の状態のまま残る。
//!
//! 確認済みの版番号（[`KnownRevisions`]）より古い版番号（`revision`）のアイテムを受け取ったら、
//! サーバによる巻き戻しの疑いとして同期を止める（ADR 0006 の 2.1）。確認済みの版番号は
//! キャッシュとは別に持ち、410 でも消さない。同期で受け取っただけの版番号（サーバの申告）では
//! 進めず、削除の記録は、確認したあとのもの（`change_seq` が大きいもの）だけで消す。
//! 古い暗号文を新しい版番号で返されたときは、復号のときに AAD が合わずに失敗する。

use crate::api::{ApiError, Authed, SyncPage};
use crate::state::{Cache, CachedVault, KnownRevisions};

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

/// 1 ページ分の変更をキャッシュと確認済みの版番号に当てる。
///
/// 確認済みより古い版番号のアイテムがあれば [`ApiError::RolledBack`] を返す（どちらも途中まで
/// 変わるので、呼び出し側は捨てること）。
pub fn apply_page(
    cache: &mut Cache,
    known: &mut KnownRevisions,
    page: SyncPage,
    outcome: &mut SyncOutcome,
) -> Result<(), ApiError> {
    for d in page.deleted {
        cache.remove(&d.vault_id, d.item_id.as_deref());
        known.forget(&d.vault_id, d.item_id.as_deref(), d.change_seq);
        outcome.deleted += 1;
    }
    for v in page.vaults {
        cache.vaults.insert(v.id.clone(), CachedVault::from(v));
        outcome.changed_vaults += 1;
    }
    for i in page.items {
        if let Some(k) = known.get(&i.vault_id, &i.id) {
            if i.revision < k.revision {
                return Err(ApiError::RolledBack {
                    vault_id: i.vault_id,
                    item_id: i.id,
                    known: k.revision,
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

/// サーバから差分を取り、キャッシュと確認済みの版番号を更新する（保存は呼び出し側）。
pub fn sync(
    api: &mut Authed<'_>,
    cache: &mut Cache,
    known: &mut KnownRevisions,
) -> Result<SyncOutcome, ApiError> {
    let mut outcome = SyncOutcome::default();
    let mut work = cache.clone();
    let mut work_known = known.clone();
    loop {
        let page = match api.sync(work.cursor) {
            Err(ApiError::Status { status: 410, .. }) if !outcome.full_resync => {
                // キャッシュは空にするが、確認済みの版番号は比較の基準として引き継ぐ。
                // サーバの DB を古いバックアップに戻した場合も、巻き戻しを検知するため。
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
        apply_page(&mut work, &mut work_known, page, &mut outcome)?;
        outcome.pages += 1;
        if !more {
            break;
        }
    }
    work.synced_at = Some(crate::api::now_ms());
    *cache = work;
    *known = work_known;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{DeletedDto, ItemDto, VaultDto};
    use crate::state::Verified;

    fn deleted(vault: &str, item: Option<&str>, change_seq: i64) -> DeletedDto {
        DeletedDto {
            vault_id: vault.into(),
            item_id: item.map(Into::into),
            change_seq,
        }
    }

    fn verified(vault: &str, item: &str, revision: i64, seq: i64) -> Verified {
        Verified {
            vault_id: vault.into(),
            item_id: item.into(),
            revision,
            seq,
        }
    }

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
    fn older_revision_than_the_known_one_stops_the_sync() {
        let mut cache = Cache::default();
        let mut known = KnownRevisions::default();
        let mut out = SyncOutcome::default();
        // 版番号 2 を、復号して確かめた（seq 3）。
        known.note(&verified("v", "a", 2, 3));

        // 同じ版番号（ゴミ箱への移動など）は受け取る。
        let mut p = page(4);
        p.vaults.push(vault("v", 1));
        let mut same = item("v", "a", 4);
        same.revision = 2;
        p.items.push(same);
        apply_page(&mut cache, &mut known, p, &mut out).unwrap();

        // 版番号 1 に戻されたら止める。
        let mut p = page(5);
        let mut old = item("v", "a", 5);
        old.revision = 1;
        p.items.push(old);
        let err = apply_page(&mut cache, &mut known, p, &mut out).unwrap_err();
        assert!(matches!(
            err,
            ApiError::RolledBack {
                known: 2,
                received: 1,
                ..
            }
        ));
        assert!(err.to_string().contains("巻き戻し"));

        // 確かめたあとに完全削除して作り直した（削除の記録が後）なら、版番号 1 からでよい。
        let mut p = page(7);
        p.deleted.push(deleted("v", Some("a"), 6));
        let mut recreated = item("v", "a", 7);
        recreated.revision = 1;
        p.items.push(recreated);
        apply_page(&mut cache, &mut known, p, &mut out).unwrap();
        assert_eq!(cache.item("v", "a").unwrap().revision, 1);
        assert_eq!(known.get("v", "a"), None);
    }

    #[test]
    fn synced_revisions_do_not_raise_the_known_revision() {
        // サーバが申告しただけの版番号（復号で確かめていない）では基準を進めない。
        // 進めると、正しい応答に戻ったあとも巻き戻しとして断り続ける。
        let mut cache = Cache::default();
        let mut known = KnownRevisions::default();
        let mut out = SyncOutcome::default();
        let mut p = page(3);
        p.vaults.push(vault("v", 1));
        let mut bogus = item("v", "a", 3);
        bogus.revision = 9;
        p.items.push(bogus);
        apply_page(&mut cache, &mut known, p, &mut out).unwrap();
        assert_eq!(known.get("v", "a"), None);

        let mut p = page(4);
        let mut real = item("v", "a", 4);
        real.revision = 2;
        p.items.push(real);
        apply_page(&mut cache, &mut known, p, &mut out).unwrap();
    }

    #[test]
    fn deletions_before_the_known_revision_do_not_reset_it() {
        // 作り直したあとの版番号 2 を seq 12 で確かめた。全件再同期には、作り直す前の
        // 削除の記録（seq 10）も入る。これで基準を消さない。
        let mut cache = Cache::default();
        let mut known = KnownRevisions::default();
        let mut out = SyncOutcome::default();
        known.note(&verified("v", "a", 2, 12));
        let mut p = page(12);
        p.vaults.push(vault("v", 1));
        p.deleted.push(deleted("v", Some("a"), 10));
        let mut old = item("v", "a", 11);
        old.revision = 1;
        p.items.push(old);
        let err = apply_page(&mut cache, &mut known, p, &mut out).unwrap_err();
        assert!(matches!(err, ApiError::RolledBack { known: 2, .. }));

        // Vault ごとの削除の記録も同じ。確かめたあとの削除（seq 13）なら消す。
        known.forget("v", None, 11);
        assert!(known.get("v", "a").is_some());
        known.forget("v", None, 13);
        assert_eq!(known.get("v", "a"), None);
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
        apply_page(&mut cache, &mut KnownRevisions::default(), p, &mut out).unwrap();
        assert_eq!(cache.cursor, 2);
        assert!(cache.item("v", "a").is_some());

        // Vault ごと消して、同じ ID で作り直した。同じページの deleted が先に当たる。
        let mut p = page(5);
        p.deleted.push(deleted("v", None, 3));
        p.vaults.push(vault("v", 4));
        p.items.push(item("v", "b", 5));
        apply_page(&mut cache, &mut KnownRevisions::default(), p, &mut out).unwrap();
        assert!(cache.item("v", "a").is_none());
        assert_eq!(cache.item("v", "b").unwrap().version, 5);
        assert_eq!(cache.vaults["v"].generation, 4);

        // アイテムだけの削除。
        let mut p = page(6);
        p.deleted.push(deleted("v", Some("b"), 6));
        apply_page(&mut cache, &mut KnownRevisions::default(), p, &mut out).unwrap();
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
        apply_page(&mut cache, &mut KnownRevisions::default(), p, &mut out).unwrap();
        let a = cache.item("v", "a").unwrap();
        assert_eq!((a.version, a.deleted_at), (3, Some(10)));
        assert_eq!(cache.items_in("v", false).count(), 0);
        assert_eq!(cache.items_in("v", true).count(), 1);
    }
}
