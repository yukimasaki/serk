//! 差分同期（ADR 0009）。
//!
//! `GET /sync?since=<cursor>` を `has_more` が `false` になるまで呼び、各ページで
//! `deleted` → `vaults` → `items` の順に当てる。応答に継続トークン（`continuation`）があれば、
//! 続きのページで `since` とともに送る（全件の取り直しの続き）。
//!
//! サーバが 410（`cursor_ahead`：キャッシュのカーソルがサーバより先、`cursor_expired`：
//! カーソルより後の削除記録を消した）を返したら、キャッシュを空にして全件を取り直す。全件の
//! 取り直しの途中で削除記録の掃除が走ると、続きのページも 410 になるので、取り直しを最初から
//! やり直す。410 が続く異常なときは、[`MAX_FULL_RESYNCS`] 回で止めてエラーにする。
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

/// 1 回の同期で、410 を受けて全件の取り直しを始める回数の上限。
pub const MAX_FULL_RESYNCS: usize = 3;

/// 同期の結果。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    pub pages: usize,
    pub changed_vaults: usize,
    pub changed_items: usize,
    pub deleted: usize,
    /// 410 のため全件を取り直した。
    pub full_resync: bool,
    /// 最後のページの Master Key の世代（ADR 0012 の 6-1）。サーバが返さなければ `None`。
    pub master_key_generation: Option<i64>,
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
        // 確かめた世代より古いラップ済み鍵（鍵の巻き戻し）は受け取らない（ADR 0013）。
        if let Some(k) = known.vault_epoch(&v.id) {
            if v.key_epoch < k.revision {
                return Err(ApiError::KeyRolledBack {
                    vault_id: v.id,
                    known: k.revision,
                    received: v.key_epoch,
                });
            }
        }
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
    sync_until(api, cache, known, None)
}

/// [`sync`] を、`deadline` までに終える。過ぎたら、次のページを取らずに [`ApiError::Deadline`] を返す
/// （キャッシュは変えない）。
pub fn sync_until(
    api: &mut Authed<'_>,
    cache: &mut Cache,
    known: &mut KnownRevisions,
    deadline: Option<std::time::Instant>,
) -> Result<SyncOutcome, ApiError> {
    let mut outcome = SyncOutcome::default();
    let mut work = cache.clone();
    let mut work_known = known.clone();
    let mut continuation: Option<String> = None;
    let mut resyncs = 0;
    loop {
        if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return Err(ApiError::Deadline);
        }
        let mut page = match api.sync(work.cursor, continuation.as_deref()) {
            Err(ApiError::Status { status: 410, .. }) => {
                if resyncs >= MAX_FULL_RESYNCS {
                    return Err(ApiError::ResyncLimit(resyncs));
                }
                resyncs += 1;
                // キャッシュは空にするが、確認済みの版番号は比較の基準として引き継ぐ。
                // サーバの DB を古いバックアップに戻した場合も、巻き戻しを検知するため。
                // 引き継ぐのは同期を始めたときの値で、中断した試行で当てた削除記録の分は捨てる
                // （その試行の削除記録で基準を消したまま、次の試行の古い版を通さないため）。
                work_known = known.clone();
                work = Cache::default();
                continuation = None;
                outcome = SyncOutcome {
                    full_resync: true,
                    ..SyncOutcome::default()
                };
                continue;
            }
            other => other?,
        };
        continuation = page.continuation.take();
        outcome.master_key_generation = page.master_key_generation;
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
            key_epoch: 1,
            version: seq,
            sync_cursor: seq,
            account_key_id: None,
            wrapping: Default::default(),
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
            master_key_generation: None,
            continuation: None,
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

    /// 台本どおりに `GET /api/v1/sync` へ答えるサーバ。受けた問い合わせ（クエリ文字列と、
    /// 継続トークンのヘッダー）を残す。台本が尽きたら 500 を返す。
    /// 受けた問い合わせ（クエリ文字列と、継続トークンのヘッダー）。
    type Seen = (String, Option<String>);

    struct StubSync {
        url: String,
        queries: std::sync::Arc<std::sync::Mutex<Vec<Seen>>>,
        _rt: tokio::runtime::Runtime,
    }

    impl StubSync {
        fn start(script: Vec<(u16, serde_json::Value)>) -> Self {
            use axum::extract::RawQuery;
            use axum::http::StatusCode;
            use std::sync::{Arc, Mutex};

            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let queries = Arc::new(Mutex::new(Vec::new()));
            let script = Arc::new(Mutex::new(std::collections::VecDeque::from(script)));
            let seen = queries.clone();
            let url = rt.block_on(async move {
                let app = axum::Router::new().route(
                    "/api/v1/sync",
                    axum::routing::get(
                        move |headers: axum::http::HeaderMap, RawQuery(q): RawQuery| {
                            let seen = seen.clone();
                            let script = script.clone();
                            async move {
                                let cont = headers
                                    .get(crate::api::CONTINUATION_HEADER)
                                    .map(|v| v.to_str().unwrap().to_owned());
                                seen.lock().unwrap().push((q.unwrap_or_default(), cont));
                                let (status, body) = script.lock().unwrap().pop_front().unwrap_or(
                                    (500, serde_json::json!({ "error": "script_exhausted" })),
                                );
                                (StatusCode::from_u16(status).unwrap(), axum::Json(body))
                            }
                        },
                    ),
                );
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
                format!("http://{addr}")
            });
            Self {
                url,
                queries,
                _rt: rt,
            }
        }

        fn queries(&self) -> Vec<Seen> {
            self.queries.lock().unwrap().clone()
        }
    }

    fn session() -> crate::state::Session {
        crate::state::Session {
            session_id: "s".into(),
            access_token: zeroize::Zeroizing::new("access".into()),
            access_expires_at: i64::MAX,
            refresh_token: zeroize::Zeroizing::new("refresh".into()),
            refresh_expires_at: i64::MAX,
        }
    }

    fn gone() -> (u16, serde_json::Value) {
        (410, serde_json::json!({ "error": "cursor_expired" }))
    }

    fn ok_page(
        cursor: i64,
        has_more: bool,
        continuation: Option<&str>,
        items: &[(&str, i64)],
    ) -> (u16, serde_json::Value) {
        let vaults: Vec<serde_json::Value> = if items.is_empty() {
            vec![]
        } else {
            vec![serde_json::json!({
                "id": "v", "encrypted_metadata": "m", "wrapped_key": "w",
                "generation": 1, "key_epoch": 1, "version": 1, "sync_cursor": 1,
            })]
        };
        let items: Vec<serde_json::Value> = items
            .iter()
            .map(|(id, v)| {
                serde_json::json!({
                    "id": id, "vault_id": "v", "encrypted_payload": "p", "version": v, "revision": 1,
                    "created_at": 0, "updated_at": 0, "deleted_at": null,
                })
            })
            .collect();
        (
            200,
            serde_json::json!({
                "cursor": cursor, "has_more": has_more, "continuation": continuation,
                "vaults": vaults, "items": items, "deleted": [],
            }),
        )
    }

    /// 全件の取り直しの続きのページで 410 が来ても（掃除が走った）、取り直しを最初からやり直して
    /// 1 回の同期で終わる（#35）。続きのページでは継続トークンを送る（#50）。
    #[test]
    fn second_410_during_full_resync_restarts_and_completes() {
        let stub = StubSync::start(vec![
            gone(),
            ok_page(2, true, Some("tok-1"), &[("a", 2)]),
            gone(),
            ok_page(2, true, Some("tok-2"), &[("a", 2)]),
            ok_page(4, false, None, &[("b", 4)]),
        ]);
        let client = crate::api::Client::new(&stub.url);
        let mut api = Authed::new(&client, session());
        let mut cache = Cache::default();
        let mut p = page(5);
        p.vaults.push(vault("v", 1));
        p.items.push(item("v", "gone", 3));
        apply_page(
            &mut cache,
            &mut KnownRevisions::default(),
            p,
            &mut SyncOutcome::default(),
        )
        .unwrap();

        let out = sync(&mut api, &mut cache, &mut KnownRevisions::default()).unwrap();
        assert!(out.full_resync);
        assert_eq!(out.pages, 2);
        assert_eq!(cache.cursor, 4);
        assert!(cache.item("v", "gone").is_none());
        assert!(cache.item("v", "a").is_some());
        assert!(cache.item("v", "b").is_some());
        // 継続トークンは URL ではなくヘッダーで送る。
        let q = |since: &str, cont: Option<&str>| (since.to_owned(), cont.map(str::to_owned));
        assert_eq!(
            stub.queries(),
            vec![
                q("since=5", None),
                q("since=0", None),
                q("since=2", Some("tok-1")),
                q("since=0", None),
                q("since=2", Some("tok-2")),
            ]
        );
    }

    /// 410 が続く異常なときは、全件の取り直しを上限の回数で止め、キャッシュを変えずにエラーにする。
    #[test]
    fn repeated_410_stops_at_the_limit() {
        let stub = StubSync::start(
            std::iter::repeat_with(gone)
                .take(MAX_FULL_RESYNCS + 5)
                .collect(),
        );
        let client = crate::api::Client::new(&stub.url);
        let mut api = Authed::new(&client, session());
        let mut cache = Cache::default();
        let mut p = page(5);
        p.vaults.push(vault("v", 1));
        p.items.push(item("v", "kept", 3));
        apply_page(
            &mut cache,
            &mut KnownRevisions::default(),
            p,
            &mut SyncOutcome::default(),
        )
        .unwrap();

        let err = sync(&mut api, &mut cache, &mut KnownRevisions::default()).unwrap_err();
        assert!(
            matches!(err, ApiError::ResyncLimit(n) if n == MAX_FULL_RESYNCS),
            "{err}"
        );
        assert!(err.to_string().contains("serk sync"), "{err}");
        assert_eq!(stub.queries().len(), MAX_FULL_RESYNCS + 1);
        assert_eq!(cache.cursor, 5);
        assert!(cache.item("v", "kept").is_some());
    }

    /// 全件の取り直しをやり直すときは、中断した試行で当てた削除記録の分を捨て、同期を始めたときの
    /// 確認済みの版番号から比べ直す。1 回目の試行で消えた基準のまま、2 回目の試行の古い版
    /// （サーバを古いバックアップに戻した）を通さない。
    #[test]
    fn restarted_full_resync_compares_against_the_known_revisions_at_the_start() {
        let mut deleted_page = ok_page(2, true, Some("tok-1"), &[]);
        deleted_page.1["deleted"] =
            serde_json::json!([{ "vault_id": "v", "item_id": "a", "change_seq": 10 }]);
        let mut old_page = ok_page(4, false, None, &[("a", 4)]);
        old_page.1["items"][0]["revision"] = serde_json::json!(3);
        let stub = StubSync::start(vec![gone(), deleted_page, gone(), old_page]);
        let client = crate::api::Client::new(&stub.url);
        let mut api = Authed::new(&client, session());
        let mut cache = Cache {
            cursor: 5,
            ..Cache::default()
        };
        // 版番号 5 を、復号して確かめた（seq 2）。
        let mut known = KnownRevisions::default();
        known.note(&verified("v", "a", 5, 2));
        let before = known.clone();

        let err = sync(&mut api, &mut cache, &mut known).unwrap_err();
        assert!(
            matches!(
                err,
                ApiError::RolledBack {
                    known: 5,
                    received: 3,
                    ..
                }
            ),
            "{err}"
        );
        assert_eq!(known, before);
        assert_eq!(cache.cursor, 5);
    }
}
