//! 差分同期とアイテム一覧のページ分け。
//!
//! どちらも、変更番号（同期カウンタ）の小さい順に返し、1 回の応答を件数とバイト数の上限で
//! 区切る。先に索引だけから変更番号と暗号文の大きさを読んでページの終わりを決め、暗号文は
//! その範囲だけを読む。

//!
//! 見積もりは上限を超えない。1 件の JSON のうち暗号文以外の部分（キー名・ID・数値・区切り）は
//! [`ROW_OVERHEAD`] 以下、応答の外側（`cursor`・`has_more`・配列の括弧）は [`PAGE_OVERHEAD`]
//! 以下で、暗号文（base64url と `:` だけ）は JSON で書き換わらない。どれもテストで確かめている。
//! 上限を超えるのは、最初の 1 件（同じ番号のまとまり）だけで上限を超えるときに限る。

/// 1 件の JSON に見込む、暗号文以外の大きさ（ID・時刻・キー名・配列の区切り）の上限。
///
/// ID は 128 文字までの英数字・`-`・`_`、数値は `i64`（最長 20 文字）なので、どの行も 400 バイト
/// 台に収まる（`tests::row_overhead_bounds_every_row`）。
pub(crate) const ROW_OVERHEAD: i64 = 512;

/// 応答の外側（`cursor`・`has_more`・配列のキー名と括弧）に見込む大きさの上限。
pub(crate) const PAGE_OVERHEAD: i64 = 256;

/// `Settings::page_max_bytes` から、行に使える大きさを出す（応答の外側の分を引く）。
pub(crate) fn row_budget(page_max_bytes: usize) -> i64 {
    i64::try_from(page_max_bytes)
        .unwrap_or(i64::MAX)
        .saturating_sub(PAGE_OVERHEAD)
}

/// ページの候補の 1 行（変更番号と、応答に入れたときの大きさの見込み）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct Candidate {
    pub seq: i64,
    pub size: i64,
}

/// ページの最後の変更番号を決める。すべて返せるなら `None`。
///
/// - `rows` は変更番号の小さい順で、同じ番号の行は全部そろっていること
/// - `more_beyond` なら、`rows` の後ろにもまだ変更がある
///
/// 同じ番号の行はまとめて入れるか入れないかを決める。最初のまとまりは上限を超えても入れる
/// （1 件で上限を超える大きなアイテムも返せるように）。
pub(crate) fn plan_page(
    rows: &[Candidate],
    more_beyond: bool,
    max_changes: usize,
    max_bytes: i64,
) -> Option<i64> {
    let mut count = 0usize;
    let mut bytes = 0i64;
    let mut last_included: Option<i64> = None;
    let mut i = 0;
    while i < rows.len() {
        let seq = rows[i].seq;
        let mut j = i;
        let mut group_bytes = 0i64;
        while j < rows.len() && rows[j].seq == seq {
            group_bytes = group_bytes.saturating_add(rows[j].size);
            j += 1;
        }
        let over = count + (j - i) > max_changes || bytes.saturating_add(group_bytes) > max_bytes;
        if over && last_included.is_some() {
            return last_included;
        }
        count += j - i;
        bytes = bytes.saturating_add(group_bytes);
        last_included = Some(seq);
        i = j;
    }
    if more_beyond { last_included } else { None }
}

/// ページの最後の番号 `upto` が `avoid` のどれかと同じなら、別の境目を選ぶ。
///
/// 差分同期で 410 を返したカーソルを、継続トークンとして渡さないために使う（`api::sync`）。
/// `avoid` に無い番号で、1 つ前のまとまりで切れればそこで切り、切れなければ次のまとまりまで
/// 入れる。次のまとまりまで入れると、件数とバイト数の上限をそのまとまりの分だけ超えることがある。
/// どちらも無ければ `upto` のまま返す。
pub(crate) fn avoid_cursor(rows: &[Candidate], since: i64, upto: i64, avoid: &[i64]) -> i64 {
    if !avoid.contains(&upto) {
        return upto;
    }
    let usable = |seq: &i64| !avoid.contains(seq);
    let previous = rows
        .iter()
        .map(|r| r.seq)
        .filter(|seq| *seq > since && *seq < upto)
        .filter(usable)
        .max();
    let next = rows
        .iter()
        .map(|r| r.seq)
        .filter(|seq| *seq > upto)
        .find(usable);
    previous.or(next).unwrap_or(upto)
}

/// 番号順に読んだ候補のまとまり（1 つの索引から `limit` 件まで読んだもの）を合わせる。
///
/// 上限まで読んだ（続きがあるかもしれない）まとまりのうち、最後の番号がいちばん小さいものを
/// 境目にし、それ以下の行だけを残す。どのまとまりも境目までは全部読めているので、同じ番号の
/// 行は欠けない。戻り値の `bool` は、境目より後ろにまだ変更があるかもしれないこと。
pub(crate) fn merge_sources(sources: Vec<Vec<Candidate>>, limit: usize) -> (Vec<Candidate>, bool) {
    let horizon = sources
        .iter()
        .filter(|rows| rows.len() >= limit)
        .filter_map(|rows| rows.last().map(|r| r.seq))
        .min();
    let mut merged: Vec<Candidate> = sources
        .into_iter()
        .flatten()
        .filter(|r| horizon.is_none_or(|h| r.seq <= h))
        .collect();
    merged.sort_by_key(|r| r.seq);
    (merged, horizon.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::api::items::{Item, ItemPage};
    use crate::api::sync::{Deleted, SyncResponse};
    use crate::api::vaults::{Vault, VaultPage};

    /// ID の最長（128 文字）。
    fn long_id() -> String {
        "x".repeat(128)
    }

    fn json_len(value: &impl serde::Serialize) -> i64 {
        i64::try_from(serde_json::to_vec(value).unwrap().len()).unwrap()
    }

    /// 暗号文が空で、ID と数値が最長の行は、`ROW_OVERHEAD` から配列の区切り（`,`）を引いた
    /// 大きさに収まる。
    #[test]
    fn row_overhead_bounds_every_row() {
        let n = i64::MIN;
        let item = Item {
            id: long_id(),
            vault_id: long_id(),
            encrypted_payload: String::new(),
            version: n,
            revision: n,
            created_at: n,
            updated_at: n,
            deleted_at: Some(n),
        };
        let vault = Vault {
            id: long_id(),
            encrypted_metadata: String::new(),
            wrapped_key: String::new(),
            generation: n,
            version: n,
            sync_cursor: n,
            created_at: n,
            updated_at: n,
        };
        let deleted = Deleted {
            vault_id: long_id(),
            item_id: Some(long_id()),
            change_seq: n,
            deleted_at: n,
        };
        for size in [json_len(&item), json_len(&vault), json_len(&deleted)] {
            assert!(size < ROW_OVERHEAD, "{size}");
        }
    }

    /// 行の無い応答（数値は最長）は、`PAGE_OVERHEAD` に収まる。
    #[test]
    fn page_overhead_bounds_every_response() {
        let n = i64::MIN;
        let sync = SyncResponse {
            cursor: n,
            has_more: false,
            vaults: Vec::new(),
            items: Vec::new(),
            deleted: Vec::new(),
        };
        let items = ItemPage {
            items: Vec::new(),
            cursor: n,
            has_more: false,
        };
        let vaults = VaultPage {
            vaults: Vec::new(),
            cursor: n,
            has_more: false,
        };
        for size in [json_len(&sync), json_len(&items), json_len(&vaults)] {
            assert!(size <= PAGE_OVERHEAD, "{size}");
        }
        // 1 行だけの応答が、見積もり（`ROW_OVERHEAD` と `PAGE_OVERHEAD`）に収まる。
        let one = SyncResponse {
            deleted: vec![Deleted {
                vault_id: long_id(),
                item_id: Some(long_id()),
                change_seq: n,
                deleted_at: n,
            }],
            ..sync
        };
        assert!(json_len(&one) <= ROW_OVERHEAD + PAGE_OVERHEAD);
        assert_eq!(row_budget(1000), 1000 - PAGE_OVERHEAD);
    }

    /// サーバが受け付ける暗号文は、JSON にしても長さが変わらない（エスケープされる文字を含まない）。
    #[test]
    fn accepted_envelopes_are_not_escaped_in_json() {
        let key = serk_core::SymmetricKey::from_bytes([7; 32]);
        let aad = serk_core::Aad::new("v", "i", serk_core::RecordKind::Item);
        let envelope = serk_core::encrypt(&key, &[0xff; 300], &aad)
            .unwrap()
            .to_string();
        assert!(crate::api::validate_envelope(&envelope).is_ok());
        assert_eq!(
            json_len(&envelope),
            i64::try_from(envelope.len()).unwrap() + 2
        );
        for odd in ["\"", "\\", "/", "é", "\n"] {
            let tampered = format!("{envelope}{odd}");
            assert!(crate::api::validate_envelope(&tampered).is_err(), "{odd:?}");
        }
    }

    fn rows(pairs: &[(i64, i64)]) -> Vec<Candidate> {
        pairs
            .iter()
            .map(|&(seq, size)| Candidate { seq, size })
            .collect()
    }

    #[test]
    fn returns_everything_when_under_limits() {
        assert_eq!(plan_page(&rows(&[(1, 10), (2, 10)]), false, 10, 100), None);
        assert_eq!(
            plan_page(&rows(&[(1, 10), (2, 10)]), true, 10, 100),
            Some(2)
        );
    }

    #[test]
    fn stops_at_count_and_byte_limits_without_splitting_a_seq() {
        // 件数：2 件まで。番号 2 は 2 件のまとまりなので分けない。
        let r = rows(&[(1, 10), (2, 10), (2, 10), (3, 10)]);
        assert_eq!(plan_page(&r, false, 2, 1000), Some(1));
        // バイト数：25 まで。
        assert_eq!(plan_page(&r, false, 10, 25), Some(1));
        // 最初のまとまりは上限を超えても返す。
        assert_eq!(
            plan_page(&rows(&[(5, 999), (6, 1)]), false, 10, 10),
            Some(5)
        );
    }

    #[test]
    fn avoid_cursor_moves_the_boundary_off_the_given_value() {
        let r = rows(&[(3, 1), (5, 1), (5, 1), (8, 1), (9, 1)]);
        assert_eq!(avoid_cursor(&r, 0, 5, &[]), 5);
        assert_eq!(avoid_cursor(&r, 0, 5, &[4]), 5);
        // 1 つ前のまとまりで切る。
        assert_eq!(avoid_cursor(&r, 0, 5, &[5]), 3);
        // 前のまとまりが使えなければ、次のまとまりまで入れる。
        assert_eq!(avoid_cursor(&r, 3, 5, &[5]), 8);
        assert_eq!(avoid_cursor(&r, 0, 5, &[3, 5, 8]), 9);
        assert_eq!(avoid_cursor(&r, 8, 9, &[9]), 9);
    }

    #[test]
    fn merge_cuts_at_the_smallest_truncated_source() {
        // 1 つ目は上限（3 件）まで読んだので、番号 5 より後ろは分からない。
        let (merged, more) = merge_sources(
            vec![
                rows(&[(1, 1), (3, 1), (5, 1)]),
                rows(&[(2, 1), (5, 1), (9, 1)]),
            ],
            3,
        );
        assert!(more);
        let seqs: Vec<i64> = merged.iter().map(|r| r.seq).collect();
        assert_eq!(seqs, vec![1, 2, 3, 5, 5]);

        let (merged, more) = merge_sources(vec![rows(&[(1, 1)]), rows(&[(2, 1)])], 3);
        assert!(!more);
        assert_eq!(merged.len(), 2);
    }
}
