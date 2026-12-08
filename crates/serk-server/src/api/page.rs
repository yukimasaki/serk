//! 差分同期とアイテム一覧のページ分け。
//!
//! どちらも、変更番号（同期カウンタ）の小さい順に返し、1 回の応答を件数とバイト数の上限で
//! 区切る。先に索引だけから変更番号と暗号文の大きさを読んでページの終わりを決め、暗号文は
//! その範囲だけを読む。

/// 1 件の JSON に見込む、暗号文以外の大きさ（ID・時刻・キー名）。
pub(crate) const ROW_OVERHEAD: i64 = 512;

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
