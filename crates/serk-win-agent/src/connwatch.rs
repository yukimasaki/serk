//! サービスモードの接続の見張り（OS に依存しない）：同時に処理する接続の上限と、行を待つ期限。
//!
//! 接続のスレッドは同期の読み書きで止まるので、期限を過ぎた接続は、見張りがそのスレッドの I/O を
//! 取り消す（Windows では `CancelSynchronousIo`。[`Cancel`] の向こう）。取り消しは待たずに戻る呼び出しに
//! 限り、見張りが 1 本の接続で止まらないようにする。
//!
//! 取り消しは、スレッドが I/O に入る前に来ると効かない。そこで、取り消した接続には印を付け
//! （[`Watched::is_cancelled`]）、スレッドは読み書きの前に印を見て抜ける。見張りは、接続が終わるまで
//! 期限切れの接続を毎回取り消し直す。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

/// 接続のスレッドの I/O を取り消す。待たずに戻ること。
pub trait Cancel: Send + Sync {
    fn cancel(&self);
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 見張っている 1 本の接続。接続のスレッドが持ち、スレッドが終わると表から消える。
pub struct Watched<C> {
    /// 接続のスレッドが始まってから入れる。
    cancel: Mutex<Option<C>>,
    deadline: Mutex<Instant>,
    cancelled: AtomicBool,
}

impl<C: Cancel> Watched<C> {
    /// 接続のスレッドの取り消し方を入れる（スレッドの中で、最初の読み取りの前に呼ぶ）。
    pub fn set_cancel(&self, c: C) {
        *lock(&self.cancel) = Some(c);
    }

    /// 期限を `now + wait` にする（行を読んだあと、次の行を待つ前に呼ぶ）。
    pub fn extend(&self, now: Instant, wait: Duration) {
        *lock(&self.deadline) = now + wait;
    }

    /// 取り消されたか。真なら、スレッドは次の読み書きをせずに抜ける。
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn cancel_now(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(c) = lock(&self.cancel).as_ref() {
            c.cancel();
        }
    }
}

/// 処理中の接続の表。
pub struct ConnTable<C> {
    list: Mutex<Vec<Weak<Watched<C>>>>,
    max: usize,
}

impl<C: Cancel> ConnTable<C> {
    pub fn new(max: usize) -> Self {
        Self {
            list: Mutex::new(Vec::new()),
            max,
        }
    }

    /// 接続を登録する。上限に達していれば `None`（呼び出し側は、何も読まずに閉じる）。
    /// 最初の期限は `now + first_wait`。
    pub fn register(&self, now: Instant, first_wait: Duration) -> Option<Arc<Watched<C>>> {
        let mut list = lock(&self.list);
        list.retain(|w| w.strong_count() > 0);
        if list.len() >= self.max {
            return None;
        }
        let w = Arc::new(Watched {
            cancel: Mutex::new(None),
            deadline: Mutex::new(now + first_wait),
            cancelled: AtomicBool::new(false),
        });
        list.push(Arc::downgrade(&w));
        Some(w)
    }

    /// 処理中の接続の数（スレッドが終わった接続は数えない）。
    pub fn active(&self) -> usize {
        lock(&self.list)
            .iter()
            .filter(|w| w.strong_count() > 0)
            .count()
    }

    /// 期限を過ぎた接続と、前に取り消した接続を取り消す（`stopping` なら全部の接続）。取り消した数を返す。
    ///
    /// 前に取り消した接続は、期限が延びていても取り消し直す（スレッドが印を見たあと、期限を延ばす前に
    /// 取り消すと、I/O が無くて空振りするため）。
    ///
    /// 表のロックを外してから取り消す（取り消しのあいだに登録を止めない）。
    pub fn sweep(&self, now: Instant, stopping: bool) -> usize {
        let live: Vec<Arc<Watched<C>>> = {
            let mut list = lock(&self.list);
            list.retain(|w| w.strong_count() > 0);
            list.iter().filter_map(Weak::upgrade).collect()
        };
        let mut n = 0;
        for w in live {
            if stopping || w.is_cancelled() || *lock(&w.deadline) <= now {
                w.cancel_now();
                n += 1;
            }
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[derive(Clone, Default)]
    struct Count(Arc<AtomicUsize>);

    impl Cancel for Count {
        fn cancel(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Count {
        fn get(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    const SEC: Duration = Duration::from_secs(1);

    #[test]
    fn limit_counts_live_connections_only() {
        let t: ConnTable<Count> = ConnTable::new(2);
        let now = Instant::now();
        let a = t.register(now, SEC).unwrap();
        let _b = t.register(now, SEC).unwrap();
        assert!(t.register(now, SEC).is_none());
        assert_eq!(t.active(), 2);
        drop(a);
        assert_eq!(t.active(), 1);
        assert!(t.register(now, SEC).is_some());
    }

    #[test]
    fn one_sweep_cancels_every_expired_connection() {
        let t: ConnTable<Count> = ConnTable::new(64);
        let now = Instant::now();
        let counts: Vec<Count> = (0..10).map(|_| Count::default()).collect();
        let conns: Vec<_> = counts
            .iter()
            .map(|c| {
                let w = t.register(now, SEC).unwrap();
                w.set_cancel(c.clone());
                w
            })
            .collect();
        // 1 本だけ期限を延ばす
        conns[3].extend(now, 100 * SEC);
        assert_eq!(t.sweep(now, false), 0);
        assert_eq!(t.sweep(now + 2 * SEC, false), 9);
        for (i, c) in counts.iter().enumerate() {
            assert_eq!(c.get(), usize::from(i != 3), "{i}");
            assert_eq!(conns[i].is_cancelled(), i != 3);
        }
        // 接続が終わるまで、毎回取り消し直す（I/O に入る前の取り消しが効かなかったときのため）
        t.sweep(now + 3 * SEC, false);
        assert_eq!(counts[0].get(), 2);
        // 止めるときは全部
        assert_eq!(t.sweep(now, true), 10);
        assert_eq!(counts[3].get(), 1);
    }

    #[test]
    fn cancelled_connections_are_cancelled_again_even_if_extended() {
        let t: ConnTable<Count> = ConnTable::new(4);
        let now = Instant::now();
        let w = t.register(now, SEC).unwrap();
        let c = Count::default();
        w.set_cancel(c.clone());
        assert_eq!(t.sweep(now + 2 * SEC, false), 1);
        // スレッドが印を見る前に、期限を延ばしてしまった
        w.extend(now + 2 * SEC, 180 * SEC);
        assert_eq!(t.sweep(now + 3 * SEC, false), 1);
        assert_eq!(c.get(), 2);
        assert!(w.is_cancelled());
    }

    #[test]
    fn cancelled_before_the_thread_sets_its_handle() {
        let t: ConnTable<Count> = ConnTable::new(1);
        let now = Instant::now();
        let w = t.register(now, SEC).unwrap();
        // スレッドが取り消し方を入れる前に期限が来た
        assert_eq!(t.sweep(now + 2 * SEC, false), 1);
        assert!(w.is_cancelled());
        let c = Count::default();
        w.set_cancel(c.clone());
        t.sweep(now + 3 * SEC, false);
        assert_eq!(c.get(), 1);
    }
}
