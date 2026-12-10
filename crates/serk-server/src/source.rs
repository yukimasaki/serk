//! 要求の送り元ごとの制限（#190）。
//!
//! 未認証のログインと登録は、Argon2id で鍵を確かめる。同時に確かめる数には、サーバ全体の枠
//! （`AppState::kdf_slots`）がある。1 つの送り元が枠を占めると、ほかの利用者のログインが 503 になるので、
//! 送り元ごとに、同時に確かめている数と、1 分あたりの失敗の数を、鍵の確かめの前で数える。
//!
//! 送り元は、普段は TCP の接続元の IP アドレス。TLS のプロキシの後ろ（`SERK_BEHIND_TLS_PROXY`）で、
//! 接続元が手元か私設網（ループバック・RFC 1918・ULA・リンクローカル。同じホストやコンテナのネットワークの
//! プロキシ）のときだけ、`X-Forwarded-For` のいちばん右（前に置いた 1 台のプロキシが付けた、そのプロキシへの
//! 接続元）を使う。それより左は、送り手が自由に書けるので使わない。いちばん右が IP アドレスとして読めなければ、
//! その値そのものを送り元にする（接続元のプロキシのアドレスに落とすと、全員を 1 つに数えてしまうため）。
//! IPv6 は、1 つの利用者に割り当てられうる /56 をまとめて 1 つの送り元にする。
//!
//! 送り元が分からない（テストでルーターを直接呼んだ）ときは数えない。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;

use crate::AppState;
use crate::error::ApiError;

/// 要求の送り元（数えるときの鍵）。分からなければ `None`。
#[derive(Debug, Clone)]
pub struct ClientSource(pub Option<String>);

impl FromRequestParts<AppState> for ClientSource {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        // 前のプロキシが足した値は、最後のヘッダーの行のいちばん右にある。
        let forwarded = parts
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .map(|v| v.as_bytes());
        Ok(Self(source_key(
            peer,
            state.settings.trust_forwarded_for,
            forwarded,
        )))
    }
}

/// 送り元の鍵を決める（[`ClientSource`]）。
pub fn source_key(
    peer: Option<IpAddr>,
    trust_forwarded_for: bool,
    forwarded_for: Option<&[u8]>,
) -> Option<String> {
    let trusted_peer = peer.is_none_or(is_local_proxy);
    if trust_forwarded_for
        && trusted_peer
        && let Some(raw) = forwarded_for
    {
        let last = raw.rsplit(|b| *b == b',').next().unwrap_or_default();
        let text = String::from_utf8_lossy(last);
        let text = text.trim();
        if !text.is_empty() {
            return Some(match parse_forwarded_ip(text) {
                Some(ip) => ip_key(ip),
                // 読めない値は、そのまま（長さを抑えて）送り元にする。
                None => format!("xff:{}", text.chars().take(64).collect::<String>()),
            });
        }
    }
    peer.map(ip_key)
}

/// `X-Forwarded-For` の 1 つの値を読む（`1.2.3.4`・`1.2.3.4:5678`・`2001:db8::1`・`[2001:db8::1]:5678`）。
fn parse_forwarded_ip(text: &str) -> Option<IpAddr> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Some(addr.ip());
    }
    text.strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .and_then(|t| t.parse::<IpAddr>().ok())
}

/// 同じホストか私設網（コンテナのネットワークなど）にいるプロキシのアドレスか。
fn is_local_proxy(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_local_proxy(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

fn ip_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/56", s[0], s[1], s[2], s[3] & 0xff00)
            }
        },
    }
}

/// 覚えておく送り元の上限。超えたら、確かめている途中でない古い記録から消す。
const MAX_SOURCES: usize = 10_000;

#[derive(Debug)]
struct Entry {
    in_flight: u32,
    window_start: Instant,
    failures: u32,
}

/// 送り元ごとの、同時に鍵を確かめている数と、窓（`Settings::source_window`）の中の失敗の数。
#[derive(Debug, Default)]
pub struct SourceLimiter {
    entries: Mutex<HashMap<String, Entry>>,
}

/// 鍵の確かめを 1 つ始めた印。複製でき、最後の複製を捨てると、同時に確かめている数を戻す。
/// 鍵を確かめる処理（blocking のスレッド）に複製を渡し、接続を切られて要求の処理が捨てられても、
/// 確かめ終わるまで数を戻さない。
#[derive(Clone)]
pub struct SourceGuard {
    inner: Option<Arc<GuardInner>>,
}

struct GuardInner {
    limiter: Arc<SourceLimiter>,
    key: String,
}

impl Drop for GuardInner {
    fn drop(&mut self) {
        self.limiter.finish(&self.key);
    }
}

impl SourceGuard {
    /// 鍵が合った（ログインの成功）。確かめる前に数えた失敗を戻す。
    pub fn succeeded(&self) {
        if let Some(inner) = &self.inner {
            inner.limiter.refund(&inner.key);
        }
    }
}

/// 送り元ごとの制限の設定。
#[derive(Debug, Clone, Copy)]
pub struct SourceLimits {
    /// 1 つの送り元が同時に鍵を確かめてよい数。
    pub max_in_flight: u32,
    /// 1 つの送り元が窓の中で失敗してよい数。超えたら、窓が終わるまで 429。
    pub max_failures: u32,
    pub window: Duration,
}

impl SourceLimiter {
    /// 鍵の確かめを始める。同時の数か失敗の数が上限なら 429（`Retry-After` 付き）。
    pub fn begin(
        self: &Arc<Self>,
        source: &ClientSource,
        limits: SourceLimits,
    ) -> Result<SourceGuard, ApiError> {
        let Some(key) = source.0.clone() else {
            return Ok(SourceGuard { inner: None });
        };
        let Ok(mut entries) = self.entries.lock() else {
            return Ok(SourceGuard { inner: None });
        };
        let now = Instant::now();
        if !entries.contains_key(&key) && entries.len() >= MAX_SOURCES {
            evict(&mut entries, now, limits.window);
        }
        let entry = entries.entry(key.clone()).or_insert(Entry {
            in_flight: 0,
            window_start: now,
            failures: 0,
        });
        if now.duration_since(entry.window_start) >= limits.window {
            entry.window_start = now;
            entry.failures = 0;
        }
        if entry.failures >= limits.max_failures {
            let left = limits
                .window
                .saturating_sub(now.duration_since(entry.window_start));
            return Err(ApiError::TooManyRequests {
                retry_after_secs: left.as_secs() + 1,
            });
        }
        if entry.in_flight >= limits.max_in_flight {
            return Err(ApiError::TooManyRequests {
                retry_after_secs: 1,
            });
        }
        entry.in_flight += 1;
        // 失敗は確かめる前に数える（確かめの途中で接続を切られても数えるため）。鍵が合ったら
        // [`SourceGuard::succeeded`] で戻す。
        entry.failures = entry.failures.saturating_add(1);
        Ok(SourceGuard {
            inner: Some(Arc::new(GuardInner {
                limiter: Arc::clone(self),
                key,
            })),
        })
    }

    fn refund(&self, key: &str) {
        if let Ok(mut entries) = self.entries.lock()
            && let Some(entry) = entries.get_mut(key)
        {
            entry.failures = entry.failures.saturating_sub(1);
        }
    }

    fn finish(&self, key: &str) {
        if let Ok(mut entries) = self.entries.lock()
            && let Some(entry) = entries.get_mut(key)
        {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            if entry.in_flight == 0 && entry.failures == 0 {
                entries.remove(key);
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.lock().map(|e| e.len()).unwrap_or(0)
    }
}

/// 記録が満杯のとき、窓が終わった記録を消し、まだ多ければ、確かめている途中でない記録のうち
/// 窓の始まりが古いものから半分を消す（新しい送り元をまとめて断らない）。
fn evict(entries: &mut HashMap<String, Entry>, now: Instant, window: Duration) {
    entries.retain(|_, e| e.in_flight > 0 || now.duration_since(e.window_start) < window);
    if entries.len() < MAX_SOURCES {
        return;
    }
    let mut idle: Vec<(Instant, String)> = entries
        .iter()
        .filter(|(_, e)| e.in_flight == 0)
        .map(|(k, e)| (e.window_start, k.clone()))
        .collect();
    idle.sort();
    for (_, key) in idle.into_iter().take(MAX_SOURCES / 2) {
        entries.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: SourceLimits = SourceLimits {
        max_in_flight: 2,
        max_failures: 3,
        window: Duration::from_secs(60),
    };

    fn src(s: &str) -> ClientSource {
        ClientSource(Some(s.to_owned()))
    }

    #[test]
    fn the_rightmost_forwarded_address_is_used_only_behind_a_local_proxy() {
        let proxy = Some("10.0.0.1".parse().unwrap());
        let xff = |v: &'static str| Some(v.as_bytes());
        assert_eq!(
            source_key(proxy, false, xff("203.0.113.9")).as_deref(),
            Some("10.0.0.1")
        );
        // 左の値は送り手が書けるので使わない。
        assert_eq!(
            source_key(proxy, true, xff("198.51.100.7, 203.0.113.9")).as_deref(),
            Some("203.0.113.9")
        );
        // ポート付き・角括弧付きの値も読む。
        assert_eq!(
            source_key(proxy, true, xff("203.0.113.9:4567")).as_deref(),
            Some("203.0.113.9")
        );
        assert_eq!(
            source_key(proxy, true, xff("[2001:db8:1:2::1]:4567")).as_deref(),
            Some("2001:db8:1:0::/56")
        );
        // 読めない値は、プロキシのアドレスに落とさず、その値を送り元にする。
        assert_eq!(
            source_key(proxy, true, Some(b"x, \xff")).as_deref(),
            Some("xff:\u{fffd}")
        );
        assert_eq!(source_key(proxy, true, None).as_deref(), Some("10.0.0.1"));
        // 接続元が私設網でなければ（プロキシを通らずに届いた）、ヘッダーを信じない。
        let public = Some("198.51.100.1".parse().unwrap());
        assert_eq!(
            source_key(public, true, xff("203.0.113.9")).as_deref(),
            Some("198.51.100.1")
        );
        assert_eq!(source_key(None, false, None), None);
        // IPv6 は /56 でまとめる。IPv4 を写した IPv6 は IPv4 として扱う。
        assert_eq!(
            source_key(Some("2001:db8:1:2aa:aaaa::1".parse().unwrap()), false, None).as_deref(),
            Some("2001:db8:1:200::/56")
        );
        assert_eq!(
            source_key(Some("::ffff:192.0.2.1".parse().unwrap()), false, None).as_deref(),
            Some("192.0.2.1")
        );
    }

    #[test]
    fn concurrent_checks_and_failures_are_limited_per_source() {
        let limiter = Arc::new(SourceLimiter::default());
        let a1 = limiter.begin(&src("a"), LIMITS).unwrap();
        let a2 = limiter.begin(&src("a"), LIMITS).unwrap();
        assert!(limiter.begin(&src("a"), LIMITS).is_err());
        // ほかの送り元は止めない。
        let b = limiter.begin(&src("b"), LIMITS).unwrap();
        // 成功を戻した確かめは、失敗に数えない。
        for g in [&a1, &a2, &b] {
            g.succeeded();
        }
        // 複製を捨てても、残りの複製があるあいだは同時の数を戻さない。
        let a1_copy = a1.clone();
        drop((a1, b));
        assert!(limiter.begin(&src("a"), LIMITS).is_err());
        drop((a1_copy, a2));
        limiter.begin(&src("a"), LIMITS).unwrap().succeeded();
        limiter.begin(&src("a"), LIMITS).unwrap().succeeded();
        for _ in 0..3 {
            let _g = limiter.begin(&src("a"), LIMITS).unwrap();
        }
        assert!(matches!(
            limiter.begin(&src("a"), LIMITS),
            Err(ApiError::TooManyRequests { retry_after_secs }) if retry_after_secs > 1
        ));
        assert!(limiter.begin(&src("b"), LIMITS).is_ok());
        // 送り元が分からなければ数えない。
        for _ in 0..10 {
            let _g = limiter.begin(&ClientSource(None), LIMITS).unwrap();
        }
    }

    #[test]
    fn a_full_table_drops_old_records_instead_of_refusing_everyone() {
        let limiter = Arc::new(SourceLimiter::default());
        for i in 0..MAX_SOURCES {
            let _g = limiter.begin(&src(&format!("s{i}")), LIMITS).unwrap();
        }
        assert_eq!(limiter.len(), MAX_SOURCES);
        // 満杯でも、新しい送り元は通る。
        assert!(limiter.begin(&src("new"), LIMITS).is_ok());
        assert!(limiter.len() <= MAX_SOURCES);
    }
}
