//! ブラウザ拡張が候補を出すときの URL の照合（ADR 0014 の 3）。
//!
//! 照合の規則はこのモジュールだけに置き、拡張の service worker は `serk-wasm` 経由で呼ぶ。
//! 規則にない緩め方（部分一致、編集距離、見た目の似た文字の同一視）はしない。
//!
//! - アイテムとページの URL は WHATWG URL の規則（`url` クレート）で解釈し、ホストを ASCII（Punycode）にして比べる。
//!   パス・クエリ・フラグメント・ユーザー情報は比べない
//! - アイテムが `https` なら `https` のページにだけ、`http` なら `http` と `https` のページに出す。
//!   ページは `http` と `https` だけを扱う
//! - 公開サフィックス一覧（ICANN と PRIVATE の両方）の登録可能ドメイン（eTLD+1）が同じなら候補にする。
//!   ホストが完全に一致する候補は、登録可能ドメインだけが一致する候補より上（[`UrlMatch::Host`]）
//! - IP アドレス、`localhost`・`*.localhost`・`*.local`、一覧で登録可能ドメインが求まらないホストは、ホストが完全に一致するときだけ
//! - アイテムの URL にポートを書いたときは、ページの実際のポートと一致するときだけ（書いた `:443` も区別する）
//! - 別の origin の iframe は、フレームとトップのそれぞれにホストが完全に一致する URL が、同じアイテムにあるときだけ
//!
//! ## 公開サフィックス一覧
//!
//! `data/public_suffix_list.dat` を、ビルドのときに `include_str!` で取り込む。実行中にネットワークから取り直さない。
//! 取り込んだ版は [`public_suffix_list_version`] で読める。更新は `scripts/update-public-suffix-list.sh`。

use std::collections::HashSet;
use std::sync::OnceLock;

use url::{Host, Url};

const PUBLIC_SUFFIX_LIST: &str = include_str!("../data/public_suffix_list.dat");

/// 取り込んだ公開サフィックス一覧の版（ファイル先頭の `// VERSION:` の値）。
pub fn public_suffix_list_version() -> &'static str {
    PUBLIC_SUFFIX_LIST
        .lines()
        .find_map(|l| l.strip_prefix("// VERSION:"))
        .map_or("unknown", str::trim)
}

/// 照合の結果。順序は強さ（`Host` が `Domain` より上）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UrlMatch {
    /// 登録可能ドメインだけが一致した（サブドメインどうしなど）。
    Domain,
    /// ホストが完全に一致した。
    Host,
}

impl UrlMatch {
    /// 画面や WASM の境界で使う名前。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Host => "host",
        }
    }
}

/// URL を解釈できなかった、または `http`・`https` ではなかった。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedUrl;

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostKind {
    /// ASCII（Punycode）の小文字のドメイン名。
    Domain(String),
    /// IP アドレス。比べるのは正規化した文字列。
    Ip(String),
}

impl HostKind {
    /// 登録可能ドメインで照合してよいホストなら、その登録可能ドメイン。
    fn registrable(&self) -> Option<String> {
        match self {
            Self::Ip(_) => None,
            // `localhost` とその配下、mDNS の `.local` は、同じ端末や LAN の誰もが名前を名乗れるので、完全一致だけにする
            Self::Domain(d)
                if d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local") =>
            {
                None
            }
            Self::Domain(d) => registrable_domain(d),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Parsed {
    https: bool,
    host: HostKind,
    /// 実際のポート（省かれていればスキームの既定）。
    port: u16,
    /// URL にポートを書いたか（WHATWG の正規化は既定のポートを省くので、元の文字列から読む）。
    port_written: bool,
}

impl Parsed {
    fn parse(raw: &str) -> Result<Self, UnsupportedUrl> {
        let url = Url::parse(raw).map_err(|_| UnsupportedUrl)?;
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(UnsupportedUrl),
        };
        let host = match url.host().ok_or(UnsupportedUrl)? {
            Host::Domain(d) => HostKind::Domain(d.to_ascii_lowercase()),
            Host::Ipv4(a) => HostKind::Ip(a.to_string()),
            Host::Ipv6(a) => HostKind::Ip(format!("[{a}]")),
        };
        let port = url.port_or_known_default().ok_or(UnsupportedUrl)?;
        Ok(Self {
            https,
            host,
            port,
            port_written: port_written_in(raw),
        })
    }

    fn same_origin(&self, other: &Self) -> bool {
        self.https == other.https && self.host == other.host && self.port == other.port
    }
}

/// 解釈済みの URL の元の文字列に、ポートが書かれていたか。
///
/// `http`・`https` の URL と解釈できた文字列だけを渡す。WHATWG URL は、タブ・改行を取り除き、
/// 前後の制御文字と空白を落とし、スキームのあとの `/` と `\` の並びを区切りとして読む。
fn port_written_in(raw: &str) -> bool {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let s = cleaned.trim_matches(|c: char| c <= ' ');
    let Some((_, rest)) = s.split_once(':') else {
        return false;
    };
    let rest = rest.trim_start_matches(['/', '\\']);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    // IPv6 は `]` のあと、それ以外は最初の `:` から。`:` のあとが空なら、ポートは書かれていない。
    let tail = if host_port.starts_with('[') {
        host_port.split_once(']').map_or("", |(_, t)| t)
    } else {
        host_port.find(':').map_or("", |i| &host_port[i..])
    };
    tail.strip_prefix(':').is_some_and(|port| !port.is_empty())
}

/// アイテムの URL 1 本を、ページの URL と照合する。
///
/// `host_only` は、アイテムごとの「ホストが一致したときだけ」の設定。
/// 解釈できない URL、`http`・`https` 以外のページは、候補にしない（`None`）。
pub fn match_url(item_url: &str, host_only: bool, page_url: &str) -> Option<UrlMatch> {
    let item = Parsed::parse(item_url).ok()?;
    let page = Parsed::parse(page_url).ok()?;
    match_parsed(&item, host_only, &page)
}

fn match_parsed(item: &Parsed, host_only: bool, page: &Parsed) -> Option<UrlMatch> {
    // ダウングレードされたページには、https のアイテムを出さない。
    if item.https && !page.https {
        return None;
    }
    if item.port_written && item.port != page.port {
        return None;
    }
    if item.host == page.host {
        return Some(UrlMatch::Host);
    }
    if host_only {
        return None;
    }
    let item_domain = item.host.registrable()?;
    (page.host.registrable()? == item_domain).then_some(UrlMatch::Domain)
}

/// アイテム（URL を複数持てる）を、ページの URL と照合する。
///
/// `frame_url` は、入力欄があるフレームの URL。トップのページと同じ origin のフレーム（`None` を含む）は、
/// ページの URL として [`match_url`] と同じ規則で照合する。別の origin のフレームは、登録可能ドメインでの
/// 照合を使わず、フレームとトップのそれぞれに、ホストが完全に一致する URL が同じアイテムにあるときだけ
/// [`UrlMatch::Host`] を返す。
pub fn match_item(
    item_urls: &[&str],
    host_only: bool,
    top_url: &str,
    frame_url: Option<&str>,
) -> Option<UrlMatch> {
    let items: Vec<Parsed> = item_urls
        .iter()
        .filter_map(|u| Parsed::parse(u).ok())
        .collect();
    let top = Parsed::parse(top_url).ok()?;
    let frame = match frame_url {
        None => None,
        Some(f) => Some(Parsed::parse(f).ok()?),
    };
    match frame {
        Some(frame) if !frame.same_origin(&top) => {
            let exact = |page: &Parsed| {
                items
                    .iter()
                    .any(|i| match_parsed(i, true, page) == Some(UrlMatch::Host))
            };
            (exact(&frame) && exact(&top)).then_some(UrlMatch::Host)
        }
        _ => {
            let page = frame.as_ref().unwrap_or(&top);
            items
                .iter()
                .filter_map(|i| match_parsed(i, host_only, page))
                .max()
        }
    }
}

/// ホストの登録可能ドメイン（eTLD+1）。
/// ホスト自体が公開サフィックスのとき、ラベルが 1 つのとき、末尾が `.` のとき、空のラベルを含むときは `None`。
pub fn registrable_domain(host: &str) -> Option<String> {
    // 呼び出し側が大文字や Unicode のホストを渡しても、照合と同じ ASCII の小文字にそろえる。
    let Ok(Host::Domain(host)) = Host::parse(host) else {
        return None;
    };
    let host = host.to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    let rules = rules();
    let n = labels.len();
    // 既定の規則 `*`：最後のラベルが公開サフィックス。
    let mut suffix_len = 1;
    for i in 0..n {
        let candidate = labels[i..].join(".");
        let k = n - i;
        if rules.exceptions.contains(candidate.as_str()) {
            // 例外の規則は、ほかのすべての規則に優先する。公開サフィックスは、その規則から左のラベルを 1 つ除いたもの。
            suffix_len = k - 1;
            break;
        }
        if rules.normal.contains(candidate.as_str()) {
            suffix_len = suffix_len.max(k);
        }
        if rules.wildcard.contains(labels[i + 1..].join(".").as_str()) {
            suffix_len = suffix_len.max(k);
        }
    }
    (n > suffix_len).then(|| labels[n - suffix_len - 1..].join("."))
}

struct Rules {
    normal: HashSet<String>,
    /// `*.ck` の規則の、`*.` を除いた部分（`ck`）。
    wildcard: HashSet<String>,
    /// `!www.ck` の規則の、`!` を除いた部分（`www.ck`）。
    exceptions: HashSet<String>,
}

fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| {
        let mut r = Rules {
            normal: HashSet::new(),
            wildcard: HashSet::new(),
            exceptions: HashSet::new(),
        };
        for line in PUBLIC_SUFFIX_LIST.lines() {
            // 規則は行の先頭から最初の空白まで。コメントと空行は読み飛ばす。
            let Some(rule) = line.split_whitespace().next() else {
                continue;
            };
            if rule.starts_with("//") {
                continue;
            }
            let (set, body) = if let Some(b) = rule.strip_prefix('!') {
                (&mut r.exceptions, b)
            } else if let Some(b) = rule.strip_prefix("*.") {
                (&mut r.wildcard, b)
            } else {
                (&mut r.normal, rule)
            };
            // 一覧の国際化ドメイン名は Unicode なので、ページのホストと同じ ASCII（Punycode）にそろえる。
            if let Ok(Host::Domain(ascii)) = Host::parse(body) {
                set.insert(ascii);
            }
        }
        r
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{FRAME_MATCH_VECTORS, REGISTRABLE_DOMAIN_VECTORS, URL_MATCH_VECTORS};

    #[test]
    fn url_match_vectors() {
        for v in URL_MATCH_VECTORS {
            assert_eq!(
                match_url(v.item, v.host_only, v.page).map(UrlMatch::as_str),
                v.expected,
                "{} / host_only={} / {}",
                v.item,
                v.host_only,
                v.page
            );
        }
    }

    #[test]
    fn frame_match_vectors() {
        for v in FRAME_MATCH_VECTORS {
            assert_eq!(
                match_item(v.items, v.host_only, v.top, v.frame).map(UrlMatch::as_str),
                v.expected,
                "{:?} / top={} / frame={:?}",
                v.items,
                v.top,
                v.frame
            );
        }
    }

    #[test]
    fn registrable_domain_vectors() {
        for v in REGISTRABLE_DOMAIN_VECTORS {
            assert_eq!(
                registrable_domain(v.host).as_deref(),
                v.expected,
                "{}",
                v.host
            );
        }
    }

    #[test]
    fn list_version_is_embedded() {
        let v = public_suffix_list_version();
        assert_ne!(v, "unknown");
        assert!(v.starts_with("20"), "{v}");
    }

    #[test]
    fn port_written_detection() {
        for (raw, expected) in [
            ("https://example.com/", false),
            ("https://example.com:443/", true),
            ("https://example.com:8443", true),
            ("https://example.com:/", false),
            ("https://user:pw@example.com/a:b", false),
            ("https://user:pw@example.com:444/", true),
            ("https://[::1]/", false),
            ("https://[::1]:8443/", true),
            ("https://[::1]:/", false),
            ("  https:\\\\example.com:443\\x ", true),
            ("https://example.com?x=:80", false),
            ("https://exam\tple.com:443/", true),
        ] {
            assert!(Parsed::parse(raw).is_ok(), "{raw}");
            assert_eq!(port_written_in(raw), expected, "{raw}");
        }
    }
}
