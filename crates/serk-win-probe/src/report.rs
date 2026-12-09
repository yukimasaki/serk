//! 結果の書き方（OS に依存しない部分）。
//!
//! 結果のテキストは Issue のコメントに貼るので、次のものを出さない。
//!
//! - 端末のアカウントの SID（`S-1-5-21-…`）：ドメインの部分が端末ごとに決まり、端末を指せるため
//! - 利用者のプロファイルのパス（`C:\Users\<名前>\…`）：Windows のユーザー名が入るため
//!
//! 道具は、結果に実際のパスを渡さず、`%ProgramData%\serk-probe` のような固定のラベルを書く。
//! 下の伏せ字は、エラーの文などに紛れ込んだときの最後の守り。
//!
//! サービスの SID（`S-1-5-80-…`）はサービスの名前から決まる値なので、そのまま出す。

// Windows 以外では、テストからしか使わない
#![cfg_attr(not(windows), allow(dead_code))]

use std::fmt;

use sha2::{Digest, Sha256};

/// 1 つの項目の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// ADR 0011 の前提どおりだった。
    Ok,
    /// 前提と違った（ADR 0011 を直す必要がある）。
    Ng,
    /// 道具が失敗して、前提を確かめられなかった。
    Error,
    /// 道具は動いたが、前提どおりかを確かめきれなかった（OK とは扱わない）。
    Unverified,
    /// 画面などを人が見て判断する。
    Manual,
    /// 確かめない。
    Skip,
    /// 結果の判断に使う、前提ではない情報。
    Info,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Verdict::Ok => "OK        ",
            Verdict::Ng => "NG        ",
            Verdict::Error => "ERROR     ",
            Verdict::Unverified => "UNVERIFIED",
            Verdict::Manual => "MANUAL    ",
            Verdict::Skip => "SKIP      ",
            Verdict::Info => "INFO      ",
        })
    }
}

/// 結果を貯める。1 行 1 項目。
#[derive(Debug, Default)]
pub struct Report {
    lines: Vec<String>,
    worst: Option<Verdict>,
}

impl Report {
    /// 項目の結果を足す。`id` は ADR 0011 の段取り 1 の番号に枝番を付けたもの（例：`3-1`）。
    pub fn add(&mut self, verdict: Verdict, id: &str, text: impl AsRef<str>) {
        let text = redact(text.as_ref());
        self.lines.push(format!("[{verdict}] {id:<5} {text}"));
        if matches!(verdict, Verdict::Ng | Verdict::Error | Verdict::Unverified)
            && self.worst != Some(Verdict::Ng)
        {
            self.worst = Some(verdict);
        }
    }

    /// 見出しや区切りの行を足す（判定は付けない）。
    pub fn note(&mut self, text: impl AsRef<str>) {
        self.lines.push(redact(text.as_ref()));
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// NG・ERROR・UNVERIFIED があったか。
    pub fn has_failure(&self) -> bool {
        self.worst.is_some()
    }
}

/// 端末のアカウントの SID、利用者のプロファイルのパス、長い 16 進の値を伏せる。
pub fn redact(s: &str) -> String {
    redact_long_hex(&redact_user_paths(&redact_account_sids(s)))
}

/// 16 進の文字が 20 文字以上続くところを伏せる。証明書の名前に入る鍵の ID や、鍵の指紋のように、
/// 端末（TPM）を指せる値を Issue に貼らないため。SID の数字の区切り（10 桁まで）は残る。
fn redact_long_hex(s: &str) -> String {
    const MIN: usize = 20;
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= MIN {
            out.push_str("<16 進の値>");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

const ACCOUNT_SID_PREFIX: &str = "S-1-5-21-";
const ACCOUNT_SID_MASK: &str = "S-1-5-21-<端末のアカウント>";

/// `S-1-5-21-` で始まる SID（数字と `-` の並び）を伏せる。RID も含めて伏せる。
fn redact_account_sids(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(ACCOUNT_SID_PREFIX) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + ACCOUNT_SID_PREFIX.len()..];
        let len = after
            .find(|c: char| !(c.is_ascii_digit() || c == '-'))
            .unwrap_or(after.len());
        out.push_str(ACCOUNT_SID_MASK);
        rest = &after[len..];
    }
    out.push_str(rest);
    out
}

/// `\Users\<名前>` の `<名前>` を伏せる（大文字と小文字を区別しない）。名前に空白が入っても、
/// 次の区切り（`\` `/` `"` 改行）まで伏せる。
fn redact_user_paths(s: &str) -> String {
    const NEEDLE: &str = "\\users\\";
    let lower = s.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some(off) = lower[i..].find(NEEDLE) {
        let start = i + off + NEEDLE.len();
        out.push_str(&s[i..start]);
        let len = s[start..]
            .find(['\\', '/', '"', '\n', '\r'])
            .unwrap_or(s.len() - start);
        out.push_str("<利用者>");
        i = start + len;
    }
    out.push_str(&s[i..]);
    out
}

/// 公開鍵などの指紋（SHA-256 の先頭 16 バイトを 16 進で）。
pub fn fingerprint(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// DER の要素を 1 つ読み、`(要素全体, 残り)` を返す。形が崩れていれば `None`。
fn der_element(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let first_len = *buf.get(1)?;
    let (len, header) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let n = usize::from(first_len & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = buf.get(2..2 + n)?;
        let len = bytes
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    let elem = buf.get(..end)?;
    Some((elem, &buf[end..]))
}

/// 証明書（DER の SEQUENCE）を並べたバッファを、1 つずつに分ける。
/// 1 つも無い、SEQUENCE 以外が混ざる、長さが合わないときは `None`。
pub fn split_der_certificates(mut buf: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        if buf[0] != 0x30 {
            return None;
        }
        let (elem, rest) = der_element(buf)?;
        out.push(elem);
        buf = rest;
    }
    if out.is_empty() { None } else { Some(out) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_account_sids_but_keeps_service_sids() {
        let s =
            "O:S-1-5-21-111-222-333-1001G:SYD:(A;;GA;;;S-1-5-80-44-55)(A;;GA;;;S-1-5-21-1-2-3-500)";
        assert_eq!(
            redact(s),
            "O:S-1-5-21-<端末のアカウント>G:SYD:(A;;GA;;;S-1-5-80-44-55)(A;;GA;;;S-1-5-21-<端末のアカウント>)"
        );
    }

    #[test]
    fn redacts_user_profile_paths() {
        assert_eq!(
            redact(r"C:\Users\someone\serk-probe\x.exe と c:\USERS\Other"),
            r"C:\Users\<利用者>\serk-probe\x.exe と c:\USERS\<利用者>"
        );
        assert_eq!(
            redact(r"C:\Users\Some User\serk-probe"),
            r"C:\Users\<利用者>\serk-probe"
        );
        assert_eq!(
            redact(r"C:\Windows\ServiceProfiles\serk-probe"),
            r"C:\Windows\ServiceProfiles\serk-probe"
        );
    }

    #[test]
    fn redacts_long_hex_runs() {
        assert_eq!(
            redact("CN=ABC-KEYID-0123456789abcdef0123456789abcdef pid 1234 S-1-5-80-1234567890-1"),
            "CN=ABC-KEYID-<16 進の値> pid 1234 S-1-5-80-1234567890-1"
        );
        assert_eq!(redact("0x12019b"), "0x12019b");
    }

    #[test]
    fn report_tracks_failures() {
        let mut r = Report::default();
        r.add(Verdict::Ok, "1", "DPAPI");
        r.add(Verdict::Info, "1-1", "x");
        assert!(!r.has_failure());
        r.add(Verdict::Error, "2", "y");
        assert!(r.has_failure());
        assert!(r.lines()[0].starts_with("[OK        ] 1"));
        let mut u = Report::default();
        u.add(Verdict::Unverified, "8-2", "z");
        assert!(u.has_failure());
    }

    #[test]
    fn splits_concatenated_der() {
        // SEQUENCE(2 バイト) + SEQUENCE(長さを長い形で 130 バイト)
        let mut buf = vec![0x30, 0x02, 0x05, 0x00];
        buf.extend([0x30, 0x81, 0x82]);
        buf.extend(std::iter::repeat_n(0u8, 0x82));
        let certs = split_der_certificates(&buf).unwrap_or_default();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0], &[0x30, 0x02, 0x05, 0x00]);
        assert_eq!(certs[1].len(), 3 + 0x82);
    }

    #[test]
    fn rejects_malformed_der() {
        assert!(split_der_certificates(&[]).is_none());
        assert!(split_der_certificates(&[0x04, 0x00]).is_none());
        assert!(split_der_certificates(&[0x30, 0x05, 0x00]).is_none());
        assert!(split_der_certificates(&[0x30, 0x85, 0, 0, 0, 0, 1]).is_none());
    }

    #[test]
    fn fingerprint_is_16_bytes_hex() {
        assert_eq!(fingerprint(b"abc"), "ba7816bf8f01cfea414140de5dae2223");
    }
}
