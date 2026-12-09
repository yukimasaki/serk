//! ワンタイムパスワード（TOTP、RFC 6238）のコードを作る。
//!
//! アイテムのフィールド（型 `totp`）の値から、今のコードと残りの秒数を作る。ネイティブ（CLI）と
//! WASM（WebUI）は、この 1 か所の実装を使う。コードはクライアントの中だけで作り、サーバには
//! セットアップキーもコードも送らない。
//!
//! ## 読める値
//!
//! - `otpauth://totp/<ラベル>?secret=<Base32>&algorithm=SHA1&digits=6&period=30` の URI。
//!   `algorithm`（`SHA1`・`SHA256`・`SHA512`）・`digits`（6〜8）・`period`（1〜3600 秒）を読み、
//!   無ければ既定（SHA-1・6 桁・30 秒）にする。ラベルと `issuer` などほかのパラメータは読まない
//! - Base32（RFC 4648）のセットアップキーだけの値。英字の大文字・小文字を区別せず、空白と `-`、末尾の `=` を読み飛ばす
//!
//! セットアップキーは 10 バイト（Base32 で 16 文字）以上にする。それより短い値は、セットアップキーではない値
//! （パスワードなど）を入れ間違えたものとして断る。
//!
//! ## 秘密の値の扱い
//!
//! セットアップキーと作ったコードは、ドロップ時にゼロ化される型で持つ。エラーには入力の値を含めず、
//! どこが読めなかったかだけを返す。HMAC の内部状態（`hmac` crate）はゼロ化されない。

use core::fmt;

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// 読む値の長さの上限（UTF-8 のバイト数）。
pub const TOTP_INPUT_MAX_LEN: usize = 2048;
/// セットアップキーの長さの下限（バイト、Base32 で 16 文字）。
pub const TOTP_SECRET_MIN_LEN: usize = 10;
/// 既定の桁数。
pub const TOTP_DEFAULT_DIGITS: u32 = 6;
/// 既定の間隔（秒）。
pub const TOTP_DEFAULT_PERIOD: u64 = 30;
/// 桁数の範囲。
const DIGITS_RANGE: core::ops::RangeInclusive<u32> = 6..=8;
/// 間隔（秒）の範囲。
const PERIOD_RANGE: core::ops::RangeInclusive<u64> = 1..=3600;

/// HMAC のハッシュ関数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    /// URI の `algorithm` の値（大文字・小文字を区別しない）。
    fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("SHA1") {
            Some(Self::Sha1)
        } else if s.eq_ignore_ascii_case("SHA256") {
            Some(Self::Sha256)
        } else if s.eq_ignore_ascii_case("SHA512") {
            Some(Self::Sha512)
        } else {
            None
        }
    }
}

/// 読んだセットアップキーとパラメータ。セットアップキーはドロップ時にゼロ化される。
#[derive(Clone)]
pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    algorithm: TotpAlgorithm,
    digits: u32,
    period: u64,
}

impl fmt::Debug for Totp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Totp")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish_non_exhaustive()
    }
}

/// ある時刻のコード。コードはドロップ時にゼロ化される。
pub struct TotpCode {
    code: Zeroizing<String>,
    remaining: u64,
    period: u64,
}

impl TotpCode {
    /// コード（`digits` 桁の数字。先頭の 0 も含める）。
    pub fn code(&self) -> &str {
        &self.code
    }

    /// 次のコードに替わるまでの秒数（1〜`period`）。
    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    /// コードが替わる間隔（秒）。
    pub fn period(&self) -> u64 {
        self.period
    }
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"**redacted**")
            .field("remaining", &self.remaining)
            .field("period", &self.period)
            .finish()
    }
}

/// 値を読めなかった理由（入力の値は含めない）。
fn malformed(reason: &'static str) -> Error {
    Error::MalformedTotp(reason)
}

impl Totp {
    /// フィールドの値（`otpauth://` の URI か、Base32 のセットアップキー）を読む。
    pub fn parse(input: &str) -> Result<Self> {
        if input.len() > TOTP_INPUT_MAX_LEN {
            return Err(malformed("値が長すぎます"));
        }
        let text = input.trim();
        let is_uri = text
            .get(..8)
            .is_some_and(|head| head.eq_ignore_ascii_case("otpauth:"));
        if is_uri {
            Self::parse_uri(text)
        } else {
            Ok(Self {
                secret: decode_base32(text.bytes())?,
                algorithm: TotpAlgorithm::Sha1,
                digits: TOTP_DEFAULT_DIGITS,
                period: TOTP_DEFAULT_PERIOD,
            })
        }
    }

    /// `otpauth://totp/<ラベル>?<パラメータ>` を読む。
    fn parse_uri(text: &str) -> Result<Self> {
        let rest = text
            .get(8..)
            .and_then(|r| r.strip_prefix("//"))
            .ok_or(malformed("URI の形式が正しくありません"))?;
        // ラベルを省いた `otpauth://totp?secret=…` も読む。
        let (kind, rest) = match rest.find(['/', '?']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => return Err(malformed("URI の形式が正しくありません")),
        };
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(malformed("TOTP（otpauth://totp/）ではない URI です"));
        }
        // フラグメントは読まない。
        let rest = rest.split_once('#').map_or(rest, |(r, _)| r);
        let (_label, query) = rest
            .split_once('?')
            .ok_or(malformed("URI に secret がありません"))?;

        let mut secret: Option<Zeroizing<Vec<u8>>> = None;
        let mut algorithm: Option<TotpAlgorithm> = None;
        let mut digits: Option<u32> = None;
        let mut period: Option<u64> = None;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            if key.eq_ignore_ascii_case("secret") {
                if secret.is_some() {
                    return Err(malformed("URI に secret が複数あります"));
                }
                let decoded = percent_decode(value)?;
                secret = Some(decode_base32(decoded.iter().copied())?);
            } else if key.eq_ignore_ascii_case("algorithm") {
                set_once(
                    &mut algorithm,
                    TotpAlgorithm::parse(value)
                        .ok_or(malformed("対応していないアルゴリズムです"))?,
                )?;
            } else if key.eq_ignore_ascii_case("digits") {
                let d = parse_number::<u32>(value)
                    .filter(|d| DIGITS_RANGE.contains(d))
                    .ok_or(malformed("桁数（digits）は 6〜8 です"))?;
                set_once(&mut digits, d)?;
            } else if key.eq_ignore_ascii_case("period") {
                let p = parse_number::<u64>(value)
                    .filter(|p| PERIOD_RANGE.contains(p))
                    .ok_or(malformed("間隔（period）は 1〜3600 秒です"))?;
                set_once(&mut period, p)?;
            } else if key.eq_ignore_ascii_case("encoder") {
                // Steam の英数字のコード（`encoder=steam`）など、コードの形を変える指定。数字のコードを
                // 出すと間違ったコードを渡すことになるので断る。
                return Err(malformed("対応していないコードの形式（encoder）です"));
            }
        }
        Ok(Self {
            secret: secret.ok_or(malformed("URI に secret がありません"))?,
            algorithm: algorithm.unwrap_or_default(),
            digits: digits.unwrap_or(TOTP_DEFAULT_DIGITS),
            period: period.unwrap_or(TOTP_DEFAULT_PERIOD),
        })
    }

    pub fn algorithm(&self) -> TotpAlgorithm {
        self.algorithm
    }

    pub fn digits(&self) -> u32 {
        self.digits
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    /// UNIX 時刻（秒）`unix_secs` のコードを作る（T0 = 0）。
    pub fn code_at(&self, unix_secs: u64) -> Result<TotpCode> {
        let counter = unix_secs / self.period;
        let remaining = self.period - unix_secs % self.period;
        let mut value = self.hotp(counter)?;
        let code = format_code(value, self.digits);
        value.zeroize();
        Ok(TotpCode {
            code,
            remaining,
            period: self.period,
        })
    }

    /// RFC 4226 の HOTP の値（動的切り捨てのあと、`10^digits` で割った余り）。
    fn hotp(&self, counter: u64) -> Result<u32> {
        let msg = counter.to_be_bytes();
        // HMAC の出力（最大 64 バイト）を、ゼロ化されるバッファへ写す。
        let mut mac = Zeroizing::new([0u8; 64]);
        let len = match self.algorithm {
            TotpAlgorithm::Sha1 => hmac_into::<Hmac<Sha1>>(&self.secret, &msg, &mut mac)?,
            TotpAlgorithm::Sha256 => hmac_into::<Hmac<Sha256>>(&self.secret, &msg, &mut mac)?,
            TotpAlgorithm::Sha512 => hmac_into::<Hmac<Sha512>>(&self.secret, &msg, &mut mac)?,
        };
        let offset = usize::from(mac[len - 1] & 0x0f);
        let mut bin = (u32::from(mac[offset] & 0x7f) << 24)
            | (u32::from(mac[offset + 1]) << 16)
            | (u32::from(mac[offset + 2]) << 8)
            | u32::from(mac[offset + 3]);
        let value = bin % 10u32.pow(self.digits);
        bin.zeroize();
        Ok(value)
    }
}

/// 数字だけでできた値を読む（`str::parse` が受ける先頭の `+` は断る）。
fn parse_number<T: core::str::FromStr>(value: &str) -> Option<T> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// パラメータが 2 回出てきたら断る（どちらを使うかで答えが変わるため）。
fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<()> {
    if slot.is_some() {
        return Err(malformed("URI に同じパラメータが複数あります"));
    }
    *slot = Some(value);
    Ok(())
}

/// HMAC を計算し、出力を `out` の先頭に書いて長さを返す。
fn hmac_into<M: Mac + hmac::digest::KeyInit>(
    key: &[u8],
    msg: &[u8],
    out: &mut [u8; 64],
) -> Result<usize> {
    // HMAC はどの長さの鍵も受けるので、ここで失敗することはない。
    let mut mac =
        <M as Mac>::new_from_slice(key).map_err(|_| malformed("セットアップキーを使えません"))?;
    mac.update(msg);
    let mut tag = mac.finalize().into_bytes();
    let len = tag.len();
    out[..len].copy_from_slice(&tag);
    tag.as_mut_slice().zeroize();
    Ok(len)
}

/// `value` を `digits` 桁の 10 進の文字列にする（先頭を 0 で埋める）。再確保が起きないよう、容量を先に確保する。
fn format_code(value: u32, digits: u32) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(digits as usize));
    let mut buf = [0u8; 10];
    let mut v = value;
    for slot in buf.iter_mut().take(digits as usize).rev() {
        *slot = b'0' + (v % 10) as u8;
        v /= 10;
    }
    for &b in buf.iter().take(digits as usize) {
        out.push(char::from(b));
    }
    buf.zeroize();
    v.zeroize();
    out
}

/// URI のパラメータの値のパーセントエンコーディングを戻す（`+` は空白）。
fn percent_decode(value: &str) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = value.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hi = bytes.get(i + 1).and_then(|&c| hex_value(c));
                let lo = bytes.get(i + 2).and_then(|&c| hex_value(c));
                match (hi, lo) {
                    (Some(h), Some(l)) => out.push((h << 4) | l),
                    _ => return Err(malformed("URI の形式が正しくありません")),
                }
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Base32（RFC 4648）のセットアップキーを読む。
///
/// 空白と `-` を読み飛ばし、英字の大文字・小文字を区別しない。`=` は末尾にだけ置ける。
/// 文字数が Base32 としてありえない長さ（8 で割った余りが 1・3・6）なら断る。最後の文字の
/// 余りのビットは読まない（セットアップキーを発行するサービスによって 0 でないことがある）。
fn decode_base32(input: impl Iterator<Item = u8>) -> Result<Zeroizing<Vec<u8>>> {
    let (_, upper) = input.size_hint();
    let mut out = Zeroizing::new(Vec::with_capacity(
        upper.unwrap_or(TOTP_INPUT_MAX_LEN).min(TOTP_INPUT_MAX_LEN) * 5 / 8 + 1,
    ));
    let mut value: u32 = 0;
    let mut bits = 0u32;
    let mut count = 0usize;
    let mut padding = false;
    let result = (|| {
        for c in input {
            if c.is_ascii_whitespace() || c == b'-' {
                continue;
            }
            if c == b'=' {
                padding = true;
                continue;
            }
            if padding {
                return Err(malformed("Base32 の「=」は末尾にだけ置けます"));
            }
            let v = match c.to_ascii_uppercase() {
                u @ b'A'..=b'Z' => u - b'A',
                d @ b'2'..=b'7' => d - b'2' + 26,
                _ => return Err(malformed("Base32 ではない文字があります")),
            };
            count += 1;
            if count > TOTP_INPUT_MAX_LEN {
                return Err(malformed("値が長すぎます"));
            }
            value = (value << 5) | u32::from(v);
            bits += 5;
            if bits >= 8 {
                out.push(((value >> (bits - 8)) & 0xff) as u8);
                bits -= 8;
            }
            value &= (1 << bits) - 1;
        }
        if matches!(count % 8, 1 | 3 | 6) {
            return Err(malformed("Base32 として長さが正しくありません"));
        }
        if out.len() < TOTP_SECRET_MIN_LEN {
            return Err(malformed(
                "セットアップキーが Base32 で 16 文字より短いです",
            ));
        }
        Ok(())
    })();
    value.zeroize();
    result.map(|()| out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{TOTP_REJECTED, TOTP_VECTORS};

    #[test]
    fn rfc6238_vectors() {
        for v in TOTP_VECTORS {
            let totp = Totp::parse(v.input).unwrap();
            let code = totp.code_at(v.unix_secs).unwrap();
            assert_eq!(code.code(), v.code, "{} @ {}", v.input, v.unix_secs);
            assert_eq!(code.remaining(), v.remaining, "{}", v.input);
            assert_eq!(code.period(), totp.period());
        }
    }

    #[test]
    fn rejects_malformed_values_without_echoing_them() {
        for (input, reason) in TOTP_REJECTED {
            let err = Totp::parse(input).unwrap_err();
            assert_eq!(err, Error::MalformedTotp(reason), "{input:?}");
            let shown = format!("{err} {err:?}");
            for part in input.split(|c: char| !c.is_ascii_alphanumeric()) {
                if part.len() >= 8 {
                    assert!(!shown.contains(part), "{input:?} → {shown}");
                }
            }
        }
    }

    #[test]
    fn defaults_and_uri_parameters() {
        let seed = "JBSWY3DPEHPK3PXP";
        let t = Totp::parse(seed).unwrap();
        assert_eq!(
            (t.algorithm(), t.digits(), t.period()),
            (TotpAlgorithm::Sha1, 6, 30)
        );
        let t = Totp::parse(&format!(
            "otpauth://totp/Ex:a%40example.com?secret={seed}&issuer=Ex"
        ))
        .unwrap();
        assert_eq!(
            (t.algorithm(), t.digits(), t.period()),
            (TotpAlgorithm::Sha1, 6, 30)
        );
        let t = Totp::parse(&format!(
            "OTPAUTH://TOTP/x?SECRET={seed}&Algorithm=sha256&DIGITS=8&Period=60"
        ))
        .unwrap();
        assert_eq!(
            (t.algorithm(), t.digits(), t.period()),
            (TotpAlgorithm::Sha256, 8, 60)
        );
        // URI でも Base32 だけでも、同じセットアップキーなら同じコード。
        let a = Totp::parse(seed).unwrap().code_at(1_700_000_000).unwrap();
        let b = Totp::parse(&format!("otpauth://totp/x?secret={seed}"))
            .unwrap()
            .code_at(1_700_000_000)
            .unwrap();
        assert_eq!(a.code(), b.code());
        assert_eq!(a.code().len(), 6);
    }

    #[test]
    fn base32_is_lenient_about_case_spaces_and_padding() {
        let canonical = Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        for input in [
            "gezdgnbvgy3tqojqgezdgnbvgy3tqojq",
            " GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ \n",
            "GEZDG-NBVGY-3TQOJ-QGEZD-GNBVG-Y3TQO-JQ",
            "otpauth://totp/x?secret=GEZD%20GNBV%20GY3T+QOJQGEZDGNBVGY3TQOJQ",
        ] {
            let t = Totp::parse(input).unwrap();
            assert_eq!(*t.secret, *canonical.secret, "{input:?}");
        }
        // 末尾の `=` と、`%3D` にした `=`。
        let a = Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====").unwrap();
        let b = Totp::parse("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA%3D%3D")
            .unwrap();
        assert_eq!(*a.secret, *b.secret);
        assert_eq!(a.secret.len(), 22);
    }

    #[test]
    fn ignores_the_fragment_and_rejects_long_values_before_reading() {
        let t = Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP#digits=8").unwrap();
        assert_eq!(t.digits(), 6);
        // ラベルを省いた URI。
        let t = Totp::parse("otpauth://totp?secret=JBSWY3DPEHPK3PXP&digits=7").unwrap();
        assert_eq!(t.digits(), 7);
        let code = t.code_at(59).unwrap();
        assert_eq!(code.code().len(), 7);
        assert!(code.code().bytes().all(|b| b.is_ascii_digit()));
        // 上限を超える値は、Base32 として読める文字でも、読み始める前に断る。
        let long = format!("{}{}", "A".repeat(TOTP_INPUT_MAX_LEN - 7), " ".repeat(8));
        assert_eq!(
            Totp::parse(&long).unwrap_err(),
            Error::MalformedTotp("値が長すぎます")
        );
    }

    #[test]
    fn remaining_counts_down_and_resets_at_the_boundary() {
        let t = Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(t.code_at(60).unwrap().remaining(), 30);
        assert_eq!(t.code_at(61).unwrap().remaining(), 29);
        assert_eq!(t.code_at(89).unwrap().remaining(), 1);
        assert_ne!(t.code_at(89).unwrap().code(), t.code_at(90).unwrap().code());
        assert_eq!(t.code_at(60).unwrap().code(), t.code_at(89).unwrap().code());
    }

    #[test]
    fn debug_does_not_leak_secret_or_code() {
        let t = Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let code = t.code_at(59).unwrap();
        let shown = format!("{t:?} {code:?}");
        assert!(!shown.contains(code.code()), "{shown}");
        assert!(!shown.contains("49"), "{shown}"); // セットアップキーのバイト 0x31 / 0x32
    }

    #[test]
    fn format_code_pads_with_zeros_without_reallocating() {
        let s = format_code(7, 6);
        assert_eq!(s.as_str(), "000007");
        assert_eq!(s.capacity(), 6);
        assert_eq!(format_code(12_345_678, 8).as_str(), "12345678");
    }
}
