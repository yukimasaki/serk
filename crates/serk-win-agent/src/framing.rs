//! NDJSON のフレーミング：上限つきの 1 行の読み取りと、消費済みの領域をゼロ化する読み取りバッファ。

use std::io::{self, BufRead, Read};

use zeroize::Zeroize;

/// [`read_bounded_line`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineRead {
    /// 相手が閉じた（何も読めなかった）。
    Eof,
    /// 上限以内の 1 行を `buf` に読んだ（改行は含まない）。
    Line,
    /// 上限を超えた行を、改行（または EOF）まで読み捨てた。`buf` は空。
    TooLong,
}

/// 改行で区切られた 1 行を、`max` バイトまで読む。
///
/// 上限を超えた行は、改行まで読み捨てて [`LineRead::TooLong`] を返す。
/// 読み捨てるあいだも `buf` は `max` バイトを超えて伸ばさない。
/// 改行の直前の `\r` は取り除く。改行の無い最後の行も 1 行として扱う。
pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max: usize,
    buf: &mut Vec<u8>,
) -> io::Result<LineRead> {
    buf.clear();
    let mut too_long = false;
    let mut read_any = false;
    // 読んだ塊の末尾の `\r`。次の塊が改行で始まれば行末として捨て、そうでなければ中身として足す。
    // 行末の `\r` を上限に数えないため（上限ちょうどの行を CRLF で送っても通す）
    let mut cr_held = false;
    let append = |bytes: &[u8], buf: &mut Vec<u8>, too_long: &mut bool| {
        if *too_long {
            return;
        }
        if buf.len() + bytes.len() > max {
            *too_long = true;
            zero_and_clear(buf);
        } else {
            extend_zeroizing(buf, bytes, max);
        }
    };
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            if cr_held {
                append(b"\r", buf, &mut too_long);
            }
            return Ok(match (read_any, too_long) {
                (false, _) => LineRead::Eof,
                (true, true) => LineRead::TooLong,
                (true, false) => LineRead::Line,
            });
        }
        read_any = true;
        let (used, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        let raw = &chunk[..if done { used - 1 } else { used }];
        let held = std::mem::take(&mut cr_held);
        if held && !(done && raw.is_empty()) {
            append(b"\r", buf, &mut too_long);
        }
        let data = match raw.split_last() {
            Some((b'\r', rest)) => {
                cr_held = !done;
                rest
            }
            _ => raw,
        };
        append(data, buf, &mut too_long);
        reader.consume(used);
        if done {
            return Ok(if too_long {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
    }
}

/// 鍵を含み得るバッファを、容量の全体までゼロ化して空にする（容量は残す）。
pub fn zero_and_clear(buf: &mut Vec<u8>) {
    buf.zeroize();
}

/// 伸ばすときに最初に確保する大きさ。
const INITIAL_LINE_CAPACITY: usize = 16 * 1024;

/// `bytes` を `buf` の末尾に足す。容量が足りなければ、新しい領域に写してから古い領域を
/// ゼロ化して捨てる（`Vec` に任せて伸ばすと、鍵や平文を含む古い領域がゼロ化されずに解放される）。
///
/// 1 行の上限が大きい（[`crate::protocol::MAX_LINE_BYTES`]）ので、上限ぶんを先に確保せずに、
/// 必要になった分だけ倍々に伸ばす。`limit` は伸ばす大きさの上限（足した結果がこれを超えるときは、
/// 超えた大きさをそのまま確保する）。
pub fn extend_zeroizing(buf: &mut Vec<u8>, bytes: &[u8], limit: usize) {
    let need = buf.len() + bytes.len();
    if need > buf.capacity() {
        let cap = buf
            .capacity()
            .saturating_mul(2)
            .max(INITIAL_LINE_CAPACITY)
            .min(limit)
            .max(need);
        let mut grown = Vec::with_capacity(cap);
        grown.extend_from_slice(buf);
        zero_and_clear(buf);
        // 古い領域はゼロ化済みで、ここで解放される
        *buf = grown;
    }
    buf.extend_from_slice(bytes);
}

/// 読み取りバッファの大きさ。
const READER_CAPACITY: usize = 8 * 1024;

/// `std::io::BufReader` の代わりに使う読み取りバッファ。
///
/// 読み進めた（`consume` した）領域をその場でゼロ化し、破棄時に全体をゼロ化する。
/// `BufReader` は読み終えたデータを内部バッファに残すので、鍵を含むリクエストや応答が
/// 接続を閉じたあともメモリに残る。
pub struct ZeroizingReader<R> {
    inner: R,
    buf: Box<[u8]>,
    pos: usize,
    filled: usize,
}

impl<R: Read> ZeroizingReader<R> {
    pub fn new(inner: R) -> Self {
        Self::with_capacity(READER_CAPACITY, inner)
    }

    pub fn with_capacity(capacity: usize, inner: R) -> Self {
        Self {
            inner,
            buf: vec![0u8; capacity.max(1)].into_boxed_slice(),
            pos: 0,
            filled: 0,
        }
    }

    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    #[cfg(test)]
    fn buffer_is_zero(&self) -> bool {
        self.buf.iter().all(|&b| b == 0)
    }
}

impl<R: Read> Read for ZeroizingReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(out.len());
        out[..n].copy_from_slice(&available[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl<R: Read> BufRead for ZeroizingReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.filled {
            self.pos = 0;
            self.filled = 0;
            loop {
                match self.inner.read(&mut self.buf) {
                    Ok(n) => {
                        self.filled = n;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(&self.buf[self.pos..self.filled])
    }

    fn consume(&mut self, amt: usize) {
        let end = (self.pos + amt).min(self.filled);
        self.buf[self.pos..end].zeroize();
        self.pos = end;
    }
}

impl<R> Drop for ZeroizingReader<R> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(input: &[u8], max: usize, cap: usize) -> Vec<(LineRead, Vec<u8>)> {
        // cap で内部バッファを小さくし、行が複数回の fill_buf にまたがる場合も試す
        let mut r = ZeroizingReader::with_capacity(cap, input);
        let mut out = Vec::new();
        let mut buf = Vec::new();
        loop {
            let k = read_bounded_line(&mut r, max, &mut buf).unwrap();
            if k == LineRead::Eof {
                return out;
            }
            out.push((k, buf.clone()));
        }
    }

    #[test]
    fn bounded_line_splits_lines_and_strips_crlf() {
        for cap in [1, 3, 64] {
            let got = read_all(b"ab\r\ncd\nlast", 10, cap);
            assert_eq!(
                got,
                vec![
                    (LineRead::Line, b"ab".to_vec()),
                    (LineRead::Line, b"cd".to_vec()),
                    (LineRead::Line, b"last".to_vec()),
                ]
            );
        }
    }

    #[test]
    fn oversized_line_is_discarded_up_to_newline_once() {
        for cap in [1, 4, 8192] {
            let mut input = vec![b'x'; 50];
            input.extend_from_slice(b"\n{\"cmd\":\"ping\"}\n");
            let got = read_all(&input, 16, cap);
            assert_eq!(
                got,
                vec![
                    (LineRead::TooLong, vec![]),
                    (LineRead::Line, br#"{"cmd":"ping"}"#.to_vec()),
                ],
                "cap={cap}"
            );
        }
    }

    #[test]
    fn framing_boundary_at_exact_limit() {
        for cap in [1, 2, 7, 4096] {
            // ちょうど上限は通り、1 バイト超えると読み捨てる。CRLF の `\r` は数えない
            let got = read_all(b"abcd\nabcd\r\nabcde\nab", 4, cap);
            assert_eq!(
                got,
                vec![
                    (LineRead::Line, b"abcd".to_vec()),
                    (LineRead::Line, b"abcd".to_vec()),
                    (LineRead::TooLong, vec![]),
                    (LineRead::Line, b"ab".to_vec()),
                ],
                "cap={cap}"
            );
        }
    }

    #[test]
    fn carriage_return_inside_line_is_kept() {
        let got = read_all(b"a\rb\n\r\r\n", 10, 1);
        assert_eq!(
            got,
            vec![
                (LineRead::Line, b"a\rb".to_vec()),
                (LineRead::Line, b"\r".to_vec())
            ]
        );
    }

    #[test]
    fn oversized_last_line_without_newline_is_too_long() {
        let got = read_all(b"abcdef", 4, 2);
        assert_eq!(got, vec![(LineRead::TooLong, vec![])]);
    }

    #[test]
    fn real_limit_accepts_the_limit_and_rejects_one_more() {
        use crate::protocol::MAX_LINE_BYTES;
        let mut input = vec![b'a'; MAX_LINE_BYTES];
        input.push(b'\n');
        input.extend(vec![b'b'; MAX_LINE_BYTES + 1]);
        input.push(b'\n');
        input.extend_from_slice(b"{}\n");
        let got = read_all(&input, MAX_LINE_BYTES, 8192);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].0, LineRead::Line);
        assert_eq!(got[0].1.len(), MAX_LINE_BYTES);
        assert_eq!(got[1], (LineRead::TooLong, vec![]));
        assert_eq!(got[2], (LineRead::Line, b"{}".to_vec()));
    }

    #[test]
    fn extend_zeroizing_grows_by_copying_and_respects_limit() {
        let mut buf = Vec::new();
        extend_zeroizing(&mut buf, b"abc", 100);
        assert_eq!(buf, b"abc");
        // 上限より小さい最初の確保は、上限で切り詰める
        assert_eq!(buf.capacity(), 100);
        let mut buf = Vec::with_capacity(4);
        buf.extend_from_slice(b"abcd");
        extend_zeroizing(&mut buf, b"ef", 1 << 20);
        assert_eq!(buf, b"abcdef");
        assert_eq!(buf.capacity(), INITIAL_LINE_CAPACITY);
        // 容量の中に収まるときは確保し直さない
        let ptr = buf.as_ptr();
        extend_zeroizing(&mut buf, &[b'x'; 100], 1 << 20);
        assert_eq!(buf.as_ptr(), ptr);
        // 倍に伸ばしても足りなければ、要る大きさを確保する
        let big = vec![b'y'; 3 * INITIAL_LINE_CAPACITY];
        extend_zeroizing(&mut buf, &big, 1 << 20);
        assert_eq!(buf.len(), 106 + big.len());
        assert!(buf.capacity() >= buf.len());
    }

    #[test]
    fn long_line_is_read_without_preallocating_the_limit() {
        use crate::protocol::MAX_LINE_BYTES;
        let mut input = vec![b'a'; 200 * 1024];
        input.push(b'\n');
        let mut r = ZeroizingReader::new(&input[..]);
        let mut buf = Vec::new();
        assert_eq!(
            read_bounded_line(&mut r, MAX_LINE_BYTES, &mut buf).unwrap(),
            LineRead::Line
        );
        assert_eq!(buf.len(), 200 * 1024);
        assert!(buf.capacity() < MAX_LINE_BYTES);
    }

    #[test]
    fn reader_zeroizes_consumed_bytes() {
        let input = b"{\"material\":\"c2VjcmV0\"}\nnext\n".to_vec();
        let mut r = ZeroizingReader::with_capacity(64, &input[..]);
        let mut line = Vec::new();
        assert_eq!(
            read_bounded_line(&mut r, 1024, &mut line).unwrap(),
            LineRead::Line
        );
        assert_eq!(
            read_bounded_line(&mut r, 1024, &mut line).unwrap(),
            LineRead::Line
        );
        // 両方の行を読み終えたので、内部バッファにはもう何も残っていない
        assert!(r.buffer_is_zero());
        zero_and_clear(&mut line);
        assert!(line.is_empty());
    }

    #[test]
    fn reader_keeps_unconsumed_bytes_until_read() {
        let mut r = ZeroizingReader::with_capacity(64, &b"abc\ndef\n"[..]);
        let mut line = Vec::new();
        read_bounded_line(&mut r, 10, &mut line).unwrap();
        assert_eq!(line, b"abc");
        assert!(!r.buffer_is_zero());
        read_bounded_line(&mut r, 10, &mut line).unwrap();
        assert_eq!(line, b"def");
        assert!(r.buffer_is_zero());
    }
}
