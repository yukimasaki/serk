//! zip の中の 1 つのファイルを、ゼロ化する領域へ展開する（1Password の 1PUX を読むため）。
//!
//! 読むのは中央ディレクトリと、名前で選んだ 1 つのエントリだけ。ほかのエントリ（添付ファイル）は
//! 読まない。対応する圧縮方式は無圧縮（0）と deflate（8）。暗号化したエントリと ZIP64 は断る。

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::Context as _;
use zeroize::Zeroizing;

const EOCD_SIG: u32 = 0x0605_4b50;
const CDH_SIG: u32 = 0x0201_4b50;
const LFH_SIG: u32 = 0x0403_4b50;
const EOCD_LEN: usize = 22;
const CDH_LEN: usize = 46;
const LFH_LEN: usize = 30;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn read_at(file: &mut std::fs::File, offset: u64, buf: &mut [u8]) -> anyhow::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)?;
    Ok(())
}

/// 壊れた zip の誤り。
fn broken() -> anyhow::Error {
    anyhow::anyhow!("1PUX のファイルとして読めません（zip の形式が正しくありません）")
}

/// エントリの位置と大きさ。
struct Entry {
    method: u16,
    crc: u32,
    compressed: u64,
    size: u64,
    local: u64,
}

/// 中央ディレクトリから、名前が `name` のエントリを探す。
fn find(file: &mut std::fs::File, len: u64, name: &str) -> anyhow::Result<Option<Entry>> {
    // 終端レコードは、末尾から最大 64 KiB のコメントの手前にある。
    let tail_len = len.min((EOCD_LEN + 0xffff) as u64);
    // 無圧縮の 1PUX では、末尾に値が入りうるので、ゼロ化する領域へ読む。
    let mut tail = Zeroizing::new(vec![0u8; usize::try_from(tail_len).map_err(|_| broken())?]);
    read_at(file, len - tail_len, &mut tail)?;
    let eocd = (0..=tail.len().saturating_sub(EOCD_LEN))
        .rev()
        // コメントの中の同じ並びを取り違えないよう、コメントの長さがファイルの終わりまでと合う
        // ものだけを採る。
        .find(|&i| {
            u32_at(&tail, i) == Some(EOCD_SIG)
                && u16_at(&tail, i + 20).map(usize::from) == Some(tail.len() - i - EOCD_LEN)
        })
        .ok_or_else(broken)?;
    let entries = u16_at(&tail, eocd + 10).ok_or_else(broken)?;
    let cd_size = u32_at(&tail, eocd + 12).ok_or_else(broken)?;
    let cd_offset = u32_at(&tail, eocd + 16).ok_or_else(broken)?;
    anyhow::ensure!(
        entries != 0xffff && cd_size != u32::MAX && cd_offset != u32::MAX,
        "ZIP64 の 1PUX には対応していません"
    );
    anyhow::ensure!(u64::from(cd_offset) + u64::from(cd_size) <= len, broken());
    // 中央ディレクトリは、固定の大きさのバッファで 1 件ずつ読む（記録された大きさで一度に
    // 確保しない）。名前と位置だけを持ち、値を含まない。
    file.seek(SeekFrom::Start(u64::from(cd_offset)))?;
    let mut cd = std::io::BufReader::with_capacity(8 * 1024, (&mut *file).take(u64::from(cd_size)));
    let mut header = [0u8; CDH_LEN];
    let mut entry_name = Vec::new();
    for _ in 0..entries {
        cd.read_exact(&mut header).map_err(|_| broken())?;
        anyhow::ensure!(u32_at(&header, 0) == Some(CDH_SIG), broken());
        let field = |off| u16_at(&header, off).ok_or_else(broken);
        let field32 = |off| u32_at(&header, off).ok_or_else(broken);
        let flags = field(8)?;
        let method = field(10)?;
        let crc = field32(16)?;
        let compressed = field32(20)?;
        let size = field32(24)?;
        let name_len = usize::from(field(28)?);
        let extra_len = u64::from(field(30)?);
        let comment_len = u64::from(field(32)?);
        let local = field32(42)?;
        entry_name.resize(name_len, 0);
        cd.read_exact(&mut entry_name).map_err(|_| broken())?;
        if entry_name == name.as_bytes() {
            anyhow::ensure!(flags & 1 == 0, "暗号化された 1PUX は読めません");
            anyhow::ensure!(
                compressed != u32::MAX && size != u32::MAX && local != u32::MAX,
                "ZIP64 の 1PUX には対応していません"
            );
            return Ok(Some(Entry {
                method,
                crc,
                compressed: u64::from(compressed),
                size: u64::from(size),
                local: u64::from(local),
            }));
        }
        let skip = extra_len + comment_len;
        let skipped = std::io::copy(&mut (&mut cd).take(skip), &mut std::io::sink())?;
        anyhow::ensure!(skipped == skip, broken());
    }
    Ok(None)
}

/// zip のファイル `path` から、名前が `name` のエントリを展開して返す。無ければ `None`。
///
/// 展開した大きさが `max` を超えるエントリは断る。展開先は確保し直さない固定の領域。
pub(crate) fn read_entry(
    path: &Path,
    name: &str,
    max: u64,
) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    // 開く前に種類を確かめる（書き込み側の無い名前付きパイプは、開くところで止まるため）。
    let before = std::fs::metadata(path)
        .with_context(|| format!("ファイルを開けません: {}", path.display()))?;
    anyhow::ensure!(before.is_file(), "通常のファイルを指定してください");
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("ファイルを開けません: {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("ファイルを読めません: {}", path.display()))?;
    anyhow::ensure!(meta.is_file(), "通常のファイルを指定してください");
    let len = meta.len();
    anyhow::ensure!(len >= EOCD_LEN as u64, broken());
    let read = |file: &mut std::fs::File| -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(entry) = find(file, len, name)? else {
            return Ok(None);
        };
        anyhow::ensure!(
            entry.size <= max && entry.compressed <= max,
            "ファイルが大きすぎます（{} MiB まで）",
            max / 1024 / 1024
        );
        let mut header = [0u8; LFH_LEN];
        read_at(file, entry.local, &mut header)?;
        anyhow::ensure!(u32_at(&header, 0) == Some(LFH_SIG), broken());
        let skip = u64::from(u16_at(&header, 26).ok_or_else(broken)?)
            + u64::from(u16_at(&header, 28).ok_or_else(broken)?);
        let start = entry.local + LFH_LEN as u64 + skip;
        anyhow::ensure!(start + entry.compressed <= len, broken());
        let size = usize::try_from(entry.size).map_err(|_| broken())?;
        let compressed = usize::try_from(entry.compressed).map_err(|_| broken())?;
        let mut out = Zeroizing::new(vec![0u8; size]);
        match entry.method {
            0 => {
                anyhow::ensure!(compressed == size, broken());
                read_at(file, start, &mut out)?;
            }
            8 => {
                let mut packed = Zeroizing::new(vec![0u8; compressed]);
                read_at(file, start, &mut packed)?;
                // 展開した大きさが中央ディレクトリの値と違えば、壊れているとみなす。
                let n = miniz_oxide::inflate::decompress_slice_iter_to_slice(
                    &mut out,
                    std::iter::once(&packed[..]),
                    false,
                    true,
                )
                .map_err(|_| broken())?;
                anyhow::ensure!(n == size, broken());
            }
            _ => anyhow::bail!("この圧縮方式の 1PUX には対応していません"),
        }
        anyhow::ensure!(crc32(&out) == entry.crc, broken());
        Ok(Some(out))
    };
    read(&mut file).map_err(|e| {
        if e.downcast_ref::<std::io::Error>().is_some() {
            e.context(format!("ファイルを読めません: {}", path.display()))
        } else {
            e
        }
    })
}

/// CRC-32（zip が使う多項式 0xEDB88320）。
fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = u32::MAX;
    for &b in data {
        crc = table[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

/// テスト用に、エントリを並べた zip を作る（`deflate` なら圧縮する）。
#[cfg(test)]
pub(crate) fn build(entries: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let (method, packed): (u16, Vec<u8>) = if deflate {
            (8, stored_deflate(data))
        } else {
            (0, data.to_vec())
        };
        let crc = crc32(data);
        let local = out.len() as u32;
        let header = |sig: u32, central: bool| {
            let mut h = Vec::new();
            h.extend_from_slice(&sig.to_le_bytes());
            if central {
                h.extend_from_slice(&20u16.to_le_bytes());
            }
            h.extend_from_slice(&20u16.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&method.to_le_bytes());
            h.extend_from_slice(&[0; 4]);
            h.extend_from_slice(&crc.to_le_bytes());
            h.extend_from_slice(&(packed.len() as u32).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            if central {
                // コメントの長さ・ディスク番号・内部属性（各 2 バイト）、外部属性（4 バイト）。
                h.extend_from_slice(&[0; 10]);
                h.extend_from_slice(&local.to_le_bytes());
            }
            h.extend_from_slice(name.as_bytes());
            h
        };
        out.extend(header(LFH_SIG, false));
        out.extend_from_slice(&packed);
        central.extend(header(CDH_SIG, true));
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// テスト用の deflate のストリーム（無圧縮のブロックで包む）。
#[cfg(test)]
fn stored_deflate(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(0xffff).collect()
    };
    for (i, chunk) in chunks.iter().enumerate() {
        out.push(u8::from(i + 1 == chunks.len()));
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_stored_and_deflated_entries() {
        let dir = crate::testing::TempDir::new();
        let path = dir.path().join("a.1pux");
        let big = "あいう".repeat(40_000);
        for deflate in [false, true] {
            let zip = build(
                &[
                    ("export.attributes", b"{}"),
                    ("files/x.bin", b"\x00\x01"),
                    ("export.data", big.as_bytes()),
                ],
                deflate,
            );
            std::fs::write(&path, &zip).unwrap();
            let got = read_entry(&path, "export.data", 1 << 20).unwrap().unwrap();
            assert_eq!(got.as_slice(), big.as_bytes());
            assert!(read_entry(&path, "missing", 1 << 20).unwrap().is_none());
            // 上限を超えるエントリは展開しない。
            assert!(read_entry(&path, "export.data", 1024).is_err());

            // 中身を書き換えると、CRC で断る。
            let mut bad = zip.clone();
            let at = bad.windows(3).position(|w| w == "あ".as_bytes()).unwrap();
            bad[at + 2] ^= 1;
            std::fs::write(&path, &bad).unwrap();
            assert!(read_entry(&path, "export.data", 1 << 20).is_err());
        }
        // zip でないファイル・短いファイルは断る。
        for junk in [&b"{\"accounts\": []}"[..], b"PK"] {
            std::fs::write(&path, junk).unwrap();
            let err = read_entry(&path, "export.data", 1 << 20).unwrap_err();
            assert!(format!("{err:#}").contains("1PUX"), "{err:#}");
        }
    }

    /// コメントの中に終端レコードと同じ並びがあっても、本当の終端レコードを使う。
    #[test]
    fn ignores_the_end_signature_inside_the_comment() {
        let dir = crate::testing::TempDir::new();
        let path = dir.path().join("a.1pux");
        let mut zip = build(&[("export.data", b"{}")], false);
        let mut comment = b"PK\x05\x06".to_vec();
        comment.extend_from_slice(&[0u8; 30]);
        let at = zip.len() - EOCD_LEN + 20;
        zip[at..at + 2].copy_from_slice(&u16::try_from(comment.len()).unwrap().to_le_bytes());
        zip.extend_from_slice(&comment);
        std::fs::write(&path, &zip).unwrap();
        let got = read_entry(&path, "export.data", 1 << 20).unwrap().unwrap();
        assert_eq!(got.as_slice(), b"{}");
    }

    #[test]
    fn crc32_matches_the_known_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }
}
