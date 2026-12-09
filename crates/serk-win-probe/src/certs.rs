//! attestation の証明書の並び（`KeyCredentialAttestationResult::CertificateChainBuffer`）を読む。
//!
//! 並びの形は 2 通りありうるので、どちらかを見分けてから証明書に分ける。
//!
//! - PKCS#7（CMS）の `SignedData`：`ContentInfo` の SEQUENCE が 1 つで、中の `certificates` に証明書が入る
//! - 証明書（DER の SEQUENCE）をつないだだけのもの
//!
//! 実機（Windows 11 26H2）では、14910 バイトのバッファを SEQUENCE 1 つと読み、それを証明書として
//! `CertAddEncodedCertificateToStore` に渡して `0x8009310B`（ASN1 タグの値が違う）になった。
//! 証明書の先頭の要素は SEQUENCE（`tbsCertificate`）で、`ContentInfo` の先頭の要素は OID なので、
//! そこで見分ける。

// Windows 以外では、テストからしか使わない
#![cfg_attr(not(windows), allow(dead_code))]

const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_INTEGER: u8 = 0x02;
const TAG_OID: u8 = 0x06;
/// `[0]`（構造化。EXPLICIT の `content` と、IMPLICIT の `certificates`）。
const TAG_CONTEXT_0: u8 = 0xa0;
/// `1.2.840.113549.1.7.2`（`id-signedData`）の DER の中身。
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

/// 証明書の並びの形。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainFormat {
    /// PKCS#7（CMS）の `SignedData`。
    Pkcs7,
    /// 証明書をつないだだけのもの。
    Concatenated,
}

impl ChainFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pkcs7 => "PKCS#7（SignedData）",
            Self::Concatenated => "DER の証明書をつないだもの",
        }
    }
}

/// DER の要素 1 つ。
#[derive(Debug, Clone, Copy)]
struct Element<'a> {
    tag: u8,
    /// タグと長さを含む全体。
    whole: &'a [u8],
    /// 中身（タグと長さを除いた部分）。
    content: &'a [u8],
}

/// DER の要素を 1 つ読み、`(要素, 残り)` を返す。形が崩れていれば `None`。
fn element(buf: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let tag = *buf.first()?;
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
    let whole = buf.get(..end)?;
    let content = whole.get(header..)?;
    Some((
        Element {
            tag,
            whole,
            content,
        },
        &buf[end..],
    ))
}

/// 中身を要素の並びに分ける。長さが合わなければ `None`。
fn children(mut buf: &[u8]) -> Option<Vec<Element<'_>>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let (e, rest) = element(buf)?;
        out.push(e);
        buf = rest;
    }
    Some(out)
}

/// 要素が証明書の形（SEQUENCE で、先頭の子も SEQUENCE の `tbsCertificate`）か。
fn looks_like_certificate(e: &Element<'_>) -> bool {
    e.tag == TAG_SEQUENCE
        && children(e.content)
            .and_then(|c| c.first().map(|f| f.tag == TAG_SEQUENCE))
            .unwrap_or(false)
}

/// PKCS#7 の `ContentInfo` なら、`SignedData` の `certificates` の中の証明書を返す。
/// `ContentInfo` でなければ `None`。`ContentInfo` だが形が崩れていれば `Some(Err)`。
fn pkcs7_certificates(buf: &[u8]) -> Option<Result<Vec<&[u8]>, String>> {
    let (info, rest) = element(buf)?;
    let parts = children(info.content)?;
    let oid = parts.first()?;
    if info.tag != TAG_SEQUENCE || oid.tag != TAG_OID {
        return None;
    }
    if !rest.is_empty() {
        return Some(Err("ContentInfo のあとに余分なバイトがある".into()));
    }
    if oid.content != OID_SIGNED_DATA {
        return Some(Err("ContentInfo の種類が signedData ではない".into()));
    }
    Some(signed_data_certificates(&parts))
}

fn signed_data_certificates<'a>(parts: &[Element<'a>]) -> Result<Vec<&'a [u8]>, String> {
    let wrapped = parts
        .get(1)
        .filter(|e| e.tag == TAG_CONTEXT_0)
        .ok_or("ContentInfo に content（[0]）が無い")?;
    let signed = children(wrapped.content)
        .and_then(|c| c.first().copied())
        .filter(|e| e.tag == TAG_SEQUENCE)
        .ok_or("SignedData が SEQUENCE ではない")?;
    let fields = children(signed.content).ok_or("SignedData の長さが合わない")?;
    // version INTEGER, digestAlgorithms SET, encapContentInfo SEQUENCE, [0] certificates, ...
    let shape_ok = fields.first().is_some_and(|e| e.tag == TAG_INTEGER)
        && fields.get(1).is_some_and(|e| e.tag == TAG_SET)
        && fields.get(2).is_some_and(|e| e.tag == TAG_SEQUENCE);
    if !shape_ok {
        return Err("SignedData の先頭の 3 つの要素の形が違う".into());
    }
    let certs = fields
        .get(3)
        .filter(|e| e.tag == TAG_CONTEXT_0)
        .ok_or("SignedData に certificates（[0]）が無い")?;
    let list = children(certs.content).ok_or("certificates の長さが合わない")?;
    if list.is_empty() {
        return Err("certificates が空".into());
    }
    if !list.iter().all(looks_like_certificate) {
        return Err("certificates に証明書の形でない要素がある".into());
    }
    Ok(list.iter().map(|e| e.whole).collect())
}

/// 読んだ証明書の並び。
#[derive(Debug)]
pub struct ParsedChain<'a> {
    pub format: ChainFormat,
    /// 証明書（DER）。`leaf_known` なら先頭が末端の証明書。
    pub certs: Vec<&'a [u8]>,
    /// 末端の証明書を 1 つに決められたか。決められなければ、並びは元の順のまま。
    pub leaf_known: bool,
}

/// 証明書の並びの形を見分け、証明書（DER）に分ける。末端の証明書を 1 つに決められたら先頭に
/// 移す（[`leaf_first`]）。読めなければ、理由の文を返す。
pub fn parse_chain(buf: &[u8]) -> Result<ParsedChain<'_>, String> {
    if buf.is_empty() {
        return Err("証明書の並びが空".into());
    }
    let (format, certs) = match pkcs7_certificates(buf) {
        Some(res) => (ChainFormat::Pkcs7, res?),
        None => {
            let list = children(buf).ok_or_else(|| {
                format!(
                    "DER の要素の並びとして読めない（先頭のバイト 0x{:02x}）",
                    buf[0]
                )
            })?;
            if !list.iter().all(looks_like_certificate) {
                return Err(format!(
                    "PKCS#7 でも、証明書をつないだものでもない（先頭のバイト 0x{:02x}）",
                    buf[0]
                ));
            }
            (
                ChainFormat::Concatenated,
                list.iter().map(|e| e.whole).collect(),
            )
        }
    };
    let (certs, leaf_known) = leaf_first(certs);
    Ok(ParsedChain {
        format,
        certs,
        leaf_known,
    })
}

/// 証明書の issuer と subject（Name の DER）。読めなければ `None`。
fn issuer_and_subject(cert: &[u8]) -> Option<(&[u8], &[u8])> {
    let (c, _) = element(cert)?;
    let tbs = *children(c.content)?.first()?;
    let fields = children(tbs.content)?;
    // [0] version は省略できる
    let skip = usize::from(fields.first()?.tag == TAG_CONTEXT_0);
    // serialNumber, signature, issuer, validity, subject
    let issuer = fields.get(skip + 2)?;
    let subject = fields.get(skip + 4)?;
    Some((issuer.whole, subject.whole))
}

/// 末端の証明書（ほかのどの証明書の issuer にもなっていない subject を持つもの）を先頭に移し、
/// 末端を 1 つに決められたかを返す。PKCS#7 の `certificates` は順序を決めていないため。
/// issuer と subject を読めない、末端の候補が無い・2 つ以上あるときは、並びを変えずに偽を返す。
pub fn leaf_first(mut certs: Vec<&[u8]>) -> (Vec<&[u8]>, bool) {
    let names: Option<Vec<(&[u8], &[u8])>> = certs.iter().map(|c| issuer_and_subject(c)).collect();
    let Some(names) = names else {
        return (certs, false);
    };
    let leaves: Vec<usize> = (0..names.len())
        .filter(|&i| {
            let subject = names[i].1;
            !names
                .iter()
                .enumerate()
                .any(|(j, (issuer, s))| j != i && *issuer == subject && *s != subject)
        })
        .collect();
    let [leaf] = leaves[..] else {
        return (certs, false);
    };
    let c = certs.remove(leaf);
    certs.insert(0, c);
    (certs, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.extend([0x81, len as u8]);
        } else {
            out.extend([0x82, (len >> 8) as u8, len as u8]);
        }
        out.extend_from_slice(content);
        out
    }

    fn name(cn: &str) -> Vec<u8> {
        tlv(TAG_SEQUENCE, &tlv(0x0c, cn.as_bytes()))
    }

    /// issuer と subject だけが意味を持つ、形だけの証明書。
    fn cert(issuer: &str, subject: &str) -> Vec<u8> {
        let tbs = [
            tlv(TAG_CONTEXT_0, &tlv(TAG_INTEGER, &[2])),
            tlv(TAG_INTEGER, &[1]),
            tlv(TAG_SEQUENCE, &tlv(TAG_OID, &[0x2a])),
            name(issuer),
            tlv(TAG_SEQUENCE, &[]),
            name(subject),
            tlv(TAG_SEQUENCE, &[]),
        ]
        .concat();
        let body = [
            tlv(TAG_SEQUENCE, &tbs),
            tlv(TAG_SEQUENCE, &tlv(TAG_OID, &[0x2a])),
            tlv(0x03, &[0, 1, 2, 3]),
        ]
        .concat();
        tlv(TAG_SEQUENCE, &body)
    }

    fn pkcs7(certs: &[Vec<u8>]) -> Vec<u8> {
        let signed = [
            tlv(TAG_INTEGER, &[1]),
            tlv(TAG_SET, &[]),
            tlv(TAG_SEQUENCE, &tlv(TAG_OID, &[0x2a])),
            tlv(TAG_CONTEXT_0, &certs.concat()),
            tlv(TAG_SET, &[]),
        ]
        .concat();
        let info = [
            tlv(TAG_OID, OID_SIGNED_DATA),
            tlv(TAG_CONTEXT_0, &tlv(TAG_SEQUENCE, &signed)),
        ]
        .concat();
        tlv(TAG_SEQUENCE, &info)
    }

    fn parsed(buf: &[u8]) -> ParsedChain<'_> {
        match parse_chain(buf) {
            Ok(p) => p,
            Err(e) => panic!("読めるはずの並びを読めない: {e}"),
        }
    }

    #[test]
    fn reads_pkcs7_and_puts_the_leaf_first() {
        let root = cert("root", "root");
        let mid = cert("root", "mid");
        let leaf = cert("mid", "leaf");
        // PKCS#7 の certificates は順序が決まっていない
        let buf = pkcs7(&[root.clone(), leaf.clone(), mid.clone()]);
        let p = parsed(&buf);
        assert_eq!(p.format, ChainFormat::Pkcs7);
        assert!(p.leaf_known);
        assert_eq!(p.certs.len(), 3);
        assert_eq!(p.certs[0], leaf.as_slice());
    }

    #[test]
    fn reads_concatenated_certificates() {
        let leaf = cert("mid", "leaf");
        let mid = cert("root", "mid");
        let buf = [mid.clone(), leaf.clone()].concat();
        let p = parsed(&buf);
        assert_eq!(p.format, ChainFormat::Concatenated);
        assert!(p.leaf_known);
        assert_eq!(p.certs, vec![leaf.as_slice(), mid.as_slice()]);
    }

    #[test]
    fn a_single_certificate_is_concatenated_with_one_entry() {
        let only = cert("ca", "leaf");
        let p = parsed(&only);
        assert_eq!(p.format, ChainFormat::Concatenated);
        assert!(p.leaf_known);
        assert_eq!(p.certs, vec![only.as_slice()]);
    }

    #[test]
    fn reports_an_ambiguous_leaf_and_keeps_the_order() {
        // 末端の候補が 2 つ（a と b）。PKCS#7 で信頼済みのルートが先頭に来ても、末端とはみなさない
        let root = cert("root", "root");
        let a = cert("root", "a");
        let b = cert("root", "b");
        let buf = pkcs7(&[root.clone(), a.clone(), b.clone()]);
        let p = parsed(&buf);
        assert!(!p.leaf_known);
        assert_eq!(p.certs, vec![root.as_slice(), a.as_slice(), b.as_slice()]);
    }

    #[test]
    fn reports_an_unknown_leaf_when_names_cannot_be_read() {
        // tbsCertificate の中身が短く、issuer と subject を読めない
        let odd = tlv(
            TAG_SEQUENCE,
            &[tlv(TAG_SEQUENCE, &tlv(TAG_INTEGER, &[1])), tlv(0x03, &[0])].concat(),
        );
        let p = parsed(&odd);
        assert!(!p.leaf_known);
        assert_eq!(p.certs, vec![odd.as_slice()]);
    }

    #[test]
    fn rejects_other_content_types_and_shapes() {
        // ContentInfo だが signedData ではない（data: 1.2.840.113549.1.7.1）
        let data_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
        let other = tlv(
            TAG_SEQUENCE,
            &[tlv(TAG_OID, &data_oid), tlv(TAG_CONTEXT_0, &[])].concat(),
        );
        assert!(parse_chain(&other).is_err());
        // signedData だが certificates が無い
        let no_certs = tlv(
            TAG_SEQUENCE,
            &[
                tlv(TAG_OID, OID_SIGNED_DATA),
                tlv(
                    TAG_CONTEXT_0,
                    &tlv(
                        TAG_SEQUENCE,
                        &[
                            tlv(TAG_INTEGER, &[1]),
                            tlv(TAG_SET, &[]),
                            tlv(TAG_SEQUENCE, &[]),
                            tlv(TAG_SET, &[]),
                        ]
                        .concat(),
                    ),
                ),
            ]
            .concat(),
        );
        assert!(parse_chain(&no_certs).is_err());
        // 証明書の形でない SEQUENCE
        assert!(parse_chain(&[0x30, 0x02, 0x05, 0x00]).is_err());
        assert!(parse_chain(&[]).is_err());
        assert!(parse_chain(&[0x04, 0x00]).is_err());
        assert!(parse_chain(&[0x30, 0x05, 0x00]).is_err());
    }
}
