//! 項目 5・6：昇格したプロセスから利用者の `KeyCredentialManager` の鍵を作れるか、
//! 昇格していないプロセスからその鍵を使えるか、attestation を取れるか。
//!
//! ADR 0011 の 6 の `serk-agent enroll` は、昇格したプロセスが利用者の鍵 `serk-approval-v1` を作り、
//! 承認ヘルパー（昇格しない）がその鍵で署名する。ここでは、同じ流れを確かめ用の鍵 `serk-probe-v1` で試す。
//! 鍵の作成は、24H2 / 25H2 の `0x80098044` を避けるため `OpenAsync` で確かめてから
//! `RequestCreateAsync(ReplaceExisting)` で作る（`serk-win-agent` と同じ）。

use windows::Security::Credentials::{
    KeyCredential, KeyCredentialAttestationStatus, KeyCredentialCreationOption,
    KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Storage::Streams::IBuffer;
use windows::Win32::Security::Cryptography::{
    CERT_CHAIN_CONTEXT, CERT_CHAIN_PARA, CERT_CONTEXT, CERT_NAME_ISSUER_FLAG,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE,
    CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY, CertAddEncodedCertificateToStore,
    CertCloseStore, CertFreeCertificateChain, CertFreeCertificateContext, CertGetCertificateChain,
    CertGetNameStringW, CertOpenStore, X509_ASN_ENCODING,
};
use windows::core::{Array, HSTRING};

use super::KEY_NAME;
use super::svc::key_status_name;
use super::util::{INSTALL_DIR_LABEL, program_data_dir, verify_admin_only, win_err};
use crate::certs::parse_chain;
use crate::report::{Report, Verdict, fingerprint};

/// 昇格したプロセスが作った鍵の公開鍵の指紋を置くファイル（`%ProgramData%\serk-probe` の下）。
/// 公開鍵の指紋なので秘密ではない。利用者は読めるだけで書けない。
pub(super) const ADMIN_FINGERPRINT_FILE: &str = "admin-key-fingerprint.txt";
/// #22 の確かめで `serk-win-agent --hello-key-name` に渡す、試用専用の鍵の名前。
/// 普段使いのエージェントの鍵（`serk-win-agent-unlock-v1`）とは別の名前にし、道具は普段使いの鍵を消さない。
pub const TRIAL_AGENT_KEY_NAME: &str = "serk-win-agent-trial-v1";
/// 署名させるチャレンジ。
const CHALLENGE: &[u8] = b"serk-probe/challenge/v1";

fn buffer_bytes(buf: &IBuffer) -> Result<Vec<u8>, String> {
    let mut out = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(buf, &mut out)
        .map_err(|e| win_err("CryptographicBuffer::CopyToByteArray", &e))?;
    Ok(out.to_vec())
}

fn open_key() -> Result<(KeyCredentialStatus, Option<KeyCredential>), String> {
    let res = KeyCredentialManager::OpenAsync(&HSTRING::from(KEY_NAME))
        .and_then(|op| op.join())
        .map_err(|e| win_err("KeyCredentialManager::OpenAsync", &e))?;
    let st = res
        .Status()
        .map_err(|e| win_err("KeyCredentialRetrievalResult::Status", &e))?;
    let cred = if st == KeyCredentialStatus::Success {
        Some(res.Credential().map_err(|e| win_err("Credential", &e))?)
    } else {
        None
    };
    Ok((st, cred))
}

fn public_key_fingerprint(cred: &KeyCredential) -> Result<String, String> {
    let pk = cred
        .RetrievePublicKeyWithDefaultBlobType()
        .map_err(|e| win_err("RetrievePublicKeyWithDefaultBlobType", &e))?;
    Ok(fingerprint(&buffer_bytes(&pk)?))
}

/// 鍵で署名させる（Windows Hello のダイアログが出る）。
fn sign(cred: &KeyCredential) -> Result<(KeyCredentialStatus, usize), String> {
    let challenge = CryptographicBuffer::CreateFromByteArray(CHALLENGE)
        .map_err(|e| win_err("CryptographicBuffer::CreateFromByteArray", &e))?;
    let res = cred
        .RequestSignAsync(&challenge)
        .and_then(|op| op.join())
        .map_err(|e| win_err("KeyCredential::RequestSignAsync", &e))?;
    let st = res
        .Status()
        .map_err(|e| win_err("KeyCredentialOperationResult::Status", &e))?;
    let len = if st == KeyCredentialStatus::Success {
        res.Result().ok().and_then(|b| b.Length().ok()).unwrap_or(0) as usize
    } else {
        0
    };
    Ok((st, len))
}

fn report_supported(r: &mut Report) {
    let s = KeyCredentialManager::IsSupportedAsync()
        .and_then(|op| op.join())
        .map(|b| b.to_string())
        .unwrap_or_else(|e| win_err("IsSupportedAsync", &e));
    r.add(
        Verdict::Info,
        "5-0",
        format!("KeyCredentialManager::IsSupportedAsync = {s}"),
    );
}

/// 昇格したプロセスで鍵を作り、署名させ、attestation を取る。
pub fn hello_admin(r: &mut Report) {
    report_supported(r);
    let dir = match program_data_dir() {
        Ok(d) if d.exists() => d,
        Ok(_) => {
            return r.add(
                Verdict::Error,
                "準備",
                format!("{INSTALL_DIR_LABEL} がありません。先に install を流してください"),
            );
        }
        Err(e) => return r.add(Verdict::Error, "準備", e),
    };
    // 利用者が書き換えられるフォルダに、管理者の記録として指紋を書かない
    if let Err(e) = verify_admin_only(&dir, true) {
        return r.add(
            Verdict::Error,
            "準備",
            format!(
                "{INSTALL_DIR_LABEL} の所有者か DACL が install のときと違う: {e}。uninstall のあと install からやり直す"
            ),
        );
    }
    // 前の確かめの鍵が残っていれば消す。鍵が無いこと（NotFound）を確かめられたときだけ作る
    // （serk-win-agent と同じく、OpenAsync で無いと分かってから RequestCreateAsync を呼ぶ）
    match open_key() {
        Ok((KeyCredentialStatus::NotFound, _)) => r.add(
            Verdict::Info,
            "5-1",
            "作る前の OpenAsync = NotFound（鍵は無い）",
        ),
        Ok((KeyCredentialStatus::Success, _)) => {
            let deleted = KeyCredentialManager::DeleteAsync(&HSTRING::from(KEY_NAME))
                .and_then(|op| op.join());
            if let Err(e) = deleted {
                return r.add(
                    Verdict::Error,
                    "5-1",
                    win_err("前の確かめの鍵 serk-probe-v1 を消せない: DeleteAsync", &e),
                );
            }
            match open_key() {
                Ok((KeyCredentialStatus::NotFound, _)) => r.add(
                    Verdict::Info,
                    "5-1",
                    "前の確かめの鍵が残っていたので消し、NotFound になったことを確かめた",
                ),
                Ok((st, _)) => {
                    return r.add(
                        Verdict::Error,
                        "5-1",
                        format!(
                            "前の確かめの鍵を消したあとも OpenAsync = {}。作らずに止める",
                            key_status_name(st)
                        ),
                    );
                }
                Err(e) => return r.add(Verdict::Error, "5-1", e),
            }
        }
        Ok((st, _)) => {
            return r.add(
                Verdict::Error,
                "5-1",
                format!(
                    "作る前の OpenAsync = {}。鍵が無いことを確かめられないので、作らずに止める",
                    key_status_name(st)
                ),
            );
        }
        Err(e) => {
            return r.add(
                Verdict::Error,
                "5-1",
                format!("{e}。鍵が無いことを確かめられないので、作らずに止める"),
            );
        }
    }
    let made = KeyCredentialManager::RequestCreateAsync(
        &HSTRING::from(KEY_NAME),
        KeyCredentialCreationOption::ReplaceExisting,
    )
    .and_then(|op| op.join());
    let cred = match made.and_then(|res| Ok((res.Status()?, res))) {
        Ok((KeyCredentialStatus::Success, res)) => match res.Credential() {
            Ok(c) => {
                r.add(
                    Verdict::Ok,
                    "5-2",
                    "昇格したプロセスから RequestCreateAsync で利用者の鍵を作れた",
                );
                c
            }
            Err(e) => return r.add(Verdict::Error, "5-2", win_err("Credential", &e)),
        },
        Ok((st, _)) => {
            return r.add(
                Verdict::Ng,
                "5-2",
                format!(
                    "昇格したプロセスから鍵を作れない: RequestCreateAsync = {}",
                    key_status_name(st)
                ),
            );
        }
        Err(e) => {
            return r.add(
                Verdict::Ng,
                "5-2",
                format!(
                    "昇格したプロセスから鍵を作れない: {}",
                    win_err("RequestCreateAsync", &e)
                ),
            );
        }
    };
    match public_key_fingerprint(&cred) {
        Ok(fp) => {
            let path = dir.join(ADMIN_FINGERPRINT_FILE);
            match std::fs::write(&path, &fp) {
                Ok(()) => r.add(
                    Verdict::Info,
                    "5-2",
                    "公開鍵の指紋を、hello-user で照合するために控えた",
                ),
                Err(e) => r.add(
                    Verdict::Error,
                    "5-2",
                    format!(
                        "公開鍵の指紋を {INSTALL_DIR_LABEL}\\{ADMIN_FINGERPRINT_FILE} に書けない: {e}"
                    ),
                ),
            }
        }
        Err(e) => r.add(Verdict::Error, "5-2", e),
    }
    match sign(&cred) {
        Ok((KeyCredentialStatus::Success, len)) => r.add(
            Verdict::Ok,
            "5-3",
            format!("昇格したプロセスでその鍵に署名させられた（署名 {len} バイト）"),
        ),
        Ok((st, _)) => r.add(
            Verdict::Ng,
            "5-3",
            format!(
                "昇格したプロセスで署名できない: RequestSignAsync = {}",
                key_status_name(st)
            ),
        ),
        Err(e) => r.add(Verdict::Ng, "5-3", e),
    }
    attestation(r, &cred);
}

/// 昇格していないプロセスから、昇格したプロセスが作った鍵を開き、署名させる。
pub fn hello_user(r: &mut Report) {
    report_supported(r);
    // hello-admin が控えた公開鍵の指紋。フォルダとファイルが管理者だけ書ける状態のときだけ信じる
    let admin_fp = read_admin_fingerprint();
    let (st, cred) = match open_key() {
        Ok(v) => v,
        Err(e) => return r.add(Verdict::Error, "5-4", e),
    };
    let Some(cred) = cred else {
        // hello-admin が鍵を作れていたなら、開けないのは前提と違う。作れたか分からなければ未確認
        let verdict = if admin_fp.is_ok() {
            Verdict::Ng
        } else {
            Verdict::Unverified
        };
        return r.add(
            verdict,
            "5-4",
            format!(
                "昇格していないプロセスから鍵を開けない: OpenAsync = {}（hello-admin の 5-2 が OK だったか確かめる）",
                key_status_name(st)
            ),
        );
    };
    r.add(
        Verdict::Ok,
        "5-4",
        "昇格していないプロセスから、昇格したプロセスが作った鍵を OpenAsync で開けた",
    );
    match (public_key_fingerprint(&cred), admin_fp) {
        (Ok(mine), Ok(admin)) => r.add(
            if mine == admin.trim() {
                Verdict::Ok
            } else {
                Verdict::Ng
            },
            "5-5",
            if mine == admin.trim() {
                "公開鍵が、昇格したプロセスで作ったときの公開鍵と一致する"
            } else {
                "公開鍵が、昇格したプロセスで作ったときの公開鍵と違う"
            },
        ),
        (Err(e), _) => r.add(Verdict::Error, "5-5", e),
        (_, Err(e)) => r.add(
            Verdict::Unverified,
            "5-5",
            format!("hello-admin の控えを信じられないので、公開鍵を照合していない: {e}"),
        ),
    }
    match sign(&cred) {
        Ok((KeyCredentialStatus::Success, len)) => r.add(
            Verdict::Ok,
            "5-6",
            format!("昇格していないプロセスでその鍵に署名させられた（署名 {len} バイト）"),
        ),
        Ok((st, _)) => r.add(
            Verdict::Ng,
            "5-6",
            format!(
                "昇格していないプロセスで署名できない: RequestSignAsync = {}",
                key_status_name(st)
            ),
        ),
        Err(e) => r.add(Verdict::Ng, "5-6", e),
    }
}

/// hello-admin が控えた指紋を読む。フォルダとファイルが管理者だけ書ける状態でなければ読まない。
fn read_admin_fingerprint() -> Result<String, String> {
    let dir = program_data_dir()?;
    verify_admin_only(&dir, true).map_err(|e| format!("{INSTALL_DIR_LABEL}: {e}"))?;
    let file = dir.join(ADMIN_FINGERPRINT_FILE);
    if !file.exists() {
        return Err(format!(
            "{ADMIN_FINGERPRINT_FILE} が無い（hello-admin が鍵を作れていない）"
        ));
    }
    verify_admin_only(&file, false).map_err(|e| format!("{ADMIN_FINGERPRINT_FILE}: {e}"))?;
    std::fs::read_to_string(&file)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("{ADMIN_FINGERPRINT_FILE} を読めない: {e}"))
}

/// 確かめ用の鍵を消す（uninstall から呼ぶ）。
pub fn delete_key(r: &mut Report) {
    let _ = delete_named_key(r, KEY_NAME);
}

/// `name` の鍵の状態（`OpenAsync` の結果）。
pub fn key_status(name: &str) -> Result<KeyCredentialStatus, String> {
    KeyCredentialManager::OpenAsync(&HSTRING::from(name))
        .and_then(|op| op.join())
        .and_then(|res| res.Status())
        .map_err(|e| win_err("KeyCredentialManager::OpenAsync", &e))
}

/// 鍵を消す。消せたか、もともと無かったら真。
pub fn delete_named_key(r: &mut Report, name: &str) -> bool {
    // 消してよいのは、道具が確かめのために使う 2 つの名前だけ（普段使いの鍵は消さない）
    if name != KEY_NAME && name != TRIAL_AGENT_KEY_NAME {
        r.add(
            Verdict::Error,
            "片付け",
            format!("{name} は道具が消してよい鍵ではない"),
        );
        return false;
    }
    if let Ok(KeyCredentialStatus::NotFound) = key_status(name) {
        r.add(
            Verdict::Info,
            "片付け",
            format!("Windows Hello の鍵 {name} はありません"),
        );
        return true;
    }
    match KeyCredentialManager::DeleteAsync(&HSTRING::from(name)).and_then(|op| op.join()) {
        Ok(()) => {
            r.add(
                Verdict::Info,
                "片付け",
                format!("Windows Hello の鍵 {name} を削除しました"),
            );
            true
        }
        Err(e) => {
            r.add(
                Verdict::Error,
                "片付け",
                win_err(&format!("{name} を消せない: DeleteAsync"), &e),
            );
            false
        }
    }
}

/// 項目 6：attestation を取り、証明書の並びを読んで、Windows の信頼する証明書につながるかを見る。
fn attestation(r: &mut Report, cred: &KeyCredential) {
    let res = match cred.GetAttestationAsync().and_then(|op| op.join()) {
        Ok(v) => v,
        Err(e) => return r.add(Verdict::Error, "6-1", win_err("GetAttestationAsync", &e)),
    };
    let st = match res.Status() {
        Ok(s) => s,
        Err(e) => return r.add(Verdict::Error, "6-1", win_err("Status", &e)),
    };
    let name = match st {
        KeyCredentialAttestationStatus::Success => "Success",
        KeyCredentialAttestationStatus::UnknownError => "UnknownError",
        KeyCredentialAttestationStatus::NotSupported => "NotSupported",
        KeyCredentialAttestationStatus::TemporaryFailure => "TemporaryFailure",
        _ => "そのほか",
    };
    if st != KeyCredentialAttestationStatus::Success {
        return r.add(
            Verdict::Info,
            "6-1",
            format!(
                "attestation を取れない: GetAttestationAsync = {name}（ADR 0011 は、取れなくても登録を認める）"
            ),
        );
    }
    r.add(Verdict::Ok, "6-1", "attestation を取れた（Success）");
    let chain = res
        .CertificateChainBuffer()
        .map_err(|e| win_err("CertificateChainBuffer", &e))
        .and_then(|b| buffer_bytes(&b));
    let body = res
        .AttestationBuffer()
        .map_err(|e| win_err("AttestationBuffer", &e))
        .and_then(|b| buffer_bytes(&b));
    let body_len = body.as_ref().map(Vec::len).unwrap_or(0);
    let chain = match chain {
        Ok(c) => c,
        Err(e) => return r.add(Verdict::Error, "6-2", e),
    };
    r.add(
        Verdict::Info,
        "6-2",
        format!(
            "証明書の並び {} バイト、attestation の本体 {body_len} バイト",
            chain.len()
        ),
    );
    let parsed = match parse_chain(&chain) {
        Ok(parsed) => parsed,
        Err(e) => {
            return r.add(Verdict::Info, "6-3", format!("証明書の並びを読めない: {e}"));
        }
    };
    let order = if parsed.leaf_known {
        "先頭を末端の証明書にして並べた"
    } else {
        "末端の証明書を 1 つに決められないので、元の順のまま"
    };
    r.add(
        Verdict::Info,
        "6-3",
        format!(
            "証明書の並びは {}、証明書 {} 枚（{order}）",
            parsed.format.label(),
            parsed.certs.len()
        ),
    );
    verify_chain(r, &parsed.certs, parsed.leaf_known);
    r.add(
        Verdict::Manual,
        "6-5",
        "attestation の本体（TPM の構造）の署名と、鍵の公開鍵との結び付きの検証は、道具では試していない。必要なら別の Issue で調べる",
    );
}

fn cert_name(ctx: *const CERT_CONTEXT, flags: u32) -> String {
    let mut buf = [0u16; 512];
    // SAFETY: ctx は生きている証明書のコンテキスト。buf の長さを渡す
    let n = unsafe {
        CertGetNameStringW(
            ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            flags,
            None,
            Some(&mut buf),
        )
    };
    let n = (n as usize).saturating_sub(1).min(buf.len());
    let s = String::from_utf16_lossy(&buf[..n]);
    if s.is_empty() { "(空)".into() } else { s }
}

/// 証明書をメモリのストアに入れ、先頭の証明書（末端の証明書）から Windows の信頼する証明書までの
/// 並びを作らせる。末端の証明書を 1 つに決められていなければ（`leaf_known` が偽）、証明書の名前だけを
/// 書き、6-4 は UNVERIFIED にする（先頭が信頼済みのルートだと、末端を調べずに信頼できると出るため）。
fn verify_chain(r: &mut Report, certs: &[&[u8]], leaf_known: bool) {
    // SAFETY: 作ったストア・コンテキスト・チェーンは、この関数の終わりで解放する
    unsafe {
        let store = match CertOpenStore(
            CERT_STORE_PROV_MEMORY,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_OPEN_STORE_FLAGS(0),
            None,
        ) {
            Ok(s) => s,
            Err(e) => return r.add(Verdict::Error, "6-4", win_err("CertOpenStore", &e)),
        };
        let mut leaf: *mut CERT_CONTEXT = std::ptr::null_mut();
        for (i, der) in certs.iter().enumerate() {
            let mut ctx: *mut CERT_CONTEXT = std::ptr::null_mut();
            match CertAddEncodedCertificateToStore(
                Some(store),
                X509_ASN_ENCODING,
                der,
                CERT_STORE_ADD_ALWAYS,
                Some(&mut ctx),
            ) {
                Ok(()) => {
                    r.add(
                        Verdict::Info,
                        "6-3",
                        format!(
                            "証明書 {}：subject「{}」、issuer「{}」",
                            i + 1,
                            cert_name(ctx, 0),
                            cert_name(ctx, CERT_NAME_ISSUER_FLAG)
                        ),
                    );
                    if i == 0 {
                        leaf = ctx;
                    } else {
                        let _ = CertFreeCertificateContext(Some(ctx));
                    }
                }
                Err(e) => r.add(
                    Verdict::Info,
                    "6-3",
                    win_err(&format!("証明書 {} を読めない", i + 1), &e),
                ),
            }
        }
        if !leaf_known {
            r.add(
                Verdict::Unverified,
                "6-4",
                "末端の証明書を 1 つに決められないので、チェーンを確かめていない",
            );
        } else if !leaf.is_null() {
            let para = CERT_CHAIN_PARA {
                cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
                ..Default::default()
            };
            let mut chain: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
            match CertGetCertificateChain(None, leaf, None, Some(store), &para, 0, None, &mut chain)
            {
                Ok(()) if !chain.is_null() => {
                    let status = (*chain).TrustStatus.dwErrorStatus;
                    r.add(
                        Verdict::Info,
                        "6-4",
                        format!(
                            "末端の証明書からのチェーン：TrustStatus.dwErrorStatus = 0x{status:08x}（0 なら Windows の信頼する証明書までつながる。0x20 は信頼されていないルート）"
                        ),
                    );
                    CertFreeCertificateChain(chain);
                }
                Ok(()) => r.add(Verdict::Error, "6-4", "CertGetCertificateChain: 空"),
                Err(e) => r.add(
                    Verdict::Error,
                    "6-4",
                    win_err("CertGetCertificateChain", &e),
                ),
            }
        }
        if !leaf.is_null() {
            let _ = CertFreeCertificateContext(Some(leaf));
        }
        let _ = CertCloseStore(Some(store), 0);
    }
}
