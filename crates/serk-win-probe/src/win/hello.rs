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
use super::util::{program_data_dir, win_err};
use crate::report::{Report, Verdict, fingerprint, split_der_certificates};

/// 昇格したプロセスが作った鍵の公開鍵の指紋を置くファイル（`%ProgramData%\serk-probe` の下）。
/// 公開鍵の指紋なので秘密ではない。利用者は読めるだけで書けない。
const ADMIN_FINGERPRINT_FILE: &str = "admin-key-fingerprint.txt";
/// `serk-win-agent` が解錠に使う鍵の名前（`crates/serk-win-agent/src/win/hello.rs` の `KEY_NAME`）。
pub const AGENT_KEY_NAME: &str = "serk-win-agent-unlock-v1";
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
        Ok(d) => {
            return r.add(
                Verdict::Error,
                "準備",
                format!(
                    "{} がありません。先に install を流してください",
                    d.display()
                ),
            );
        }
        Err(e) => return r.add(Verdict::Error, "準備", e),
    };
    // 前の確かめの鍵が残っていれば消して、作るところから確かめる
    match open_key() {
        Ok((KeyCredentialStatus::Success, _)) => {
            let deleted = KeyCredentialManager::DeleteAsync(&HSTRING::from(KEY_NAME))
                .and_then(|op| op.join());
            r.add(
                Verdict::Info,
                "5-1",
                match deleted {
                    Ok(()) => "前の確かめの鍵が残っていたので消した".to_string(),
                    Err(e) => win_err("前の鍵を消せない: DeleteAsync", &e),
                },
            );
        }
        Ok((st, _)) => r.add(
            Verdict::Info,
            "5-1",
            format!("作る前の OpenAsync = {}", key_status_name(st)),
        ),
        Err(e) => r.add(Verdict::Error, "5-1", e),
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
                    format!("公開鍵の指紋を {} に書けない: {e}", path.display()),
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
    let (st, cred) = match open_key() {
        Ok(v) => v,
        Err(e) => return r.add(Verdict::Error, "5-4", e),
    };
    let Some(cred) = cred else {
        return r.add(
            Verdict::Ng,
            "5-4",
            format!(
                "昇格していないプロセスから鍵を開けない: OpenAsync = {}（先に hello-admin を流したか確かめる）",
                key_status_name(st)
            ),
        );
    };
    r.add(
        Verdict::Ok,
        "5-4",
        "昇格していないプロセスから、昇格したプロセスが作った鍵を OpenAsync で開けた",
    );
    let admin_fp = program_data_dir()
        .map(|d| d.join(ADMIN_FINGERPRINT_FILE))
        .and_then(|p| std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display())));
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
        (Err(e), _) | (_, Err(e)) => r.add(Verdict::Error, "5-5", e),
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

/// 確かめ用の鍵を消す（uninstall から呼ぶ）。
pub fn delete_key(r: &mut Report) {
    delete_named_key(r, KEY_NAME);
}

/// `name` の鍵の状態（`OpenAsync` の結果）。
pub fn key_status(name: &str) -> Result<KeyCredentialStatus, String> {
    KeyCredentialManager::OpenAsync(&HSTRING::from(name))
        .and_then(|op| op.join())
        .and_then(|res| res.Status())
        .map_err(|e| win_err("KeyCredentialManager::OpenAsync", &e))
}

fn delete_named_key(r: &mut Report, name: &str) {
    if let Ok(KeyCredentialStatus::NotFound) = key_status(name) {
        return r.add(
            Verdict::Info,
            "片付け",
            format!("Windows Hello の鍵 {name} はありません"),
        );
    }
    match KeyCredentialManager::DeleteAsync(&HSTRING::from(name)).and_then(|op| op.join()) {
        Ok(()) => r.add(
            Verdict::Info,
            "片付け",
            format!("Windows Hello の鍵 {name} を削除しました"),
        ),
        Err(e) => r.add(
            Verdict::Error,
            "片付け",
            win_err(&format!("{name} を消せない: DeleteAsync"), &e),
        ),
    }
}

/// #22 の確かめで `serk-win-agent` が作った解錠用の鍵（`serk-win-agent-unlock-v1`）を消す。
///
/// この鍵は、普段使いのエージェント（`%LOCALAPPDATA%\serk\agent`）のアンロック鍵も守っている。
/// 消すと、そのフォルダの `unlock-key.dpapi` を取り出せなくなるので、そのフォルダにアンロック鍵が
/// あるときは消さない。
pub fn delete_agent_key(r: &mut Report) {
    let real = std::env::var_os("LOCALAPPDATA").map(|base| {
        std::path::PathBuf::from(base)
            .join("serk")
            .join("agent")
            .join("unlock-key.dpapi")
    });
    match real {
        None => r.add(Verdict::Error, "片付け", "環境変数 LOCALAPPDATA がありません"),
        Some(p) if p.exists() => r.add(
            Verdict::Error,
            "片付け",
            format!(
                "普段使いのエージェントのアンロック鍵（{}）があるので、{AGENT_KEY_NAME} は消しません。普段使いのエージェントがこの鍵を使っています",
                p.display()
            ),
        ),
        Some(_) => delete_named_key(r, AGENT_KEY_NAME),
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
    let Some(certs) = split_der_certificates(&chain) else {
        return r.add(
            Verdict::Info,
            "6-3",
            format!(
                "証明書の並びを DER の証明書の連なりとして読めない（先頭のバイト 0x{:02x}）",
                chain.first().copied().unwrap_or(0)
            ),
        );
    };
    r.add(
        Verdict::Info,
        "6-3",
        format!("証明書の並びは DER の証明書 {} 枚", certs.len()),
    );
    verify_chain(r, &certs);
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

/// 証明書をメモリのストアに入れ、先頭の証明書から Windows の信頼する証明書までの並びを作らせる。
fn verify_chain(r: &mut Report, certs: &[&[u8]]) {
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
        if !leaf.is_null() {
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
                            "先頭の証明書からのチェーン：TrustStatus.dwErrorStatus = 0x{status:08x}（0 なら Windows の信頼する証明書までつながる。0x20 は信頼されていないルート）"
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
            let _ = CertFreeCertificateContext(Some(leaf));
        }
        let _ = CertCloseStore(Some(store), 0);
    }
}
