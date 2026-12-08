//! [`Platform`] の Windows 実装：Windows Hello・DPAPI・データのフォルダ。
//!
//! データのフォルダ（既定は `%LOCALAPPDATA%\serk\agent`）に置くもの：
//!
//! | ファイル | 中身 |
//! |---|---|
//! | `policy.json` | Vault 単位の段階承認ポリシー（人が書く。無ければ既定値） |
//! | `unlock-key.dpapi` | DPAPI で保護したアンロック鍵 |
//! | `keys.json` | アンロック鍵で封印した鍵（`store_key` の `persist: true`） |

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::{dpapi, hello};
use crate::policy::UnlockMethod;
use crate::protocol::ErrorCode;
use crate::sealed::{SealedFile, UnlockKey, generate_unlock_key, unlock_key_from_slice};
use crate::service::{Approval, Platform, PlatformError};

pub const POLICY_FILE: &str = "policy.json";
pub const UNLOCK_KEY_FILE: &str = "unlock-key.dpapi";
pub const SEALED_FILE: &str = "keys.json";

/// アンロック鍵のファイルの先頭。続く 1 バイトが解錠の方式、残りが DPAPI の出力。
const UNLOCK_KEY_MAGIC: &[u8; 8] = b"SERKLUK1";

fn method_byte(m: UnlockMethod) -> u8 {
    match m {
        UnlockMethod::KeyCredential => 1,
        UnlockMethod::Consent => 2,
    }
}

fn internal(m: impl Into<String>) -> PlatformError {
    PlatformError::new(ErrorCode::Internal, m)
}

/// ファイルを、同じフォルダの一時ファイルに書いてから置き換える。
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("no parent directory")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("bad file name")?;
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let result = (|| {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("write {name}: {e}"))
}

/// データのフォルダの既定値。
pub fn default_data_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set")?;
    Ok(PathBuf::from(base).join("serk").join("agent"))
}

pub struct WinPlatform {
    data_dir: PathBuf,
    method: UnlockMethod,
    sid: String,
}

impl WinPlatform {
    pub fn new(data_dir: PathBuf, method: UnlockMethod, sid: String) -> Self {
        Self {
            data_dir,
            method,
            sid,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.data_dir.join(name)
    }
}

impl Platform for WinPlatform {
    fn obtain_unlock_key(&self) -> Result<UnlockKey, PlatformError> {
        // 1. Windows Hello で本人確認する
        let entropy: Option<Zeroizing<[u8; 32]>> = match self.method {
            UnlockMethod::KeyCredential => Some(hello::key_credential_secret(&self.sid)?.0),
            UnlockMethod::Consent => match hello::consent("serk: エージェントを解錠します")?
            {
                Approval::Approved => None,
                Approval::Denied(r) => {
                    return Err(PlatformError::new(
                        ErrorCode::Denied,
                        format!("解錠が承認されませんでした（{r}）"),
                    ));
                }
            },
        };
        let entropy = entropy.as_ref().map(|e| e.as_slice());

        // 2. DPAPI で保護したアンロック鍵を取り出す（無ければ作る）
        let path = self.path(UNLOCK_KEY_FILE);
        match fs::read(&path) {
            Ok(bytes) => {
                let unavailable = |m: &str| {
                    PlatformError::new(
                        ErrorCode::UnlockKeyUnavailable,
                        format!(
                            "{m}。Windows Hello の鍵が作り直されたか、unlock_method を変えた可能性があります。\
                             {UNLOCK_KEY_FILE} と {SEALED_FILE} を消すと、次の解錠で作り直します\
                             （預けた鍵は預け直しが要ります）"
                        ),
                    )
                };
                let body = bytes
                    .strip_prefix(UNLOCK_KEY_MAGIC.as_slice())
                    .ok_or_else(|| unavailable("アンロック鍵のファイルの形式が違います"))?;
                let (&method, blob) = body
                    .split_first()
                    .ok_or_else(|| unavailable("アンロック鍵のファイルが短すぎます"))?;
                if method != method_byte(self.method) {
                    return Err(unavailable(
                        "アンロック鍵は別の unlock_method で作られています",
                    ));
                }
                let plain = dpapi::unprotect(blob, entropy)
                    .map_err(|_| unavailable("アンロック鍵を復号できません"))?;
                unlock_key_from_slice(&plain)
                    .map_err(|_| unavailable("アンロック鍵の長さが違います"))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(&self.data_dir)
                    .map_err(|e| internal(format!("create data dir: {e}")))?;
                let key = generate_unlock_key().map_err(|e| internal(e.to_string()))?;
                let blob = dpapi::protect(key.as_slice(), entropy).map_err(internal)?;
                let mut file = UNLOCK_KEY_MAGIC.to_vec();
                file.push(method_byte(self.method));
                file.extend_from_slice(&blob);
                write_atomic(&path, &file).map_err(internal)?;
                Ok(key)
            }
            Err(e) => Err(internal(format!("read {UNLOCK_KEY_FILE}: {e}"))),
        }
    }

    fn approve(&self, message: &str) -> Result<Approval, PlatformError> {
        hello::consent(message)
    }

    fn load_sealed(&self) -> Result<Option<SealedFile>, PlatformError> {
        match fs::read(self.path(SEALED_FILE)) {
            Ok(bytes) => SealedFile::from_json(&bytes)
                .map(Some)
                .map_err(|e| internal(format!("{SEALED_FILE}: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(internal(format!("read {SEALED_FILE}: {e}"))),
        }
    }

    fn save_sealed(&self, file: &SealedFile) -> Result<(), PlatformError> {
        fs::create_dir_all(&self.data_dir)
            .map_err(|e| internal(format!("create data dir: {e}")))?;
        write_atomic(&self.path(SEALED_FILE), &file.to_json()).map_err(internal)
    }
}
