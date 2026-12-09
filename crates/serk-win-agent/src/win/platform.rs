//! [`Platform`] の Windows 実装：Windows Hello・DPAPI・データのフォルダ。
//!
//! データのフォルダ（既定は `%LOCALAPPDATA%\serk\agent`）に置くもの：
//!
//! | ファイル | 中身 |
//! |---|---|
//! | `policy.json` | Vault 単位の段階承認ポリシー（人が書く。無ければ既定値） |
//! | `unlock-key.dpapi` | DPAPI で保護したアンロック鍵 |
//! | `keys.json` | アンロック鍵で封印した鍵（`store_key` の `persist: true`） |
//! | `policy.mac` | `policy.json` の MAC（`approve_policy` で書く。無い・合わないと全 Vault を都度承認） |
//! | `agent.lock` | 同じフォルダで 2 つのエージェントを動かさないための排他（開いたまま持つ） |

use std::fs;
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use windows::Win32::Foundation::HWND;

use zeroize::Zeroizing;

use super::confirm::{self, Outcome};
use super::{dpapi, hello};
use crate::engine::{ConfirmText, PromptText};
use crate::policy::UnlockMethod;
use crate::protocol::{DenyReason, ErrorCode};
use crate::sealed::{SealedFile, UnlockKey, generate_unlock_key, unlock_key_from_slice};
use crate::service::{Approval, Platform, PlatformError};

pub const POLICY_FILE: &str = "policy.json";
pub const UNLOCK_KEY_FILE: &str = "unlock-key.dpapi";
pub const SEALED_FILE: &str = "keys.json";
pub const POLICY_MAC_FILE: &str = "policy.mac";
pub const LOCK_FILE: &str = "agent.lock";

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

/// データのフォルダを、このプロセスだけが使えるように押さえる。
///
/// `agent.lock` を共有なし（share mode 0）で開いたまま持つ。パイプ名だけを変えて 2 つ目の
/// エージェントを起動しても、同じフォルダの `keys.json` を互いに上書きしないようにするため。
/// 返したファイルを閉じる（プロセスが終わる）まで、ほかのプロセスは開けない。
pub fn lock_data_dir(dir: &Path) -> Result<fs::File, String> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    fs::create_dir_all(dir).map_err(|e| format!("create data dir: {e}"))?;
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(dir.join(LOCK_FILE))
        .map_err(|e| {
            if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                "同じデータのフォルダを、別のエージェントが使っています".to_string()
            } else {
                format!("open {LOCK_FILE}: {e}")
            }
        })
}

/// データのフォルダの既定値。
pub fn default_data_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set")?;
    Ok(PathBuf::from(base).join("serk").join("agent"))
}

/// 解錠の本人確認（`consent` 方式）のダイアログに出す文面。
const UNLOCK_MESSAGE: &str = "serk: エージェントを解錠します";

/// 確認のウィンドウが閉じた理由を、応答の理由にする。
fn deny_reason(closed: &str) -> DenyReason {
    match closed {
        "timeout" => DenyReason::Timeout,
        _ => DenyReason::Rejected,
    }
}

/// 確認のウィンドウを出し、承認のボタンが押されたら `verify`（本人確認）を呼ぶ。
///
/// 戻り値の外側の `Err` は本人確認の失敗、内側の `Err` は確認のウィンドウで拒否された・時間切れ・
/// ウィンドウを出せなかった（理由）。確認のウィンドウを出せなかったときは、範囲を選ぶ必要が無い
/// （`text.timed_label` が無い）ときだけ親なしで本人確認する（今回のみの許可として）。時間付きを提示するときは、利用者が範囲を
/// 選べないので拒否する（前のメッセージボックスの選択画面を出せなかったときと同じ）。
fn confirm_then<T, F>(text: &ConfirmText, verify: F) -> Result<Result<T, DenyReason>, PlatformError>
where
    T: Send + 'static,
    F: FnOnce(Option<HWND>, bool) -> Result<T, PlatformError> + Send + 'static,
{
    // 確認のウィンドウを出せなかったときのために、本人確認の関数を取り戻せるようにしておく
    let slot = Arc::new(Mutex::new(Some(verify)));
    let in_window = Arc::clone(&slot);
    let shown = confirm::confirm(text, move |hwnd, timed| {
        let verify = in_window.lock().ok().and_then(|mut v| v.take());
        match verify {
            Some(verify) => verify(Some(hwnd), timed),
            None => Err(internal("本人確認の関数がありません")),
        }
    });
    match shown {
        Ok(Outcome::Approved { result, .. }) => result.map(Ok),
        Ok(Outcome::Denied("worker_failed")) => {
            Err(internal("本人確認のスレッドを起動できませんでした"))
        }
        Ok(Outcome::Denied(closed)) => Ok(Err(deny_reason(closed))),
        Err(e) if text.timed_label.is_some() => {
            eprintln!("serk-win-agent: 確認のウィンドウを出せないので、承認しません: {e}");
            Ok(Err(DenyReason::NoWindow))
        }
        Err(e) => {
            eprintln!(
                "serk-win-agent: 確認のウィンドウを出せません（親なしで本人確認します）: {e}"
            );
            let verify = slot.lock().ok().and_then(|mut v| v.take());
            match verify {
                Some(verify) => verify(None, false).map(Ok),
                None => Err(internal("本人確認の関数がありません")),
            }
        }
    }
}

pub struct WinPlatform {
    data_dir: PathBuf,
    method: UnlockMethod,
    sid: String,
    /// 解錠に使う Windows Hello の鍵の名前（既定は [`hello::KEY_NAME`]）。
    key_name: String,
}

impl WinPlatform {
    pub fn new(data_dir: PathBuf, method: UnlockMethod, sid: String, key_name: String) -> Self {
        Self {
            data_dir,
            method,
            sid,
            key_name,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.data_dir.join(name)
    }
}

impl Platform for WinPlatform {
    fn obtain_unlock_key(&self) -> Result<UnlockKey, PlatformError> {
        // 1. 確認のウィンドウを出し、利用者が［解錠］を押したら Windows Hello で本人確認する
        let method = self.method;
        let sid = self.sid.clone();
        let key_name = self.key_name.clone();
        let verify =
            move |owner: Option<HWND>| -> Result<Option<Zeroizing<[u8; 32]>>, PlatformError> {
                match method {
                    UnlockMethod::KeyCredential => Ok(Some(
                        hello::key_credential_secret(&sid, &key_name, owner)?.0,
                    )),
                    UnlockMethod::Consent => match hello::consent(owner, UNLOCK_MESSAGE)? {
                        Approval::Approved { .. } => Ok(None),
                        Approval::Denied(r) => Err(PlatformError::denied(r)),
                    },
                }
            };
        let entropy = match confirm_then(&ConfirmText::unlock(), move |hwnd, _| verify(hwnd))? {
            Ok(entropy) => entropy,
            Err(reason) => return Err(PlatformError::denied(reason)),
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
                             {UNLOCK_KEY_FILE} をバックアップから戻すか、{UNLOCK_KEY_FILE} と {SEALED_FILE} と \
                             {POLICY_MAC_FILE} を退避すると、次の解錠で作り直します（預けた鍵は預け直しが要ります）"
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
                // 封印した鍵が残っているのにアンロック鍵だけが無いときは、作り直さない。
                // 作り直すと、残っている鍵を二度と復号できなくなるため
                if self.path(SEALED_FILE).exists() {
                    return Err(PlatformError::new(
                        ErrorCode::UnlockKeyUnavailable,
                        format!(
                            "{SEALED_FILE} があるのに {UNLOCK_KEY_FILE} がありません。\
                             {UNLOCK_KEY_FILE} をバックアップから戻すか、{SEALED_FILE} を退避してから解錠し直してください"
                        ),
                    ));
                }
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

    fn approve(&self, prompt: &PromptText) -> Result<Approval, PlatformError> {
        // 確認のウィンドウで中身を出して範囲を選ばせ（既定のボタンは拒否）、承認のボタンが
        // 押されたら、そのウィンドウを親にして本人確認する
        let text = prompt.clone();
        match confirm_then(&prompt.confirm_text(), move |owner, timed| {
            hello::consent(owner, &text.message(timed)).map(|a| (a, timed))
        })? {
            Ok((Approval::Approved { .. }, timed)) => Ok(Approval::Approved { timed }),
            Ok((denied, _)) => Ok(denied),
            Err(reason) => Ok(Approval::Denied(reason)),
        }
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

    fn load_policy_mac(&self) -> Result<Option<Vec<u8>>, PlatformError> {
        match fs::read(self.path(POLICY_MAC_FILE)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(internal(format!("read {POLICY_MAC_FILE}: {e}"))),
        }
    }

    fn save_policy_mac(&self, file: &[u8]) -> Result<(), PlatformError> {
        fs::create_dir_all(&self.data_dir)
            .map_err(|e| internal(format!("create data dir: {e}")))?;
        write_atomic(&self.path(POLICY_MAC_FILE), file).map_err(internal)
    }
}
