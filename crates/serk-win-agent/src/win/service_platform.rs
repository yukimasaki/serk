//! [`Platform`] のサービスモードの実装：利用者のフォルダ（`%ProgramData%\serk\agent\<SID>\`）と DPAPI。
//!
//! 承認は [`crate::service::Service`] が署名で確かめるので、ここでは画面を出さない（ADR 0011 の 3）。
//! アンロック鍵は、サービスのアカウント（`NT SERVICE\serk-agent`）の DPAPI で守る。
//! `CRYPTPROTECT_LOCAL_MACHINE` もエントロピーも付けない（ADR 0011 の 5）。DPAPI の暗号文に利用者が
//! 触れられないことが守りになる。

use std::path::PathBuf;

use super::{dpapi, svcdir};
use crate::engine::PromptText;
use crate::protocol::ErrorCode;
use crate::sealed::{SealedFile, UnlockKey, generate_unlock_key, unlock_key_from_slice};
use crate::service::{Approval, Platform, PlatformError};
use crate::svcdata::{
    POLICY_FILE, POLICY_VERSION_FILE, SEALED_FILE, UNLOCK_KEY_FILE, decode_service_unlock_key,
    encode_policy_version, encode_service_unlock_key,
};

fn internal(m: impl Into<String>) -> PlatformError {
    PlatformError::new(ErrorCode::Internal, m)
}

pub struct ServicePlatform {
    /// 確かめた利用者のフォルダ。
    dir: PathBuf,
    /// `NT SERVICE\serk-agent` の SID（ファイルの所有者と DACL を確かめるのに使う）。
    service_sid: String,
}

impl ServicePlatform {
    pub fn new(dir: PathBuf, service_sid: String) -> Self {
        Self { dir, service_sid }
    }

    fn read(&self, name: &str) -> Result<Option<Vec<u8>>, PlatformError> {
        svcdir::read_file(&self.dir, name, &self.service_sid).map_err(internal)
    }

    fn write(&self, name: &str, data: &[u8]) -> Result<(), PlatformError> {
        svcdir::write_file(&self.dir, name, data, &self.service_sid).map_err(internal)
    }
}

impl Platform for ServicePlatform {
    /// 署名を確かめたあとに呼ばれる。画面は出さない。
    fn obtain_unlock_key(&self) -> Result<UnlockKey, PlatformError> {
        let unavailable = |m: &str| {
            PlatformError::new(
                ErrorCode::UnlockKeyUnavailable,
                format!(
                    "{m}。管理者が {UNLOCK_KEY_FILE} をバックアップから戻すか、{UNLOCK_KEY_FILE} と {SEALED_FILE} を退避すると、次の解錠で作り直します（預けた鍵は預け直しが要ります）"
                ),
            )
        };
        match self.read(UNLOCK_KEY_FILE)? {
            Some(bytes) => {
                let blob = decode_service_unlock_key(&bytes)
                    .ok_or_else(|| unavailable("アンロック鍵のファイルの形式が違います"))?;
                let plain = dpapi::unprotect(blob, None)
                    .map_err(|_| unavailable("アンロック鍵を復号できません"))?;
                unlock_key_from_slice(&plain)
                    .map_err(|_| unavailable("アンロック鍵の長さが違います"))
            }
            None => {
                // 封印した鍵が残っているのにアンロック鍵だけが無いときは、作り直さない
                // （残っている鍵を二度と復号できなくなるため）
                if self.read(SEALED_FILE)?.is_some() {
                    return Err(unavailable(&format!(
                        "{SEALED_FILE} があるのに {UNLOCK_KEY_FILE} がありません"
                    )));
                }
                let key = generate_unlock_key().map_err(|e| internal(e.to_string()))?;
                let blob = dpapi::protect(key.as_slice(), None).map_err(internal)?;
                self.write(UNLOCK_KEY_FILE, &encode_service_unlock_key(&blob))?;
                Ok(key)
            }
        }
    }

    fn approve(&self, _prompt: &PromptText) -> Result<Approval, PlatformError> {
        // サービスモードの Service は署名で承認を確かめ、これを呼ばない
        Err(internal("サービスモードでは画面で承認を取りません"))
    }

    fn load_sealed(&self) -> Result<Option<SealedFile>, PlatformError> {
        match self.read(SEALED_FILE)? {
            Some(bytes) => SealedFile::from_json(&bytes)
                .map(Some)
                .map_err(|e| internal(format!("{SEALED_FILE}: {e}"))),
            None => Ok(None),
        }
    }

    fn save_sealed(&self, file: &SealedFile) -> Result<(), PlatformError> {
        self.write(SEALED_FILE, &file.to_json())
    }

    /// サービスモードはポリシーの MAC を使わない。
    fn load_policy_mac(&self) -> Result<Option<Vec<u8>>, PlatformError> {
        Ok(None)
    }

    fn save_policy_mac(&self, _file: &[u8]) -> Result<(), PlatformError> {
        Err(internal("サービスモードではポリシーの MAC を書きません"))
    }

    /// 版番号を先に書き、そのあとに本文を書く（間で止まっても、版番号は戻らない）。
    fn save_policy(&self, version: u64, body: &[u8]) -> Result<(), PlatformError> {
        self.write(POLICY_VERSION_FILE, &encode_policy_version(version))?;
        self.write(POLICY_FILE, body)
    }
}
