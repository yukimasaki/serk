//! [`Platform`] のサービスモードの実装：利用者のフォルダ（`%ProgramData%\serk\agent\<SID>\`）と DPAPI。
//!
//! 承認は [`crate::service::Service`] が署名で確かめるので、ここでは画面を出さない（ADR 0011 の 3）。
//! アンロック鍵は、サービスのアカウント（`NT SERVICE\serk-agent`）の DPAPI で守る。
//! `CRYPTPROTECT_LOCAL_MACHINE` もエントロピーも付けない（ADR 0011 の 5）。DPAPI の暗号文に利用者が
//! 触れられないことが守りになる。

use std::path::PathBuf;

use serk_core::creator::CreatorSigningKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{dpapi, svcdir};
use crate::creator_checkpoint_source::SealedCheckpointSources;
use crate::creator_key_states::SealedCreatorKeyStates;
use crate::engine::PromptText;
use crate::key_records::{CreatorSetupSource, SealedRecords};
use crate::pairing_numbers::PairingNumbers;
use crate::protocol::ErrorCode;
use crate::sealed::{SealedFile, UnlockKey, generate_unlock_key, unlock_key_from_slice};
use crate::service::{Approval, CreatorEnrollment, Platform, PlatformError};
use crate::svcdata::VAULT_NAMES_FILE;
use crate::svcdata::{
    CREATOR_CHECKPOINT_SOURCES_FILE, CREATOR_KEY_STATES_FILE, KEY_RECORDS_FILE, POLICY_FILE,
    POLICY_VERSION_FILE, SEALED_FILE, UNLOCK_KEY_FILE, decode_service_unlock_key,
    encode_policy_version, encode_service_unlock_key, unlock_key_unavailable_guide,
};
use crate::vault_names::VaultNames;
use serk_core::creator::CreatorRegistryPin;
use serk_core::local_transfer::Scope;
use serk_core::vault_creation::{CreatorServiceAccount, CreatorSetup};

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
    fn load_creator_signer(
        &self,
        account_id: &str,
        create: bool,
    ) -> Result<(CreatorSigningKey, String), PlatformError> {
        const MAGIC: &[u8; 8] = b"SERKCSK1";
        const MAX_KEYS: usize = 64;
        let account_hash = Sha256::digest(account_id.as_bytes());
        let tag: String = account_hash
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let name = format!("creator-{tag}.dpapi");
        let entropy = Some(account_hash.as_ref());
        let mut service_id = [0; 16];
        let key = match self.read(&name)? {
            Some(blob) => {
                let plain = dpapi::unprotect(&blob, entropy).map_err(internal)?;
                let bytes = plain
                    .strip_prefix(MAGIC)
                    .filter(|bytes| bytes.len() == 48)
                    .ok_or_else(|| internal("署名鍵ファイルの形式が不正です"))?;
                service_id.copy_from_slice(&bytes[..16]);
                CreatorSigningKey::from_slice(&bytes[16..])
                    .map_err(|err| internal(err.to_string()))?
            }
            None if !create => {
                return Err(PlatformError::new(
                    ErrorCode::NotFound,
                    "署名鍵がありません",
                ));
            }
            None => {
                let mut count = 0;
                for entry in
                    std::fs::read_dir(&self.dir).map_err(|err| internal(err.to_string()))?
                {
                    let entry = entry.map_err(|err| internal(err.to_string()))?;
                    count +=
                        usize::from(entry.file_name().to_string_lossy().starts_with("creator-"));
                    if count >= MAX_KEYS {
                        return Err(internal("このサービスの署名鍵の上限に達しました"));
                    }
                }
                getrandom::getrandom(&mut service_id).map_err(|err| internal(err.to_string()))?;
                let key = CreatorSigningKey::generate().map_err(|err| internal(err.to_string()))?;
                let mut plain = Zeroizing::new([0u8; 56]);
                plain[..8].copy_from_slice(MAGIC);
                plain[8..24].copy_from_slice(&service_id);
                plain[24..].copy_from_slice(key.seed());
                let blob = dpapi::protect(plain.as_ref(), entropy).map_err(internal)?;
                self.write(&name, &blob)?;
                key
            }
        };
        let service_id = service_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok((key, service_id))
    }
}

fn checkpoint_file(scope: &Scope) -> Result<String, PlatformError> {
    let identity = serde_json::to_vec(&(&scope.origin, &scope.account_id, &scope.account_key_id))
        .map_err(|err| internal(err.to_string()))?;
    Ok(format!("checkpoint-{:x}.json", Sha256::digest(identity)))
}

fn creator_setup_file(account: &CreatorServiceAccount) -> Result<String, PlatformError> {
    let identity = serde_json::to_vec(account).map_err(|err| internal(err.to_string()))?;
    Ok(format!("create-vault-{:x}.json", Sha256::digest(identity)))
}

/// 受取先の登録が届いた経路の控え（[`CreatorSetupSource`]）のファイル。
fn creator_setup_source_file(account: &CreatorServiceAccount) -> Result<String, PlatformError> {
    let identity = serde_json::to_vec(account).map_err(|err| internal(err.to_string()))?;
    Ok(format!(
        "create-vault-source-{:x}.json",
        Sha256::digest(identity)
    ))
}

/// ペアリングのやり直しの番号のファイル（DPAPI。ペアリングの鍵と同じ守り方。名前は `web-pairing-` で
/// 始まるので、`is_secret_file` の対象になる）。
const PAIRING_NUMBERS_FILE: &str = "web-pairing-numbers.dpapi";
const VAULT_NAMES_ENTROPY: &[u8] = b"serk-win-agent/v1/vault-names";
const PAIRING_NUMBERS_ENTROPY: &[u8] = b"serk-win-agent/v1/web-pairing-numbers";

impl Platform for ServicePlatform {
    fn load_creator_setup(
        &self,
        account: &CreatorServiceAccount,
    ) -> Result<Option<CreatorSetup>, PlatformError> {
        let Some(bytes) = self.read(&creator_setup_file(account)?)? else {
            return Ok(None);
        };
        let setup: CreatorSetup = serde_json::from_slice(&bytes)
            .map_err(|_| internal("Vault 作成用の登録を読めません"))?;
        if setup.service_account() != *account {
            return Err(internal("Vault 作成用の登録が一致しません"));
        }
        Ok(Some(setup))
    }

    fn save_creator_setup(&self, setup: &CreatorSetup) -> Result<(), PlatformError> {
        let bytes = serde_json::to_vec(setup).map_err(|err| internal(err.to_string()))?;
        self.write(&creator_setup_file(&setup.service_account())?, &bytes)
    }

    fn load_creator_setup_source(
        &self,
        account: &CreatorServiceAccount,
    ) -> Result<Option<CreatorSetupSource>, PlatformError> {
        // 壊れた控えは、無いものとして扱う。登録し直すと書き直される
        Ok(self
            .read(&creator_setup_source_file(account)?)?
            .and_then(|bytes| serde_json::from_slice(&bytes).ok()))
    }

    fn save_creator_setup_source(
        &self,
        account: &CreatorServiceAccount,
        source: &CreatorSetupSource,
    ) -> Result<(), PlatformError> {
        let bytes = serde_json::to_vec(source).map_err(|err| internal(err.to_string()))?;
        self.write(&creator_setup_source_file(account)?, &bytes)
    }

    fn load_creator_checkpoint(
        &self,
        scope: &Scope,
    ) -> Result<Option<CreatorRegistryPin>, PlatformError> {
        let Some(bytes) = self.read(&checkpoint_file(scope)?)? else {
            return Ok(None);
        };
        let corrupt = || internal("署名鍵一覧のチェックポイントを読み込めません");
        let pin: CreatorRegistryPin = serde_json::from_slice(&bytes).map_err(|_| corrupt())?;
        if pin.validate().is_err()
            || pin.account_id != scope.account_id
            || pin.account_key_id != scope.account_key_id
        {
            return Err(corrupt());
        }
        Ok(Some(pin))
    }

    fn save_creator_checkpoint(
        &self,
        scope: &Scope,
        pin: &CreatorRegistryPin,
    ) -> Result<(), PlatformError> {
        let body = serde_json::to_vec(pin).map_err(|err| internal(err.to_string()))?;
        self.write(&checkpoint_file(scope)?, &body)
    }

    fn load_creator_checkpoint_sources(
        &self,
    ) -> Result<Option<SealedCheckpointSources>, PlatformError> {
        match self.read(CREATOR_CHECKPOINT_SOURCES_FILE)? {
            Some(bytes) => SealedCheckpointSources::from_json(&bytes)
                .map(Some)
                .map_err(|e| internal(format!("{CREATOR_CHECKPOINT_SOURCES_FILE}: {e}"))),
            None => Ok(None),
        }
    }

    fn save_creator_checkpoint_sources(
        &self,
        sources: &SealedCheckpointSources,
    ) -> Result<(), PlatformError> {
        let bytes = sources
            .to_json()
            .map_err(|e| internal(format!("{CREATOR_CHECKPOINT_SOURCES_FILE}: {e}")))?;
        self.write(CREATOR_CHECKPOINT_SOURCES_FILE, &bytes)
    }

    /// 署名を確かめたあとに呼ばれる。画面は出さない。
    fn obtain_unlock_key(&self) -> Result<UnlockKey, PlatformError> {
        let unavailable = |m: &str| {
            PlatformError::new(
                ErrorCode::UnlockKeyUnavailable,
                unlock_key_unavailable_guide(m),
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

    fn creator_enrollment(
        &self,
        account_id: &str,
        nonce: &[u8; 32],
        create: bool,
    ) -> Result<CreatorEnrollment, PlatformError> {
        let (key, service_id) = self.load_creator_signer(account_id, create)?;
        Ok(CreatorEnrollment {
            signer_id: key.signer_id(),
            service_id,
            public_key: key.public_key(),
            proof: key
                .prove_possession(account_id, nonce)
                .map_err(|err| internal(err.to_string()))?,
        })
    }

    fn creator_signing_key(
        &self,
        account_id: &str,
    ) -> Result<(CreatorSigningKey, String), PlatformError> {
        self.load_creator_signer(account_id, false)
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

    fn load_key_records(&self) -> Result<Option<SealedRecords>, PlatformError> {
        match self.read(KEY_RECORDS_FILE)? {
            Some(bytes) => SealedRecords::from_json(&bytes)
                .map(Some)
                .map_err(|e| internal(format!("{KEY_RECORDS_FILE}: {e}"))),
            None => Ok(None),
        }
    }

    fn save_key_records(&self, records: &SealedRecords) -> Result<(), PlatformError> {
        let bytes = records
            .to_json()
            .map_err(|e| internal(format!("{KEY_RECORDS_FILE}: {e}")))?;
        self.write(KEY_RECORDS_FILE, &bytes)
    }

    fn load_creator_key_states(&self) -> Result<Option<SealedCreatorKeyStates>, PlatformError> {
        match self.read(CREATOR_KEY_STATES_FILE)? {
            Some(bytes) => SealedCreatorKeyStates::from_json(&bytes)
                .map(Some)
                .map_err(|e| internal(format!("{CREATOR_KEY_STATES_FILE}: {e}"))),
            None => Ok(None),
        }
    }

    fn save_creator_revocations(
        &self,
        states: &SealedCreatorKeyStates,
    ) -> Result<(), PlatformError> {
        let bytes = states
            .to_json()
            .map_err(|e| internal(format!("{CREATOR_KEY_STATES_FILE}: {e}")))?;
        self.write(CREATOR_KEY_STATES_FILE, &bytes)
    }

    fn save_creator_key_states(
        &self,
        states: &SealedCreatorKeyStates,
    ) -> Result<(), PlatformError> {
        self.save_creator_revocations(states)
    }

    fn load_web_pairing(
        &self,
        slot: &str,
    ) -> Result<Option<serk_core::local_transfer::PairingKey>, PlatformError> {
        let Some(blob) = self.read(&format!("web-pairing-{slot}.dpapi"))? else {
            return Ok(None);
        };
        let plain = dpapi::unprotect(&blob, Some(slot.as_bytes())).map_err(internal)?;
        serk_core::local_transfer::PairingKey::from_slice(&plain)
            .map(Some)
            .map_err(|e| internal(e.to_string()))
    }

    fn save_web_pairing(
        &self,
        slot: &str,
        key: &serk_core::local_transfer::PairingKey,
    ) -> Result<(), PlatformError> {
        let blob = dpapi::protect(key.as_bytes(), Some(slot.as_bytes())).map_err(internal)?;
        self.write(&format!("web-pairing-{slot}.dpapi"), &blob)
    }

    fn load_pairing_numbers(&self) -> Result<PairingNumbers, PlatformError> {
        let Some(blob) = self.read(PAIRING_NUMBERS_FILE)? else {
            return Ok(PairingNumbers::default());
        };
        let plain = dpapi::unprotect(&blob, Some(PAIRING_NUMBERS_ENTROPY)).map_err(internal)?;
        PairingNumbers::from_json(&plain)
            .map_err(|e| internal(format!("{PAIRING_NUMBERS_FILE}: {e}")))
    }

    fn save_pairing_numbers(&self, numbers: &PairingNumbers) -> Result<(), PlatformError> {
        let plain = Zeroizing::new(
            numbers
                .to_json()
                .map_err(|e| internal(format!("{PAIRING_NUMBERS_FILE}: {e}")))?,
        );
        let blob =
            dpapi::protect(plain.as_slice(), Some(PAIRING_NUMBERS_ENTROPY)).map_err(internal)?;
        self.write(PAIRING_NUMBERS_FILE, &blob)
    }

    fn load_vault_names(&self) -> Result<VaultNames, PlatformError> {
        let Some(blob) = self.read(VAULT_NAMES_FILE)? else {
            return Ok(VaultNames::default());
        };
        let plain = Zeroizing::new(
            dpapi::unprotect(&blob, Some(VAULT_NAMES_ENTROPY))
                .map_err(internal)?
                .to_vec(),
        );
        VaultNames::from_json(&plain).map_err(|e| internal(format!("{VAULT_NAMES_FILE}: {e}")))
    }

    fn save_vault_names(&self, names: &VaultNames) -> Result<(), PlatformError> {
        let plain = names
            .to_json()
            .map_err(|e| internal(format!("{VAULT_NAMES_FILE}: {e}")))?;
        let blob = dpapi::protect(plain.as_slice(), Some(VAULT_NAMES_ENTROPY)).map_err(internal)?;
        self.write(VAULT_NAMES_FILE, &blob)
    }

    fn list_web_pairing_slots(&self, scope: &str) -> Result<Vec<String>, PlatformError> {
        let prefix = format!("web-pairing-{scope}-");
        let mut slots = Vec::new();
        for entry in std::fs::read_dir(&self.dir).map_err(|e| internal(e.to_string()))? {
            let entry = entry.map_err(|e| internal(e.to_string()))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some(rest) = name.strip_prefix("web-pairing-") {
                if name.starts_with(&prefix) {
                    if let Some(slot) = rest.strip_suffix(".dpapi") {
                        slots.push(slot.to_owned());
                    }
                }
            }
        }
        Ok(slots)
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
