//! テスト用の [`Platform`]。保存先をメモリに置き、保存の失敗と承認の結果を差し替えられる。
use std::sync::Arc;

use super::*;
use crate::sealed::generate_unlock_key;

/// 署名の鍵を持つサービスの ID。
pub(super) const SERVICE_ID: &str = "0123456789abcdef0123456789abcdef";

pub(super) type Hook = Box<dyn FnOnce() + Send>;

#[derive(Default)]
pub(super) struct MockState {
    pub(super) creators: std::collections::BTreeMap<String, serk_core::creator::CreatorSigningKey>,
    pub(super) creator_setups: Vec<CreatorSetup>,
    pub(super) creator_setup_sources: Vec<(CreatorServiceAccount, CreatorSetupSource)>,
    pub(super) checkpoints:
        std::collections::BTreeMap<(String, String, String), CreatorRegistryPin>,
    pub(super) approvals: Vec<Approval>,
    /// `approvals` に無くても、すべて承認する。
    pub(super) approve_all: bool,
    pub(super) prompts: Vec<PromptText>,
    pub(super) unlock_calls: usize,
    pub(super) sealed: Option<SealedFile>,
    pub(super) key_records: Option<SealedRecords>,
    pub(super) creator_key_states: Option<crate::creator_key_states::SealedCreatorKeyStates>,
    pub(super) checkpoint_sources:
        Option<crate::creator_checkpoint_source::SealedCheckpointSources>,
    pub(super) fail_checkpoint_sources_save: bool,
    pub(super) fail_key_states_save: bool,
    pub(super) pairing_numbers: PairingNumbers,
    pub(super) vault_names: crate::vault_names::VaultNames,
    pub(super) fail_names_save: bool,
    pub(super) fail_numbers_load: bool,
    pub(super) fail_numbers_save: bool,
    pub(super) fail_pairing_save: bool,
    /// `save_web_pairing`・`save_pairing_numbers` が成功した順（`"pairing"`・`"numbers"`）。
    pub(super) pair_log: Vec<&'static str>,
    pub(super) policy_mac: Option<Vec<u8>>,
    pub(super) saves: usize,
    pub(super) fail_save: bool,
    pub(super) fail_load: bool,
    pub(super) fail_records_save: bool,
    pub(super) fail_records_load: bool,
    /// 保存に成功した順（`"keys"`・`"records"`）。
    pub(super) save_log: Vec<&'static str>,
    /// 署名鍵の状態登録に伴う保存順（`"revocations"`・`"states"`・`"checkpoint"`・`"records"`・`"keys"`）。
    pub(super) state_save_log: Vec<&'static str>,
    pub(super) on_unlock: Option<Hook>,
    pub(super) on_approve: Option<Hook>,
    /// `save_policy` で書いた版番号と本文。
    pub(super) policy: Option<(u64, Vec<u8>)>,
    pub(super) fail_policy_save: bool,
    pub(super) web_pairs: std::collections::BTreeMap<String, serk_core::local_transfer::PairingKey>,
}

#[derive(Clone)]
pub(super) struct Mock {
    pub(super) luk: UnlockKey,
    pub(super) state: Arc<Mutex<MockState>>,
}

impl Mock {
    pub(super) fn new() -> Self {
        Self {
            luk: generate_unlock_key().unwrap(),
            state: Arc::new(Mutex::new(MockState::default())),
        }
    }
    pub(super) fn st(&self) -> MutexGuard<'_, MockState> {
        self.state.lock().unwrap()
    }
}

impl Mock {
    /// 預けた鍵と記録の `key_id` を `from` から `to` に替える（前の版が付けた ID で預けた状態にする）。
    /// 解錠し直すと使われる。鍵が無ければ `false`。
    pub(super) fn rename_key(&self, from: &str, to: &str) -> bool {
        use crate::key_records::record_mac;
        let mut st = self.st();
        let Some(file) = st.sealed.as_mut() else {
            return false;
        };
        let Some(entry) = file.keys.remove(from) else {
            return false;
        };
        let key = crate::sealed::unseal(&self.luk, from, &entry).unwrap();
        let moved = crate::sealed::seal(&self.luk, to, &entry.vault_id, &key).unwrap();
        file.keys.insert(to.to_owned(), moved);
        if let Some(sealed) = st.key_records.take() {
            let mut records = sealed.open(&self.luk).unwrap();
            if let Some(mut record) = records.records.remove(from) {
                record.mac = B64.encode(record_mac(&self.luk, to, &record.vault_id, &key));
                records.records.insert(to.to_owned(), record);
            }
            st.key_records = Some(records.seal(&self.luk).unwrap());
        }
        true
    }
}

impl Platform for Mock {
    fn obtain_unlock_key(&self) -> Result<UnlockKey, PlatformError> {
        let hook = {
            let mut st = self.st();
            st.unlock_calls += 1;
            st.on_unlock.take()
        };
        if let Some(h) = hook {
            h();
        }
        Ok(self.luk.clone())
    }
    fn creator_signing_key(
        &self,
        account_id: &str,
    ) -> Result<(CreatorSigningKey, String), PlatformError> {
        let state = self.st();
        let key = state
            .creators
            .get(account_id)
            .ok_or_else(|| PlatformError::new(ErrorCode::NotFound, "署名鍵がありません"))?;
        Ok((
            CreatorSigningKey::from_slice(key.seed()).unwrap(),
            SERVICE_ID.into(),
        ))
    }

    fn load_creator_setup(
        &self,
        account: &CreatorServiceAccount,
    ) -> Result<Option<CreatorSetup>, PlatformError> {
        Ok(self
            .st()
            .creator_setups
            .iter()
            .find(|setup| setup.service_account() == *account)
            .cloned())
    }

    fn save_creator_setup(&self, setup: &CreatorSetup) -> Result<(), PlatformError> {
        self.st()
            .creator_setups
            .retain(|old| old.service_account() != setup.service_account());
        self.st().creator_setups.push(setup.clone());
        Ok(())
    }

    fn load_creator_setup_source(
        &self,
        account: &CreatorServiceAccount,
    ) -> Result<Option<CreatorSetupSource>, PlatformError> {
        Ok(self
            .st()
            .creator_setup_sources
            .iter()
            .find(|(owner, _)| owner == account)
            .map(|(_, source)| source.clone()))
    }

    fn save_creator_setup_source(
        &self,
        account: &CreatorServiceAccount,
        source: &CreatorSetupSource,
    ) -> Result<(), PlatformError> {
        let mut st = self.st();
        st.creator_setup_sources
            .retain(|(owner, _)| owner != account);
        st.creator_setup_sources
            .push((account.clone(), source.clone()));
        Ok(())
    }

    fn creator_enrollment(
        &self,
        account_id: &str,
        nonce: &[u8; 32],
        create: bool,
    ) -> Result<CreatorEnrollment, PlatformError> {
        let mut state = self.st();
        if create {
            state
                .creators
                .entry(account_id.into())
                .or_insert_with(|| serk_core::creator::CreatorSigningKey::generate().unwrap());
        }
        let key = state
            .creators
            .get(account_id)
            .ok_or_else(|| PlatformError::new(ErrorCode::NotFound, "署名鍵がありません"))?;
        Ok(CreatorEnrollment {
            signer_id: key.signer_id(),
            service_id: SERVICE_ID.into(),
            public_key: key.public_key(),
            proof: key.prove_possession(account_id, nonce).unwrap(),
        })
    }
    fn load_creator_checkpoint(
        &self,
        scope: &Scope,
    ) -> Result<Option<CreatorRegistryPin>, PlatformError> {
        let identity = (
            scope.origin.clone(),
            scope.account_id.clone(),
            scope.account_key_id.clone(),
        );
        Ok(self.st().checkpoints.get(&identity).cloned())
    }
    fn save_creator_checkpoint(
        &self,
        scope: &Scope,
        pin: &CreatorRegistryPin,
    ) -> Result<(), PlatformError> {
        let identity = (
            scope.origin.clone(),
            scope.account_id.clone(),
            scope.account_key_id.clone(),
        );
        let mut st = self.st();
        st.checkpoints.insert(identity, pin.clone());
        st.state_save_log.push("checkpoint");
        Ok(())
    }
    fn load_creator_checkpoint_sources(
        &self,
    ) -> Result<Option<crate::creator_checkpoint_source::SealedCheckpointSources>, PlatformError>
    {
        Ok(self.st().checkpoint_sources.clone())
    }
    fn save_creator_checkpoint_sources(
        &self,
        sources: &crate::creator_checkpoint_source::SealedCheckpointSources,
    ) -> Result<(), PlatformError> {
        let mut st = self.st();
        if st.fail_checkpoint_sources_save {
            return Err(PlatformError::new(ErrorCode::Internal, "disk full"));
        }
        st.checkpoint_sources = Some(sources.clone());
        Ok(())
    }
    fn approve(&self, prompt: &PromptText) -> Result<Approval, PlatformError> {
        let hook = self.st().on_approve.take();
        if let Some(h) = hook {
            h();
        }
        let mut st = self.st();
        st.prompts.push(prompt.clone());
        if st.approve_all {
            Ok(Approval::Approved { timed: false })
        } else if st.approvals.is_empty() {
            Ok(Approval::Denied(DenyReason::Rejected))
        } else {
            Ok(st.approvals.remove(0))
        }
    }
    fn load_sealed(&self) -> Result<Option<SealedFile>, PlatformError> {
        let st = self.st();
        if st.fail_load {
            return Err(PlatformError::new(ErrorCode::Internal, "keys.json: broken"));
        }
        Ok(st.sealed.clone())
    }
    fn save_sealed(&self, file: &SealedFile) -> Result<(), PlatformError> {
        let mut st = self.st();
        if st.fail_save {
            return Err(PlatformError::new(ErrorCode::Internal, "disk full"));
        }
        st.sealed = Some(file.clone());
        st.saves += 1;
        st.save_log.push("keys");
        st.state_save_log.push("keys");
        Ok(())
    }
    fn load_key_records(&self) -> Result<Option<SealedRecords>, PlatformError> {
        let st = self.st();
        if st.fail_records_load {
            return Err(PlatformError::new(
                ErrorCode::Internal,
                "key-records.json: broken",
            ));
        }
        Ok(st.key_records.clone())
    }
    fn save_key_records(&self, records: &SealedRecords) -> Result<(), PlatformError> {
        let mut st = self.st();
        if st.fail_records_save {
            return Err(PlatformError::new(ErrorCode::Internal, "disk full"));
        }
        st.key_records = Some(records.clone());
        st.save_log.push("records");
        st.state_save_log.push("records");
        Ok(())
    }
    fn load_creator_key_states(
        &self,
    ) -> Result<Option<crate::creator_key_states::SealedCreatorKeyStates>, PlatformError> {
        Ok(self.st().creator_key_states.clone())
    }

    fn save_creator_revocations(
        &self,
        states: &crate::creator_key_states::SealedCreatorKeyStates,
    ) -> Result<(), PlatformError> {
        let mut st = self.st();
        if st.fail_key_states_save {
            return Err(PlatformError::new(ErrorCode::Internal, "disk full"));
        }
        st.creator_key_states = Some(states.clone());
        st.state_save_log.push("revocations");
        Ok(())
    }

    fn save_creator_key_states(
        &self,
        states: &crate::creator_key_states::SealedCreatorKeyStates,
    ) -> Result<(), PlatformError> {
        let mut st = self.st();
        if st.fail_key_states_save {
            return Err(PlatformError::new(ErrorCode::Internal, "disk full"));
        }
        st.creator_key_states = Some(states.clone());
        st.state_save_log.push("states");
        Ok(())
    }

    fn load_web_pairing(
        &self,
        slot: &str,
    ) -> Result<Option<serk_core::local_transfer::PairingKey>, PlatformError> {
        Ok(self
            .st()
            .web_pairs
            .get(slot)
            .map(|key| serk_core::local_transfer::PairingKey::from_slice(key.as_bytes()).unwrap()))
    }

    fn save_web_pairing(
        &self,
        slot: &str,
        key: &serk_core::local_transfer::PairingKey,
    ) -> Result<(), PlatformError> {
        let mut st = self.st();
        if st.fail_pairing_save {
            return Err(PlatformError::new(ErrorCode::Internal, "disk full"));
        }
        st.web_pairs.insert(
            slot.to_owned(),
            serk_core::local_transfer::PairingKey::from_slice(key.as_bytes()).unwrap(),
        );
        st.pair_log.push("pairing");
        Ok(())
    }

    fn load_pairing_numbers(&self) -> Result<PairingNumbers, PlatformError> {
        let st = self.st();
        if st.fail_numbers_load {
            return Err(PlatformError::new(ErrorCode::Internal, "numbers: broken"));
        }
        Ok(st.pairing_numbers.clone())
    }

    fn save_pairing_numbers(&self, numbers: &PairingNumbers) -> Result<(), PlatformError> {
        let mut st = self.st();
        if st.fail_numbers_save {
            return Err(PlatformError::new(ErrorCode::Internal, "disk full"));
        }
        st.pairing_numbers = numbers.clone();
        st.pair_log.push("numbers");
        Ok(())
    }

    fn load_vault_names(&self) -> Result<crate::vault_names::VaultNames, PlatformError> {
        Ok(self.st().vault_names.clone())
    }

    fn save_vault_names(
        &self,
        names: &crate::vault_names::VaultNames,
    ) -> Result<(), PlatformError> {
        let mut st = self.st();
        if st.fail_names_save {
            return Err(PlatformError::new(ErrorCode::Internal, "disk full"));
        }
        st.vault_names = names.clone();
        Ok(())
    }

    fn list_web_pairing_slots(&self, scope: &str) -> Result<Vec<String>, PlatformError> {
        let prefix = format!("{scope}-");
        Ok(self
            .st()
            .web_pairs
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect())
    }

    fn load_policy_mac(&self) -> Result<Option<Vec<u8>>, PlatformError> {
        Ok(self.st().policy_mac.clone())
    }
    fn save_policy_mac(&self, file: &[u8]) -> Result<(), PlatformError> {
        self.st().policy_mac = Some(file.to_vec());
        Ok(())
    }
    fn save_policy(&self, version: u64, body: &[u8]) -> Result<(), PlatformError> {
        let mut st = self.st();
        if st.fail_policy_save {
            return Err(PlatformError::new(ErrorCode::Internal, "disk full"));
        }
        st.policy = Some((version, body.to_vec()));
        Ok(())
    }
}
