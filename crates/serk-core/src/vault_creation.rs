//! Windows サービスと CLI が照合する Vault 作成の IPC データ（ADR 0020）。
use crate::creator::CreatorRegistryPin;
use crate::local_transfer::Scope;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultRecipient {
    pub key_id: String,
    pub generation: u64,
    pub public_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorSetup {
    pub scope: Scope,
    pub account_tag: String,
    pub recipient: VaultRecipient,
    pub checkpoint: CreatorRegistryPin,
    pub signer_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatedVault {
    pub id: String,
    pub account_key_id: String,
    pub key_id: String,
    pub recipient_generation: u64,
    pub encrypted_metadata: String,
    pub wrapped_key: String,
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultCreationRequest {
    pub setup: CreatorSetup,
    pub id: String,
    pub name: String,
    pub description: String,
}

impl Drop for VaultCreationRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.name.zeroize();
        self.description.zeroize();
    }
}

impl core::fmt::Debug for VaultCreationRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VaultCreationRequest")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorServiceAccount {
    pub origin: String,
    pub account_id: String,
    pub account_tag: String,
}

impl CreatorSetup {
    pub fn service_account(&self) -> CreatorServiceAccount {
        CreatorServiceAccount {
            origin: self.scope.origin.clone(),
            account_id: self.scope.account_id.clone(),
            account_tag: self.account_tag.clone(),
        }
    }
}
