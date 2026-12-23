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
    pub receipt_public_key: String,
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

/// Vault の作成を常駐サービスに頼む要求。Vault の ID は、常駐サービスが作って応答で返す（ADR 0020）。
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewVaultRequest {
    pub setup: CreatorSetup,
    /// 呼び出し側の乱数。中断した作成を再開するときの目印だけに使う。
    pub request_id: String,
    pub name: String,
    pub description: String,
}

impl Drop for NewVaultRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.name.zeroize();
        self.description.zeroize();
    }
}

impl core::fmt::Debug for NewVaultRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NewVaultRequest")
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

pub fn valid_vault_text(name: &str, description: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 128
        && !name.chars().any(char::is_control)
        && description.len() <= 4096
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

const RECEIPT_DOMAIN: &[u8] = b"serk/v1/vault-creation-receipt\0";
const RECEIPT_KEY_DOMAIN: &[u8] = b"serk/v1/vault-creation-receipt-key\0";

/// サーバが、データベースで確定した新規 Vault の確認にだけ使う署名鍵。
pub struct VaultReceiptKey(ed25519_dalek::SigningKey);

impl VaultReceiptKey {
    pub fn derive(server_secret: &[u8; 32]) -> crate::error::Result<Self> {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        hkdf::Hkdf::<sha2::Sha256>::new(None, server_secret)
            .expand(RECEIPT_KEY_DOMAIN, seed.as_mut())
            .map_err(|_| crate::error::Error::KeyDerivation)?;
        Ok(Self(ed25519_dalek::SigningKey::from_bytes(&seed)))
    }

    pub fn public_key(&self) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.0.verifying_key().as_bytes())
    }

    pub fn issue(
        &self,
        account_id: &str,
        generation: i64,
        draft: &CreatedVault,
    ) -> crate::error::Result<String> {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;
        let message = receipt_message(account_id, generation, draft)?;
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(self.0.sign(&message).to_bytes()))
    }
}

/// 初回設定で控えたサーバの公開鍵で、Vault の確定を照合する。
pub struct VaultReceiptVerifier(ed25519_dalek::VerifyingKey);

impl VaultReceiptVerifier {
    pub fn parse(public_key: &str) -> crate::error::Result<Self> {
        ed25519_dalek::VerifyingKey::from_bytes(&decode_receipt(public_key)?)
            .map(Self)
            .map_err(|_| crate::error::Error::MalformedPayload)
    }

    pub fn verify(
        &self,
        account_id: &str,
        generation: i64,
        draft: &CreatedVault,
        signature: &str,
    ) -> crate::error::Result<()> {
        let message = receipt_message(account_id, generation, draft)?;
        let signature = ed25519_dalek::Signature::from_bytes(&decode_receipt(signature)?);
        self.0
            .verify_strict(&message, &signature)
            .map_err(|_| crate::error::Error::Decryption)
    }
}

fn decode_receipt<const N: usize>(value: &str) -> crate::error::Result<[u8; N]> {
    use base64::Engine as _;
    if value.len() != (N * 4).div_ceil(3) {
        return Err(crate::error::Error::MalformedPayload);
    }
    let mut target = [0; N];
    let size = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode_slice(value, &mut target)
        .map_err(|_| crate::error::Error::MalformedPayload)?;
    if size != N {
        return Err(crate::error::Error::MalformedPayload);
    }
    Ok(target)
}

fn receipt_message(
    account_id: &str,
    generation: i64,
    draft: &CreatedVault,
) -> crate::error::Result<Vec<u8>> {
    if generation <= 0 {
        return Err(crate::error::Error::MalformedPayload);
    }
    let mut bytes = RECEIPT_DOMAIN.to_vec();
    serde_json::to_writer(&mut bytes, &(account_id, generation, draft))
        .map_err(|_| crate::error::Error::MalformedPayload)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::vault_creation as v;

    #[test]
    fn vault_creation_receipt_matches_golden_vector() {
        let draft = serde_json::from_str(v::DRAFT).unwrap();
        let key = VaultReceiptKey::derive(&v::SERVER_SECRET).unwrap();
        assert_eq!(key.public_key(), v::PUBLIC_KEY);
        assert_eq!(
            key.issue(v::ACCOUNT_ID, v::GENERATION, &draft).unwrap(),
            v::RECEIPT
        );
        let verifier = VaultReceiptVerifier::parse(v::PUBLIC_KEY).unwrap();
        verifier
            .verify(v::ACCOUNT_ID, v::GENERATION, &draft, v::RECEIPT)
            .unwrap();
        assert!(
            verifier
                .verify(v::ACCOUNT_ID, v::GENERATION + 1, &draft, v::RECEIPT)
                .is_err()
        );
    }
}
