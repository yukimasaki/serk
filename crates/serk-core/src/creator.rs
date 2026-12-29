//! ADR 0020 の公開鍵ラップの作成者を認証する。
//! HPKE Base の内側の形式は維持し、外側に署名鍵 ID と署名を加える。
//! 署名と一覧の MAC は、用途ごとに分けた 8 バイト長付きの正規化バイト列に対して計算する。

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::account_encryption::{PublicVaultKeyBinding, VAULT_KEY_PREFIX};
use crate::error::{Error, Result};
use crate::hpke::hmac_sha256;
use crate::keys::{AccountKey, KEY_LEN};

const SIGNED_PREFIX: &str = "v1:creator-signed:ed25519:";
const REGISTRY_DOMAIN: &[u8] = b"serk/v1/vault-creator-registry";
const REGISTRY_KEY_LABEL: &[u8] = b"serk/v1/vault-creator-registry/mac-key";
const PROOF_DOMAIN: &[u8] = b"serk/v1/vault-creator-enrollment";
const MAX_SIGNERS: usize = 256;
const MAX_VERSION: u64 = (1 << 53) - 1;
const MAX_WRAPPED_KEY_BYTES: usize = 256;

fn valid_key_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_name(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn decode<const N: usize>(text: &str) -> Result<[u8; N]> {
    let mut out = [0; N];
    if base64::encoded_len(N, false) != Some(text.len())
        || URL_SAFE_NO_PAD.decode_slice(text, &mut out) != Ok(N)
    {
        return Err(Error::MalformedEnvelope("creator signature encoding"));
    }
    Ok(out)
}

fn public_key(encoded: &str) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(&decode(encoded)?)
        .map_err(|_| Error::MalformedEnvelope("creator public key"))?;
    if key.is_weak() {
        return Err(Error::MalformedEnvelope("creator public key"));
    }
    Ok(key)
}

/// 署名鍵の ID。公開鍵の SHA-256 の先頭 16 バイトを、小文字の 16 進にしたもの。
fn signer_id_of(key: &VerifyingKey) -> String {
    Sha256::digest(key.as_bytes())[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// 署名鍵。秘密鍵はドロップ時にゼロ化される。
pub struct CreatorSigningKey(SigningKey);

impl CreatorSigningKey {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::getrandom(seed.as_mut()).map_err(|_| Error::Random)?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    pub fn from_slice(seed: &[u8]) -> Result<Self> {
        let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::InvalidLength {
            what: "creator signing key",
            expected: 32,
        })?;
        Ok(Self(SigningKey::from_bytes(seed)))
    }

    /// サービスが DPAPI で封印する場合にだけ使う。
    pub fn seed(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn public_key(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.verifying_key().as_bytes())
    }

    pub fn signer_id(&self) -> String {
        signer_id_of(&self.0.verifying_key())
    }

    pub fn prove_possession(&self, account_id: &str, nonce: &[u8; 32]) -> Result<String> {
        let msg = enrollment_message(account_id, nonce, &self.public_key())?;
        Ok(URL_SAFE_NO_PAD.encode(self.0.sign(&msg).to_bytes()))
    }

    /// `envelope` が、この鍵で署名した、`binding` のとおりのラップかを確かめる。
    ///
    /// 確かめられるのは、このサービスがこの Vault と受取先のために作ったラップだということまで。中身の鍵と、
    /// 署名の鍵が失効していないことは分からない（ADR 0020）。
    pub fn verify_own_wrap(
        &self,
        account_key_id: &str,
        binding: &PublicVaultKeyBinding<'_>,
        envelope: &str,
    ) -> Result<()> {
        let signed = SignedVaultWrap::parse(envelope)?;
        if signed.signer_id != self.signer_id() {
            return Err(Error::Decryption);
        }
        let input = signature_input(signed.signer_id, account_key_id, binding, signed.wrapped)?;
        self.0
            .verifying_key()
            .verify_strict(&input, &signed.signature)
            .map_err(|_| Error::Decryption)
    }

    /// サービスが承認後、自身で作ったラップに署名する。
    pub fn sign_vault_wrap(
        &self,
        signer_id: &str,
        account_key_id: &str,
        binding: &PublicVaultKeyBinding<'_>,
        wrapped: &str,
    ) -> Result<String> {
        let input = signature_input(signer_id, account_key_id, binding, wrapped)?;
        let signature = self.0.sign(&input);
        Ok(format!(
            "{SIGNED_PREFIX}{signer_id}:{}:{wrapped}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ))
    }
}

fn enrollment_message(account_id: &str, nonce: &[u8; 32], public: &str) -> Result<Vec<u8>> {
    if !valid_name(account_id) {
        return Err(Error::MalformedEnvelope("creator enrollment account"));
    }
    let mut out = Vec::new();
    for bytes in [
        PROOF_DOMAIN,
        account_id.as_bytes(),
        nonce,
        public.as_bytes(),
    ] {
        field(&mut out, bytes);
    }
    Ok(out)
}

pub fn verify_enrollment_proof(
    account_id: &str,
    nonce: &[u8; 32],
    public: &str,
    proof: &str,
) -> Result<()> {
    let key = public_key(public)?;
    let msg = enrollment_message(account_id, nonce, public)?;
    key.verify_strict(&msg, &Signature::from_bytes(&decode(proof)?))
        .map_err(|_| Error::Decryption)
}

fn signature_input(
    signer_id: &str,
    account_key_id: &str,
    v: &PublicVaultKeyBinding<'_>,
    wrapped: &str,
) -> Result<Vec<u8>> {
    if !valid_key_id(signer_id)
        || !valid_key_id(account_key_id)
        || !valid_name(v.recipient.account_id)
        || v.vault_id.is_empty()
        || v.vault_id.len() > 128
        || !valid_key_id(v.recipient.key_id)
        || v.key_epoch == 0
        || v.recipient.generation == 0
        || wrapped.len() > MAX_WRAPPED_KEY_BYTES
        || !wrapped.starts_with(VAULT_KEY_PREFIX)
    {
        return Err(Error::MalformedEnvelope("creator signature binding"));
    }
    let mut out = Vec::new();
    for bytes in [
        SIGNED_PREFIX.as_bytes(),
        v.recipient.account_id.as_bytes(),
        account_key_id.as_bytes(),
        v.vault_id.as_bytes(),
        &v.key_epoch.to_be_bytes(),
        v.recipient.key_id.as_bytes(),
        &v.recipient.generation.to_be_bytes(),
        signer_id.as_bytes(),
        wrapped.as_bytes(),
    ] {
        field(&mut out, bytes);
    }
    Ok(out)
}

/// パースできても作成者は未検証。読みに使うには署名鍵一覧を検証してから `verify` に渡す。
pub struct SignedVaultWrap<'a> {
    pub signer_id: &'a str,
    pub wrapped: &'a str,
    signature: Signature,
}

impl<'a> SignedVaultWrap<'a> {
    pub fn parse(envelope: &'a str) -> Result<Self> {
        let mut fields = envelope
            .strip_prefix(SIGNED_PREFIX)
            .ok_or(Error::UnsupportedEnvelope("creator signature"))?
            .splitn(3, ':');
        let (Some(signer_id), Some(signature), Some(wrapped)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err(Error::MalformedEnvelope("creator signature parts"));
        };
        if !valid_key_id(signer_id)
            || !wrapped.starts_with(VAULT_KEY_PREFIX)
            || wrapped.len() > MAX_WRAPPED_KEY_BYTES
        {
            return Err(Error::MalformedEnvelope("creator signature fields"));
        }
        Ok(Self {
            signer_id,
            wrapped,
            signature: Signature::from_bytes(&decode(signature)?),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorSigner {
    pub signer_id: String,
    pub service_id: String,
    pub public_key: String,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorRegistry {
    pub account_id: String,
    pub account_key_id: String,
    pub version: u64,
    pub signers: Vec<CreatorSigner>,
    pub mac: String,
}

/// 信頼済みの経路で受け取った一覧、またはその一覧から更新した確認済みの版。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorRegistryPin {
    pub account_id: String,
    pub account_key_id: String,
    pub version: u64,
    pub digest: String,
}

impl CreatorRegistryPin {
    pub fn validate(&self) -> Result<()> {
        if !valid_name(&self.account_id)
            || !valid_key_id(&self.account_key_id)
            || !(1..=MAX_VERSION).contains(&self.version)
        {
            return Err(Error::MalformedEnvelope("creator checkpoint"));
        }
        decode::<32>(&self.digest)?;
        Ok(())
    }
}

impl CreatorRegistry {
    fn canonical(&self) -> Result<Vec<u8>> {
        if !valid_name(&self.account_id)
            || !valid_key_id(&self.account_key_id)
            || !(1..=MAX_VERSION).contains(&self.version)
            || self.signers.len() > MAX_SIGNERS
        {
            return Err(Error::MalformedEnvelope("creator registry identity"));
        }
        // 順序を固定して、同じ ID を含む一覧を拒否する。
        if self
            .signers
            .windows(2)
            .any(|pair| pair[0].signer_id >= pair[1].signer_id)
        {
            return Err(Error::MalformedEnvelope("creator registry order"));
        }
        let mut out = Vec::new();
        for bytes in [
            REGISTRY_DOMAIN,
            self.account_id.as_bytes(),
            self.account_key_id.as_bytes(),
            &self.version.to_be_bytes(),
            &(self.signers.len() as u64).to_be_bytes(),
        ] {
            field(&mut out, bytes);
        }
        for signer in &self.signers {
            if !valid_key_id(&signer.signer_id) || !valid_key_id(&signer.service_id) {
                return Err(Error::MalformedEnvelope("creator signer ID"));
            }
            let key = public_key(&signer.public_key)?;
            for bytes in [
                signer.signer_id.as_bytes(),
                signer.service_id.as_bytes(),
                key.as_bytes(),
                &[u8::from(signer.revoked)],
            ] {
                field(&mut out, bytes);
            }
        }
        Ok(out)
    }

    /// 新しい署名鍵を一覧に足す。足したら `true`、同じものがすでにあれば何もせずに `false`。
    /// 版と MAC は更新しない。
    ///
    /// 同じ署名鍵が別の ID で残ると、片方を失効させても使え続ける。そのため、ID が公開鍵から
    /// 計算した値と違うものと、同じ公開鍵が（失効済みでも）別の ID であるものは断る。
    /// `service_id` の重複は、同じ端末で署名鍵を交換したときに起きるので断らない。
    ///
    /// 確かめるのは足すときだけで、登録済みの一覧の検証（[`Self::verify`]）の結果は変わらない。
    pub fn register(&mut self, signer: CreatorSigner) -> Result<bool> {
        if let Some(entry) = self
            .signers
            .iter()
            .find(|entry| entry.signer_id == signer.signer_id)
        {
            return if *entry == signer {
                Ok(false)
            } else {
                Err(Error::MalformedEnvelope("creator signer conflict"))
            };
        }
        if signer_id_of(&public_key(&signer.public_key)?) != signer.signer_id {
            return Err(Error::MalformedEnvelope("creator signer ID"));
        }
        if self
            .signers
            .iter()
            .any(|entry| entry.public_key == signer.public_key)
        {
            return Err(Error::MalformedEnvelope("creator signer conflict"));
        }
        self.signers.push(signer);
        self.signers.sort_by(|a, b| a.signer_id.cmp(&b.signer_id));
        Ok(true)
    }

    /// サーバが保存前に確認できる形式。MAC の真正性は読み手が確認する。
    pub fn validate_format(&self) -> Result<()> {
        self.canonical()?;
        decode::<32>(&self.mac)?;
        Ok(())
    }

    fn compute_mac(account: &AccountKey, bytes: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let key = hmac_sha256(account.as_bytes(), &[REGISTRY_KEY_LABEL, &[1]])?;
        hmac_sha256(&key, &[bytes])
    }

    /// 信頼済みの登録経路で取得した鍵だけを含む一覧に MAC を付け、端末へ配布できる控えを返す。
    pub fn authenticate(&mut self, account: &AccountKey) -> Result<CreatorRegistryPin> {
        let bytes = self.canonical()?;
        self.mac = URL_SAFE_NO_PAD.encode(Self::compute_mac(account, &bytes)?.as_ref());
        Ok(self.pin_for(&bytes))
    }

    fn pin_for(&self, bytes: &[u8]) -> CreatorRegistryPin {
        CreatorRegistryPin {
            account_id: self.account_id.clone(),
            account_key_id: self.account_key_id.clone(),
            version: self.version,
            digest: URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)),
        }
    }

    pub fn verify(
        &self,
        account: &AccountKey,
        account_id: &str,
        account_key_id: &str,
        pin: &CreatorRegistryPin,
    ) -> Result<VerifiedCreatorRegistry<'_>> {
        if self.account_id != account_id
            || self.account_key_id != account_key_id
            || pin.account_id != account_id
            || pin.account_key_id != account_key_id
            || pin.version == 0
            || self.version < pin.version
        {
            return Err(Error::Decryption);
        }
        pin.validate()?;
        let input = self.canonical()?;
        let candidate = self.pin_for(&input);
        if candidate.version == pin.version && candidate.digest != pin.digest {
            return Err(Error::Decryption);
        }
        let tag = decode::<32>(&self.mac)?;
        if !bool::from(Self::compute_mac(account, &input)?.as_ref().ct_eq(&tag)) {
            return Err(Error::Decryption);
        }
        Ok(VerifiedCreatorRegistry {
            registry: self,
            pin: candidate,
        })
    }

    /// 一覧の内容の照合に使う。信頼済みの控えを更新する前に MAC を検証する。
    pub fn checkpoint(&self) -> Result<CreatorRegistryPin> {
        Ok(self.pin_for(&self.canonical()?))
    }

    /// この一覧で失効しているのに、`next` で失効になっていない（有効か、一覧に無い）署名鍵の ID。同じ公開鍵が
    /// 別の ID で有効なときも含む。
    ///
    /// 正しい更新では起きない。サーバは失効の取り消しと署名鍵の削除を断り、[`Self::register`] は同じ署名鍵の
    /// 登録し直しを断る。Account Key を作り直した一覧とは比べない（呼び出し側が ID を確かめる）。
    ///
    /// 版と MAC は見ない。どちらの一覧も、呼び出し側が確かめたものを渡す。
    pub fn lost_revocations(&self, next: &Self) -> Vec<&str> {
        self.signers
            .iter()
            .filter(|old| old.revoked)
            .filter(|old| {
                let mut same = next
                    .signers
                    .iter()
                    .filter(|new| {
                        new.signer_id == old.signer_id || new.public_key == old.public_key
                    })
                    .peekable();
                same.peek().is_none() || same.any(|new| !new.revoked)
            })
            .map(|old| old.signer_id.as_str())
            .collect()
    }

    /// サーバ側の整合性チェック。信頼済みとして採用するには Account Key での MAC 検証も要る。
    pub fn validate_vault_signature(
        &self,
        account_key_id: &str,
        binding: &PublicVaultKeyBinding<'_>,
        signed: &SignedVaultWrap<'_>,
    ) -> Result<()> {
        if self.account_id != binding.recipient.account_id || self.account_key_id != account_key_id
        {
            return Err(Error::Decryption);
        }
        let signer = self
            .signers
            .iter()
            .find(|signer| signer.signer_id == signed.signer_id && !signer.revoked)
            .ok_or(Error::Decryption)?;
        let input = signature_input(signed.signer_id, account_key_id, binding, signed.wrapped)?;
        public_key(&signer.public_key)?
            .verify_strict(&input, &signed.signature)
            .map_err(|_| Error::Decryption)
    }
}

pub struct VerifiedCreatorRegistry<'a> {
    registry: &'a CreatorRegistry,
    pub pin: CreatorRegistryPin,
}

impl VerifiedCreatorRegistry<'_> {
    /// MAC を確かめた一覧における、署名鍵 ID の状態。
    pub fn signer_state(&self, signer_id: &str) -> crate::local_transfer::CreatorSignerState {
        use crate::local_transfer::CreatorSignerState;

        match self
            .registry
            .signers
            .iter()
            .find(|signer| signer.signer_id == signer_id)
        {
            Some(signer) if signer.revoked => CreatorSignerState::Revoked,
            Some(_) => CreatorSignerState::Active,
            None => CreatorSignerState::Absent,
        }
    }

    pub fn verify_vault_wrap(
        &self,
        account_key_id: &str,
        binding: &PublicVaultKeyBinding<'_>,
        signed: &SignedVaultWrap<'_>,
    ) -> Result<()> {
        self.registry
            .validate_vault_signature(account_key_id, binding, signed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{
        account_encryption as v, account_key_vectors, creator as cv, decode_hex,
    };

    #[test]
    fn own_wrap_is_bound_to_the_signer_vault_and_recipient() {
        let key = CreatorSigningKey::from_slice(&[42; 32]).unwrap();
        let signed = key
            .sign_vault_wrap(
                &key.signer_id(),
                cv::ACCOUNT_KEY_ID,
                &v::VAULT,
                v::VAULT_WRAP,
            )
            .unwrap();
        key.verify_own_wrap(cv::ACCOUNT_KEY_ID, &v::VAULT, &signed)
            .unwrap();
        let other = CreatorSigningKey::from_slice(&[43; 32]).unwrap();
        assert!(
            other
                .verify_own_wrap(cv::ACCOUNT_KEY_ID, &v::VAULT, &signed)
                .is_err()
        );
        // 署名の鍵の ID だけを書き換えても通らない
        let renamed = signed.replace(&key.signer_id(), &other.signer_id());
        assert!(
            other
                .verify_own_wrap(cv::ACCOUNT_KEY_ID, &v::VAULT, &renamed)
                .is_err()
        );
        assert!(
            key.verify_own_wrap(&"0".repeat(32), &v::VAULT, &signed)
                .is_err()
        );
        let vault = PublicVaultKeyBinding {
            vault_id: "other",
            ..v::VAULT
        };
        assert!(
            key.verify_own_wrap(cv::ACCOUNT_KEY_ID, &vault, &signed)
                .is_err()
        );
        let epoch = PublicVaultKeyBinding {
            key_epoch: v::VAULT.key_epoch + 1,
            ..v::VAULT
        };
        assert!(
            key.verify_own_wrap(cv::ACCOUNT_KEY_ID, &epoch, &signed)
                .is_err()
        );
        assert!(
            key.verify_own_wrap(cv::ACCOUNT_KEY_ID, &v::VAULT, v::VAULT_WRAP)
                .is_err()
        );
    }

    #[test]
    fn enrollment_proof_is_bound_to_account_and_nonce() {
        let key = CreatorSigningKey::from_slice(&[42; 32]).unwrap();
        let pubkey = key.public_key();
        let proof = key.prove_possession(v::ACCOUNT_ID, &[2; 32]).unwrap();
        verify_enrollment_proof(v::ACCOUNT_ID, &[2; 32], &pubkey, &proof).unwrap();
        assert!(verify_enrollment_proof(v::ACCOUNT_ID, &[3; 32], &pubkey, &proof).is_err());
        assert!(verify_enrollment_proof("another-account", &[2; 32], &pubkey, &proof).is_err());
    }

    #[test]
    fn register_binds_the_signer_id_to_the_public_key() {
        let signer = |seed: u8| {
            let key = CreatorSigningKey::from_slice(&[seed; 32]).unwrap();
            CreatorSigner {
                signer_id: key.signer_id(),
                service_id: cv::SERVICE_ID.into(),
                public_key: key.public_key(),
                revoked: false,
            }
        };
        let mut registry = cv::registry();
        registry.signers.clear();
        // ID が公開鍵と合わない（別の鍵の ID・vector の固定の ID）
        for id in [signer(43).signer_id, cv::SIGNER_ID.to_owned()] {
            let wrong = CreatorSigner {
                signer_id: id,
                ..signer(42)
            };
            assert!(registry.register(wrong).is_err());
        }
        assert!(registry.signers.is_empty());

        // 正しい登録、同じ端末（同じ service_id）の別の署名鍵、同じものの再送
        assert_eq!(registry.register(signer(42)), Ok(true));
        assert_eq!(registry.register(signer(43)), Ok(true));
        assert_eq!(registry.register(signer(42)), Ok(false));
        assert_eq!(registry.signers.len(), 2);
        registry.canonical().unwrap();

        // 失効した署名鍵は登録し直せない
        for entry in &mut registry.signers {
            entry.revoked = true;
        }
        let before = registry.clone();
        assert!(registry.register(signer(42)).is_err());
        assert_eq!(registry, before);

        // 同じ公開鍵が別の ID である一覧（この確かめより前に登録されたもの）には、正しい ID でも足さない
        for revoked in [false, true] {
            let mut registry = cv::registry();
            registry.signers[0].revoked = revoked;
            assert_eq!(registry.signers[0].public_key, signer(42).public_key);
            assert!(registry.register(signer(42)).is_err());
            assert_eq!(registry.signers.len(), 1);
        }
    }

    #[test]
    fn lost_revocations_finds_reenabled_missing_and_renamed_signers() {
        let signer = |seed: u8, revoked: bool| {
            let key = CreatorSigningKey::from_slice(&[seed; 32]).unwrap();
            CreatorSigner {
                signer_id: key.signer_id(),
                service_id: cv::SERVICE_ID.into(),
                public_key: key.public_key(),
                revoked,
            }
        };
        let with = |signers: Vec<CreatorSigner>| CreatorRegistry {
            signers,
            ..cv::registry()
        };
        let known = with(vec![signer(42, false), signer(43, true)]);
        let renamed = CreatorSigner {
            signer_id: signer(44, false).signer_id,
            ..signer(43, false)
        };
        let lost = signer(43, true).signer_id;
        // 有効に戻った、消えた、別の ID で有効になった
        for next in [
            vec![signer(43, false)],
            vec![signer(42, false)],
            vec![signer(43, true), renamed],
        ] {
            assert_eq!(known.lost_revocations(&with(next)), [lost.as_str()]);
        }
        // そのまま、登録と失効が進んだ、失効していない署名鍵が消えた
        for next in [
            known.signers.clone(),
            vec![signer(42, true), signer(43, true), signer(44, false)],
            vec![signer(43, true)],
        ] {
            assert!(known.lost_revocations(&with(next)).is_empty());
        }
    }

    #[test]
    fn matches_independently_generated_creator_vector() {
        let account =
            AccountKey::from_slice(&decode_hex(account_key_vectors::ACCOUNT_KEY_HEX)).unwrap();
        let signer = CreatorSigningKey::from_slice(&[42; 32]).unwrap();
        assert_eq!(signer.public_key(), cv::PUBLIC_KEY);
        let signed = signer
            .sign_vault_wrap(cv::SIGNER_ID, cv::ACCOUNT_KEY_ID, &v::VAULT, v::VAULT_WRAP)
            .unwrap();
        assert_eq!(signed, cv::SIGNED);
        let mut registry = cv::registry();
        let pin = registry.authenticate(&account).unwrap();
        assert_eq!(registry.mac, cv::REGISTRY_MAC);
        assert_eq!(pin, cv::pin());
        let verified = registry
            .verify(&account, v::ACCOUNT_ID, cv::ACCOUNT_KEY_ID, &pin)
            .unwrap();
        let signed = SignedVaultWrap::parse(&signed).unwrap();
        verified
            .verify_vault_wrap(cv::ACCOUNT_KEY_ID, &v::VAULT, &signed)
            .unwrap();
    }

    #[test]
    fn rejects_unsigned_mismatched_unauthenticated_and_revoked_creator_data() {
        let account =
            AccountKey::from_slice(&decode_hex(account_key_vectors::ACCOUNT_KEY_HEX)).unwrap();
        let mut registry = cv::registry();
        let pin = cv::pin();
        let verified = registry
            .verify(&account, v::ACCOUNT_ID, cv::ACCOUNT_KEY_ID, &pin)
            .unwrap();
        let signed = SignedVaultWrap::parse(cv::SIGNED).unwrap();
        assert!(SignedVaultWrap::parse(v::VAULT_WRAP).is_err());
        let changed = SignedVaultWrap {
            signature: Signature::from_bytes(&[5; 64]),
            ..signed
        };
        assert!(
            verified
                .verify_vault_wrap(cv::ACCOUNT_KEY_ID, &v::VAULT, &changed)
                .is_err()
        );
        let stale_vault = PublicVaultKeyBinding {
            key_epoch: v::KEY_EPOCH + 1,
            ..v::VAULT
        };
        assert!(
            verified
                .verify_vault_wrap(cv::ACCOUNT_KEY_ID, &stale_vault, &signed)
                .is_err()
        );
        let recipient = crate::account_encryption::AccountEncryptionBinding {
            generation: v::GENERATION + 1,
            ..v::RECIPIENT
        };
        assert!(
            verified
                .verify_vault_wrap(
                    cv::ACCOUNT_KEY_ID,
                    &PublicVaultKeyBinding {
                        recipient,
                        ..v::VAULT
                    },
                    &signed
                )
                .is_err()
        );

        registry.mac = URL_SAFE_NO_PAD.encode([0; 32]);
        assert!(
            registry
                .verify(&account, v::ACCOUNT_ID, cv::ACCOUNT_KEY_ID, &pin)
                .is_err()
        );
        let other_account = AccountKey::from_bytes([77; 32]);
        assert!(
            cv::registry()
                .verify(&other_account, v::ACCOUNT_ID, cv::ACCOUNT_KEY_ID, &pin)
                .is_err()
        );
        registry.signers[0].revoked = true;
        let changed_pin = registry.authenticate(&account).unwrap();
        assert!(
            registry
                .verify(&account, v::ACCOUNT_ID, cv::ACCOUNT_KEY_ID, &pin)
                .is_err()
        );
        registry.version = 2;
        let latest = registry.authenticate(&account).unwrap();
        assert!(
            cv::registry()
                .verify(&account, v::ACCOUNT_ID, cv::ACCOUNT_KEY_ID, &latest)
                .is_err()
        );
        let verified = registry
            .verify(&account, v::ACCOUNT_ID, cv::ACCOUNT_KEY_ID, &changed_pin)
            .unwrap();
        assert!(
            verified
                .verify_vault_wrap(cv::ACCOUNT_KEY_ID, &v::VAULT, &signed)
                .is_err()
        );
    }
}
