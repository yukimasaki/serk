//! ペアリング済みの WebUI と Windows サービスのローカル登録（ADR 0021 §3）。
//!
//! ペアリング鍵は端末のセットアップで独立に照合・登録する。通常のログインと中継先には渡さない。
//! 要求と応答を別の HMAC ドメインで認証し、応答の平文はサービスが要求のたびに生成する X25519 鍵に封じる。

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};
use crate::transfer::TransferSecret;

#[doc(hidden)]
pub mod test_vector;

pub const MAX_REQUEST_AGE_MS: u64 = 180_000;
const MAX_PAYLOAD: usize = 4096;
const CLOCK_SKEW_MS: u64 = 10_000;
const PAIRING_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// 署名鍵の状態を 1 回の要求で運ぶ上限（ADR 0020。`MAX_SIGNERS = 256` と `MAX_PAYLOAD = 4096` の差を吸収する）。
pub const MAX_KEY_STATE_IDS: usize = 32;

const SERVICE_DOMAIN: &[u8] = b"serk/v1/web-local-service\0";
const PAIRED_DOMAIN: &[u8] = b"serk/v1/web-local-paired\0";
const REQUEST_DOMAIN: &[u8] = b"serk/v1/web-local-request\0";
const RESPONSE_DOMAIN: &[u8] = b"serk/v1/web-local-response\0";
const CIPHER_DOMAIN: &[u8] = b"serk/v1/web-local-payload\0";

#[derive(ZeroizeOnDrop)]
pub struct PairingKey([u8; PAIRING_LEN]);

impl PairingKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(random()?))
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        Ok(Self(bytes.try_into().map_err(|_| {
            Error::InvalidLength {
                what: "pairing key",
                expected: PAIRING_LEN,
            }
        })?))
    }

    /// 初回のペアリングでだけ渡す値。
    pub fn as_bytes(&self) -> &[u8; PAIRING_LEN] {
        &self.0
    }

    /// 利用者が WebUI から初回セットアップへ渡すコード。
    pub fn code(&self) -> Zeroizing<String> {
        Zeroizing::new(B64.encode(self.as_bytes()))
    }

    pub fn service_id(&self, origin: &str, account_id: &str) -> Result<String> {
        let scope =
            serde_json::to_vec(&(origin, account_id)).map_err(|_| Error::MalformedPayload)?;
        self.tag(SERVICE_DOMAIN, &scope, &[])
    }

    /// 登録を保存したサービスから WebUI へ渡す公開の確認値。
    pub fn receipt(&self, origin: &str, account_id: &str) -> Result<String> {
        let slot = pairing_slot(origin, account_id)?;
        self.tag(PAIRED_DOMAIN, slot.as_bytes(), &[])
    }

    pub fn verify_receipt(&self, origin: &str, account_id: &str, receipt: &str) -> Result<()> {
        let slot = pairing_slot(origin, account_id)?;
        self.verify(PAIRED_DOMAIN, slot.as_bytes(), &[], receipt)
    }

    fn mac(&self, domain: &[u8], request: &[u8], payload: &[u8]) -> Result<Hmac<Sha256>> {
        let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(&self.0)
            .map_err(|_| Error::KeyDerivation)?;
        mac.update(domain);
        mac.update(&(request.len() as u64).to_be_bytes());
        mac.update(request);
        mac.update(payload);
        Ok(mac)
    }

    fn tag(&self, domain: &[u8], request: &[u8], payload: &[u8]) -> Result<String> {
        Ok(B64.encode(self.mac(domain, request, payload)?.finalize().into_bytes()))
    }

    fn verify(&self, domain: &[u8], request: &[u8], payload: &[u8], tag: &str) -> Result<()> {
        self.mac(domain, request, payload)?
            .verify_slice(&decode::<32>(tag)?)
            .map_err(|_| Error::Decryption)
    }
}

/// 用途を変更すると要求と応答の認証に失敗する。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "purpose", rename_all = "snake_case", deny_unknown_fields)]
pub enum Subject {
    VaultKey {
        vault_id: String,
        generation: u64,
        key_epoch: u64,
    },
    /// 公開鍵ラップの Vault の鍵（ADR 0020 の「WebUI からの `:c:` の預託で確かめること」）。`VaultKey` とは別の
    /// 用途にし、対称ラップの預託の応答を流用できないようにする。応答の平文は [`CreatedVaultDeposit`]。
    CreatedVaultKey {
        vault_id: String,
        generation: u64,
        key_epoch: u64,
        recipient_key_id: String,
        recipient_generation: u64,
        signer_id: String,
        /// 署名を含むラップの完全なバイト列の SHA-256（base64url）。
        wrapped_key_sha256: String,
        /// 預けた鍵をブラウザ拡張に出せるか。ラップに署名したのがこのサービスのときだけ真。
        extension: bool,
    },
    CreatorCheckpoint,
    CreatorRegistration {
        account_tag: String,
        signer_id: String,
        service_id: String,
        public_key: String,
        initialize: bool,
    },
    /// 確認値の登録で、署名鍵 ID ごとの状態（有効・失効・一覧に無い）も一緒に運ぶ（ADR 0020）。
    /// `CreatorCheckpoint` の形は変えず、別の用途として分ける。
    CreatorKeyStates {
        signer_ids: Vec<String>,
    },
    /// 受取先の公開鍵の登録で、署名鍵 ID ごとの状態も一緒に運ぶ。
    /// 登録で一覧の版が進んでも、ほかの記録がすべて未確認にならないようにする。
    CreatorRegistrationKeyStates {
        account_tag: String,
        signer_id: String,
        service_id: String,
        public_key: String,
        initialize: bool,
        signer_ids: Vec<String>,
    },
}

impl Subject {
    pub fn is_creator_transfer(&self) -> bool {
        matches!(
            self,
            Self::CreatorCheckpoint
                | Self::CreatorRegistration { .. }
                | Self::CreatorKeyStates { .. }
                | Self::CreatorRegistrationKeyStates { .. }
        )
    }

    /// 署名鍵の状態を運ぶ新しい用途か。新旧の組み合わせの判定に使う。
    pub fn is_creator_key_states(&self) -> bool {
        matches!(
            self,
            Self::CreatorKeyStates { .. } | Self::CreatorRegistrationKeyStates { .. }
        )
    }

    /// 状態を運ぶ用途で要求された署名鍵 ID。
    pub fn key_state_signer_ids(&self) -> Option<&[String]> {
        match self {
            Self::CreatorKeyStates { signer_ids }
            | Self::CreatorRegistrationKeyStates { signer_ids, .. } => Some(signer_ids),
            _ => None,
        }
    }

    /// Vault の鍵の預託か。同期サーバが中継する。
    pub fn is_vault_deposit(&self) -> bool {
        matches!(self, Self::VaultKey { .. } | Self::CreatedVaultKey { .. })
    }
}

/// 検証済みの一覧における、署名鍵 ID ごとの状態。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreatorSignerState {
    /// 一覧に有効な署名鍵として載っている。
    Active,
    /// 一覧に失効済みとして載っている。
    Revoked,
    /// 一覧に載っていない。
    Absent,
}

/// 確認値と、要求された署名鍵 ID ごとの状態。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorStatesResponse {
    pub registry: crate::creator::CreatorRegistryPin,
    pub states: BTreeMap<String, CreatorSignerState>,
}

/// `CreatorRegistrationKeyStates` の応答：受取先の登録と、署名鍵 ID ごとの状態を一緒に運ぶ。
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorRegistrationKeyStatesPayload {
    pub setup: crate::vault_creation::CreatorSetup,
    pub states: CreatorStatesResponse,
}

impl CreatorRegistrationKeyStatesPayload {
    pub fn from_slice(plaintext: &[u8]) -> Result<Self> {
        let payload: Self =
            serde_json::from_slice(plaintext).map_err(|_| Error::MalformedPayload)?;
        payload.states.validate()?;
        Ok(payload)
    }

    pub fn to_vec(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.states.validate()?;
        crate::json::to_vec_zeroizing(self).map_err(|_| Error::MalformedPayload)
    }
}

impl CreatorStatesResponse {
    /// MAC を検証済みの一覧から、要求された署名鍵 ID の状態を作る。
    pub fn for_verified(
        verified: &crate::creator::VerifiedCreatorRegistry<'_>,
        requested: &[String],
    ) -> Result<Self> {
        if requested.len() > MAX_KEY_STATE_IDS {
            return Err(Error::MalformedPayload);
        }
        let mut states = BTreeMap::new();
        for id in requested {
            if !hex_id(id, 32) || states.contains_key(id) {
                return Err(Error::MalformedPayload);
            }
            states.insert(id.clone(), verified.signer_state(id));
        }
        Ok(Self {
            registry: verified.pin.clone(),
            states,
        })
    }

    pub fn from_slice(plaintext: &[u8]) -> Result<Self> {
        let response: Self =
            serde_json::from_slice(plaintext).map_err(|_| Error::MalformedPayload)?;
        response.validate()?;
        Ok(response)
    }

    pub fn to_vec(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        crate::json::to_vec_zeroizing(self).map_err(|_| Error::MalformedPayload)
    }

    pub fn validate(&self) -> Result<()> {
        self.registry.validate()?;
        if self.states.len() > MAX_KEY_STATE_IDS {
            return Err(Error::MalformedPayload);
        }
        for id in self.states.keys() {
            if !hex_id(id, 32) {
                return Err(Error::MalformedPayload);
            }
        }
        Ok(())
    }
}

/// 公開鍵ラップの Vault の鍵の預託で、WebUI がサービスに渡す中身。
///
/// WebUI は、`registry` の版の一覧の MAC と、ラップの署名を確かめ、`wrapped_key` から開いた鍵だけを入れる。
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatedVaultDeposit {
    /// Vault Key（base64url）。
    key: String,
    /// 署名を含むラップ。
    pub wrapped_key: String,
    /// 確かめた署名鍵の一覧の版とダイジェスト。
    pub registry: crate::creator::CreatorRegistryPin,
}

impl Drop for CreatedVaultDeposit {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.key.zeroize();
    }
}

impl CreatedVaultDeposit {
    pub fn new(
        key: &crate::keys::SymmetricKey,
        wrapped_key: String,
        registry: crate::creator::CreatorRegistryPin,
    ) -> Self {
        Self {
            key: B64.encode(key.as_bytes()),
            wrapped_key,
            registry,
        }
    }

    pub fn from_slice(plaintext: &[u8]) -> Result<Self> {
        serde_json::from_slice(plaintext).map_err(|_| Error::MalformedPayload)
    }

    pub fn to_vec(&self) -> Result<Zeroizing<Vec<u8>>> {
        crate::json::to_vec_zeroizing(self).map_err(|_| Error::MalformedPayload)
    }

    pub fn key(&self) -> Result<crate::keys::SymmetricKey> {
        let bytes = Zeroizing::new(decode::<32>(&self.key)?);
        crate::keys::SymmetricKey::from_slice(bytes.as_slice())
    }
}

/// ラップの完全なバイト列のダイジェスト（要求と記録の照合に使う）。
pub fn wrapped_key_sha256(wrapped_key: &str) -> [u8; 32] {
    Sha256::digest(wrapped_key.as_bytes()).into()
}

/// [`wrapped_key_sha256`] を、要求に入れる形（base64url）にする。
pub fn wrapped_key_digest(wrapped_key: &str) -> String {
    B64.encode(wrapped_key_sha256(wrapped_key))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub origin: String,
    pub account_id: String,
    pub account_key_id: String,
    pub subject: Subject,
}

/// 鍵とペアリングの相手：同期サーバの origin とアカウント ID の組。
///
/// [`pairing_slot`] の検査を通った組だけを持つ。サーバの URL から origin を作る式は、ここだけに置く。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerAccount {
    origin: String,
    account_id: String,
    slot: String,
}

impl ServerAccount {
    /// サーバの URL（パスが付いていてもよい）とアカウント ID から作る。
    pub fn from_server(server: &str, account_id: &str) -> Result<Self> {
        let origin = url::Url::parse(server)
            .map_err(|_| Error::MalformedPayload)?
            .origin()
            .ascii_serialization();
        Self::from_origin(&origin, account_id)
    }

    /// origin の文字列（正規の形）とアカウント ID から作る。
    pub fn from_origin(origin: &str, account_id: &str) -> Result<Self> {
        Ok(Self {
            slot: pairing_slot(origin, account_id)?,
            origin: origin.to_owned(),
            account_id: account_id.to_owned(),
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// この組だけを表す値（[`pairing_slot`]）。
    pub fn slot(&self) -> &str {
        &self.slot
    }
}

/// スコープのローカル保存先を導く。ペアリング鍵は識別子に含めない。
pub fn pairing_slot(origin: &str, account_id: &str) -> Result<String> {
    let parsed = url::Url::parse(origin).map_err(|_| Error::MalformedPayload)?;
    let allowed_scheme = parsed.scheme() == "https"
        || (parsed.scheme() == "http"
            && matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")));
    if !allowed_scheme
        || parsed.origin().ascii_serialization() != origin
        || origin.len() > 512
        || decode::<16>(account_id).is_err()
    {
        return Err(Error::MalformedPayload);
    }
    let data = serde_json::to_vec(&(origin, account_id)).map_err(|_| Error::MalformedPayload)?;
    Ok(B64.encode(Sha256::digest(data)))
}

impl Scope {
    pub fn validate(&self) -> Result<()> {
        pairing_slot(&self.origin, &self.account_id)?;
        if self.account_key_id.len() != 32
            || !self
                .account_key_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::MalformedPayload);
        }
        if let Subject::CreatorRegistration {
            account_tag,
            signer_id,
            service_id,
            public_key,
            ..
        }
        | Subject::CreatorRegistrationKeyStates {
            account_tag,
            signer_id,
            service_id,
            public_key,
            ..
        } = &self.subject
        {
            if !hex_id(account_tag, 12)
                || !hex_id(signer_id, 32)
                || !hex_id(service_id, 32)
                || decode::<32>(public_key).is_err()
            {
                return Err(Error::MalformedPayload);
            }
        }
        if let Some(ids) = self.subject.key_state_signer_ids() {
            if ids.len() > MAX_KEY_STATE_IDS
                || !ids.iter().all(|id| hex_id(id, 32))
                || ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len()
            {
                return Err(Error::MalformedPayload);
            }
        }
        if let Subject::CreatedVaultKey {
            recipient_key_id,
            recipient_generation,
            signer_id,
            wrapped_key_sha256,
            ..
        } = &self.subject
        {
            if !hex_id(recipient_key_id, 32)
                || !hex_id(signer_id, 32)
                || !(1..=i64::MAX as u64).contains(recipient_generation)
                || decode::<32>(wrapped_key_sha256).is_err()
            {
                return Err(Error::MalformedPayload);
            }
        }
        if let Subject::VaultKey {
            vault_id,
            generation,
            key_epoch,
        }
        | Subject::CreatedVaultKey {
            vault_id,
            generation,
            key_epoch,
            ..
        } = &self.subject
        {
            if vault_id.is_empty()
                || vault_id.len() > 128
                || !vault_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                || *generation == 0
                || *key_epoch == 0
                || *generation > i64::MAX as u64
                || *key_epoch > i64::MAX as u64
            {
                return Err(Error::MalformedPayload);
            }
        }
        Ok(())
    }
}

/// 中継先は公開情報と認証タグを受け取る。要求に復号鍵は含めない。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub request: Request,
    pub authentication: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub scope: Scope,
    pub service_id: String,
    pub request_id: String,
    pub expires_at_ms: u64,
    pub recipient: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub request_id: String,
    pub sender: String,
    pub nonce: String,
    pub ciphertext: String,
    pub authentication: String,
}

/// サービスだけが所持する一時受取鍵。受領側は対応した要求を使い切ってから保存する。
pub struct Pending {
    offer: Offer,
    recipient: TransferSecret,
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::getrandom(bytes.as_mut()).map_err(|_| Error::Random)?;
    Ok(*bytes)
}

/// 16 進の識別子（小文字だけ）が、決まった長さか。WebUI のペアリングでも同じ規則を使う。
pub(crate) fn hex_id(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn decode<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != (N * 4).div_ceil(3) {
        return Err(Error::MalformedPayload);
    }
    let mut bytes = [0; N];
    let n = B64
        .decode_slice(text, &mut bytes)
        .map_err(|_| Error::MalformedPayload)?;
    if n != N {
        return Err(Error::MalformedPayload);
    }
    Ok(bytes)
}

impl Request {
    pub fn validate(&self, now_ms: u64) -> Result<()> {
        self.scope.validate()?;
        decode::<32>(&self.service_id)?;
        decode::<16>(&self.request_id)?;
        decode::<32>(&self.recipient)?;
        if self.expires_at_ms <= now_ms
            || self.expires_at_ms.saturating_sub(now_ms) > MAX_REQUEST_AGE_MS + CLOCK_SKEW_MS
        {
            return Err(Error::MalformedPayload);
        }
        Ok(())
    }

    fn bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| Error::MalformedPayload)
    }
}

impl Offer {
    /// ブラウザはユーザーが選択した用途と対象を expected として独立に渡す。
    pub fn verify(&self, pairing: &PairingKey, expected: &Scope, now_ms: u64) -> Result<()> {
        self.request.validate(now_ms)?;
        if &self.request.scope != expected {
            return Err(Error::Decryption);
        }
        pairing.verify(
            SERVICE_DOMAIN,
            &serde_json::to_vec(&(&expected.origin, &expected.account_id))
                .map_err(|_| Error::MalformedPayload)?,
            &[],
            &self.request.service_id,
        )?;
        pairing.verify(
            REQUEST_DOMAIN,
            &self.request.bytes()?,
            &[],
            &self.authentication,
        )
    }

    pub fn respond(
        &self,
        pairing: &PairingKey,
        expected: &Scope,
        now_ms: u64,
        payload: &[u8],
    ) -> Result<Reply> {
        self.verify(pairing, expected, now_ms)?;
        checked_payload_len(payload.len())?;
        let recipient = decode::<32>(&self.request.recipient)?;
        let sender = TransferSecret::generate()?;
        let sender_public = sender.public_key();
        let nonce = random::<NONCE_LEN>()?;
        let request = self.request.bytes()?;
        let aad = cipher_binding(&request, &sender_public, &recipient);
        let shared = sender.agree(&recipient)?;
        let key = derive_key(&shared, &aad)?;
        let ciphertext = XChaCha20Poly1305::new(key.as_ref().into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: payload,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Encryption)?;
        let proof = response_bytes(&sender_public, &nonce, &ciphertext);
        Ok(Reply {
            request_id: self.request.request_id.clone(),
            sender: B64.encode(sender_public),
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
            authentication: pairing.tag(RESPONSE_DOMAIN, &request, &proof)?,
        })
    }
}

impl Pending {
    pub fn begin(scope: Scope, pairing: &PairingKey, now_ms: u64) -> Result<Self> {
        let recipient = TransferSecret::generate()?;
        let request = Request {
            service_id: pairing.service_id(&scope.origin, &scope.account_id)?,
            scope,
            request_id: B64.encode(random::<16>()?),
            expires_at_ms: now_ms
                .checked_add(MAX_REQUEST_AGE_MS)
                .ok_or(Error::MalformedPayload)?,
            recipient: B64.encode(recipient.public_key()),
        };
        request.validate(now_ms)?;
        let authentication = pairing.tag(REQUEST_DOMAIN, &request.bytes()?, &[])?;
        Ok(Self {
            recipient,
            offer: Offer {
                request,
                authentication,
            },
        })
    }

    pub fn offer(&self) -> &Offer {
        &self.offer
    }

    /// Windows Hello の承認前に、応答元と要求の対応を確かめる。
    pub fn authenticate(&self, pairing: &PairingKey, reply: &Reply, now_ms: u64) -> Result<()> {
        self.offer
            .verify(pairing, &self.offer.request.scope, now_ms)?;
        pairing.verify(
            RESPONSE_DOMAIN,
            &self.offer.request.bytes()?,
            &reply.authenticated_bytes(&self.offer.request.request_id)?,
            &reply.authentication,
        )
    }

    /// 認証・復号には手元に保持した要求を使う。中継先から要求の差し替えを受け付けない。
    pub fn receive(
        self,
        pairing: &PairingKey,
        reply: &Reply,
        now_ms: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.authenticate(pairing, reply, now_ms)?;
        let (sender, nonce, ciphertext) = reply.decode()?;
        let request = self.offer.request.bytes()?;
        let shared = self.recipient.agree(&sender)?;
        let aad = cipher_binding(&request, &sender, &self.recipient.public_key());
        let key = derive_key(&shared, &aad)?;
        XChaCha20Poly1305::new(key.as_ref().into())
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::Decryption)
    }
}

impl Reply {
    fn decode(&self) -> Result<([u8; 32], [u8; NONCE_LEN], Vec<u8>)> {
        if self.ciphertext.len() > ((MAX_PAYLOAD + TAG_LEN) * 4).div_ceil(3) {
            return Err(Error::MalformedPayload);
        }
        let ciphertext = B64
            .decode(&self.ciphertext)
            .map_err(|_| Error::MalformedPayload)?;
        checked_payload_len(ciphertext.len().saturating_sub(TAG_LEN))?;
        Ok((
            decode::<32>(&self.sender)?,
            decode::<NONCE_LEN>(&self.nonce)?,
            ciphertext,
        ))
    }

    fn authenticated_bytes(&self, request_id: &str) -> Result<Vec<u8>> {
        if self.request_id != request_id {
            return Err(Error::Decryption);
        }
        let (sender, nonce, ciphertext) = self.decode()?;
        Ok(response_bytes(&sender, &nonce, &ciphertext))
    }
}

/// エージェントに預ける Vault の鍵の ID（`<識別子>:<種別>:<32 桁の 16 進>`）の、最後の部分。
///
/// どのサーバのどのアカウントの、どの Vault の、どの世代の鍵かで決まる。別のサーバやアカウントのものとして
/// 預けられた鍵は、Vault の ID が同じでも別の ID になる（#368）。
pub fn vault_key_digest(
    account: &ServerAccount,
    vault_id: &str,
    generation: i64,
    key_epoch: i64,
) -> String {
    key_digest(
        b"serk/v3/agent-vault-key-id",
        &[&account.origin, &account.account_id, vault_id],
        generation,
        key_epoch,
    )
}

/// サーバとアカウントを入れる前の形の [`vault_key_digest`]。
///
/// 前の版で預けた鍵を見つけるためだけに使う。新しく預ける鍵の ID には使わない。
pub fn legacy_vault_key_digest(vault_id: &str, generation: i64, key_epoch: i64) -> String {
    key_digest(
        b"serk/v2/agent-vault-key-id",
        &[vault_id],
        generation,
        key_epoch,
    )
}

fn key_digest(domain: &[u8], texts: &[&str], generation: i64, key_epoch: i64) -> String {
    let mut hash = Sha256::new().chain_update(domain);
    for text in texts {
        hash.update((text.len() as u64).to_be_bytes());
        hash.update(text.as_bytes());
    }
    let digest = hash
        .chain_update(generation.to_be_bytes())
        .chain_update(key_epoch.to_be_bytes())
        .finalize();
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// CLI が預ける、対称ラップの Vault の鍵の ID。
pub fn vault_key_id(
    account: &ServerAccount,
    tag: &str,
    vault_id: &str,
    generation: i64,
    key_epoch: i64,
) -> String {
    let digest = vault_key_digest(account, vault_id, generation, key_epoch);
    format!("{tag}:v:{digest}")
}

/// WebUI から預ける、対称ラップの Vault の鍵の ID。拡張に渡すときの扱いが違うので、種別を分ける。
pub fn web_vault_key_id(
    account: &ServerAccount,
    tag: &str,
    vault_id: &str,
    generation: i64,
    key_epoch: i64,
) -> String {
    let digest = vault_key_digest(account, vault_id, generation, key_epoch);
    format!("{tag}:w:{digest}")
}

/// 公開鍵でラップした Vault の鍵の ID。
pub fn created_vault_key_id(
    account: &ServerAccount,
    tag: &str,
    vault_id: &str,
    generation: i64,
    key_epoch: i64,
) -> String {
    let digest = vault_key_digest(account, vault_id, generation, key_epoch);
    format!("{tag}:c:{digest}")
}

fn checked_payload_len(len: usize) -> Result<()> {
    if (1..=MAX_PAYLOAD).contains(&len) {
        return Ok(());
    }
    Err(Error::MalformedPayload)
}

fn cipher_binding(request: &[u8], sender: &[u8; 32], recipient: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(CIPHER_DOMAIN)
        .chain_update(Sha256::digest(request))
        .chain_update(sender)
        .chain_update(recipient)
        .finalize()
        .into()
}

fn derive_key(shared: &[u8; 32], binding: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(binding), shared)
        .expand(CIPHER_DOMAIN, key.as_mut())
        .map_err(|_| Error::KeyDerivation)?;
    Ok(key)
}

fn response_bytes(sender: &[u8; 32], nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(sender.len() + nonce.len() + ciphertext.len());
    bytes.extend_from_slice(sender);
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(ciphertext);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_account_accepts_only_what_a_pairing_accepts() {
        const ID: &str = "AAAAAAAAAAAAAAAAAAAAAA";
        for (server, origin) in [
            ("https://serk.example.com", "https://serk.example.com"),
            (
                "https://Serk.Example.com:443/base",
                "https://serk.example.com",
            ),
            (
                "https://serk.example.com:8443/",
                "https://serk.example.com:8443",
            ),
            ("http://localhost:3000", "http://localhost:3000"),
        ] {
            let account = ServerAccount::from_server(server, ID).unwrap();
            assert_eq!((account.origin(), account.account_id()), (origin, ID));
        }
        for (server, id) in [
            ("serk.example.com", ID),
            ("http://serk.example.com", ID),
            ("file:///tmp", ID),
            ("https://serk.example.com", ""),
            ("https://serk.example.com", "AAAA"),
        ] {
            assert!(
                ServerAccount::from_server(server, id).is_err(),
                "{server} {id}"
            );
        }
    }

    #[test]
    fn server_account_from_an_origin_requires_the_canonical_form() {
        const ID: &str = "AAAAAAAAAAAAAAAAAAAAAA";
        let account = ServerAccount::from_origin("https://serk.example.com", ID).unwrap();
        assert_eq!(
            account,
            ServerAccount::from_server("https://serk.example.com/base", ID).unwrap()
        );
        assert_eq!(
            account.slot(),
            pairing_slot("https://serk.example.com", ID).unwrap()
        );
        for origin in [
            "https://serk.example.com/",
            "https://Serk.example.com",
            "https://serk.example.com:443",
            "http://serk.example.com",
            "",
        ] {
            assert!(ServerAccount::from_origin(origin, ID).is_err(), "{origin}");
        }
    }

    /// 期待値は、Rust の実装とは別に、Python の `hashlib` で計算した。
    #[test]
    fn vault_key_ids_match_the_golden_vector() {
        const HEX: &str = "d818e2eacd6051829a1c608be14930a9";
        let account =
            ServerAccount::from_origin("https://serk.example.com", "d3d3d3d3d3d3d3d3d3d3dw")
                .unwrap();
        assert_eq!(vault_key_digest(&account, "vault-a", 1, 2), HEX);
        assert_eq!(
            [
                vault_key_id(&account, "t", "vault-a", 1, 2),
                web_vault_key_id(&account, "t", "vault-a", 1, 2),
                created_vault_key_id(&account, "t", "vault-a", 1, 2),
            ],
            ["v", "w", "c"].map(|kind| format!("t:{kind}:{HEX}"))
        );
        assert_eq!(
            legacy_vault_key_digest("vault-a", 1, 2),
            "30c1c98baa933200a56a97112e6e23a5"
        );
    }

    #[test]
    fn vault_key_ids_differ_by_account_vault_and_epoch() {
        let account = |origin: &str, byte: u8| {
            ServerAccount::from_origin(origin, &B64.encode([byte; 16])).unwrap()
        };
        let base = account("https://a.example.com", 1);
        let ids: std::collections::BTreeSet<String> = [
            vault_key_digest(&base, "v", 1, 2),
            vault_key_digest(&account("https://b.example.com", 1), "v", 1, 2),
            vault_key_digest(&account("https://a.example.com", 2), "v", 1, 2),
            vault_key_digest(&base, "w", 1, 2),
            vault_key_digest(&base, "v", 2, 2),
            vault_key_digest(&base, "v", 1, 1),
            vault_key_digest(&base, "v", 2, 1),
            legacy_vault_key_digest("v", 1, 2),
        ]
        .into();
        assert_eq!(ids.len(), 8);
    }

    #[test]
    fn checkpoint_wire_format_matches_golden_vector() {
        use super::test_vector as v;
        let pending = v::pending().unwrap();
        let pairing = PairingKey::from_slice(&v::PAIRING).unwrap();
        let reply = serde_json::from_str(v::REPLY).unwrap();
        assert_eq!(
            pending
                .receive(&pairing, &reply, v::NOW)
                .unwrap()
                .as_slice(),
            v::PIN.as_bytes()
        );
    }

    /// 公開鍵ラップの Vault の鍵の預託の、要求の認証と中身の形（WASM の側は `serk-wasm` のテスト）。
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn local_transfer_vector_created_vault() {
        use super::test_vector as v;
        use crate::test_vectors::{account_encryption as ae, creator as cv};
        let pairing = PairingKey::from_slice(&v::PAIRING).unwrap();
        let pending = v::created_pending().unwrap();
        let offer = pending.offer().clone();
        let scope = offer.request.scope.clone();
        offer.verify(&pairing, &scope, v::NOW).unwrap();
        assert!(scope.subject.is_vault_deposit() && !scope.subject.is_creator_transfer());
        let Subject::CreatedVaultKey {
            wrapped_key_sha256, ..
        } = &scope.subject
        else {
            panic!("created_vault_key");
        };
        assert_eq!(wrapped_key_digest(cv::SIGNED), *wrapped_key_sha256);

        let key = crate::keys::SymmetricKey::from_bytes(ae::VAULT_KEY);
        let payload = CreatedVaultDeposit::new(&key, cv::SIGNED.into(), cv::pin())
            .to_vec()
            .unwrap();
        assert_eq!(
            std::str::from_utf8(&payload).unwrap(),
            format!(
                r#"{{"key":"{}","wrapped_key":"{}","registry":{}}}"#,
                B64.encode(ae::VAULT_KEY),
                cv::SIGNED,
                serde_json::to_string(&cv::pin()).unwrap()
            )
        );
        let reply = offer.respond(&pairing, &scope, v::NOW, &payload).unwrap();
        let received =
            CreatedVaultDeposit::from_slice(&pending.receive(&pairing, &reply, v::NOW).unwrap())
                .unwrap();
        assert!(received.key().unwrap() == key);

        // 拡張に出せるかの表示を書き換えると、要求の認証が合わない
        let mut changed = offer.clone();
        if let Subject::CreatedVaultKey { extension, .. } = &mut changed.request.scope.subject {
            *extension = false;
        }
        let expected = changed.request.scope.clone();
        assert!(changed.verify(&pairing, &expected, v::NOW).is_err());
    }

    /// 既存用途の形は 1 バイトも変えない（新しい用途を足しても古い要求と応答が通る）。
    #[test]
    fn existing_purposes_keep_their_wire_format() {
        assert_eq!(
            serde_json::to_string(&Subject::CreatorCheckpoint).unwrap(),
            r#"{"purpose":"creator_checkpoint"}"#
        );
        let offer: Offer = serde_json::from_str(test_vector::OFFER).unwrap();
        assert_eq!(offer.request.scope.subject, Subject::CreatorCheckpoint);
        let scope = offer.request.scope.clone();
        let pending = test_vector::pending().unwrap();
        pending
            .receive(
                &PairingKey::from_slice(&test_vector::PAIRING).unwrap(),
                &serde_json::from_str(test_vector::REPLY).unwrap(),
                test_vector::NOW,
            )
            .unwrap();
        assert_eq!(scope.subject, Subject::CreatorCheckpoint);
        let created: Offer = serde_json::from_str(test_vector::CREATED_OFFER).unwrap();
        assert!(created.request.scope.subject.is_vault_deposit());
        assert!(!created.request.scope.subject.is_creator_key_states());
    }

    /// 32 件の署名鍵 ID でも応答は `MAX_PAYLOAD` に収まり、33 件目からは要求できない。
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn creator_key_states_fit_the_payload_limit() {
        use crate::creator::{CreatorRegistry, CreatorSigner, VerifiedCreatorRegistry};
        use crate::test_vectors::{account_key_vectors, creator as cv, decode_hex};

        let account =
            crate::keys::AccountKey::from_slice(&decode_hex(account_key_vectors::ACCOUNT_KEY_HEX))
                .unwrap();
        let mut ids: Vec<String> = (0..MAX_KEY_STATE_IDS)
            .map(|i| format!("{i:032x}"))
            .collect();
        let mut registry: CreatorRegistry = cv::registry();
        registry.signers.clear();
        let revoked_key = crate::creator::CreatorSigningKey::generate().unwrap();
        let revoked = revoked_key.signer_id();
        registry
            .register(CreatorSigner {
                signer_id: revoked.clone(),
                service_id: cv::SERVICE_ID.into(),
                public_key: revoked_key.public_key(),
                revoked: true,
            })
            .unwrap();
        // 256 件の一覧（上限）にして、MAC を Account Key で確かめる。
        for _ in 0..255 {
            let key = crate::creator::CreatorSigningKey::generate().unwrap();
            registry
                .register(CreatorSigner {
                    signer_id: key.signer_id(),
                    service_id: cv::SERVICE_ID.into(),
                    public_key: key.public_key(),
                    revoked: false,
                })
                .unwrap();
        }
        let pin = registry.authenticate(&account).unwrap();
        let verified: VerifiedCreatorRegistry<'_> = registry
            .verify(
                &account,
                &registry.account_id,
                &registry.account_key_id,
                &pin,
            )
            .unwrap();
        let active = registry
            .signers
            .iter()
            .find(|s| !s.revoked)
            .unwrap()
            .signer_id
            .clone();
        ids[0] = active.clone();
        ids[1] = revoked.clone();
        let response = CreatorStatesResponse::for_verified(&verified, &ids).unwrap();
        let payload = response.to_vec().unwrap();
        assert!(payload.len() <= MAX_PAYLOAD, "{}", payload.len());
        assert_eq!(response.states.len(), MAX_KEY_STATE_IDS);
        assert_eq!(
            response.states.get(&revoked),
            Some(&CreatorSignerState::Revoked)
        );
        assert_eq!(
            response.states.get(&active),
            Some(&CreatorSignerState::Active)
        );
        assert_eq!(
            response.states.get(&ids[2]),
            Some(&CreatorSignerState::Absent)
        );
        assert_eq!(
            CreatorStatesResponse::from_slice(&payload).unwrap(),
            response
        );

        let mut too_many = ids.clone();
        too_many.push(format!("{:032x}", MAX_KEY_STATE_IDS));
        assert!(CreatorStatesResponse::for_verified(&verified, &too_many).is_err());
    }

    /// 32 件の署名鍵 ID を運ぶ受取先登録の応答も `MAX_PAYLOAD` に収まる。
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn creator_registration_key_states_payload_fits_the_limit() {
        use crate::creator::VerifiedCreatorRegistry;
        use crate::test_vectors::{
            account_encryption as ae, account_key_vectors, creator as cv, decode_hex,
            vault_creation as vcv,
        };

        let ids: Vec<String> = (0..MAX_KEY_STATE_IDS)
            .map(|i| format!("{i:032x}"))
            .collect();
        let registry = cv::registry();
        let pin = cv::pin();
        let account =
            crate::keys::AccountKey::from_slice(&decode_hex(account_key_vectors::ACCOUNT_KEY_HEX))
                .unwrap();
        let verified: VerifiedCreatorRegistry<'_> = registry
            .verify(
                &account,
                &registry.account_id,
                &registry.account_key_id,
                &pin,
            )
            .unwrap();
        let states = CreatorStatesResponse::for_verified(&verified, &ids).unwrap();
        let setup = crate::vault_creation::CreatorSetup {
            scope: Scope {
                origin: "https://serk.example.com".into(),
                account_id: ae::ACCOUNT_ID.into(),
                account_key_id: cv::ACCOUNT_KEY_ID.into(),
                subject: Subject::CreatorCheckpoint,
            },
            account_tag: "001122334455".into(),
            recipient: crate::vault_creation::VaultRecipient {
                key_id: "22".repeat(16),
                generation: 2,
                public_key: cv::PUBLIC_KEY.into(),
            },
            checkpoint: pin,
            signer_id: cv::SIGNER_ID.into(),
            receipt_public_key: vcv::PUBLIC_KEY.into(),
        };
        let payload = CreatorRegistrationKeyStatesPayload { setup, states }
            .to_vec()
            .unwrap();
        assert!(payload.len() <= MAX_PAYLOAD, "{}", payload.len());
        let parsed = CreatorRegistrationKeyStatesPayload::from_slice(&payload).unwrap();
        assert_eq!(parsed.states.states.len(), MAX_KEY_STATE_IDS);
    }

    #[test]
    fn creator_key_states_scopes_are_validated() {
        let mut scope = scope();
        scope.subject = Subject::CreatorKeyStates {
            signer_ids: (0..MAX_KEY_STATE_IDS)
                .map(|i| format!("{i:032x}"))
                .collect(),
        };
        scope.validate().unwrap();
        let Subject::CreatorKeyStates { signer_ids } = &scope.subject else {
            unreachable!()
        };
        assert!(scope.subject.is_creator_transfer() && scope.subject.is_creator_key_states());
        assert_eq!(
            scope.subject.key_state_signer_ids(),
            Some(signer_ids.as_slice())
        );

        for bad_ids in [
            (0..MAX_KEY_STATE_IDS + 1)
                .map(|i| format!("{i:032x}"))
                .collect(),
            vec!["short".into()],
            vec!["aa".repeat(16), "aa".repeat(16)],
        ] {
            let mut bad = scope.clone();
            bad.subject = Subject::CreatorKeyStates {
                signer_ids: bad_ids,
            };
            assert!(bad.validate().is_err());
        }

        scope.subject = Subject::CreatorRegistrationKeyStates {
            account_tag: "0123456789ab".into(),
            signer_id: "ab".repeat(16),
            service_id: "cd".repeat(16),
            public_key: B64.encode([1; 32]),
            initialize: false,
            signer_ids: vec!["aa".repeat(16)],
        };
        scope.validate().unwrap();
        assert!(scope.subject.is_creator_key_states());
        let mut bad = scope.clone();
        if let Subject::CreatorRegistrationKeyStates { initialize, .. } = &mut bad.subject {
            *initialize = true;
        }
        assert!(bad.validate().is_ok());
        let json = serde_json::to_value(&scope.subject).unwrap();
        assert_eq!(json["purpose"], "creator_registration_key_states");
    }

    #[test]
    fn created_vault_scope_is_validated() {
        let good = test_vector::created_pending()
            .unwrap()
            .offer()
            .request
            .scope
            .clone();
        good.validate().unwrap();
        for (field, value) in [
            ("vault_id", serde_json::json!("")),
            ("generation", serde_json::json!(0)),
            ("key_epoch", serde_json::json!(0)),
            ("recipient_key_id", serde_json::json!("ABC")),
            ("recipient_generation", serde_json::json!(0)),
            ("signer_id", serde_json::json!("x")),
            ("wrapped_key_sha256", serde_json::json!("short")),
        ] {
            let mut bad = serde_json::to_value(&good).unwrap();
            bad["subject"][field] = value;
            let bad: Scope = serde_json::from_value(bad).unwrap();
            assert!(bad.validate().is_err(), "{field}");
        }
    }

    fn scope() -> Scope {
        Scope {
            origin: "https://example.com".into(),
            account_id: B64.encode([1; 16]),
            account_key_id: "ab".repeat(16),
            subject: Subject::VaultKey {
                vault_id: "v1".into(),
                generation: 2,
                key_epoch: 3,
            },
        }
    }

    /// X25519 と XChaCha20-Poly1305 の公開テストベクタ。libsodium で照合した同じ応答を
    /// ネイティブと WASM で認証・復号する。
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn local_transfer_vector() {
        #[derive(Deserialize)]
        struct Vector {
            offer: Offer,
            reply: Reply,
        }
        let vector: Vector =
            serde_json::from_str(include_str!("../data/local-transfer-vector.json")).unwrap();
        let pairing = PairingKey::from_slice(&[3; 32]).unwrap();
        vector.offer.verify(&pairing, &scope(), 11).unwrap();
        let pending = Pending {
            offer: vector.offer,
            recipient: TransferSecret::from_bytes([7; 32]),
        };
        assert_eq!(
            &*pending.receive(&pairing, &vector.reply, 12).unwrap(),
            &[42; 32]
        );
    }

    #[test]
    fn paired_webui_and_service_exchange_an_authenticated_payload() {
        let pairing = PairingKey::generate().unwrap();
        let scope = scope();
        let pending = Pending::begin(scope.clone(), &pairing, 10).unwrap();
        let offer = serde_json::to_string(pending.offer()).unwrap();
        let offer: Offer = serde_json::from_str(&offer).unwrap();
        let reply = offer.respond(&pairing, &scope, 11, &[42; 32]).unwrap();
        let plaintext = pending.receive(&pairing, &reply, 12).unwrap();
        assert_eq!(&*plaintext, &[42; 32]);
    }

    #[test]
    fn a_small_clock_difference_does_not_extend_the_actual_deadline() {
        let pairing = PairingKey::generate().unwrap();
        let scope = scope();
        let pending = Pending::begin(scope.clone(), &pairing, CLOCK_SKEW_MS * 2).unwrap();
        assert!(
            pending
                .offer()
                .verify(&pairing, &scope, CLOCK_SKEW_MS)
                .is_ok()
        );
        assert!(
            pending
                .offer()
                .verify(&pairing, &scope, CLOCK_SKEW_MS - 1)
                .is_err()
        );
        let expires = pending.offer().request.expires_at_ms;
        assert!(pending.offer().verify(&pairing, &scope, expires).is_err());
    }

    #[test]
    fn modified_recipient_scope_and_expired_offers_are_rejected() {
        let pairing = PairingKey::generate().unwrap();
        let wrong_pairing = PairingKey::generate().unwrap();
        let scope = scope();
        let pending = Pending::begin(scope.clone(), &pairing, 10).unwrap();
        let offer = pending.offer();
        assert!(offer.verify(&wrong_pairing, &scope, 11).is_err());
        assert!(
            offer
                .verify(&pairing, &scope, 10 + MAX_REQUEST_AGE_MS)
                .is_err()
        );
        let mut spoofed = offer.clone();
        spoofed.request.recipient = B64.encode(TransferSecret::generate().unwrap().public_key());
        assert!(spoofed.verify(&pairing, &scope, 11).is_err());
        let mut checkpoint = offer.clone();
        checkpoint.request.scope.subject = Subject::CreatorCheckpoint;
        assert!(
            checkpoint
                .verify(&pairing, &checkpoint.request.scope, 11)
                .is_err()
        );
    }

    #[test]
    fn forged_and_cross_request_responses_are_rejected() {
        let pairing = PairingKey::generate().unwrap();
        let wrong_pairing = PairingKey::generate().unwrap();
        let scope = scope();
        let pending = Pending::begin(scope.clone(), &pairing, 10).unwrap();
        let other = Pending::begin(scope.clone(), &pairing, 11).unwrap();
        let mut reply = pending
            .offer()
            .respond(&pairing, &scope, 11, b"test")
            .unwrap();
        reply
            .request_id
            .clone_from(&other.offer().request.request_id);
        assert!(other.receive(&pairing, &reply, 12).is_err());
        reply
            .request_id
            .clone_from(&pending.offer().request.request_id);
        reply.authentication = wrong_pairing
            .tag(RESPONSE_DOMAIN, b"other", b"other")
            .unwrap();
        assert!(pending.receive(&pairing, &reply, 12).is_err());
    }
}
