//! 署名鍵の失効一覧と、署名鍵 ID ごとの状態の保存（ADR 0020 の「失効と、一覧の版の巻き戻し」）。
//!
//! 常駐サービスは Account Key を持たず一覧の MAC を検証できない。そのため失効一覧と状態は
//! アンロック鍵で封印してサービス専用フォルダに置き、レコードごとにアンロック鍵から導いた鍵で MAC を付ける。
//! 保存順は **失効一覧 → 状態 → チェックポイント控え**。途中で止まっても、状態を使う条件
//! 「状態の版・ダイジェストが今の控えと一致」「今のペアリングで届いた」だけで安全側になる。

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use serk_core::creator::CreatorRegistryPin;
use serk_core::local_transfer::{CreatorSignerState, CreatorStatesResponse, Scope};

use crate::sealed::{NONCE_LEN, SealError, UnlockKey};

/// ファイルの書式の版。
pub const CREATOR_KEY_STATES_VERSION: u32 = 1;
/// 封印の AAD。別の用途のファイルへ入れ替えられないようにする。
const AAD_LABEL: &[u8] = b"serk-win-agent/v1/creator-key-states";
/// レコードの MAC の鍵をアンロック鍵から導くときの info。
const MAC_KEY_INFO: &[u8] = b"serk-win-agent/v1/creator-key-state-mac-key";
/// MAC の対象の先頭に置く区切り。
const MAC_LABEL: &[u8] = b"serk-win-agent/v1/creator-key-state";
/// レコードの MAC の長さ。
const MAC_LEN: usize = 32;

/// 署名鍵 ID ごとの状態の記録。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerStateRecord {
    pub origin: String,
    pub account_id: String,
    pub account_key_id: String,
    pub state: CreatorSignerState,
    pub registry_version: u64,
    pub registry_digest: [u8; 32],
    pub pairing_id: String,
    pub pairing_number: u64,
    /// 上の値をアンロック鍵から導いた鍵で MAC したもの（base64）。
    pub mac: String,
}

impl SignerStateRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        unlock_key: &UnlockKey,
        signer_id: &str,
        origin: &str,
        account_id: &str,
        account_key_id: &str,
        state: CreatorSignerState,
        pin: &CreatorRegistryPin,
        pairing_id: &str,
        pairing_number: u64,
    ) -> Result<Self, SealError> {
        let mut digest = [0u8; 32];
        if B64URL.decode_slice(&pin.digest, &mut digest) != Ok(32) {
            return Err(SealError::Format);
        }
        let mut record = Self {
            origin: origin.into(),
            account_id: account_id.into(),
            account_key_id: account_key_id.into(),
            state,
            registry_version: pin.version,
            registry_digest: digest,
            pairing_id: pairing_id.into(),
            pairing_number,
            mac: String::new(),
        };
        record.mac = B64.encode(record_mac(unlock_key, signer_id, &record));
        Ok(record)
    }

    /// `signer_id` は `CreatorKeyStates::states` のキー。別の ID へ記録を付け替えられないように MAC に含める。
    pub fn verify_mac(&self, unlock_key: &UnlockKey, signer_id: &str) -> bool {
        let Ok(mac) = B64.decode(&self.mac) else {
            return false;
        };
        if mac.len() != MAC_LEN {
            return false;
        }
        let want = record_mac(unlock_key, signer_id, self);
        mac.iter()
            .zip(want.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

/// 封印の中身。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorKeyStates {
    /// `pairing_slot`（origin とアカウント ID）→ Account Key ID → 失効した署名鍵 ID。
    pub revocations: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    /// 署名鍵 ID → 状態の記録（Adapter 0020 の 32 件上限、前の Account Key の記録も残る）。
    pub states: BTreeMap<String, SignerStateRecord>,
}

impl CreatorKeyStates {
    /// 応答から失効一覧を更新する。失効は取り消さない（ADR 0020）。
    pub fn update_revocations(
        &mut self,
        scope: &Scope,
        response: &CreatorStatesResponse,
    ) -> Result<(), SealError> {
        let slot = serk_core::local_transfer::pairing_slot(&scope.origin, &scope.account_id)
            .map_err(|_| SealError::Format)?;
        let revoked = self
            .revocations
            .entry(slot)
            .or_default()
            .entry(scope.account_key_id.clone())
            .or_default();
        for (id, state) in &response.states {
            if *state == CreatorSignerState::Revoked {
                revoked.insert(id.clone());
            }
        }
        Ok(())
    }

    /// 応答から署名鍵 ID ごとの状態を更新する。
    pub fn update_states(
        &mut self,
        unlock_key: &UnlockKey,
        scope: &Scope,
        response: &CreatorStatesResponse,
        pairing_id: &str,
        pairing_number: u64,
    ) -> Result<(), SealError> {
        for (id, state) in &response.states {
            let record = SignerStateRecord::new(
                unlock_key,
                id,
                &scope.origin,
                &scope.account_id,
                &scope.account_key_id,
                *state,
                &response.registry,
                pairing_id,
                pairing_number,
            )?;
            self.states.insert(id.clone(), record);
        }
        Ok(())
    }

    /// 失効一覧にある署名鍵 ID か（確認値の要求で聞かないため）。
    pub fn is_revoked(
        &self,
        origin: &str,
        account_id: &str,
        account_key_id: &str,
        signer_id: &str,
    ) -> bool {
        let Ok(slot) = serk_core::local_transfer::pairing_slot(origin, account_id) else {
            return false;
        };
        self.revocations
            .get(&slot)
            .and_then(|by_key| by_key.get(account_key_id))
            .is_some_and(|ids| ids.contains(signer_id))
    }

    /// 状態が「有効」として使えるか。
    ///
    /// 版・ダイジェストが今の控えと一致し、今のペアリングで届いた記録だけを認める。
    /// `pairing_is_current` は呼び出し側（サービス）がペアリングの現在値と照らして渡す。
    #[allow(clippy::too_many_arguments)]
    pub fn is_active(
        &self,
        unlock_key: &UnlockKey,
        signer_id: &str,
        scope: &Scope,
        pin: &CreatorRegistryPin,
        pairing_id: &str,
        pairing_number: u64,
        pairing_is_current: bool,
    ) -> bool {
        self.is_active_with(unlock_key, signer_id, scope, pin, |id, number| {
            pairing_is_current && id == pairing_id && number == pairing_number
        })
    }

    /// 今の版と、届いたペアリングが現役かどうかを判定する関数で「有効」を決める（全 `:c:` 記録の一括更新用）。
    pub fn is_active_with<F>(
        &self,
        unlock_key: &UnlockKey,
        signer_id: &str,
        scope: &Scope,
        pin: &CreatorRegistryPin,
        pairing_is_current: F,
    ) -> bool
    where
        F: Fn(&str, u64) -> bool,
    {
        let mut digest = [0u8; 32];
        if B64URL.decode_slice(&pin.digest, &mut digest) != Ok(32) {
            return false;
        }
        self.states.get(signer_id).is_some_and(|record| {
            record.verify_mac(unlock_key, signer_id)
                && record.state == CreatorSignerState::Active
                && record.origin == scope.origin
                && record.account_id == scope.account_id
                && record.account_key_id == scope.account_key_id
                && record.account_key_id == pin.account_key_id
                && record.registry_version == pin.version
                && record.registry_digest == digest
                && pairing_is_current(&record.pairing_id, record.pairing_number)
        })
    }

    /// 中身を JSON にし、アンロック鍵で封印する。
    pub fn seal(&self, unlock_key: &UnlockKey) -> Result<SealedCreatorKeyStates, SealError> {
        let plaintext = Zeroizing::new(serde_json::to_vec(self).map_err(|_| SealError::Format)?);
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|_| SealError::Random)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(unlock_key.as_ref()));
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: AAD_LABEL,
                },
            )
            .map_err(|_| SealError::Decrypt)?;
        Ok(SealedCreatorKeyStates {
            version: CREATOR_KEY_STATES_VERSION,
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
        })
    }
}

/// ディスクに置く形。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedCreatorKeyStates {
    pub version: u32,
    /// nonce（base64）。
    pub nonce: String,
    /// 暗号文とタグ（base64）。
    pub ciphertext: String,
}

impl SealedCreatorKeyStates {
    pub fn open(&self, unlock_key: &UnlockKey) -> Result<CreatorKeyStates, SealError> {
        if self.version != CREATOR_KEY_STATES_VERSION {
            return Err(SealError::Format);
        }
        let nonce = B64.decode(&self.nonce).map_err(|_| SealError::Format)?;
        if nonce.len() != NONCE_LEN {
            return Err(SealError::Format);
        }
        let ciphertext = B64
            .decode(&self.ciphertext)
            .map_err(|_| SealError::Format)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(unlock_key.as_ref()));
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: AAD_LABEL,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| SealError::Decrypt)?;
        serde_json::from_slice(&plaintext).map_err(|_| SealError::Format)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, SealError> {
        let file: Self = serde_json::from_slice(bytes).map_err(|_| SealError::Format)?;
        if file.version != CREATOR_KEY_STATES_VERSION {
            return Err(SealError::Format);
        }
        Ok(file)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, SealError> {
        serde_json::to_vec_pretty(self).map_err(|_| SealError::Format)
    }
}

fn mac_key(unlock_key: &UnlockKey) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    let _ = Hkdf::<Sha256>::new(None, unlock_key.as_ref()).expand(MAC_KEY_INFO, key.as_mut());
    key
}

fn mac_message(signer_id: &str, record: &SignerStateRecord) -> Zeroizing<Vec<u8>> {
    let digest = record.registry_digest;
    let pairing_number = record.pairing_number.to_be_bytes();
    let state = serde_json::to_vec(&record.state).unwrap_or_default();
    let mut msg = Zeroizing::new(Vec::new());
    msg.extend_from_slice(MAC_LABEL);
    for part in [
        signer_id.as_bytes(),
        record.origin.as_bytes(),
        record.account_id.as_bytes(),
        record.account_key_id.as_bytes(),
        state.as_slice(),
        &record.registry_version.to_be_bytes(),
        &digest,
        record.pairing_id.as_bytes(),
        &pairing_number,
    ] {
        msg.extend_from_slice(&(part.len() as u32).to_be_bytes());
        msg.extend_from_slice(part);
    }
    msg
}

/// レコードの MAC（HKDF-Extract の `HMAC(salt = 鍵, ikm = 対象)`）。
fn record_mac(
    unlock_key: &UnlockKey,
    signer_id: &str,
    record: &SignerStateRecord,
) -> [u8; MAC_LEN] {
    let key = mac_key(unlock_key);
    let msg = mac_message(signer_id, record);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(key.as_ref()), msg.as_slice());
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&prk);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed::generate_unlock_key;

    fn scope() -> Scope {
        Scope {
            origin: "https://example.com".into(),
            account_id: "AAECAwQFBgcICQoLDA0ODw".into(),
            account_key_id: "a".repeat(32),
            subject: serk_core::local_transfer::Subject::CreatorKeyStates { signer_ids: vec![] },
        }
    }

    fn pin(version: u64) -> CreatorRegistryPin {
        CreatorRegistryPin {
            account_id: scope().account_id,
            account_key_id: scope().account_key_id,
            version,
            digest: B64URL.encode([7u8; 32]),
        }
    }

    fn response(states: Vec<(&str, CreatorSignerState)>, version: u64) -> CreatorStatesResponse {
        CreatorStatesResponse {
            registry: pin(version),
            states: states
                .into_iter()
                .map(|(id, state)| (id.to_owned(), state))
                .collect(),
        }
    }

    #[test]
    fn sealed_states_round_trip_and_detect_tampering() {
        let luk = generate_unlock_key().unwrap();
        let scope = scope();
        let id = "a".repeat(32);
        let mut states = CreatorKeyStates::default();
        states
            .update_revocations(
                &scope,
                &response(vec![(&id, CreatorSignerState::Revoked)], 1),
            )
            .unwrap();
        assert!(states.is_revoked(&scope.origin, &scope.account_id, &scope.account_key_id, &id));
        states
            .update_states(
                &luk,
                &scope,
                &response(vec![(&id, CreatorSignerState::Revoked)], 1),
                "pair-1",
                0,
            )
            .unwrap();
        let sealed = states.seal(&luk).unwrap();
        let json = sealed.to_json().unwrap();
        assert_eq!(SealedCreatorKeyStates::from_json(&json).unwrap(), sealed);
        let opened = sealed.open(&luk).unwrap();
        assert_eq!(opened, states);
        assert!(sealed.open(&generate_unlock_key().unwrap()).is_err());

        // レコードの MAC を書き換えると「有効」と判定されない
        let mut forged = opened.clone();
        forged.states.get_mut(&id).unwrap().state = CreatorSignerState::Active;
        assert!(!forged.is_active(&luk, &id, &scope, &pin(1), "pair-1", 0, true));
        assert!(!states.is_active(&luk, &id, &scope, &pin(1), "pair-1", 0, true));
    }

    #[test]
    fn states_require_the_current_pin_and_pairing() {
        let luk = generate_unlock_key().unwrap();
        let scope = scope();
        let active = "b".repeat(32);
        let mut states = CreatorKeyStates::default();
        states
            .update_states(
                &luk,
                &scope,
                &response(vec![(&active, CreatorSignerState::Active)], 2),
                "pair-1",
                3,
            )
            .unwrap();
        assert!(states.is_active(&luk, &active, &scope, &pin(2), "pair-1", 3, true));
        // 控えより古い版、同じ版で別ダイジェスト、前のペアリングはすべて断る
        assert!(!states.is_active(&luk, &active, &scope, &pin(1), "pair-1", 3, true));
        assert!(!states.is_active(&luk, &active, &scope, &pin(3), "pair-1", 3, true));
        let mut other_digest = pin(2);
        other_digest.digest = B64URL.encode([8u8; 32]);
        assert!(!states.is_active(&luk, &active, &scope, &other_digest, "pair-1", 3, true));
        assert!(!states.is_active(&luk, &active, &scope, &pin(2), "pair-0", 2, true));
        assert!(!states.is_active(&luk, &active, &scope, &pin(2), "pair-1", 3, false));
        assert!(!states.is_active(&luk, &active, &scope, &pin(2), "pair-1", 3, false));
    }

    #[test]
    fn mac_binds_the_signer_id_to_the_record() {
        let luk = generate_unlock_key().unwrap();
        let scope = scope();
        let active = "b".repeat(32);
        let other = "c".repeat(32);
        let mut states = CreatorKeyStates::default();
        states
            .update_states(
                &luk,
                &scope,
                &response(vec![(&active, CreatorSignerState::Active)], 2),
                "pair-1",
                3,
            )
            .unwrap();
        assert!(states.is_active(&luk, &active, &scope, &pin(2), "pair-1", 3, true));
        // 有効な記録を別の署名鍵 ID のキーへ付け替えても、「有効」にならない
        let record = states.states[&active].clone();
        assert!(!record.verify_mac(&luk, &other));
        states.states.insert(other.clone(), record);
        assert!(!states.is_active(&luk, &other, &scope, &pin(2), "pair-1", 3, true));
    }

    #[test]
    fn revocations_are_kept_per_account_key_and_slot() {
        let luk = generate_unlock_key().unwrap();
        let scope = scope();
        let id = "c".repeat(32);
        let mut states = CreatorKeyStates::default();
        states
            .update_revocations(
                &scope,
                &response(vec![(&id, CreatorSignerState::Revoked)], 2),
            )
            .unwrap();
        // あとで有効になったという応答が来ても失効一覧からは消えない
        states
            .update_revocations(
                &scope,
                &response(vec![(&id, CreatorSignerState::Active)], 3),
            )
            .unwrap();
        assert!(states.is_revoked(&scope.origin, &scope.account_id, &scope.account_key_id, &id));
        assert!(!states.is_revoked(&scope.origin, &scope.account_id, &"b".repeat(32), &id));
        assert!(!states.is_revoked(
            "https://other.example.com",
            &scope.account_id,
            &scope.account_key_id,
            &id
        ));
        // 封印を開いても失効一覧が残る
        let opened = states.seal(&luk).unwrap().open(&luk).unwrap();
        assert_eq!(opened, states);
    }
}
