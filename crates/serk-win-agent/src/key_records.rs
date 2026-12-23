//! WebUI から預けた鍵の記録。
//!
//! ADR 0020 の「記録の守り方」に従う。常駐サービスは、記録をアンロック鍵で封印し、
//! 封印した鍵のファイル（`keys.json`）とは別のファイルに置く。記録ごとの MAC は、
//! アンロック鍵から導いた鍵で計算し、`key_id`・Vault の ID・Vault Key を対象にする。
//! `store_key` であとから別の鍵に置き換えられたら MAC が合わず、記録は使えなくなる。

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::sealed::{NONCE_LEN, SealError, UnlockKey};

/// 記録のファイルの書式の版。
pub const KEY_RECORDS_VERSION: u32 = 1;
/// やり直しの番号の控えが無いペアリングは、最初の番号とみなす（ADR 0020）。
pub const FIRST_PAIRING_NUMBER: u64 = 0;
/// 記録の MAC の長さ。
pub const KEY_RECORD_MAC_LEN: usize = 32;

/// 封印の AAD。中身を別の用途のファイルへ入れ替えられないようにする。
const AAD_LABEL: &[u8] = b"serk-win-agent/v1/key-records";
/// 記録の MAC の鍵をアンロック鍵から導くときの info（`policy_mac` とは分ける）。
const MAC_KEY_INFO: &[u8] = b"serk-win-agent/v1/key-record-mac-key";
/// 記録の MAC の対象の先頭に置く区切り。
const MAC_LABEL: &[u8] = b"serk-win-agent/v1/key-record";

/// 記録の元になった経路。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordRoute {
    /// ペアリング済みの WebUI からの預託。
    WebDeposit,
    /// 常駐サービスが自分で作った公開鍵ラップ（`:c:`）。ラップと鍵の対応を、サービス自身が知っている。
    CreatorVerified,
    /// ペアリング済みの WebUI から預かった公開鍵ラップ（`:c:`）。鍵がラップの中身であることは、WebUI の検証に頼る。
    CreatorDeposited,
}

/// 公開鍵ラップの記録の検証の状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CreatorState {
    Verified,
    Revoked,
    Unverified,
}

/// 公開鍵ラップ（`:c:`）を検証したときの記録。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorMetadata {
    pub account_key_id: String,
    pub recipient_key_id: String,
    pub recipient_key_epoch: u64,
    pub signing_key_id: String,
    pub wrapped_key_sha256: [u8; 32],
    pub registry_version: u64,
    pub registry_digest: [u8; 32],
    pub state: CreatorState,
}

/// 1 つの鍵の記録。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    pub origin: String,
    pub account_id: String,
    /// `key_id` の先頭のアカウントの識別子。
    pub account_tag: String,
    pub vault_id: String,
    /// Vault の作成世代（`serk-core` の `local_transfer::Subject::VaultKey` に合わせて `u64`）。
    pub generation: u64,
    /// 鍵の世代（同上）。
    pub key_epoch: u64,
    pub route: RecordRoute,
    /// ペアリングの ID。
    pub pairing_id: String,
    /// ペアリングのやり直しの番号。
    pub pairing_number: u64,
    /// 上の MAC（base64）。
    pub mac: String,
    /// 公開鍵ラップ（`:c:`）を検証した記録。`:w:` の記録には無い。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<CreatorMetadata>,
}

/// 受取先の公開鍵の登録（`CreatorSetup`）が、どのペアリングで届いたかの控え（ADR 0020）。
///
/// `CreatorSetup` は知らないフィールドを断るので、形を変えずに別のファイルに置く。前の版の常駐サービスは、この
/// ファイルを読まない。登録だけが書き換わったときは、`setup_sha256` が合わず、控えは使えなくなる。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatorSetupSource {
    /// 登録（`CreatorSetup` の JSON）の SHA-256。
    pub setup_sha256: [u8; 32],
    /// 登録を認証したペアリングの ID。
    pub pairing_id: String,
    /// そのペアリングの、やり直しの番号。
    pub pairing_number: u64,
}

impl KeyRecord {
    /// 記録の MAC を、定数時間で照合する。
    ///
    /// `vault_id` は記録自身のものを使う。base64 が解けない・長さが違うときは `false`。
    pub fn verify_mac(&self, unlock_key: &UnlockKey, key_id: &str, key: &[u8]) -> bool {
        let Ok(mac) = B64.decode(&self.mac) else {
            return false;
        };
        if mac.len() != KEY_RECORD_MAC_LEN {
            return false;
        }
        let want = record_mac(unlock_key, key_id, &self.vault_id, key);
        mac.iter()
            .zip(want.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }

    /// 公開鍵ラップ（`:c:`）の記録か。経路か、検証の記録のどちらかがあればそうみなす。
    pub fn is_creator(&self) -> bool {
        matches!(
            self.route,
            RecordRoute::CreatorVerified | RecordRoute::CreatorDeposited
        ) || self.creator.is_some()
    }
}

/// 封印の中身。キーは `key_id`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecords {
    pub records: BTreeMap<String, KeyRecord>,
}

impl KeyRecords {
    /// 中身を JSON にし、アンロック鍵で封印する。
    pub fn seal(&self, unlock_key: &UnlockKey) -> Result<SealedRecords, SealError> {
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
        Ok(SealedRecords {
            version: KEY_RECORDS_VERSION,
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
        })
    }
}

/// ディスクに置く形。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedRecords {
    pub version: u32,
    /// nonce（base64）。
    pub nonce: String,
    /// 暗号文とタグ（base64）。
    pub ciphertext: String,
}

impl SealedRecords {
    /// 封印を開けて中身を取り出す。
    pub fn open(&self, unlock_key: &UnlockKey) -> Result<KeyRecords, SealError> {
        if self.version != KEY_RECORDS_VERSION {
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

    /// ファイルから読む。版が違えば `Format`。
    pub fn from_json(bytes: &[u8]) -> Result<Self, SealError> {
        let f: Self = serde_json::from_slice(bytes).map_err(|_| SealError::Format)?;
        if f.version != KEY_RECORDS_VERSION {
            return Err(SealError::Format);
        }
        Ok(f)
    }

    /// ファイルに書く形にする。失敗したら `Format`（空のファイルに置き換えない）。
    pub fn to_json(&self) -> Result<Vec<u8>, SealError> {
        serde_json::to_vec_pretty(self).map_err(|_| SealError::Format)
    }
}

fn mac_key(unlock_key: &UnlockKey) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    // 32 バイトの expand は失敗しない
    let _ = Hkdf::<Sha256>::new(None, unlock_key.as_ref()).expand(MAC_KEY_INFO, key.as_mut());
    key
}

/// MAC の対象。ラベルのあとに、各値を「長さ（u32 の big-endian）＋バイト列」で並べる。
fn mac_message(key_id: &str, vault_id: &str, key: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut msg = Zeroizing::new(Vec::with_capacity(
        MAC_LABEL.len() + 3 * 4 + key_id.len() + vault_id.len() + key.len(),
    ));
    msg.extend_from_slice(MAC_LABEL);
    for part in [key_id.as_bytes(), vault_id.as_bytes(), key] {
        msg.extend_from_slice(&(part.len() as u32).to_be_bytes());
        msg.extend_from_slice(part);
    }
    msg
}

/// 記録の MAC を作る。
///
/// 鍵はアンロック鍵から HKDF-SHA256 で導き、MAC は HMAC-SHA256（HKDF-Extract の
/// `HMAC(salt = 鍵, ikm = 対象)`）で計算する（`policy_mac` と同じ作り方）。
pub fn record_mac(
    unlock_key: &UnlockKey,
    key_id: &str,
    vault_id: &str,
    key: &[u8],
) -> [u8; KEY_RECORD_MAC_LEN] {
    let mac_key = mac_key(unlock_key);
    let msg = mac_message(key_id, vault_id, key);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(mac_key.as_ref()), msg.as_slice());
    let mut out = [0u8; KEY_RECORD_MAC_LEN];
    out.copy_from_slice(&prk);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed::generate_unlock_key;

    fn record(vault_id: &str, mac: String) -> KeyRecord {
        KeyRecord {
            origin: "https://example.com".into(),
            account_id: "acct-1".into(),
            account_tag: "tag-1".into(),
            vault_id: vault_id.into(),
            generation: 3,
            key_epoch: 2,
            route: RecordRoute::WebDeposit,
            pairing_id: "pair-1".into(),
            pairing_number: 1,
            mac,
            creator: None,
        }
    }

    #[test]
    fn seal_round_trip_and_hides_fields() {
        let k = generate_unlock_key().unwrap();
        let mut records = KeyRecords::default();
        records
            .records
            .insert("tag-1:w:key-1".into(), record("vault-1", String::new()));
        let sealed = records.seal(&k).unwrap();
        assert_eq!(sealed.open(&k).unwrap(), records);
        let json = String::from_utf8(sealed.to_json().unwrap()).unwrap();
        assert!(!json.contains("acct-1"));
        assert!(!json.contains("vault-1"));
    }

    #[test]
    fn open_rejects_wrong_key_and_tampered_ciphertext() {
        let k = generate_unlock_key().unwrap();
        let other = generate_unlock_key().unwrap();
        let sealed = KeyRecords::default().seal(&k).unwrap();
        assert_eq!(sealed.open(&other).unwrap_err(), SealError::Decrypt);
        let mut tampered = sealed.clone();
        let mut chars: Vec<char> = tampered.ciphertext.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        tampered.ciphertext = chars.into_iter().collect();
        assert_eq!(tampered.open(&k).unwrap_err(), SealError::Decrypt);
    }

    #[test]
    fn from_json_checks_version_and_fields() {
        assert_eq!(
            SealedRecords::from_json(br#"{"version":2,"nonce":"","ciphertext":""}"#),
            Err(SealError::Format)
        );
        assert_eq!(
            SealedRecords::from_json(br#"{"version":1,"nonce":"","ciphertext":"","extra":1}"#),
            Err(SealError::Format)
        );
        assert_eq!(SealedRecords::from_json(b"nope"), Err(SealError::Format));
    }

    #[test]
    fn verify_mac_binds_all_inputs() {
        let k = generate_unlock_key().unwrap();
        let key = b"vault-key-material";
        let mac = B64.encode(record_mac(&k, "tag-1:w:key-1", "vault-1", key));
        let r = record("vault-1", mac);
        assert!(r.verify_mac(&k, "tag-1:w:key-1", key));
        // key_id
        assert!(!r.verify_mac(&k, "tag-1:w:key-2", key));
        // vault_id（記録自身のもの）
        assert!(
            !record(
                "vault-2",
                B64.encode(record_mac(&k, "tag-1:w:key-1", "vault-1", key))
            )
            .verify_mac(&k, "tag-1:w:key-1", key)
        );
        // 鍵の値
        assert!(!r.verify_mac(&k, "tag-1:w:key-1", b"other-material"));
        // アンロック鍵
        let other = generate_unlock_key().unwrap();
        assert!(!r.verify_mac(&other, "tag-1:w:key-1", key));
        // mac が空・壊れた base64
        assert!(!record("vault-1", String::new()).verify_mac(&k, "tag-1:w:key-1", key));
        assert!(!record("vault-1", "not base64!".into()).verify_mac(&k, "tag-1:w:key-1", key));
    }

    #[test]
    fn mac_separates_fields_by_length() {
        let k = generate_unlock_key().unwrap();
        let key = b"k";
        // key_id の末尾の 1 文字を vault_id の先頭へ移した組
        assert_ne!(
            record_mac(&k, "abcd", "ef", key),
            record_mac(&k, "abc", "def", key)
        );
    }

    #[test]
    fn legacy_web_deposit_record_without_creator_deserializes() {
        // creator を足す前の `:w:` の記録の JSON。
        let json = br#"{
            "origin": "https://example.com",
            "account_id": "acct-1",
            "account_tag": "tag-1",
            "vault_id": "vault-1",
            "generation": 3,
            "key_epoch": 2,
            "route": "web_deposit",
            "pairing_id": "pair-1",
            "pairing_number": 1,
            "mac": ""
        }"#;
        let r: KeyRecord = serde_json::from_slice(json).unwrap();
        assert_eq!(r.route, RecordRoute::WebDeposit);
        assert_eq!(r.creator, None);
        assert!(!r.is_creator());
        // 経路だけでも `:c:` とみなす。
        for route in [RecordRoute::CreatorVerified, RecordRoute::CreatorDeposited] {
            let mut by_route = r.clone();
            by_route.route = route;
            assert!(by_route.is_creator());
        }
        // creator の記録があるだけでも `:c:` とみなす。
        let mut with_creator = r.clone();
        with_creator.creator = Some(CreatorMetadata {
            account_key_id: "acct-key-1".into(),
            recipient_key_id: "recipient-1".into(),
            recipient_key_epoch: 4,
            signing_key_id: "signing-key-1".into(),
            wrapped_key_sha256: [7u8; 32],
            registry_version: 9,
            registry_digest: [8u8; 32],
            state: CreatorState::Verified,
        });
        assert!(with_creator.is_creator());
        // creator を付けた記録も JSON を往復できる。
        let back: KeyRecord =
            serde_json::from_slice(&serde_json::to_vec(&with_creator).unwrap()).unwrap();
        assert_eq!(back, with_creator);
    }

    #[test]
    fn creator_record_round_trips_through_seal() {
        let k = generate_unlock_key().unwrap();
        for state in [
            CreatorState::Verified,
            CreatorState::Revoked,
            CreatorState::Unverified,
        ] {
            let mut r = record("vault-1", String::new());
            r.route = RecordRoute::CreatorVerified;
            r.creator = Some(CreatorMetadata {
                account_key_id: "acct-key-1".into(),
                recipient_key_id: "recipient-1".into(),
                recipient_key_epoch: 4,
                signing_key_id: "signing-key-1".into(),
                wrapped_key_sha256: [7u8; 32],
                registry_version: 9,
                registry_digest: [8u8; 32],
                state,
            });
            assert!(r.is_creator());
            let mut records = KeyRecords::default();
            records.records.insert("tag-1:c:key-1".into(), r);
            let sealed = records.seal(&k).unwrap();
            assert_eq!(sealed.open(&k).unwrap(), records);
            // 封印の外側の JSON に、作成者の記録の中身が平文で出ない。
            let json = String::from_utf8(sealed.to_json().unwrap()).unwrap();
            for leaked in [
                "signing_key_id",
                "signing-key-1",
                "recipient-1",
                "acct-key-1",
                "creator",
            ] {
                assert!(!json.contains(leaked), "{leaked} が漏れている");
            }
        }
    }
}
