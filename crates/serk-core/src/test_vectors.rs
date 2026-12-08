//! ネイティブと WASM で共有する golden vector。
//!
//! 期待値を固定し、実装やクレートの更新で暗号の出力が変わらないことを検証する。
//! 期待値を書き換えるのは、エンベロープのバージョンを上げるときだけにする。

use crate::envelope::{Aad, NONCE_LEN, RecordKind};
use crate::kdf::KdfParams;

/// 鍵導出の golden vector。
pub struct KdfVector {
    pub password: &'static str,
    pub secret_key_hex: &'static str,
    pub salt_hex: &'static str,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub master_key_hex: &'static str,
    pub auth_key_hex: &'static str,
}

impl KdfVector {
    /// テスト用の Argon2id パラメータ（テストを速くするため最小に近い値）。
    pub fn params(&self) -> KdfParams {
        KdfParams {
            memory_kib: self.memory_kib,
            iterations: self.iterations,
            parallelism: self.parallelism,
            salt: decode_hex(self.salt_hex),
        }
    }
}

pub const KDF_VECTOR: KdfVector = KdfVector {
    password: "correct horse battery staple",
    secret_key_hex: "000102030405060708090a0b0c0d0e0f",
    salt_hex: "73657216b2d1f5d0a4c3e2f1a0b9c8d7",
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
    master_key_hex: "5c0c3164888a2a39a904f1d69b19b3264b0ecdb39b3709dc4b51bf82149a3aed",
    auth_key_hex: "010894a39f8d1241bdfa5f0f9080ad00b3749357f6cd2df62706ad8a5cb7c417",
};

/// エンベロープの golden vector。
pub struct EnvelopeVector {
    pub key_hex: &'static str,
    pub nonce_hex: &'static str,
    pub plaintext: &'static str,
    pub vault_id: &'static str,
    pub item_id: &'static str,
    pub record_kind: RecordKind,
    /// 履歴スナップショットの版番号（ADR 0008）。`None` なら AAD に含めない。
    pub revision: Option<u64>,
    pub envelope: &'static str,
}

impl EnvelopeVector {
    pub fn aad(&self) -> Aad {
        Aad {
            revision: self.revision,
            ..Aad::new(self.vault_id, self.item_id, self.record_kind)
        }
    }

    pub fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut out = [0u8; NONCE_LEN];
        out.copy_from_slice(&decode_hex(self.nonce_hex));
        out
    }
}

pub const ENVELOPE_VECTOR: EnvelopeVector = EnvelopeVector {
    key_hex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    nonce_hex: "404142434445464748494a4b4c4d4e4f5051525354555657",
    plaintext: "serk golden vector",
    vault_id: "vault-0001",
    item_id: "item-0001",
    record_kind: RecordKind::Item,
    revision: None,
    envelope: "v1:xchacha20poly1305:QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZX:gmkBn3uXmzafdxnzgMv-IV01uWAnsP4Tm1AaCxGNVN_4dA",
};

/// 履歴スナップショット（`record_kind = item_revision` と版番号を AAD に含める）の golden vector。
pub const REVISION_VECTOR: EnvelopeVector = EnvelopeVector {
    key_hex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    nonce_hex: "606162636465666768696a6b6c6d6e6f7071727374757677",
    plaintext: "serk revision vector",
    vault_id: "vault-0001",
    item_id: "item-0001",
    record_kind: RecordKind::ItemRevision,
    revision: Some(42),
    envelope: "v1:xchacha20poly1305:YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3:omVgX5APKYyE6YrEO343l2lGfa3gUi7a3BFAy254HkyrqNxI",
};

/// 16 進文字列をバイト列にする（golden vector の定数専用。不正な入力は空のバイトとして扱う）。
pub fn decode_hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).unwrap_or(0);
            let lo = pair
                .get(1)
                .and_then(|c| (*c as char).to_digit(16))
                .unwrap_or(0);
            ((hi << 4) | lo) as u8
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{Envelope, decrypt, encrypt_with_nonce};
    use crate::kdf::derive_keys;
    use crate::keys::{SecretKey, SymmetricKey};

    #[test]
    fn kdf_golden_vector() {
        let v = &KDF_VECTOR;
        let sk = SecretKey::from_slice(&decode_hex(v.secret_key_hex)).unwrap();
        let keys = derive_keys(v.password.as_bytes(), &sk, &v.params()).unwrap();
        assert_eq!(hex::encode(keys.master_key.as_bytes()), v.master_key_hex);
        assert_eq!(hex::encode(keys.auth_key.as_bytes()), v.auth_key_hex);
    }

    #[test]
    fn envelope_golden_vector() {
        let v = &ENVELOPE_VECTOR;
        let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
        let env = encrypt_with_nonce(&key, &v.nonce(), v.plaintext.as_bytes(), &v.aad()).unwrap();
        assert_eq!(env.to_string(), v.envelope);

        let parsed: Envelope = v.envelope.parse().unwrap();
        let pt = decrypt(&key, &parsed, &v.aad()).unwrap();
        assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());
    }

    #[test]
    fn revision_golden_vector() {
        let v = &REVISION_VECTOR;
        let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
        let env = encrypt_with_nonce(&key, &v.nonce(), v.plaintext.as_bytes(), &v.aad()).unwrap();
        assert_eq!(env.to_string(), v.envelope);
        assert_eq!(v.aad(), Aad::revision(v.vault_id, v.item_id, 42));

        let parsed: Envelope = v.envelope.parse().unwrap();
        let pt = decrypt(&key, &parsed, &v.aad()).unwrap();
        assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());
        // 版番号が違えば、同じ種別でも復号できない。
        assert!(decrypt(&key, &parsed, &Aad::revision(v.vault_id, v.item_id, 41)).is_err());
    }

    /// IETF draft-irtf-cfrg-xchacha（A.3.1）の公開テストベクタで、AEAD 本体が標準どおりか確かめる。
    #[test]
    fn xchacha20poly1305_ietf_vector() {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};

        let key = decode_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = decode_hex("404142434445464748494a4b4c4d4e4f5051525354555657");
        let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
                        731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
                        2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
                        21f9664c97637da9768812f615c68b13b52e\
                        c0875924c1c7987947deafd8780acf49";

        let cipher = XChaCha20Poly1305::new(key.as_slice().into());
        let out = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(hex::encode(out), expected);
    }

    #[test]
    fn decode_hex_works() {
        assert_eq!(decode_hex("00ff10"), vec![0x00, 0xff, 0x10]);
    }
}
