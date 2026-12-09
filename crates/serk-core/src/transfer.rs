//! 常駐エージェントからブラウザ拡張へ Vault Key を渡すときの包み方（ADR 0014 の 6）。
//!
//! 拡張は解錠を求めるたびに使い捨ての X25519 の鍵の組（[`TransferSecret`]）を作り、公開鍵だけを要求に
//! 入れる。常駐エージェントは、承認の署名に含まれた公開鍵（受取先）で Vault Key を包む
//! （[`wrap_for_recipient`]）。中継するネイティブメッセージングのホストの標準出力には、包んだものしか
//! 流れない。
//!
//! - 包む側も使い捨ての X25519 の鍵を作り、鍵共有の値から HKDF-SHA256 で 32 バイトの鍵を導く。
//!   salt は包む側と受取先の公開鍵を続けたもの
//! - その鍵で Vault Key（32 バイト）を XChaCha20-Poly1305 で暗号化する。AAD は
//!   [`TransferBinding`]（Vault の ID・作成世代・鍵の世代・要求のノンス）と両方の公開鍵
//! - 表記は `v1:x25519-xchacha20poly1305:<包む側の公開鍵>:<nonce>:<暗号文>`（URL セーフ・パディング
//!   なしの base64）。アイテムやラップ済み鍵のエンベロープ（[`crate::envelope`]）とは別の形で、
//!   取り違えても開けない
//! - 鍵共有の値がすべて 0 になる公開鍵（小さい位数の点）は、包む側も開く側も断る

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::envelope::NONCE_LEN;
use crate::error::{Error, Result};
use crate::keys::{KEY_LEN, SymmetricKey};

/// 公開鍵の長さ（バイト）。
pub const PUBLIC_KEY_LEN: usize = 32;
/// 表記の先頭（版とアルゴリズム）。
pub const PREFIX: &str = "v1:x25519-xchacha20poly1305:";
/// AAD と HKDF の区切り。ほかの用途の暗号文・鍵と取り違えないため。
const AAD_DOMAIN: &[u8] = b"serk/v1/extension-key-transfer\0";
const HKDF_INFO: &[u8] = b"serk/v1/extension-key-transfer/key";
/// 要求のノンスの上限（バイト）。
pub const MAX_REQUEST_NONCE_LEN: usize = 64;

/// 包んだ鍵を、どの要求のどの Vault のものとして渡すか。AAD に入れる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferBinding<'a> {
    pub vault_id: &'a str,
    /// Vault の作成世代（`generation`）。消して同じ ID で作り直した Vault の鍵と取り違えない。
    pub generation: u64,
    /// 鍵の世代（`key_epoch`。ADR 0013）。
    pub key_epoch: u64,
    /// 拡張が要求ごとに作るノンス。応答を、その要求のものとして確かめる。
    pub request_nonce: &'a str,
}

impl TransferBinding<'_> {
    fn aad(&self, sender: &[u8; PUBLIC_KEY_LEN], recipient: &[u8; PUBLIC_KEY_LEN]) -> Vec<u8> {
        let mut a = Vec::with_capacity(
            AAD_DOMAIN.len() + 40 + self.vault_id.len() + self.request_nonce.len() + 64,
        );
        a.extend_from_slice(AAD_DOMAIN);
        a.extend_from_slice(&(self.vault_id.len() as u64).to_be_bytes());
        a.extend_from_slice(self.vault_id.as_bytes());
        a.extend_from_slice(&self.generation.to_be_bytes());
        a.extend_from_slice(&self.key_epoch.to_be_bytes());
        a.extend_from_slice(&(self.request_nonce.len() as u64).to_be_bytes());
        a.extend_from_slice(self.request_nonce.as_bytes());
        a.extend_from_slice(recipient);
        a.extend_from_slice(sender);
        a
    }

    fn check(&self) -> Result<()> {
        if self.request_nonce.is_empty() || self.request_nonce.len() > MAX_REQUEST_NONCE_LEN {
            return Err(Error::LengthOutOfRange {
                what: "request_nonce",
                min: 1,
                max: MAX_REQUEST_NONCE_LEN,
            });
        }
        Ok(())
    }
}

/// 受取先（拡張）の使い捨ての秘密鍵。ドロップ時にゼロ化される。
pub struct TransferSecret(StaticSecret);

impl core::fmt::Debug for TransferSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TransferSecret(..)")
    }
}

/// `getrandom` を、x25519-dalek が受け取る RNG にする。`StaticSecret::random_from_rng` に渡すと、serk の側で
/// 名前の付いた一時的な配列（ゼロ化されない写し）を作らずに済む。ライブラリの中の一時的な変数と、値を返す
/// ときの move の写しは、Rust では防げない。RNG の trait はエラーを返せないので、失敗は印に
/// 残し、作ったあとに確かめる（失敗したら作った鍵は捨てる。ドロップでゼロ化される）。
struct OsRng {
    failed: bool,
}

impl rand_core::TryRng for OsRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
        if getrandom::getrandom(dst).is_err() {
            self.failed = true;
            dst.fill(0);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for OsRng {}

/// 新しい X25519 の秘密鍵（写しを作らない）。
fn random_secret() -> Result<StaticSecret> {
    let mut rng = OsRng { failed: false };
    let s = StaticSecret::random_from_rng(&mut rng);
    if rng.failed {
        return Err(Error::Random);
    }
    Ok(s)
}

impl TransferSecret {
    /// 新しい鍵を作る。
    pub fn generate() -> Result<Self> {
        Ok(Self(random_secret()?))
    }

    /// 決まった値から作る（テストベクタ用）。
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    /// 公開鍵。
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        PublicKey::from(&self.0).to_bytes()
    }
}

fn derive_key(
    shared: &[u8; 32],
    sender: &[u8; PUBLIC_KEY_LEN],
    recipient: &[u8; PUBLIC_KEY_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut salt = [0u8; PUBLIC_KEY_LEN * 2];
    salt[..PUBLIC_KEY_LEN].copy_from_slice(sender);
    salt[PUBLIC_KEY_LEN..].copy_from_slice(recipient);
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(HKDF_INFO, okm.as_mut())
        .map_err(|_| Error::KeyDerivation)?;
    Ok(okm)
}

/// 受取先の公開鍵の指紋（承認の画面と拡張の画面に出し、利用者が見比べる。#135）。
///
/// 公開鍵の SHA-256 の先頭 8 バイトを小文字の 16 進にし、4 文字ずつ半角の空白で区切る
/// （例：`1a2b 3c4d 5e6f 7a8b`）。表示のためだけの値で、署名の対象には公開鍵そのものが入っている。
pub fn recipient_fingerprint(recipient: &[u8; PUBLIC_KEY_LEN]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(recipient);
    digest[..8]
        .chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `recipient` が、鍵共有の値が 0 にならない（包める）公開鍵か。承認を求める前に確かめるため。
pub fn is_usable_recipient(recipient: &[u8; PUBLIC_KEY_LEN]) -> bool {
    random_secret()
        .map(|s| {
            s.diffie_hellman(&PublicKey::from(*recipient))
                .was_contributory()
        })
        .unwrap_or(false)
}

/// `recipient` の公開鍵で `key` を包む。
pub fn wrap_for_recipient(
    recipient: &[u8; PUBLIC_KEY_LEN],
    key: &SymmetricKey,
    binding: &TransferBinding<'_>,
) -> Result<String> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Random)?;
    wrap_inner(&random_secret()?, &nonce, recipient, key, binding)
}

/// 包む側の秘密鍵と nonce を与えて包む（テストベクタ用）。
pub fn wrap_with(
    sender_secret: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    recipient: &[u8; PUBLIC_KEY_LEN],
    key: &SymmetricKey,
    binding: &TransferBinding<'_>,
) -> Result<String> {
    wrap_inner(
        &StaticSecret::from(*sender_secret),
        nonce,
        recipient,
        key,
        binding,
    )
}

fn wrap_inner(
    sender: &StaticSecret,
    nonce: &[u8; NONCE_LEN],
    recipient: &[u8; PUBLIC_KEY_LEN],
    key: &SymmetricKey,
    binding: &TransferBinding<'_>,
) -> Result<String> {
    binding.check()?;
    let sender_pub = PublicKey::from(sender).to_bytes();
    let shared = sender.diffie_hellman(&PublicKey::from(*recipient));
    if !shared.was_contributory() {
        return Err(Error::Encryption);
    }
    let k = derive_key(shared.as_bytes(), &sender_pub, recipient)?;
    let cipher = XChaCha20Poly1305::new(k.as_ref().into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: key.as_bytes(),
                aad: &binding.aad(&sender_pub, recipient),
            },
        )
        .map_err(|_| Error::Encryption)?;
    Ok(format!(
        "{PREFIX}{}:{}:{}",
        URL_SAFE_NO_PAD.encode(sender_pub),
        URL_SAFE_NO_PAD.encode(nonce),
        URL_SAFE_NO_PAD.encode(ct)
    ))
}

fn decode_fixed<const N: usize>(s: &str, what: &'static str) -> Result<[u8; N]> {
    let v = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| Error::MalformedEnvelope(what))?;
    v.try_into().map_err(|_| Error::MalformedEnvelope(what))
}

/// 包んだ鍵を開く。`binding` が包んだときと 1 つでも違えば [`Error::Decryption`]。
pub fn unwrap(
    secret: &TransferSecret,
    wrapped: &str,
    binding: &TransferBinding<'_>,
) -> Result<SymmetricKey> {
    binding.check()?;
    let rest = wrapped
        .strip_prefix(PREFIX)
        .ok_or(Error::UnsupportedEnvelope("algorithm"))?;
    let mut parts = rest.split(':');
    let (Some(sender), Some(nonce), Some(ct), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::MalformedEnvelope("parts"));
    };
    let sender_pub: [u8; PUBLIC_KEY_LEN] = decode_fixed(sender, "sender")?;
    let nonce: [u8; NONCE_LEN] = decode_fixed(nonce, "nonce")?;
    let ct: [u8; KEY_LEN + 16] = decode_fixed(ct, "ciphertext")?;
    let recipient = secret.public_key();
    let shared = secret.0.diffie_hellman(&PublicKey::from(sender_pub));
    if !shared.was_contributory() {
        return Err(Error::Decryption);
    }
    let k = derive_key(shared.as_bytes(), &sender_pub, &recipient)?;
    let cipher = XChaCha20Poly1305::new(k.as_ref().into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &binding.aad(&sender_pub, &recipient),
                },
            )
            .map_err(|_| Error::Decryption)?,
    );
    SymmetricKey::from_slice(&pt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::key_transfer as tv;

    fn binding() -> TransferBinding<'static> {
        TransferBinding {
            vault_id: tv::VAULT_ID,
            generation: tv::GENERATION,
            key_epoch: tv::KEY_EPOCH,
            request_nonce: tv::REQUEST_NONCE,
        }
    }

    #[test]
    fn golden_vector() {
        let recipient = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        assert_eq!(
            hex::encode(recipient.public_key()),
            tv::RECIPIENT_PUBLIC_HEX
        );
        let wrapped = wrap_with(
            &tv::SENDER_SECRET,
            &tv::NONCE,
            &recipient.public_key(),
            &SymmetricKey::from_bytes(tv::VAULT_KEY),
            &binding(),
        )
        .unwrap();
        assert_eq!(wrapped, tv::WRAPPED);
        let key = unwrap(&recipient, tv::WRAPPED, &binding()).unwrap();
        assert_eq!(key.as_bytes(), &tv::VAULT_KEY);
    }

    #[test]
    fn fingerprint_is_four_groups_of_the_public_key_digest() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        assert_eq!(
            recipient_fingerprint(&r.public_key()),
            tv::RECIPIENT_FINGERPRINT
        );
        assert_ne!(
            recipient_fingerprint(&TransferSecret::generate().unwrap().public_key()),
            tv::RECIPIENT_FINGERPRINT
        );
    }

    #[test]
    fn fresh_secrets_are_random() {
        let a = TransferSecret::generate().unwrap().public_key();
        let b = TransferSecret::generate().unwrap().public_key();
        assert_ne!(a, b);
        let mut rng = OsRng { failed: false };
        let mut buf = [0u8; 64];
        rand_core::TryRng::try_fill_bytes(&mut rng, &mut buf).unwrap();
        assert!(!rng.failed);
        assert_ne!(buf, [0u8; 64]);
    }

    #[test]
    fn round_trip_with_fresh_keys() {
        let r = TransferSecret::generate().unwrap();
        let k = SymmetricKey::generate().unwrap();
        let w = wrap_for_recipient(&r.public_key(), &k, &binding()).unwrap();
        assert_eq!(unwrap(&r, &w, &binding()).unwrap().as_bytes(), k.as_bytes());
        // 包むたびに別の値になる
        assert_ne!(
            w,
            wrap_for_recipient(&r.public_key(), &k, &binding()).unwrap()
        );
    }

    #[test]
    fn any_change_of_the_binding_fails() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let b = binding();
        for changed in [
            TransferBinding {
                vault_id: "other",
                ..b
            },
            TransferBinding {
                generation: b.generation + 1,
                ..b
            },
            TransferBinding {
                key_epoch: b.key_epoch + 1,
                ..b
            },
            TransferBinding {
                request_nonce: "00",
                ..b
            },
        ] {
            assert_eq!(
                unwrap(&r, tv::WRAPPED, &changed).unwrap_err(),
                Error::Decryption
            );
        }
    }

    #[test]
    fn other_recipient_cannot_open() {
        let other = TransferSecret::generate().unwrap();
        assert_eq!(
            unwrap(&other, tv::WRAPPED, &binding()).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn tampered_or_malformed_input_is_refused() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        // 暗号文の最後の文字を変える
        let mut t = tv::WRAPPED.to_string();
        let last = t.pop().unwrap();
        t.push(if last == 'A' { 'B' } else { 'A' });
        assert!(unwrap(&r, &t, &binding()).is_err());
        // アイテムのエンベロープの形は受け付けない
        let env = tv::WRAPPED.replace(PREFIX, "v1:xchacha20poly1305:");
        assert!(matches!(
            unwrap(&r, &env, &binding()),
            Err(Error::UnsupportedEnvelope(_))
        ));
        assert!(unwrap(&r, &format!("{}:x", tv::WRAPPED), &binding()).is_err());
        assert!(unwrap(&r, PREFIX, &binding()).is_err());
    }

    #[test]
    fn low_order_public_keys_are_refused() {
        let k = SymmetricKey::from_bytes(tv::VAULT_KEY);
        // 0（小さい位数の点）を受取先にすると、鍵共有の値が 0 になる
        assert!(!is_usable_recipient(&[0u8; 32]));
        assert!(is_usable_recipient(
            &TransferSecret::generate().unwrap().public_key()
        ));
        assert_eq!(
            wrap_for_recipient(&[0u8; 32], &k, &binding()).unwrap_err(),
            Error::Encryption
        );
        // 包む側の公開鍵を 0 にすると鍵共有の値が 0 になり、受取先の秘密鍵を知らなくても包める。
        // そうして作った表記は開かない
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let zero = [0u8; 32];
        let k0 = derive_key(&zero, &zero, &r.public_key()).unwrap();
        let ct = XChaCha20Poly1305::new(k0.as_ref().into())
            .encrypt(
                XNonce::from_slice(&tv::NONCE),
                Payload {
                    msg: &[0x55; 32],
                    aad: &binding().aad(&zero, &r.public_key()),
                },
            )
            .unwrap();
        let forged = format!(
            "{PREFIX}{}:{}:{}",
            URL_SAFE_NO_PAD.encode(zero),
            URL_SAFE_NO_PAD.encode(tv::NONCE),
            URL_SAFE_NO_PAD.encode(ct)
        );
        assert_eq!(
            unwrap(&r, &forged, &binding()).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn request_nonce_must_be_present_and_bounded() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let k = SymmetricKey::from_bytes(tv::VAULT_KEY);
        let long = "a".repeat(MAX_REQUEST_NONCE_LEN + 1);
        for n in ["", long.as_str()] {
            let b = TransferBinding {
                request_nonce: n,
                ..binding()
            };
            let want = Error::LengthOutOfRange {
                what: "request_nonce",
                min: 1,
                max: MAX_REQUEST_NONCE_LEN,
            };
            assert_eq!(
                wrap_for_recipient(&r.public_key(), &k, &b).unwrap_err(),
                want
            );
            assert_eq!(unwrap(&r, tv::WRAPPED, &b).unwrap_err(), want);
            assert_eq!(
                want.to_string(),
                "request_nonce の長さが不正です（1〜64 バイト）"
            );
        }
    }
}
