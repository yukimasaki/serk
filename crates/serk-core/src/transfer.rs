//! 常駐エージェントからブラウザ拡張へ Vault Key を渡すときの包み方（ADR 0014 の 6）。
//!
//! 拡張は解錠を求めるたびに使い捨ての X25519 の鍵の組（[`TransferSecret`]）を作り、公開鍵だけを要求に
//! 入れる。常駐エージェントは、承認の署名に含まれた公開鍵（受取先）で Vault Key を包む
//! （[`wrap_for_recipient_v3`]。公開鍵でラップした Vault の鍵は [`wrap_for_recipient_v2`]）。中継するネイティブメッセージングのホストの標準出力には、包んだものしか
//! 流れない。
//!
//! - 包む側も使い捨ての X25519 の鍵を作り、鍵共有の値から HKDF-SHA256 で 32 バイトの鍵を導く。
//!   salt は包む側と受取先の公開鍵を続けたもの
//! - その鍵で Vault Key（32 バイト）を XChaCha20-Poly1305 で暗号化する。AAD は
//!   [`TransferBindingV3`]（Vault の ID・作成世代・鍵の世代・要求のノンス・サーバの origin・
//!   アカウント ID）と両方の公開鍵
//! - origin とアカウント ID は、包む側が要求の値を、開く側がログイン中のアカウントの値を入れる。中継する
//!   ホストが要求と応答の両方を書き換えても、別のサーバやアカウントのものとして包んだ鍵は開けない（#368）
//! - 表記は `v3:x25519-xchacha20poly1305:<包む側の公開鍵>:<nonce>:<暗号文>`（URL セーフ・パディング
//!   なしの base64）。アイテムやラップ済み鍵のエンベロープ（[`crate::envelope`]）とは別の形で、
//!   取り違えても開けない
//! - 形 1（origin とアカウント ID が AAD に無い `v1:`）は、作ることも開くこともできない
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
use crate::random::x25519_secret;

/// 公開鍵の長さ（バイト）。
pub const PUBLIC_KEY_LEN: usize = 32;
/// 形 3 の表記の先頭（版とアルゴリズム）。
pub const PREFIX_V3: &str = "v3:x25519-xchacha20poly1305:";
/// 形 3 の AAD と HKDF の区切り。ほかの用途の暗号文・鍵と取り違えないため。
const AAD_DOMAIN_V3: &[u8] = b"serk/v3/extension-key-transfer\0";
const HKDF_INFO_V3: &[u8] = b"serk/v3/extension-key-transfer/key";
/// 要求のノンスの上限（バイト）。
pub const MAX_REQUEST_NONCE_LEN: usize = 64;

/// 形 3 で、包んだ鍵をどのサーバ・アカウントの、どの要求の、どの Vault のものとして渡すか。AAD に入れる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferBindingV3<'a> {
    pub vault_id: &'a str,
    /// Vault の作成世代（`generation`）。消して同じ ID で作り直した Vault の鍵と取り違えない。
    pub generation: u64,
    /// 鍵の世代（`key_epoch`。ADR 0013）。
    pub key_epoch: u64,
    /// 拡張が要求ごとに作るノンス。応答を、その要求のものとして確かめる。
    pub request_nonce: &'a str,
    /// サーバの origin。常駐サービスは要求から、拡張はログイン中のアカウントから入れる。
    pub origin: &'a str,
    /// アカウントの ID。入れる値の出どころは `origin` と同じ。
    pub account_id: &'a str,
}

impl TransferBindingV3<'_> {
    fn aad(&self, sender: &[u8; PUBLIC_KEY_LEN], recipient: &[u8; PUBLIC_KEY_LEN]) -> Vec<u8> {
        let mut a = Vec::with_capacity(
            AAD_DOMAIN_V3.len()
                + 8 * 6
                + self.vault_id.len()
                + self.request_nonce.len()
                + self.origin.len()
                + self.account_id.len()
                + PUBLIC_KEY_LEN * 2,
        );
        a.extend_from_slice(AAD_DOMAIN_V3);
        append_str(&mut a, self.vault_id);
        a.extend_from_slice(&self.generation.to_be_bytes());
        a.extend_from_slice(&self.key_epoch.to_be_bytes());
        append_str(&mut a, self.request_nonce);
        append_str(&mut a, self.origin);
        append_str(&mut a, self.account_id);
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
        for (what, value) in [
            ("vault_id", self.vault_id),
            ("origin", self.origin),
            ("account_id", self.account_id),
        ] {
            if value.is_empty() {
                return Err(Error::LengthOutOfRange {
                    what,
                    min: 1,
                    max: usize::MAX,
                });
            }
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

impl TransferSecret {
    /// 新しい鍵を作る。
    pub fn generate() -> Result<Self> {
        Ok(Self(x25519_secret()?))
    }

    /// 決まった値から作る（テストベクタ用）。
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    pub(crate) fn agree(&self, peer: &[u8; PUBLIC_KEY_LEN]) -> Result<Zeroizing<[u8; 32]>> {
        let shared = self.0.diffie_hellman(&PublicKey::from(*peer));
        if !shared.was_contributory() {
            return Err(Error::Decryption);
        }
        Ok(Zeroizing::new(*shared.as_bytes()))
    }

    /// 公開鍵。
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        PublicKey::from(&self.0).to_bytes()
    }
}

fn derive_key_v3(
    shared: &[u8; 32],
    sender: &[u8; PUBLIC_KEY_LEN],
    recipient: &[u8; PUBLIC_KEY_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut salt = [0u8; PUBLIC_KEY_LEN * 2];
    salt[..PUBLIC_KEY_LEN].copy_from_slice(sender);
    salt[PUBLIC_KEY_LEN..].copy_from_slice(recipient);
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(HKDF_INFO_V3, okm.as_mut())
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
    x25519_secret()
        .map(|s| {
            s.diffie_hellman(&PublicKey::from(*recipient))
                .was_contributory()
        })
        .unwrap_or(false)
}

/// `recipient` の公開鍵で `key` を形 3 で包む。
pub fn wrap_for_recipient_v3(
    recipient: &[u8; PUBLIC_KEY_LEN],
    key: &SymmetricKey,
    binding: &TransferBindingV3<'_>,
) -> Result<String> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Random)?;
    wrap_inner_v3(&x25519_secret()?, &nonce, recipient, key, binding)
}

/// 包む側の鍵と nonce を与えて形 3 で包む（テストベクタ用）。
pub fn wrap_for_recipient_v3_with_ephemeral(
    sender: &TransferSecret,
    recipient: &[u8; PUBLIC_KEY_LEN],
    key: &SymmetricKey,
    nonce: &[u8; NONCE_LEN],
    binding: &TransferBindingV3<'_>,
) -> Result<String> {
    wrap_inner_v3(&sender.0, nonce, recipient, key, binding)
}

fn wrap_inner_v3(
    sender: &StaticSecret,
    nonce: &[u8; NONCE_LEN],
    recipient: &[u8; PUBLIC_KEY_LEN],
    key: &SymmetricKey,
    binding: &TransferBindingV3<'_>,
) -> Result<String> {
    binding.check()?;
    let sender_pub = PublicKey::from(sender).to_bytes();
    let shared = sender.diffie_hellman(&PublicKey::from(*recipient));
    if !shared.was_contributory() {
        return Err(Error::Encryption);
    }
    let k = derive_key_v3(shared.as_bytes(), &sender_pub, recipient)?;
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
        "{PREFIX_V3}{}:{}:{}",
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

// ---- 形 2（ADR 0014 の 9-2）：`:c:` の Vault Key を渡すときの包み方 ----
//
// 形 3 の項目に加えて、常駐サービスと拡張が別々に用意する値（Account Key・受取先の鍵・署名の鍵の ID、ラップのダイジェスト、署名の鍵の一覧の版とダイジェスト）を
// AAD に入れる。1 つでも違えば開けない。

/// 形 2 の表記の先頭（版とアルゴリズム）。
pub const PREFIX_V2: &str = "v2:x25519-xchacha20poly1305:";
/// 形 2 の AAD と HKDF の区切り。形 3 の暗号文・鍵と取り違えないため。
const AAD_DOMAIN_V2: &[u8] = b"serk/v2/extension-key-transfer\0";
const HKDF_INFO_V2: &[u8] = b"serk/v2/extension-key-transfer/key";

/// 形 2 で、包んだ鍵をどの要求・どのアカウントのものとして渡すか。AAD に入れる。
///
/// 形 3 の項目に加えて、両側が別々に値を用意できる項目を持つ。照合を書き忘れた実装でも、
/// 違う鍵は使えない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferBindingV2<'a> {
    // 形 3 と同じ項目
    pub vault_id: &'a str,
    /// Vault の作成世代（`generation`）。
    pub generation: u64,
    /// 鍵の世代（`key_epoch`。ADR 0013）。
    pub key_epoch: u64,
    /// 拡張が要求ごとに作るノンス。
    pub request_nonce: &'a str,
    /// サーバの origin。常駐サービスは記録から、拡張はログイン中のアカウントから入れる。
    pub origin: &'a str,
    /// アカウントの ID。
    pub account_id: &'a str,
    // 形 2 だけの項目
    /// Account Key の ID（ADR 0017）。
    pub account_key_id: &'a str,
    /// 受取先（拡張）の鍵の ID。
    pub recipient_key_id: &'a str,
    /// 受取先（拡張）の鍵の世代。
    pub recipient_key_epoch: u64,
    /// 作成者の署名の鍵の ID。
    pub signing_key_id: &'a str,
    /// 署名を含む `wrapped_key` の完全なバイト列の SHA-256。
    pub wrapped_key_sha256: &'a [u8; 32],
    /// 署名の鍵の一覧の版。
    pub registry_version: u64,
    /// 署名の鍵の一覧のダイジェスト。
    pub registry_digest: &'a [u8; 32],
}

/// 長さの前置き（`u64` のビッグエンディアン）付きで文字列を AAD に足す。
fn append_str(a: &mut Vec<u8>, s: &str) {
    a.extend_from_slice(&(s.len() as u64).to_be_bytes());
    a.extend_from_slice(s.as_bytes());
}

impl TransferBindingV2<'_> {
    fn aad(&self, sender: &[u8; PUBLIC_KEY_LEN], recipient: &[u8; PUBLIC_KEY_LEN]) -> Vec<u8> {
        let mut a = Vec::with_capacity(
            AAD_DOMAIN_V2.len()
                + 8 * 10
                + self.vault_id.len()
                + self.request_nonce.len()
                + self.origin.len()
                + self.account_id.len()
                + self.account_key_id.len()
                + self.recipient_key_id.len()
                + self.signing_key_id.len()
                + 32 * 2
                + PUBLIC_KEY_LEN * 2,
        );
        a.extend_from_slice(AAD_DOMAIN_V2);
        append_str(&mut a, self.vault_id);
        a.extend_from_slice(&self.generation.to_be_bytes());
        a.extend_from_slice(&self.key_epoch.to_be_bytes());
        append_str(&mut a, self.request_nonce);
        append_str(&mut a, self.origin);
        append_str(&mut a, self.account_id);
        append_str(&mut a, self.account_key_id);
        append_str(&mut a, self.recipient_key_id);
        a.extend_from_slice(&self.recipient_key_epoch.to_be_bytes());
        append_str(&mut a, self.signing_key_id);
        a.extend_from_slice(self.wrapped_key_sha256);
        a.extend_from_slice(&self.registry_version.to_be_bytes());
        a.extend_from_slice(self.registry_digest);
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
        // 長さの上限は ADR 0014 の 9-2 に定めがないので、空だけを断る。
        for (what, value) in [
            ("vault_id", self.vault_id),
            ("origin", self.origin),
            ("account_id", self.account_id),
            ("account_key_id", self.account_key_id),
            ("recipient_key_id", self.recipient_key_id),
            ("signing_key_id", self.signing_key_id),
        ] {
            if value.is_empty() {
                return Err(Error::LengthOutOfRange {
                    what,
                    min: 1,
                    max: usize::MAX,
                });
            }
        }
        Ok(())
    }
}

fn derive_key_v2(
    shared: &[u8; 32],
    sender: &[u8; PUBLIC_KEY_LEN],
    recipient: &[u8; PUBLIC_KEY_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut salt = [0u8; PUBLIC_KEY_LEN * 2];
    salt[..PUBLIC_KEY_LEN].copy_from_slice(sender);
    salt[PUBLIC_KEY_LEN..].copy_from_slice(recipient);
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(HKDF_INFO_V2, okm.as_mut())
        .map_err(|_| Error::KeyDerivation)?;
    Ok(okm)
}

/// `recipient` の公開鍵で `key` を形 2 で包む。
pub fn wrap_for_recipient_v2(
    recipient: &[u8; PUBLIC_KEY_LEN],
    key: &SymmetricKey,
    binding: &TransferBindingV2<'_>,
) -> Result<String> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Random)?;
    wrap_inner_v2(&x25519_secret()?, &nonce, recipient, key, binding)
}

/// 包む側の鍵と nonce を与えて形 2 で包む（テストベクタ用）。
pub fn wrap_for_recipient_v2_with_ephemeral(
    sender: &TransferSecret,
    recipient: &[u8; PUBLIC_KEY_LEN],
    key: &SymmetricKey,
    nonce: &[u8; NONCE_LEN],
    binding: &TransferBindingV2<'_>,
) -> Result<String> {
    wrap_inner_v2(&sender.0, nonce, recipient, key, binding)
}

fn wrap_inner_v2(
    sender: &StaticSecret,
    nonce: &[u8; NONCE_LEN],
    recipient: &[u8; PUBLIC_KEY_LEN],
    key: &SymmetricKey,
    binding: &TransferBindingV2<'_>,
) -> Result<String> {
    binding.check()?;
    let sender_pub = PublicKey::from(sender).to_bytes();
    let shared = sender.diffie_hellman(&PublicKey::from(*recipient));
    if !shared.was_contributory() {
        return Err(Error::Encryption);
    }
    let k = derive_key_v2(shared.as_bytes(), &sender_pub, recipient)?;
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
        "{PREFIX_V2}{}:{}:{}",
        URL_SAFE_NO_PAD.encode(sender_pub),
        URL_SAFE_NO_PAD.encode(nonce),
        URL_SAFE_NO_PAD.encode(ct)
    ))
}

impl TransferSecret {
    /// 形 3 で包んだ鍵を開く。`binding` が包んだときと 1 つでも違えば [`Error::Decryption`]。
    pub fn unwrap_v3(
        &self,
        wrapped: &str,
        binding: &TransferBindingV3<'_>,
    ) -> Result<SymmetricKey> {
        binding.check()?;
        let rest = wrapped
            .strip_prefix(PREFIX_V3)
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
        let recipient = self.public_key();
        let shared = self.0.diffie_hellman(&PublicKey::from(sender_pub));
        if !shared.was_contributory() {
            return Err(Error::Decryption);
        }
        let k = derive_key_v3(shared.as_bytes(), &sender_pub, &recipient)?;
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

    /// 形 2 で包んだ鍵を開く。`binding` が包んだときと 1 つでも違えば [`Error::Decryption`]。
    pub fn unwrap_v2(
        &self,
        wrapped: &str,
        binding: &TransferBindingV2<'_>,
    ) -> Result<SymmetricKey> {
        binding.check()?;
        let rest = wrapped
            .strip_prefix(PREFIX_V2)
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
        let recipient = self.public_key();
        let shared = self.0.diffie_hellman(&PublicKey::from(sender_pub));
        if !shared.was_contributory() {
            return Err(Error::Decryption);
        }
        let k = derive_key_v2(shared.as_bytes(), &sender_pub, &recipient)?;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::X25519KeySource;
    use crate::test_vectors::key_transfer as tv;

    fn binding() -> TransferBindingV3<'static> {
        TransferBindingV3 {
            vault_id: tv::VAULT_ID,
            generation: tv::GENERATION,
            key_epoch: tv::KEY_EPOCH,
            request_nonce: tv::REQUEST_NONCE,
            origin: tv::ORIGIN,
            account_id: tv::ACCOUNT_ID,
        }
    }

    #[test]
    fn golden_vector() {
        let recipient = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        assert_eq!(
            hex::encode(recipient.public_key()),
            tv::RECIPIENT_PUBLIC_HEX
        );
        let wrapped = wrap_for_recipient_v3_with_ephemeral(
            &TransferSecret::from_bytes(tv::SENDER_SECRET),
            &recipient.public_key(),
            &SymmetricKey::from_bytes(tv::VAULT_KEY),
            &tv::NONCE,
            &binding(),
        )
        .unwrap();
        assert_eq!(wrapped, tv::WRAPPED_V3);
        let key = recipient.unwrap_v3(tv::WRAPPED_V3, &binding()).unwrap();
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
        let mut rng = X25519KeySource::default();
        let mut buf = [0u8; 64];
        rand_core::TryRng::try_fill_bytes(&mut rng, &mut buf).unwrap();
        assert!(!rng.failed);
        assert_ne!(buf, [0u8; 64]);
    }

    #[test]
    fn round_trip_with_fresh_keys() {
        let r = TransferSecret::generate().unwrap();
        let k = SymmetricKey::generate().unwrap();
        let w = wrap_for_recipient_v3(&r.public_key(), &k, &binding()).unwrap();
        assert_eq!(
            r.unwrap_v3(&w, &binding()).unwrap().as_bytes(),
            k.as_bytes()
        );
        // 包むたびに別の値になる
        assert_ne!(
            w,
            wrap_for_recipient_v3(&r.public_key(), &k, &binding()).unwrap()
        );
    }

    #[test]
    fn any_change_of_the_binding_fails() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let b = binding();
        for changed in [
            TransferBindingV3 {
                vault_id: "other",
                ..b
            },
            TransferBindingV3 {
                generation: b.generation + 1,
                ..b
            },
            TransferBindingV3 {
                key_epoch: b.key_epoch + 1,
                ..b
            },
            TransferBindingV3 {
                request_nonce: "00",
                ..b
            },
            TransferBindingV3 {
                origin: "https://evil.example.com",
                ..b
            },
            TransferBindingV3 {
                account_id: "other",
                ..b
            },
        ] {
            assert_eq!(
                r.unwrap_v3(tv::WRAPPED_V3, &changed).unwrap_err(),
                Error::Decryption
            );
        }
    }

    /// つなげると同じになる 2 組の origin とアカウント ID を取り違えない。
    #[test]
    fn boundary_between_origin_and_account_id_is_bound() {
        let r = TransferSecret::generate().unwrap();
        let k = SymmetricKey::generate().unwrap();
        let b = TransferBindingV3 {
            origin: "https://a.example.com",
            account_id: "1xyz",
            ..binding()
        };
        let shifted = TransferBindingV3 {
            origin: "https://a.example.com1",
            account_id: "xyz",
            ..b
        };
        let w = wrap_for_recipient_v3(&r.public_key(), &k, &b).unwrap();
        assert!(r.unwrap_v3(&w, &b).is_ok());
        assert_eq!(r.unwrap_v3(&w, &shifted).unwrap_err(), Error::Decryption);
    }

    #[test]
    fn empty_fields_are_refused_on_both_sides() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let k = SymmetricKey::from_bytes(tv::VAULT_KEY);
        let b = binding();
        for changed in [
            TransferBindingV3 { vault_id: "", ..b },
            TransferBindingV3 { origin: "", ..b },
            TransferBindingV3 {
                account_id: "",
                ..b
            },
        ] {
            assert!(matches!(
                wrap_for_recipient_v3(&r.public_key(), &k, &changed).unwrap_err(),
                Error::LengthOutOfRange { .. }
            ));
            assert!(matches!(
                r.unwrap_v3(tv::WRAPPED_V3, &changed).unwrap_err(),
                Error::LengthOutOfRange { .. }
            ));
        }
    }

    /// 形 1 の表記（先頭が `v1:`）は、形 2・形 3 のどちらとしても開かない。
    #[test]
    fn the_first_format_is_refused() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let v1 = tv::WRAPPED_V3.replacen("v3:", "v1:", 1);
        let unsupported = Error::UnsupportedEnvelope("algorithm");
        assert_eq!(r.unwrap_v3(&v1, &binding()).unwrap_err(), unsupported);
        assert_eq!(r.unwrap_v2(&v1, &binding_v2()).unwrap_err(), unsupported);
    }

    #[test]
    fn other_recipient_cannot_open() {
        let other = TransferSecret::generate().unwrap();
        assert_eq!(
            other.unwrap_v3(tv::WRAPPED_V3, &binding()).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn tampered_or_malformed_input_is_refused() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        // 暗号文の最後の文字を変える
        let mut t = tv::WRAPPED_V3.to_string();
        let last = t.pop().unwrap();
        t.push(if last == 'A' { 'B' } else { 'A' });
        assert!(r.unwrap_v3(&t, &binding()).is_err());
        // アイテムのエンベロープの形は受け付けない
        let env = tv::WRAPPED_V3.replace(PREFIX_V3, "v1:xchacha20poly1305:");
        assert!(matches!(
            r.unwrap_v3(&env, &binding()),
            Err(Error::UnsupportedEnvelope(_))
        ));
        assert!(
            r.unwrap_v3(&format!("{}:x", tv::WRAPPED_V3), &binding())
                .is_err()
        );
        assert!(r.unwrap_v3(PREFIX_V3, &binding()).is_err());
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
            wrap_for_recipient_v3(&[0u8; 32], &k, &binding()).unwrap_err(),
            Error::Encryption
        );
        // 包む側の公開鍵を 0 にすると鍵共有の値が 0 になり、受取先の秘密鍵を知らなくても包める。
        // そうして作った表記は開かない
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let zero = [0u8; 32];
        let k0 = derive_key_v3(&zero, &zero, &r.public_key()).unwrap();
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
            "{PREFIX_V3}{}:{}:{}",
            URL_SAFE_NO_PAD.encode(zero),
            URL_SAFE_NO_PAD.encode(tv::NONCE),
            URL_SAFE_NO_PAD.encode(ct)
        );
        assert_eq!(
            r.unwrap_v3(&forged, &binding()).unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn request_nonce_must_be_present_and_bounded() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let k = SymmetricKey::from_bytes(tv::VAULT_KEY);
        let long = "a".repeat(MAX_REQUEST_NONCE_LEN + 1);
        for n in ["", long.as_str()] {
            let b = TransferBindingV3 {
                request_nonce: n,
                ..binding()
            };
            let want = Error::LengthOutOfRange {
                what: "request_nonce",
                min: 1,
                max: MAX_REQUEST_NONCE_LEN,
            };
            assert_eq!(
                wrap_for_recipient_v3(&r.public_key(), &k, &b).unwrap_err(),
                want
            );
            assert_eq!(r.unwrap_v3(tv::WRAPPED_V3, &b).unwrap_err(), want);
            assert_eq!(
                want.to_string(),
                "request_nonce の長さが不正です（1〜64 バイト）"
            );
        }
    }

    // ---- 形 2（ADR 0014 の 9-2） ----

    fn binding_v2() -> TransferBindingV2<'static> {
        TransferBindingV2 {
            vault_id: tv::VAULT_ID,
            generation: tv::GENERATION,
            key_epoch: tv::KEY_EPOCH,
            request_nonce: tv::REQUEST_NONCE,
            origin: "https://vault.example.com",
            account_id: "01890a5d-ac96-774b-bcce-b302099a8057",
            account_key_id: "00112233445566778899aabbccddeeff",
            recipient_key_id: "ffeeddccbbaa99887766554433221100",
            recipient_key_epoch: 4,
            signing_key_id: "0123456789abcdef0123456789abcdef",
            wrapped_key_sha256: &[0x55; 32],
            registry_version: 7,
            registry_digest: &[0x66; 32],
        }
    }

    /// 形 2 の golden vector（固定の入力から作った包んだ文字列）。
    const WRAPPED_V2: &str = "v2:x25519-xchacha20poly1305:D6poTtKIZ7l_Smot7l34zpdOdrcBjj8iocTPJnhXDyA:MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMz:R8GFta-xdPa_iZDE9Rk8aPOoYeA0YLZxiwBBId5wHnkDSUkrMVKPae07x75Ztems";

    #[test]
    fn transfer_v2_round_trips() {
        let r = TransferSecret::generate().unwrap();
        let k = SymmetricKey::generate().unwrap();
        let w = wrap_for_recipient_v2(&r.public_key(), &k, &binding_v2()).unwrap();
        assert!(w.starts_with(PREFIX_V2));
        assert_eq!(
            r.unwrap_v2(&w, &binding_v2()).unwrap().as_bytes(),
            k.as_bytes()
        );
        // 包むたびに別の値になる
        assert_ne!(
            w,
            wrap_for_recipient_v2(&r.public_key(), &k, &binding_v2()).unwrap()
        );
    }

    #[test]
    fn transfer_v2_rejects_any_tampered_binding_field() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let b = binding_v2();
        let wrapped = wrap_for_recipient_v2_with_ephemeral(
            &TransferSecret::from_bytes(tv::SENDER_SECRET),
            &r.public_key(),
            &SymmetricKey::from_bytes(tv::VAULT_KEY),
            &tv::NONCE,
            &b,
        )
        .unwrap();
        let changed = [
            TransferBindingV2 {
                vault_id: "other",
                ..b
            },
            TransferBindingV2 {
                generation: b.generation + 1,
                ..b
            },
            TransferBindingV2 {
                key_epoch: b.key_epoch + 1,
                ..b
            },
            TransferBindingV2 {
                request_nonce: "00",
                ..b
            },
            TransferBindingV2 {
                origin: "https://evil.example.com",
                ..b
            },
            TransferBindingV2 {
                account_id: "other",
                ..b
            },
            TransferBindingV2 {
                account_key_id: "other",
                ..b
            },
            TransferBindingV2 {
                recipient_key_id: "other",
                ..b
            },
            TransferBindingV2 {
                recipient_key_epoch: b.recipient_key_epoch + 1,
                ..b
            },
            TransferBindingV2 {
                signing_key_id: "other",
                ..b
            },
            TransferBindingV2 {
                wrapped_key_sha256: &[0x56; 32],
                ..b
            },
            TransferBindingV2 {
                registry_version: b.registry_version + 1,
                ..b
            },
            TransferBindingV2 {
                registry_digest: &[0x67; 32],
                ..b
            },
        ];
        assert_eq!(changed.len(), 13);
        for c in changed {
            assert_eq!(r.unwrap_v2(&wrapped, &c).unwrap_err(), Error::Decryption);
        }
    }

    #[test]
    fn transfer_v2_and_v3_do_not_cross_open() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        // 形 3 の暗号文は形 2 では開けない
        assert_eq!(
            r.unwrap_v2(tv::WRAPPED_V3, &binding_v2()).unwrap_err(),
            Error::UnsupportedEnvelope("algorithm")
        );
        // 形 2 の暗号文は形 3 では開けない
        let wrapped = wrap_for_recipient_v2_with_ephemeral(
            &TransferSecret::from_bytes(tv::SENDER_SECRET),
            &r.public_key(),
            &SymmetricKey::from_bytes(tv::VAULT_KEY),
            &tv::NONCE,
            &binding_v2(),
        )
        .unwrap();
        assert_eq!(
            r.unwrap_v3(&wrapped, &binding()).unwrap_err(),
            Error::UnsupportedEnvelope("algorithm")
        );
        // 表記の先頭だけを付け替えても開けない
        assert_eq!(
            r.unwrap_v2(&tv::WRAPPED_V3.replacen("v3:", "v2:", 1), &binding_v2())
                .unwrap_err(),
            Error::Decryption
        );
        assert_eq!(
            r.unwrap_v3(&wrapped.replacen("v2:", "v3:", 1), &binding())
                .unwrap_err(),
            Error::Decryption
        );
    }

    #[test]
    fn transfer_v2_golden_vector() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let wrapped = wrap_for_recipient_v2_with_ephemeral(
            &TransferSecret::from_bytes(tv::SENDER_SECRET),
            &r.public_key(),
            &SymmetricKey::from_bytes(tv::VAULT_KEY),
            &tv::NONCE,
            &binding_v2(),
        )
        .unwrap();
        assert_eq!(wrapped, WRAPPED_V2);
        let key = r.unwrap_v2(WRAPPED_V2, &binding_v2()).unwrap();
        assert_eq!(key.as_bytes(), &tv::VAULT_KEY);
    }

    #[test]
    fn transfer_v2_rejects_empty_fields() {
        let r = TransferSecret::from_bytes(tv::RECIPIENT_SECRET);
        let k = SymmetricKey::from_bytes(tv::VAULT_KEY);
        let b = binding_v2();
        for changed in [
            TransferBindingV2 {
                request_nonce: "",
                ..b
            },
            TransferBindingV2 { vault_id: "", ..b },
            TransferBindingV2 { origin: "", ..b },
            TransferBindingV2 {
                account_id: "",
                ..b
            },
            TransferBindingV2 {
                account_key_id: "",
                ..b
            },
            TransferBindingV2 {
                recipient_key_id: "",
                ..b
            },
            TransferBindingV2 {
                signing_key_id: "",
                ..b
            },
        ] {
            let err = wrap_for_recipient_v2(&r.public_key(), &k, &changed).unwrap_err();
            assert!(matches!(err, Error::LengthOutOfRange { .. }));
            // 開く側も断る
            assert!(r.unwrap_v2(WRAPPED_V2, &changed).is_err());
        }
    }
}
