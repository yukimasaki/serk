//! アカウントの暗号化鍵ペアと永続化する Vault Key の公開鍵ラップ（ADR 0020）。
//!
//! 表記の各バイト列は、パディングなしの base64url で保存する。
//! - 秘密鍵は `v1:account-private-key:xchacha20poly1305:<nonce>:<暗号文とタグ>`。
//! - Vault Key は `v1:vault-key:hpke-x25519-hkdf-sha256-chacha20poly1305:<受取先鍵 ID>:<enc>:<暗号文とタグ>`。
//!   RFC 9180 の Base モード（KEM 0x0020、KDF 0x0001、AEAD 0x0003）を一度だけ使う。
//!   Base モードでは作成者を認証しない。包む前に、登録済みまたは検証済みの公開鍵を選ぶ。
//! - 公開鍵の MAC は `v1:account-public-key:hmac-sha256:<タグ>`。
//!
//! AAD と MAC の入力は、用途と形式を含む上記のプレフィックス、アカウント ID、受取先鍵 ID、
//! 受取先鍵の世代の順。HPKE では Vault ID と Vault Key の世代、MAC では公開鍵を末尾に足す。
//! 各フィールドを 8 バイトのビッグエンディアンの長さで区切り、世代は 8 バイトのビッグエンディアンで表す。

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag, XChaCha20Poly1305, XNonce};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::account_key::KEY_ID_BYTES;
use crate::envelope::NONCE_LEN;
use crate::error::{Error, Result};
use crate::hpke::{hmac_sha256, recipient_message_key, sender_message_key};
use crate::keys::{AccountKey, KEY_LEN, SymmetricKey};
use crate::random::x25519_secret;

pub const PRIVATE_KEY_PREFIX: &str = "v1:account-private-key:xchacha20poly1305:";
pub const VAULT_KEY_PREFIX: &str = "v1:vault-key:hpke-x25519-hkdf-sha256-chacha20poly1305:";
pub const PUBLIC_KEY_MAC_PREFIX: &str = "v1:account-public-key:hmac-sha256:";
pub const PUBLIC_KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const HPKE_INFO: &[u8] = b"serk/v1/vault-key/hpke";
const PRIVATE_KEY_LABEL: &[u8] = b"serk/v1/account-private-key/wrap-key";
const PUBLIC_KEY_MAC_LABEL: &[u8] = b"serk/v1/account-public-key/mac-key";

/// アカウントと暗号化鍵の識別情報。鍵 ID は `generate_key_id` で生成し、世代は 1 から始める。
#[derive(Debug, Clone, Copy)]
pub struct AccountEncryptionBinding<'a> {
    pub account_id: &'a str,
    pub key_id: &'a str,
    pub generation: u64,
}

impl AccountEncryptionBinding<'_> {
    fn aad(&self, prefix: &str) -> Result<Vec<u8>> {
        if self.account_id.is_empty() {
            return Err(Error::MalformedEnvelope("account ID"));
        }
        if self.key_id.len() != 2 * KEY_ID_BYTES
            || !self
                .key_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::MalformedEnvelope("recipient key ID"));
        }
        if self.generation == 0 {
            return Err(Error::MalformedEnvelope("recipient key generation"));
        }

        let mut bytes = Vec::new();
        append_field(&mut bytes, prefix.as_bytes());
        append_field(&mut bytes, self.account_id.as_bytes());
        append_field(&mut bytes, self.key_id.as_bytes());
        append_field(&mut bytes, &self.generation.to_be_bytes());
        Ok(bytes)
    }
}

/// Vault Key を包むときに結び付ける識別情報。呼び出し側が期待する値を指定する。
#[derive(Debug, Clone, Copy)]
pub struct PublicVaultKeyBinding<'a> {
    pub recipient: AccountEncryptionBinding<'a>,
    pub vault_id: &'a str,
    pub key_epoch: u64,
}

impl PublicVaultKeyBinding<'_> {
    fn aad(&self) -> Result<Vec<u8>> {
        if self.vault_id.is_empty() || self.key_epoch == 0 {
            return Err(Error::MalformedEnvelope("Vault Key binding"));
        }
        let mut bytes = self.recipient.aad(VAULT_KEY_PREFIX)?;
        append_field(&mut bytes, self.vault_id.as_bytes());
        append_field(&mut bytes, &self.key_epoch.to_be_bytes());
        Ok(bytes)
    }
}

fn append_field(bytes: &mut Vec<u8>, field: &[u8]) {
    bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
    bytes.extend_from_slice(field);
}

fn decode_fixed<const N: usize>(encoded: &str) -> Result<[u8; N]> {
    let invalid = Error::MalformedEnvelope("base64url");
    let mut bytes = [0; N];
    if Some(encoded.len()) != base64::encoded_len(N, false)
        || URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes) != Ok(N)
    {
        return Err(invalid);
    }
    Ok(bytes)
}

fn strip_prefix<'a>(wrapped: &'a str, prefix: &str) -> Result<&'a str> {
    wrapped
        .strip_prefix(prefix)
        .ok_or(Error::UnsupportedEnvelope("version or algorithm"))
}

/// X25519 の秘密鍵。ドロップ時にゼロ化される。
pub struct AccountEncryptionSecret(StaticSecret);

impl core::fmt::Debug for AccountEncryptionSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AccountEncryptionSecret(**redacted**)")
    }
}

impl AccountEncryptionSecret {
    /// 新しい X25519 の鍵ペアを生成する。
    pub fn generate() -> Result<Self> {
        Ok(Self(x25519_secret()?))
    }

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// Account Key から導出した専用鍵で秘密鍵を包む。
    pub fn seal(
        &self,
        account_key: &AccountKey,
        binding: &AccountEncryptionBinding<'_>,
    ) -> Result<String> {
        let mut nonce = [0; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|_| Error::Random)?;
        self.seal_with_nonce(account_key, binding, &nonce)
    }

    fn seal_with_nonce(
        &self,
        account_key: &AccountKey,
        binding: &AccountEncryptionBinding<'_>,
        nonce: &[u8; NONCE_LEN],
    ) -> Result<String> {
        let aad = binding.aad(PRIVATE_KEY_PREFIX)?;
        let key = derive_subkey(account_key, PRIVATE_KEY_LABEL);
        let cipher = XChaCha20Poly1305::new(key.as_ref().into());
        let mut ciphertext = Zeroizing::new([0u8; KEY_LEN + TAG_LEN]);
        let (body, tag_bytes) = ciphertext.split_at_mut(KEY_LEN);
        body.copy_from_slice(self.0.as_bytes());
        // RFC 9180 §7.1.3 の SerializePrivateKey。
        body[0] &= 248;
        body[31] = (body[31] & 127) | 64;
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(nonce), &aad, body)
            .map_err(|_| Error::Encryption)?;
        tag_bytes.copy_from_slice(&tag);
        Ok(format!(
            "{PRIVATE_KEY_PREFIX}{}:{}",
            URL_SAFE_NO_PAD.encode(nonce),
            URL_SAFE_NO_PAD.encode(ciphertext.as_ref()),
        ))
    }

    /// 秘密鍵を開き、同じレコードの公開鍵と一致することを確認する。
    pub fn open(
        account_key: &AccountKey,
        binding: &AccountEncryptionBinding<'_>,
        wrapped: &str,
        public_key: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<Self> {
        let aad = binding.aad(PRIVATE_KEY_PREFIX)?;
        let (nonce, ciphertext) = strip_prefix(wrapped, PRIVATE_KEY_PREFIX)?
            .split_once(':')
            .ok_or(Error::MalformedEnvelope("parts"))?;
        let nonce: [u8; NONCE_LEN] = decode_fixed(nonce)?;
        let mut plaintext = Zeroizing::new(decode_fixed::<{ KEY_LEN + TAG_LEN }>(ciphertext)?);
        let (body, tag) = plaintext.split_at_mut(KEY_LEN);
        let key = derive_subkey(account_key, PRIVATE_KEY_LABEL);
        XChaCha20Poly1305::new(key.as_ref().into())
            .decrypt_in_place_detached(XNonce::from_slice(&nonce), &aad, body, Tag::from_slice(tag))
            .map_err(|_| Error::Decryption)?;
        let mut scalar = Zeroizing::new([0; KEY_LEN]);
        scalar.copy_from_slice(body);
        let secret = Self(StaticSecret::from(*scalar));
        if secret.public_key() != *public_key {
            return Err(Error::Decryption);
        }
        Ok(secret)
    }

    /// この秘密鍵に対応する公開鍵を Account Key で認証する。
    pub fn authenticate_public_key(
        &self,
        account_key: &AccountKey,
        binding: &AccountEncryptionBinding<'_>,
    ) -> Result<String> {
        let tag = public_key_mac(account_key, binding, &self.public_key())?;
        Ok(format!(
            "{PUBLIC_KEY_MAC_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(tag.as_ref())
        ))
    }

    /// 公開鍵ラップを開く。別の世代や受取先のラップへのフォールバックは呼び出し側でも行わないこと。
    pub fn open_vault_key(
        &self,
        wrapped: &str,
        binding: &PublicVaultKeyBinding<'_>,
    ) -> Result<SymmetricKey> {
        let aad = binding.aad()?;
        let mut parts = strip_prefix(wrapped, VAULT_KEY_PREFIX)?.split(':');
        let (Some(key_id), Some(enc), Some(ciphertext), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::MalformedEnvelope("parts"));
        };
        if key_id != binding.recipient.key_id {
            return Err(Error::Decryption);
        }
        let enc = PublicKey::from(decode_fixed::<PUBLIC_KEY_LEN>(enc)?);
        let material = recipient_message_key(&self.0, &enc, HPKE_INFO).ok_or(Error::Decryption)?;
        let mut plaintext = Zeroizing::new(decode_fixed::<{ KEY_LEN + TAG_LEN }>(ciphertext)?);
        let (body, tag) = plaintext.split_at_mut(KEY_LEN);
        ChaCha20Poly1305::new(material.key.as_ref().into())
            .decrypt_in_place_detached(
                Nonce::from_slice(material.nonce.as_ref()),
                &aad,
                body,
                Tag::from_slice(tag),
            )
            .map_err(|_| Error::Decryption)?;
        SymmetricKey::from_slice(body)
    }
}

// 一様な 32 バイトの Account Key を PRK とする 1 ブロックの HKDF-Expand（RFC 5869 §2.3）。
// HMAC の内部状態と出力の両方をドロップ時にゼロ化する。
fn derive_subkey(account_key: &AccountKey, label: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    hmac_sha256(account_key.as_bytes(), &[label, &[1]])
}

fn public_key_mac(
    account_key: &AccountKey,
    binding: &AccountEncryptionBinding<'_>,
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut input = binding.aad(PUBLIC_KEY_MAC_PREFIX)?;
    append_field(&mut input, public_key);
    let key = derive_subkey(account_key, PUBLIC_KEY_MAC_LABEL);
    Ok(hmac_sha256(&key, &[&input]))
}

/// 公開鍵と識別情報の MAC を検証する。サーバが返す世代の新しさは呼び出し側で照合する。
pub fn verify_public_key(
    account_key: &AccountKey,
    binding: &AccountEncryptionBinding<'_>,
    public_key: &[u8; PUBLIC_KEY_LEN],
    mac: &str,
) -> Result<()> {
    let tag = decode_fixed::<32>(strip_prefix(mac, PUBLIC_KEY_MAC_PREFIX)?)?;
    let expected = public_key_mac(account_key, binding, public_key)?;
    if !bool::from(expected.as_ref().ct_eq(&tag)) {
        return Err(Error::Decryption);
    }
    Ok(())
}

/// 検証済みのアカウント公開鍵で、Vault Key を同期用の形式にラップする。
pub fn wrap_vault_key(
    public_key: &[u8; PUBLIC_KEY_LEN],
    vault_key: &SymmetricKey,
    binding: &PublicVaultKeyBinding<'_>,
) -> Result<String> {
    seal_vault_key(
        &x25519_secret()?,
        &PublicKey::from(*public_key),
        vault_key,
        binding,
    )
}

fn seal_vault_key(
    ephemeral: &StaticSecret,
    recipient: &PublicKey,
    vault_key: &SymmetricKey,
    binding: &PublicVaultKeyBinding<'_>,
) -> Result<String> {
    let aad = binding.aad()?;
    let (enc, material) =
        sender_message_key(ephemeral, recipient, HPKE_INFO).ok_or(Error::Encryption)?;
    let mut ciphertext = Zeroizing::new([0u8; KEY_LEN + TAG_LEN]);
    let (body, tag_bytes) = ciphertext.split_at_mut(KEY_LEN);
    body.copy_from_slice(vault_key.as_bytes());
    let tag = ChaCha20Poly1305::new(material.key.as_ref().into())
        .encrypt_in_place_detached(Nonce::from_slice(material.nonce.as_ref()), &aad, body)
        .map_err(|_| Error::Encryption)?;
    tag_bytes.copy_from_slice(&tag);
    Ok(format!(
        "{VAULT_KEY_PREFIX}{}:{}:{}",
        binding.recipient.key_id,
        URL_SAFE_NO_PAD.encode(enc.to_bytes()),
        URL_SAFE_NO_PAD.encode(ciphertext.as_ref()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{account_encryption as v, account_key_vectors as old, decode_hex};

    fn account_key() -> AccountKey {
        AccountKey::from_slice(&decode_hex(old::ACCOUNT_KEY_HEX)).unwrap()
    }

    fn public_key() -> [u8; PUBLIC_KEY_LEN] {
        decode_hex(v::PUBLIC_KEY_HEX).try_into().unwrap()
    }

    fn secret() -> AccountEncryptionSecret {
        AccountEncryptionSecret::open(
            &account_key(),
            &v::RECIPIENT,
            v::PRIVATE_WRAP,
            &public_key(),
        )
        .unwrap()
    }

    #[test]
    fn matches_independent_golden_vectors() {
        let account = account_key();
        let recipient_bytes: [u8; KEY_LEN] =
            decode_hex(v::RECIPIENT_SECRET_HEX).try_into().unwrap();
        let secret = AccountEncryptionSecret(StaticSecret::from(recipient_bytes));
        let public = secret.public_key();
        assert_eq!(public, public_key());
        let nonce = core::array::from_fn(|i| i as u8);
        assert_eq!(
            secret
                .seal_with_nonce(&account, &v::RECIPIENT, &nonce)
                .unwrap(),
            v::PRIVATE_WRAP
        );
        assert_eq!(
            secret
                .authenticate_public_key(&account, &v::RECIPIENT)
                .unwrap(),
            v::PUBLIC_MAC
        );
        verify_public_key(&account, &v::RECIPIENT, &public, v::PUBLIC_MAC).unwrap();
        let ephemeral_bytes: [u8; KEY_LEN] =
            decode_hex(v::EPHEMERAL_SECRET_HEX).try_into().unwrap();
        let sender = StaticSecret::from(ephemeral_bytes);
        let vault_key = SymmetricKey::from_bytes(v::VAULT_KEY);
        assert_eq!(
            seal_vault_key(&sender, &PublicKey::from(public), &vault_key, &v::VAULT).unwrap(),
            v::VAULT_WRAP
        );
        assert_eq!(
            self::secret()
                .open_vault_key(v::VAULT_WRAP, &v::VAULT)
                .unwrap(),
            vault_key
        );
    }

    #[test]
    fn rejects_mismatched_account_key_identity_and_public_key() {
        let account = account_key();
        let public = public_key();
        let wrong_key = AccountKey::from_bytes([1; KEY_LEN]);
        for (account, binding, public) in [
            (&wrong_key, v::RECIPIENT, public),
            (
                &account,
                AccountEncryptionBinding {
                    account_id: "43",
                    ..v::RECIPIENT
                },
                public,
            ),
            (
                &account,
                AccountEncryptionBinding {
                    generation: 4,
                    ..v::RECIPIENT
                },
                public,
            ),
            (
                &account,
                AccountEncryptionBinding {
                    key_id: "fedcba9876543210fedcba9876543210",
                    ..v::RECIPIENT
                },
                public,
            ),
            (&account, v::RECIPIENT, [3; PUBLIC_KEY_LEN]),
        ] {
            assert_eq!(
                AccountEncryptionSecret::open(account, &binding, v::PRIVATE_WRAP, &public)
                    .unwrap_err(),
                Error::Decryption
            );
            assert_eq!(
                verify_public_key(account, &binding, &public, v::PUBLIC_MAC),
                Err(Error::Decryption)
            );
        }
    }

    #[test]
    fn rejects_wrong_vault_binding_and_wrong_recipient() {
        let secret = secret();
        for binding in [
            PublicVaultKeyBinding {
                vault_id: "other",
                ..v::VAULT
            },
            PublicVaultKeyBinding {
                key_epoch: 8,
                ..v::VAULT
            },
            PublicVaultKeyBinding {
                recipient: AccountEncryptionBinding {
                    account_id: "43",
                    ..v::RECIPIENT
                },
                ..v::VAULT
            },
            PublicVaultKeyBinding {
                recipient: AccountEncryptionBinding {
                    generation: 4,
                    ..v::RECIPIENT
                },
                ..v::VAULT
            },
        ] {
            assert_eq!(
                secret.open_vault_key(v::VAULT_WRAP, &binding),
                Err(Error::Decryption)
            );
        }
        let other_id = "fedcba9876543210fedcba9876543210";
        let binding = PublicVaultKeyBinding {
            recipient: AccountEncryptionBinding {
                key_id: other_id,
                ..v::RECIPIENT
            },
            ..v::VAULT
        };
        assert_eq!(
            secret.open_vault_key(v::VAULT_WRAP, &binding),
            Err(Error::Decryption)
        );
        let renamed = v::VAULT_WRAP.replacen(v::KEY_ID, other_id, 1);
        assert_eq!(
            secret.open_vault_key(&renamed, &binding),
            Err(Error::Decryption)
        );

        let replacement = AccountEncryptionSecret::generate().unwrap();
        assert_eq!(
            replacement.open_vault_key(v::VAULT_WRAP, &v::VAULT),
            Err(Error::Decryption)
        );
        let new_wrap = wrap_vault_key(
            &replacement.public_key(),
            &SymmetricKey::from_bytes(v::VAULT_KEY),
            &binding,
        )
        .unwrap();
        assert_eq!(
            secret.open_vault_key(&new_wrap, &binding),
            Err(Error::Decryption)
        );
    }

    #[test]
    fn rejects_legacy_and_malformed_formats() {
        let secret = secret();
        for wrapped in [
            old::VAULT_WRAP,
            v::PRIVATE_WRAP,
            crate::test_vectors::key_transfer::WRAPPED,
        ] {
            assert!(matches!(
                secret.open_vault_key(wrapped, &v::VAULT),
                Err(Error::UnsupportedEnvelope(_))
            ));
        }
        assert!(v::VAULT_WRAP.parse::<crate::Envelope>().is_err());
        assert!(v::PRIVATE_WRAP.parse::<crate::Envelope>().is_err());
        assert!(
            AccountEncryptionSecret::open(
                &account_key(),
                &v::RECIPIENT,
                old::MASTER_WRAP,
                &public_key()
            )
            .is_err()
        );
        assert!(
            secret
                .open_vault_key(&format!("{}:", v::VAULT_WRAP), &v::VAULT)
                .is_err()
        );
        assert!(
            secret
                .open_vault_key(&v::VAULT_WRAP.replacen("v1:", "v2:", 1), &v::VAULT)
                .is_err()
        );
        assert_eq!(
            wrap_vault_key(
                &[0; PUBLIC_KEY_LEN],
                &SymmetricKey::from_bytes(v::VAULT_KEY),
                &v::VAULT
            ),
            Err(Error::Encryption)
        );
        let mut parts = v::VAULT_WRAP.rsplitn(3, ':');
        let ciphertext = parts.next().unwrap();
        parts.next().unwrap();
        let prefix_and_id = parts.next().unwrap();
        let zero_enc = URL_SAFE_NO_PAD.encode([0; PUBLIC_KEY_LEN]);
        assert_eq!(
            secret.open_vault_key(
                &format!("{prefix_and_id}:{zero_enc}:{ciphertext}"),
                &v::VAULT
            ),
            Err(Error::Decryption)
        );
    }
}
