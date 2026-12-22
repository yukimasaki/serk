//! ドロップ時にゼロ化される鍵と平文の型。

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};

/// 対称鍵の長さ（バイト）。
pub const KEY_LEN: usize = 32;
/// Secret Key の長さ（バイト、128bit）。
pub const SECRET_KEY_LEN: usize = 16;

macro_rules! key_type {
    ($(#[$meta:meta])* $name:ident, $len:expr) => {
        $(#[$meta])*
        #[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
        pub struct $name([u8; $len]);

        impl $name {
            /// バイト列から作る。
            pub fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// スライスから作る。長さが違えばエラー。
            ///
            /// 一時的な配列を作らず、鍵の中へ直接写す（写しがゼロ化されずに残らないように）。
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                if bytes.len() != $len {
                    return Err(Error::InvalidLength {
                        what: stringify!($name),
                        expected: $len,
                    });
                }
                let mut k = Self([0u8; $len]);
                k.0.copy_from_slice(bytes);
                Ok(k)
            }

            /// 配列の参照から作る。`from_bytes(*zeroizing)` のように値で写すと、写しがゼロ化されずに
            /// 残るので、`Zeroizing` に入れた値からはこちらで作る。
            pub fn from_array(bytes: &[u8; $len]) -> Self {
                let mut k = Self([0u8; $len]);
                k.0.copy_from_slice(bytes);
                k
            }

            /// 鍵の中のバッファを、そのまま乱数で埋めて作る（写しを作らない）。
            #[allow(dead_code)] // 乱数から作らない種類（Master Key・Auth Key など）では使わない
            pub(crate) fn random() -> Result<Self> {
                let mut k = Self([0u8; $len]);
                // 失敗したら k はドロップのときにゼロ化される
                getrandom::getrandom(&mut k.0).map_err(|_| Error::Random)?;
                Ok(k)
            }

            /// 鍵のバイト列を参照する。
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(**redacted**)"))
            }
        }
    };
}

key_type!(
    /// AEAD に使う 256bit の対称鍵（Vault Key など）。
    SymmetricKey,
    KEY_LEN
);
key_type!(
    /// 暗号用の Master Key。Vault Key のラップにだけ使い、クライアント外へ送らない。
    MasterKey,
    KEY_LEN
);
key_type!(
    /// サーバ認証用の Auth Key。Master Key とは HKDF のラベルで分離されている。
    AuthKey,
    KEY_LEN
);
key_type!(
    /// クライアントが生成する 128bit の Secret Key。
    ///
    /// 生成と文字表記（`generate` / `to_text` / `parse`）は [`crate::secret_key`] にある。
    SecretKey,
    SECRET_KEY_LEN
);

key_type!(
    /// アカウントごとの Account Key（ADR 0017 の 1）。Vault Key をラップし、Master Key・PRF Wrap Key・
    /// 復旧キーの鍵（ADR 0018）でそれぞれ包んでサーバへ預ける。クライアント外へ平文で送らない。
    AccountKey,
    KEY_LEN
);
key_type!(
    /// パスキーの PRF 拡張が返した 32 バイト（ADR 0017 の 3）。PRF Wrap Key を作ったらすぐ捨てる。
    PrfOutput,
    KEY_LEN
);
key_type!(
    /// マスターパスワードを忘れたときの 128bit の復旧キー（ADR 0018 の 1）。
    ///
    /// 生成と文字表記（`generate` / `to_text` / `parse`）は [`crate::secret_key`] にある。
    RecoveryKey,
    SECRET_KEY_LEN
);
key_type!(
    /// 復旧を始めるときにサーバへ示す Recovery Auth Key（ADR 0018 の 2）。Recovery Wrap Key とは
    /// HKDF のラベルで分離されている。
    RecoveryAuthKey,
    KEY_LEN
);

impl AccountKey {
    /// CSPRNG で新しい Account Key を作る。
    pub fn generate() -> Result<Self> {
        Self::random()
    }

    /// 同じ鍵かを、定数時間で比べる。
    pub fn ct_matches(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }

    /// Account Key を AEAD の鍵として使う（Vault Key のラップ用）。
    pub fn as_symmetric_key(&self) -> SymmetricKey {
        SymmetricKey(self.0)
    }
}

impl SymmetricKey {
    /// CSPRNG で新しい鍵を作る。
    pub fn generate() -> Result<Self> {
        Self::random()
    }
}

impl MasterKey {
    /// Master Key を AEAD の鍵として使う（Vault Key のラップ用）。
    pub fn as_symmetric_key(&self) -> SymmetricKey {
        SymmetricKey(self.0)
    }
}

/// 復号済みの平文。ドロップ時にゼロ化される。
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct Plaintext(Vec<u8>);

impl Plaintext {
    /// バイト列から作る。
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// 平文のバイト列を参照する。
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<&[u8]> for Plaintext {
    fn from(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Plaintext(**redacted**, {} bytes)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_leak_key_material() {
        let key = SymmetricKey::from_bytes([0xab; KEY_LEN]);
        let shown = format!("{key:?}");
        assert!(!shown.contains("ab"));
        assert!(shown.contains("redacted"));

        let pt = Plaintext::from(&b"top-secret"[..]);
        assert!(!format!("{pt:?}").contains("top-secret"));
    }

    #[test]
    fn from_slice_rejects_wrong_length() {
        assert_eq!(
            SymmetricKey::from_slice(&[0u8; 31]),
            Err(Error::InvalidLength {
                what: "SymmetricKey",
                expected: KEY_LEN
            })
        );
        assert!(SecretKey::from_slice(&[0u8; SECRET_KEY_LEN]).is_ok());
        // 配列の参照から作っても、スライスから作っても同じ鍵になる
        let bytes = [7u8; KEY_LEN];
        assert_eq!(
            SymmetricKey::from_array(&bytes),
            SymmetricKey::from_bytes(bytes)
        );
        assert_eq!(
            SymmetricKey::from_slice(&bytes).unwrap(),
            SymmetricKey::from_bytes(bytes)
        );
        assert!(SymmetricKey::from_slice(&bytes[..31]).is_err());
        assert_ne!(
            SymmetricKey::generate().unwrap(),
            SymmetricKey::generate().unwrap()
        );
    }

    #[test]
    fn account_key_ct_matches_compares_every_byte() {
        let key = AccountKey::from_bytes([7; KEY_LEN]);
        assert!(key.ct_matches(&AccountKey::from_bytes([7; KEY_LEN])));
        for i in 0..KEY_LEN {
            let mut other = [7; KEY_LEN];
            other[i] ^= 1;
            assert!(!key.ct_matches(&AccountKey::from_bytes(other)));
        }
    }

    #[test]
    fn generated_keys_differ() {
        let a = SymmetricKey::generate().unwrap();
        let b = SymmetricKey::generate().unwrap();
        assert_ne!(a, b);
    }
}
