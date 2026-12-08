//! ドロップ時にゼロ化される鍵と平文の型。

use core::fmt;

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
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                let arr: [u8; $len] = bytes.try_into().map_err(|_| Error::InvalidLength {
                    what: stringify!($name),
                    expected: $len,
                })?;
                Ok(Self(arr))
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
    SecretKey,
    SECRET_KEY_LEN
);

impl SymmetricKey {
    /// CSPRNG で新しい鍵を作る。
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::getrandom(&mut bytes).map_err(|_| Error::Random)?;
        Ok(Self(bytes))
    }
}

impl SecretKey {
    /// CSPRNG で新しい Secret Key を作る。
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; SECRET_KEY_LEN];
        getrandom::getrandom(&mut bytes).map_err(|_| Error::Random)?;
        Ok(Self(bytes))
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
    }

    #[test]
    fn generated_keys_differ() {
        let a = SymmetricKey::generate().unwrap();
        let b = SymmetricKey::generate().unwrap();
        assert_ne!(a, b);
    }
}
