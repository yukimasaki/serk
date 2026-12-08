//! Secret Key（128bit）の文字表記。
//!
//! 規則は `serk-core` の [`serk_core::secret_key`] にだけ書き、WebUI（`serk-wasm` 経由）と共有する。
//! ここでは CLI の呼び出し側に合わせた形（`Option`）にするだけ。

use serk_core::SecretKey;
use zeroize::Zeroizing;

/// Secret Key を `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の形にする。
pub fn format(key: &SecretKey) -> Zeroizing<String> {
    key.to_text()
}

/// 入力された Secret Key を 16 バイトに戻す。形が違えば `None`（入力は返さない）。
pub fn parse(text: &str) -> Option<SecretKey> {
    SecretKey::parse(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serk_core::test_vectors::{SECRET_KEY_TEXT_REJECTED, SECRET_KEY_TEXT_VECTORS, decode_hex};

    #[test]
    fn reads_and_writes_the_shared_golden_vectors() {
        for v in SECRET_KEY_TEXT_VECTORS {
            let key = SecretKey::from_slice(&decode_hex(v.secret_key_hex)).unwrap();
            assert_eq!(format(&key).as_str(), v.text);
            assert_eq!(parse(v.text), Some(key));
        }
        for bad in SECRET_KEY_TEXT_REJECTED {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
    }
}
