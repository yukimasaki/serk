//! マスターパスワード + Secret Key からの鍵導出（ADR 0003 / 0006 / 0007）。
//!
//! 1. Argon2id(マスターパスワード, ソルト, パラメータ) → 32 バイト
//! 2. HKDF-SHA256 Extract(salt = Secret Key, IKM = 1 の出力) → Stretched Key（PRK）
//! 3. HKDF-SHA256 Expand で、ラベルの違う 2 つの鍵に分ける
//!    - Master Key（`serk/v1/master-key`）：Vault Key のラップ用。クライアント外へ送らない
//!    - Auth Key（`serk/v1/auth-key`）：サーバ認証用
//!
//! Secret Key を知らない攻撃者は、サーバの DB が流出してもパスワードの総当たりを始められない。

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::{AuthKey, KEY_LEN, MasterKey, SecretKey};

/// HKDF の info に使う Master Key のラベル。
pub const MASTER_KEY_LABEL: &[u8] = b"serk/v1/master-key";
/// HKDF の info に使う Auth Key のラベル。
pub const AUTH_KEY_LABEL: &[u8] = b"serk/v1/auth-key";

/// ソルトの最小長（バイト）。
pub const MIN_SALT_LEN: usize = 16;

/// Argon2id のパラメータ。アカウントのメタデータとして保存し、将来引き上げられるようにする。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdfParams {
    /// メモリコスト（KiB）。
    pub memory_kib: u32,
    /// 反復回数。
    pub iterations: u32,
    /// 並列度。
    pub parallelism: u32,
    /// アカウント固有のソルト（秘密ではない）。
    pub salt: Vec<u8>,
}

impl KdfParams {
    /// 新規アカウント向けの既定値（64 MiB・3 回・並列度 1）。
    pub fn recommended(salt: Vec<u8>) -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
            salt,
        }
    }

    fn argon2(&self) -> Result<(Argon2<'static>, usize)> {
        if self.salt.len() < MIN_SALT_LEN {
            return Err(Error::InvalidKdfParams);
        }
        let params = Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|_| Error::InvalidKdfParams)?;
        let block_count = params.block_count();
        Ok((
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
            block_count,
        ))
    }
}

/// 導出した鍵の組。
#[derive(Debug)]
pub struct DerivedKeys {
    pub master_key: MasterKey,
    pub auth_key: AuthKey,
}

/// マスターパスワードと Secret Key から Master Key と Auth Key を導出する。
pub fn derive_keys(
    password: &[u8],
    secret_key: &SecretKey,
    params: &KdfParams,
) -> Result<DerivedKeys> {
    let (argon2, block_count) = params.argon2()?;
    // Argon2 の作業領域（既定で 64 MiB）にはパスワード由来の中間状態が残る。
    // 自前で確保して渡し、成功時もエラー時もドロップ時にゼロ化する。
    let mut memory = Zeroizing::new(vec![Block::default(); block_count]);
    let mut stretched = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into_with_memory(
            password,
            &params.salt,
            stretched.as_mut(),
            memory.as_mut_slice(),
        )
        .map_err(|_| Error::KeyDerivation)?;
    drop(memory);

    let hk = Hkdf::<Sha256>::new(Some(secret_key.as_bytes()), stretched.as_ref());

    let mut master = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(MASTER_KEY_LABEL, master.as_mut())
        .map_err(|_| Error::KeyDerivation)?;
    let mut auth = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(AUTH_KEY_LABEL, auth.as_mut())
        .map_err(|_| Error::KeyDerivation)?;

    Ok(DerivedKeys {
        master_key: MasterKey::from_bytes(*master),
        auth_key: AuthKey::from_bytes(*auth),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::KDF_VECTOR;

    fn params() -> KdfParams {
        KDF_VECTOR.params()
    }

    #[test]
    fn master_and_auth_keys_are_separated() {
        let sk = SecretKey::from_bytes([1u8; 16]);
        let keys = derive_keys(b"correct horse", &sk, &params()).unwrap();
        assert_ne!(keys.master_key.as_bytes(), keys.auth_key.as_bytes());
    }

    #[test]
    fn deterministic_for_same_inputs() {
        let sk = SecretKey::from_bytes([1u8; 16]);
        let a = derive_keys(b"pw", &sk, &params()).unwrap();
        let b = derive_keys(b"pw", &sk, &params()).unwrap();
        assert_eq!(a.master_key, b.master_key);
        assert_eq!(a.auth_key, b.auth_key);
    }

    #[test]
    fn secret_key_changes_both_keys() {
        let a = derive_keys(b"pw", &SecretKey::from_bytes([1u8; 16]), &params()).unwrap();
        let b = derive_keys(b"pw", &SecretKey::from_bytes([2u8; 16]), &params()).unwrap();
        assert_ne!(a.master_key, b.master_key);
        assert_ne!(a.auth_key, b.auth_key);
    }

    #[test]
    fn rejects_short_salt_and_bad_params() {
        let sk = SecretKey::from_bytes([1u8; 16]);
        let mut p = params();
        p.salt = vec![0u8; MIN_SALT_LEN - 1];
        assert_eq!(
            derive_keys(b"pw", &sk, &p).unwrap_err(),
            Error::InvalidKdfParams
        );

        let mut p = params();
        p.iterations = 0;
        assert_eq!(
            derive_keys(b"pw", &sk, &p).unwrap_err(),
            Error::InvalidKdfParams
        );
    }
}
