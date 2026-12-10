//! マスターパスワード + Secret Key からの鍵導出（ADR 0003 / 0006 / 0007 / 0012）。
//!
//! 導出は 2 段に分かれる（ADR 0012）。
//!
//! ```text
//! 第 1 段（コストは DB ごとに固定。ログインの前に `kdf-params` で取る）
//!   s1         = Argon2id(マスターパスワード, kdf_salt, base_cost)
//!   prk1       = HKDF-Extract(salt = Secret Key, IKM = s1)
//!   Auth Key   = HKDF-Expand(prk1, "serk/v1/auth-key")
//!   v1 の Master Key = HKDF-Expand(prk1, "serk/v1/master-key")
//!
//! 第 2 段（コストは上げられる。パラメータはログインのあとに取る）
//!   seed       = HKDF-Expand(prk1, "serk/v2/master-kdf-input")
//!   s2         = Argon2id(seed, master_kdf_salt, master_cost)
//!   prk2       = HKDF-Extract(salt = Secret Key, IKM = s2)
//!   v2 の Master Key = HKDF-Expand(prk2, "serk/v2/master-key")
//! ```
//!
//! - Master Key は Vault Key のラップ用で、クライアント外へ送らない。Auth Key はサーバ認証用
//! - Auth Key は第 1 段だけから作るので、第 2 段を変えても Auth Key は変わらない
//! - 第 2 段はパスワードではなく `seed` から計算するので、第 1 段が終われば
//!   パスワードを消せる（[`FirstStage`] はパスワードを持たない）
//!
//! Secret Key を知らない攻撃者は、サーバの DB が流出してもパスワードの総当たりを始められない。
//!
//! ## コストの範囲
//!
//! 導出の関数そのものはコストの範囲を検査しない（golden vector はテストを速くするため、
//! 範囲より小さいコストを使う）。サーバから受け取ったパラメータで導出する前に、呼び出し側が
//! [`BASE_COST_RANGE`]（第 1 段）と [`MASTER_COST_RANGE`]（第 2 段）で検査する（ADR 0012 の 2-2）。

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::keys::{AuthKey, KEY_LEN, MasterKey, SecretKey};

/// HKDF の info に使う v1 の Master Key のラベル。
pub const MASTER_KEY_LABEL: &[u8] = b"serk/v1/master-key";
/// HKDF の info に使う Auth Key のラベル。
pub const AUTH_KEY_LABEL: &[u8] = b"serk/v1/auth-key";
/// HKDF の info に使う、第 2 段の Argon2id に渡す `seed` のラベル。
pub const MASTER_KDF_INPUT_LABEL: &[u8] = b"serk/v2/master-kdf-input";
/// HKDF の info に使う v2 の Master Key のラベル。
pub const MASTER_KEY_V2_LABEL: &[u8] = b"serk/v2/master-key";

/// 第 1 段のソルトの最小長（バイト）。
pub const MIN_SALT_LEN: usize = 16;
/// 第 2 段のソルトの長さ（バイト）。クライアントが CSPRNG で作る（ADR 0012 の 3 節）。
pub const MASTER_KDF_SALT_LEN: usize = 16;

/// Argon2id のコスト（ソルトを除いたパラメータ）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfCost {
    /// メモリコスト（KiB）。
    pub memory_kib: u32,
    /// 反復回数。
    pub iterations: u32,
    /// 並列度。
    pub parallelism: u32,
}

impl KdfCost {
    /// メモリ・反復回数・並列度のどれも `other` 以上である。
    ///
    /// 目標のコストと今のコストを比べるときに使う（どれか 1 つでも低ければ `false`）。
    pub fn at_least(&self, other: &KdfCost) -> bool {
        self.memory_kib >= other.memory_kib
            && self.iterations >= other.iterations
            && self.parallelism >= other.parallelism
    }
}

/// コストの下限と上限（両端を含む）。メモリ・反復回数・並列度をそれぞれ検査する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfCostRange {
    pub min: KdfCost,
    pub max: KdfCost,
}

impl KdfCostRange {
    /// `cost` がこの範囲に収まる。
    pub fn contains(&self, cost: &KdfCost) -> bool {
        cost.at_least(&self.min) && self.max.at_least(cost)
    }

    /// `cost` がこの範囲に収まらなければ [`Error::KdfCostOutOfRange`] を返す。
    pub fn check(&self, cost: &KdfCost) -> Result<()> {
        if self.contains(cost) {
            Ok(())
        } else {
            Err(Error::KdfCostOutOfRange)
        }
    }
}

/// 第 1 段の下限：これまでにサーバが既定として出したコストのうち最も低いもの
/// （[`KdfParams::recommended`] の 64 MiB・3 回・並列度 1）。
///
/// 第 1 段のコストは DB を作った最初の起動で固定されるので、この下限は後から上げない
/// （上げると、更新したクライアントが既存の DB の正しいパラメータを認証の前に断る。ADR 0012 の 2-2）。
pub const BASE_COST_MIN: KdfCost = KdfCost {
    memory_kib: 64 * 1024,
    iterations: 3,
    parallelism: 1,
};

/// 第 2 段の下限。サーバが値を下げて弱い鍵を作らせることを防ぐ。
///
/// 第 2 段は目標を上げるための段なので、第 1 段の既定と同じ値から始める。
/// 第 1 段と違い、サポートするすべてのクライアントの版がそろえば上げてよい。
pub const MASTER_COST_MIN: KdfCost = KdfCost {
    memory_kib: 64 * 1024,
    iterations: 3,
    parallelism: 1,
};

/// 第 2 段の上限（仮の値）。第 1 段の上限も同じ値にする（ADR 0012 の 2-2）。
///
/// サポートするクライアントのうち最も弱い、WebUI の WASM に合わせる。
///
/// - メモリ 1 GiB：Argon2id の作業領域は WASM（wasm32）の線形メモリに 1 つの `Vec` で確保する。
///   wasm32 の `Vec` は `isize::MAX`（2 GiB 未満）までしか確保できないので、2 GiB は導出できない
///   （Node.js の wasm32 で 2 GiB・3 回を流すと、作業領域を予約できず [`Error::KeyDerivation`] になる）。
///   1 GiB・3 回は約 3.8 秒、線形メモリ約 1 GiB で導出できた。デスクトップの Chromium と WebKit
///   （ヘッドレス）の Web Worker で測り、1 GiB・10 回まで導出でき、2 GiB はトラップせずにエラーに
///   なった（手順と値は `docs/kdf-benchmark.md`）。携帯端末は測っていないので、仮の値のままにする。
///   携帯端末のブラウザは 1 つのタブに使わせるメモリがこれより小さいことがある。確保した線形メモリは
///   ページを閉じるまで返らない。測って下回れば、上限を下げる
/// - 反復回数 10：1 GiB で 10 回は Node.js の wasm32 で約 11.7 秒（デスクトップの CPU）。遅い端末では
///   この数倍かかる。ログインのたびに待たせる時間の上限として置く
/// - 並列度 4：WASM はスレッドを使わず、レーンを順に計算するので、並列度を上げても時間は変わらない
///   （1 GiB・3 回で並列度 1 と 4 はどちらも約 3.8 秒）。ネイティブの CLI が 4 コアで使える値として置く
///
/// 上限を上げるのは、サポートするすべてのクライアントが新しい上限を導出できる版になってから。
pub const MASTER_COST_MAX: KdfCost = KdfCost {
    memory_kib: 1024 * 1024,
    iterations: 10,
    parallelism: 4,
};

/// 第 1 段（`kdf-params` の `base_cost`）のコストの範囲。
pub const BASE_COST_RANGE: KdfCostRange = KdfCostRange {
    min: BASE_COST_MIN,
    max: MASTER_COST_MAX,
};

/// 第 2 段（`master_cost`）のコストの範囲。サーバの目標（`SERK_KDF_TARGET`）もこの範囲に収める。
pub const MASTER_COST_RANGE: KdfCostRange = KdfCostRange {
    min: MASTER_COST_MIN,
    max: MASTER_COST_MAX,
};

/// 第 1 段の Argon2id のパラメータ。アカウントのメタデータとして保存する。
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

    /// ソルトを除いたコスト。
    pub fn cost(&self) -> KdfCost {
        KdfCost {
            memory_kib: self.memory_kib,
            iterations: self.iterations,
            parallelism: self.parallelism,
        }
    }
}

/// 第 2 段の Argon2id のパラメータ（ADR 0012）。ログインのあとにサーバから取る。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterKdfParams {
    /// メモリコスト（KiB）。
    pub memory_kib: u32,
    /// 反復回数。
    pub iterations: u32,
    /// 並列度。
    pub parallelism: u32,
    /// 第 2 段のソルト（秘密ではない）。
    pub salt: [u8; MASTER_KDF_SALT_LEN],
}

impl MasterKdfParams {
    /// コストとソルトから作る。ソルトが 16 バイトでなければ [`Error::InvalidKdfParams`]。
    pub fn new(cost: KdfCost, salt: &[u8]) -> Result<Self> {
        let salt: [u8; MASTER_KDF_SALT_LEN] =
            salt.try_into().map_err(|_| Error::InvalidKdfParams)?;
        Ok(Self {
            memory_kib: cost.memory_kib,
            iterations: cost.iterations,
            parallelism: cost.parallelism,
            salt,
        })
    }

    /// 新しいソルトを CSPRNG で作り、`cost` の第 2 段のパラメータを作る（切り替えと登録で使う）。
    pub fn generate(cost: KdfCost) -> Result<Self> {
        let mut salt = [0u8; MASTER_KDF_SALT_LEN];
        getrandom::getrandom(&mut salt).map_err(|_| Error::Random)?;
        Self::new(cost, &salt)
    }

    /// ソルトを除いたコスト。
    pub fn cost(&self) -> KdfCost {
        KdfCost {
            memory_kib: self.memory_kib,
            iterations: self.iterations,
            parallelism: self.parallelism,
        }
    }
}

/// Argon2id を `out`（32 バイト）に計算する。
///
/// Argon2 の作業領域には入力由来の中間状態が残る。自前で確保して渡し、成功時もエラー時も
/// ドロップ時にゼロ化する。
fn argon2id_into(input: &[u8], salt: &[u8], cost: &KdfCost, out: &mut [u8; KEY_LEN]) -> Result<()> {
    let params = Params::new(
        cost.memory_kib,
        cost.iterations,
        cost.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|_| Error::InvalidKdfParams)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
    let mut memory = alloc_blocks(params.block_count())?;
    argon2
        .hash_password_into_with_memory(input, salt, out, memory.as_mut_slice())
        .map_err(|_| Error::KeyDerivation)
}

/// Argon2id の作業領域を `count` ブロック確保する。
///
/// 範囲に収まるコストでも、WASM では空きメモリが足りず確保できないことがある。`vec![]` で確保すると
/// 失敗したときにトラップして止まるので、`try_reserve_exact` で予約し、失敗を
/// [`Error::KeyDerivation`] で返す。予約できなかったときは何も確保していないので、ゼロ化するものは無い。
fn alloc_blocks(count: usize) -> Result<Zeroizing<Vec<Block>>> {
    let mut blocks = Vec::new();
    blocks
        .try_reserve_exact(count)
        .map_err(|_| Error::KeyDerivation)?;
    blocks.resize(count, Block::default());
    Ok(Zeroizing::new(blocks))
}

/// `HKDF-Extract(salt = Secret Key, IKM = ikm)` の PRK を返す。
pub(crate) fn extract(secret_key: &SecretKey, ikm: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let (mut prk, _) = Hkdf::<Sha256>::extract(Some(secret_key.as_bytes()), ikm);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&prk);
    prk.as_mut_slice().zeroize();
    out
}

/// `HKDF-Expand(prk, label)` で 32 バイトを作る。
pub(crate) fn expand(prk: &[u8; KEY_LEN], label: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| Error::KeyDerivation)?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(label, out.as_mut())
        .map_err(|_| Error::KeyDerivation)?;
    Ok(out)
}

/// 第 1 段の結果（`prk1`）。パスワードは持たない。
///
/// ここから Auth Key、v1 の Master Key、任意の第 2 段のパラメータでの v2 の Master Key を作れる。
/// 切り替え（新しいソルトとコストで導出し直す）や、複数の世代の Master Key を試すときに、
/// パスワードを持ち続けずに済む。ドロップ時にゼロ化する。
pub struct FirstStage {
    prk: Zeroizing<[u8; KEY_LEN]>,
    secret_key: SecretKey,
}

impl core::fmt::Debug for FirstStage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FirstStage(**redacted**)")
    }
}

impl FirstStage {
    /// Auth Key（`serk/v1/auth-key`）。第 2 段の有無に関係なく同じ値。
    pub fn auth_key(&self) -> Result<AuthKey> {
        Ok(AuthKey::from_array(&*expand(&self.prk, AUTH_KEY_LABEL)?))
    }

    /// v1 の Master Key（第 2 段なし。`serk/v1/master-key`）。
    pub fn master_key_v1(&self) -> Result<MasterKey> {
        Ok(MasterKey::from_array(&*expand(
            &self.prk,
            MASTER_KEY_LABEL,
        )?))
    }

    /// v2 の Master Key（第 2 段を `params` で計算する）。
    ///
    /// `params` のコストの範囲は検査しない。サーバから受け取った値は、呼び出す前に
    /// [`MASTER_COST_RANGE`] で検査すること。
    pub fn master_key_v2(&self, params: &MasterKdfParams) -> Result<MasterKey> {
        let seed = expand(&self.prk, MASTER_KDF_INPUT_LABEL)?;
        let mut s2 = Zeroizing::new([0u8; KEY_LEN]);
        argon2id_into(seed.as_ref(), &params.salt, &params.cost(), &mut s2)?;
        let prk2 = extract(&self.secret_key, s2.as_slice());
        Ok(MasterKey::from_array(&*expand(&prk2, MASTER_KEY_V2_LABEL)?))
    }
}

/// 第 1 段を計算する。
///
/// `params` のコストの範囲は検査しない。サーバから受け取った値は、呼び出す前に
/// [`BASE_COST_RANGE`] で検査すること。
pub fn derive_first_stage(
    password: &[u8],
    secret_key: &SecretKey,
    params: &KdfParams,
) -> Result<FirstStage> {
    if params.salt.len() < MIN_SALT_LEN {
        return Err(Error::InvalidKdfParams);
    }
    let mut s1 = Zeroizing::new([0u8; KEY_LEN]);
    argon2id_into(password, &params.salt, &params.cost(), &mut s1)?;
    Ok(FirstStage {
        prk: extract(secret_key, s1.as_slice()),
        secret_key: secret_key.clone(),
    })
}

/// 導出した鍵の組。
#[derive(Debug)]
pub struct DerivedKeys {
    pub master_key: MasterKey,
    pub auth_key: AuthKey,
}

/// v1（第 2 段なし）：マスターパスワードと Secret Key から Master Key と Auth Key を導出する。
///
/// 出力は第 2 段を足す前と 1 ビットも変わらない（golden vector で確かめる）。
pub fn derive_keys(
    password: &[u8],
    secret_key: &SecretKey,
    params: &KdfParams,
) -> Result<DerivedKeys> {
    let stage = derive_first_stage(password, secret_key, params)?;
    Ok(DerivedKeys {
        master_key: stage.master_key_v1()?,
        auth_key: stage.auth_key()?,
    })
}

/// v2（第 2 段あり）：第 1 段の `params` と第 2 段の `master` から Master Key と Auth Key を導出する。
///
/// Auth Key は [`derive_keys`] と同じ値になる。
pub fn derive_keys_v2(
    password: &[u8],
    secret_key: &SecretKey,
    params: &KdfParams,
    master: &MasterKdfParams,
) -> Result<DerivedKeys> {
    let stage = derive_first_stage(password, secret_key, params)?;
    Ok(DerivedKeys {
        master_key: stage.master_key_v2(master)?,
        auth_key: stage.auth_key()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{KDF_V2_VECTOR, KDF_VECTOR};

    fn params() -> KdfParams {
        KDF_VECTOR.params()
    }

    fn master() -> MasterKdfParams {
        KDF_V2_VECTOR.master_params()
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

        let mut m = master();
        m.iterations = 0;
        assert_eq!(
            derive_keys_v2(b"pw", &sk, &params(), &m).unwrap_err(),
            Error::InvalidKdfParams
        );
    }

    #[test]
    fn v2_keeps_auth_key_and_separates_master_key() {
        let sk = SecretKey::from_bytes([1u8; 16]);
        let v1 = derive_keys(b"pw", &sk, &params()).unwrap();
        let v2 = derive_keys_v2(b"pw", &sk, &params(), &master()).unwrap();
        // 第 2 段を足しても Auth Key は変わらない（ほかの端末のセッションが切れない）。
        assert_eq!(v1.auth_key, v2.auth_key);
        assert_ne!(v1.master_key, v2.master_key);
        assert_ne!(v2.master_key.as_bytes(), v2.auth_key.as_bytes());
    }

    #[test]
    fn v2_master_key_depends_on_every_input() {
        let sk = SecretKey::from_bytes([1u8; 16]);
        let base = derive_keys_v2(b"pw", &sk, &params(), &master()).unwrap();

        let other_pw = derive_keys_v2(b"pw2", &sk, &params(), &master()).unwrap();
        assert_ne!(base.master_key, other_pw.master_key);

        let other_sk = derive_keys_v2(
            b"pw",
            &SecretKey::from_bytes([2u8; 16]),
            &params(),
            &master(),
        )
        .unwrap();
        assert_ne!(base.master_key, other_sk.master_key);

        let mut m = master();
        m.salt[0] ^= 1;
        let other_salt = derive_keys_v2(b"pw", &sk, &params(), &m).unwrap();
        assert_ne!(base.master_key, other_salt.master_key);
        assert_eq!(base.auth_key, other_salt.auth_key);

        let mut m = master();
        m.iterations += 1;
        let other_cost = derive_keys_v2(b"pw", &sk, &params(), &m).unwrap();
        assert_ne!(base.master_key, other_cost.master_key);
    }

    #[test]
    fn first_stage_matches_one_shot_functions() {
        let sk = SecretKey::from_bytes([1u8; 16]);
        let stage = derive_first_stage(b"pw", &sk, &params()).unwrap();
        let v1 = derive_keys(b"pw", &sk, &params()).unwrap();
        let v2 = derive_keys_v2(b"pw", &sk, &params(), &master()).unwrap();
        assert_eq!(stage.auth_key().unwrap(), v1.auth_key);
        assert_eq!(stage.master_key_v1().unwrap(), v1.master_key);
        assert_eq!(stage.master_key_v2(&master()).unwrap(), v2.master_key);
        assert_eq!(format!("{stage:?}"), "FirstStage(**redacted**)");
    }

    #[test]
    fn master_kdf_params_requires_16_byte_salt() {
        let cost = master().cost();
        assert!(MasterKdfParams::new(cost, &[0u8; MASTER_KDF_SALT_LEN]).is_ok());
        assert_eq!(
            MasterKdfParams::new(cost, &[0u8; MASTER_KDF_SALT_LEN - 1]).unwrap_err(),
            Error::InvalidKdfParams
        );
        assert_eq!(
            MasterKdfParams::new(cost, &[0u8; MASTER_KDF_SALT_LEN + 1]).unwrap_err(),
            Error::InvalidKdfParams
        );

        let a = MasterKdfParams::generate(cost).unwrap();
        let b = MasterKdfParams::generate(cost).unwrap();
        assert_eq!(a.cost(), cost);
        assert_ne!(a.salt, b.salt);
    }

    #[test]
    fn cost_ranges() {
        let recommended = KdfParams::recommended(vec![0u8; 16]).cost();
        // 既定のコストは、第 1 段の下限そのもの。既存の DB の値を断らない。
        assert_eq!(recommended, BASE_COST_MIN);
        assert!(BASE_COST_RANGE.contains(&recommended));
        assert!(MASTER_COST_RANGE.contains(&recommended));
        assert!(BASE_COST_RANGE.contains(&MASTER_COST_MAX));
        assert!(MASTER_COST_RANGE.contains(&MASTER_COST_MAX));

        // 上限の組み合わせも Argon2 のパラメータとして正しい。
        for cost in [BASE_COST_MIN, MASTER_COST_MIN, MASTER_COST_MAX] {
            assert!(Params::new(cost.memory_kib, cost.iterations, cost.parallelism, None).is_ok());
        }

        // メモリ・反復回数・並列度のどれか 1 つでも外れたら断る。
        let below = [
            KdfCost {
                memory_kib: MASTER_COST_MIN.memory_kib - 1,
                ..MASTER_COST_MIN
            },
            KdfCost {
                iterations: MASTER_COST_MIN.iterations - 1,
                ..MASTER_COST_MIN
            },
            KdfCost {
                parallelism: MASTER_COST_MIN.parallelism - 1,
                ..MASTER_COST_MIN
            },
        ];
        let above = [
            KdfCost {
                memory_kib: MASTER_COST_MAX.memory_kib + 1,
                ..MASTER_COST_MAX
            },
            KdfCost {
                iterations: MASTER_COST_MAX.iterations + 1,
                ..MASTER_COST_MAX
            },
            KdfCost {
                parallelism: MASTER_COST_MAX.parallelism + 1,
                ..MASTER_COST_MAX
            },
        ];
        for cost in below.iter().chain(above.iter()) {
            assert_eq!(
                MASTER_COST_RANGE.check(cost),
                Err(Error::KdfCostOutOfRange),
                "{cost:?}"
            );
            assert_eq!(
                BASE_COST_RANGE.check(cost),
                Err(Error::KdfCostOutOfRange),
                "{cost:?}"
            );
        }
        assert_eq!(MASTER_COST_RANGE.check(&MASTER_COST_MIN), Ok(()));

        // golden vector のコストは、テストを速くするための値で、範囲の外。
        assert!(!BASE_COST_RANGE.contains(&params().cost()));
        assert!(!MASTER_COST_RANGE.contains(&master().cost()));
    }

    #[test]
    fn alloc_failure_is_an_error_not_a_panic() {
        // どの環境でも確保できない大きさ。以前の `vec![]` ではパニック（WASM ではトラップ）していた。
        assert_eq!(alloc_blocks(usize::MAX).unwrap_err(), Error::KeyDerivation);
        assert_eq!(alloc_blocks(8).unwrap().len(), 8);
    }

    #[test]
    fn at_least_compares_every_dimension() {
        let base = MASTER_COST_MIN;
        assert!(base.at_least(&base));
        let more_memory = KdfCost {
            memory_kib: base.memory_kib * 2,
            ..base
        };
        assert!(more_memory.at_least(&base));
        assert!(!base.at_least(&more_memory));
        let mixed = KdfCost {
            memory_kib: base.memory_kib * 2,
            iterations: base.iterations - 1,
            ..base
        };
        assert!(!mixed.at_least(&base));
        assert!(!base.at_least(&mixed));
    }
}
