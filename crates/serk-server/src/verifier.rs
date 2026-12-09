//! Auth Key の検証子と、その層（ADR 0007 の決定 2、ADR 0012 の 2-1）。
//!
//! ```text
//! v_0 = Argon2id(Auth Key, verifier_salt, cost_0)
//! v_k = Argon2id(v_{k-1}, salt_k, cost_k)        （k = 1, 2, …）
//! salt_k = HKDF-SHA256(IKM = verifier_salt, info = "serk/v1/verifier-layer-salt" || k)
//! ```
//!
//! 層のコストの並び（`cost_0, cost_1, …`）はサーバで 1 つだけ持ち、`server_settings` に記録する
//! （[`crate::db::pinned_verifier_layers`]）。目標のコストを上げたら、サーバは起動したときに、
//! 全アカウントの保存した検証子へ新しい層を 1 つ重ねる（Auth Key は要らない）。ログインは、
//! 登録済みのアカウントも存在しないアカウントも並びをすべて計算するので、失敗したログインの
//! 処理時間からアカウントの有無と移行の進み具合が分からない。

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::config::Argon2Cost;

/// 検証子の長さ（バイト）。
pub const VERIFIER_LEN: usize = 32;
/// 層のソルトの長さ（バイト）。
const LAYER_SALT_LEN: usize = 16;
/// 層のソルトを作る HKDF の info の頭。後ろに層の番号（`u32` のビッグエンディアン）を付ける。
const LAYER_SALT_LABEL: &[u8] = b"serk/v1/verifier-layer-salt";

/// 検証子の計算の失敗。中身は持たない（入力を含めない）。
#[derive(Debug, PartialEq, Eq)]
pub struct VerifierError;

/// `k` 層目（1 以上）のソルト。
pub fn layer_salt(verifier_salt: &[u8], k: u32) -> [u8; LAYER_SALT_LEN] {
    let hk = Hkdf::<Sha256>::new(None, verifier_salt);
    let mut info = Vec::with_capacity(LAYER_SALT_LABEL.len() + 4);
    info.extend_from_slice(LAYER_SALT_LABEL);
    info.extend_from_slice(&k.to_be_bytes());
    let mut out = [0u8; LAYER_SALT_LEN];
    // 16 バイトは HKDF-SHA256 の出力の上限（8160 バイト）より短いので失敗しない。
    let _ = hk.expand(&info, &mut out);
    out
}

/// Argon2id を 1 回当てる。作業領域は確保に失敗しうる形で確保し、終わったらゼロ化する。
fn argon2id(
    input: &[u8],
    salt: &[u8],
    cost: Argon2Cost,
) -> Result<Zeroizing<[u8; VERIFIER_LEN]>, VerifierError> {
    let params = argon2::Params::new(
        cost.memory_kib,
        cost.iterations,
        cost.parallelism,
        Some(VERIFIER_LEN),
    )
    .map_err(|_| VerifierError)?;
    let block_count = params.block_count();
    let argon2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut blocks = Vec::new();
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| VerifierError)?;
    blocks.resize(block_count, argon2::Block::default());
    let mut memory = Zeroizing::new(blocks);
    let mut out = Zeroizing::new([0u8; VERIFIER_LEN]);
    argon2
        .hash_password_into_with_memory(input, salt, out.as_mut(), memory.as_mut_slice())
        .map_err(|_| VerifierError)?;
    Ok(out)
}

/// 層の番号を `u32` にする（層は目標を上げるたびに 1 つずつ増えるだけなので、溢れない）。
fn layer_number(k: usize) -> Result<u32, VerifierError> {
    u32::try_from(k).map_err(|_| VerifierError)
}

/// Auth Key から、`layers` のすべての層を当てた検証子を作る。`layers` は空にしない。
pub fn compute(
    auth_key: &[u8],
    verifier_salt: &[u8],
    layers: &[Argon2Cost],
) -> Result<Zeroizing<[u8; VERIFIER_LEN]>, VerifierError> {
    let (first, _) = layers.split_first().ok_or(VerifierError)?;
    let v0 = argon2id(auth_key, verifier_salt, *first)?;
    add_layers(&v0, verifier_salt, 1, layers)
}

/// 保存してある検証子（`from - 1` 層目まで当てたもの）に、`from` 層目から最後までを重ねる。
pub fn add_layers(
    verifier: &[u8; VERIFIER_LEN],
    verifier_salt: &[u8],
    from: usize,
    layers: &[Argon2Cost],
) -> Result<Zeroizing<[u8; VERIFIER_LEN]>, VerifierError> {
    if from == 0 {
        return Err(VerifierError);
    }
    let mut current = Zeroizing::new(*verifier);
    for (k, cost) in layers.iter().enumerate().skip(from) {
        current = argon2id(
            current.as_ref(),
            &layer_salt(verifier_salt, layer_number(k)?),
            *cost,
        )?;
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    const C1: Argon2Cost = Argon2Cost {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };
    const C2: Argon2Cost = Argon2Cost {
        memory_kib: 128,
        iterations: 2,
        parallelism: 1,
    };

    #[test]
    fn layering_saved_verifier_equals_computing_from_auth_key() {
        let salt = [7u8; 16];
        let auth = [9u8; 32];
        let v0 = compute(&auth, &salt, &[C1]).unwrap();
        let v2 = compute(&auth, &salt, &[C1, C2, C2]).unwrap();
        // 保存してある 1 層目に、Auth Key を使わずに 2・3 層目を重ねたものと同じ。
        assert_eq!(add_layers(&v0, &salt, 1, &[C1, C2, C2]).unwrap(), v2);
        // 途中まで重ねたものから続けても同じ。
        let v1 = add_layers(&v0, &salt, 1, &[C1, C2]).unwrap();
        assert_eq!(add_layers(&v1, &salt, 2, &[C1, C2, C2]).unwrap(), v2);
        assert_ne!(v0, v2);
        assert_ne!(v1, v2);
        // 1 層目だけなら、層の無い今までの検証子と同じ計算（Argon2id 1 回）。
        assert_eq!(
            compute(&auth, &salt, &[C1]).unwrap(),
            argon2id(&auth, &salt, C1).unwrap()
        );
    }

    #[test]
    fn layer_salts_differ_by_layer_and_account() {
        let a = layer_salt(&[1u8; 16], 1);
        assert_ne!(a, layer_salt(&[1u8; 16], 2));
        assert_ne!(a, layer_salt(&[2u8; 16], 1));
        assert_eq!(a, layer_salt(&[1u8; 16], 1));
    }

    #[test]
    fn rejects_empty_layers_and_layer_zero() {
        assert_eq!(
            compute(&[0u8; 32], &[0u8; 16], &[]).unwrap_err(),
            VerifierError
        );
        assert_eq!(
            add_layers(&[0u8; 32], &[0u8; 16], 0, &[C1]).unwrap_err(),
            VerifierError
        );
    }
}
