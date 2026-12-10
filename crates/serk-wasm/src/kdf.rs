//! 鍵導出のコストの検査と、第 2 段のソルトの生成を WebUI に出す（ADR 0012 の 2-2）。
//!
//! 範囲は `serk-core` の定数にだけあり、CLI・サーバと同じ値で検査する。

use js_sys::Uint8Array;
use serk_core::{BASE_COST_RANGE, KdfCost, KdfCostRange, MASTER_COST_RANGE, MasterKdfParams};
use wasm_bindgen::prelude::*;

use crate::to_js_error;

fn check(
    range: &KdfCostRange,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<(), serk_core::Error> {
    range.check(&KdfCost {
        memory_kib,
        iterations,
        parallelism,
    })
}

/// 第 1 段（`kdf-params` の応答）のコストが、対応する範囲に収まらなければエラー。
#[wasm_bindgen]
pub fn check_base_kdf_cost(
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<(), JsError> {
    check(&BASE_COST_RANGE, memory_kib, iterations, parallelism).map_err(to_js_error)
}

/// 第 2 段（`master-kdf` と `registration-params` の応答）のコストが、対応する範囲に収まらなければエラー。
#[wasm_bindgen]
pub fn check_master_kdf_cost(
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<(), JsError> {
    check(&MASTER_COST_RANGE, memory_kib, iterations, parallelism).map_err(to_js_error)
}

/// 第 2 段の下限のコスト（`[memory_kib, iterations, parallelism]`）。
///
/// 目標の無いサーバで v1 のアカウントのパスワードを変えるときの第 2 段のコスト（ADR 0016 の 2-2 の表）。
/// サーバも同じ `serk-core` の定数と照らす。
#[wasm_bindgen]
pub fn master_kdf_cost_min() -> Vec<u32> {
    let min = MASTER_COST_RANGE.min;
    vec![min.memory_kib, min.iterations, min.parallelism]
}

/// 第 2 段の新しいソルト（16 バイト）を CSPRNG で作る。ソルトは秘密ではない。
#[wasm_bindgen]
pub fn generate_master_kdf_salt() -> Result<Uint8Array, JsError> {
    // コストはソルトの生成に関係しないので、下限の値を渡す。
    let params = MasterKdfParams::generate(MASTER_COST_RANGE.min).map_err(to_js_error)?;
    Ok(Uint8Array::from(params.salt.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_use_core_ranges() {
        let min = BASE_COST_RANGE.min;
        assert!(
            check(
                &BASE_COST_RANGE,
                min.memory_kib,
                min.iterations,
                min.parallelism
            )
            .is_ok()
        );
        assert_eq!(
            check(
                &BASE_COST_RANGE,
                min.memory_kib - 1,
                min.iterations,
                min.parallelism
            ),
            Err(serk_core::Error::KdfCostOutOfRange)
        );
        let max = MASTER_COST_RANGE.max;
        assert!(
            check(
                &MASTER_COST_RANGE,
                max.memory_kib,
                max.iterations,
                max.parallelism
            )
            .is_ok()
        );
        assert_eq!(
            check(
                &MASTER_COST_RANGE,
                max.memory_kib,
                max.iterations + 1,
                max.parallelism
            ),
            Err(serk_core::Error::KdfCostOutOfRange)
        );
    }
}
