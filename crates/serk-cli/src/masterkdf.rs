//! 鍵導出の第 2 段（ADR 0012）：サーバから受け取る値の検査、世代ごとの Master Key、
//! `account.json` の `kdf_known` と `kdf_candidate` の更新。
//!
//! - 第 1 段（`kdf-params`）のコストは [`base_range`]、第 2 段（`master-kdf`・`registration-params`）の
//!   コストは [`master_range`] で、鍵を導出する前に検査する（ADR 0012 の 4 節）
//! - 世代ごとの Master Key は [`Masters`] にまとめ、Vault ごとに新しい世代から順に試し、どれでも
//!   取り出せなければ候補を試す（6-1）
//! - サーバの今の値は [`reconcile`] で取り込む。手元に控えた値より古い世代・低いコストは断る

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serk_core::{FirstStage, KdfCost, KdfCostRange, MasterKdfParams, MasterKey};
use zeroize::Zeroizing;

use crate::api::MasterKdfState;
use crate::state::{Account, Home, KdfCandidate, KnownMasterKdf, MasterKdfDto};

/// テストだけで使う下限（テストのサーバと同じく、Argon2id を最小のコストにして速くする）。
#[cfg(test)]
const TEST_COST_MIN: KdfCost = KdfCost {
    memory_kib: 8,
    iterations: 1,
    parallelism: 1,
};

#[cfg(not(test))]
const BASE_RANGE: KdfCostRange = serk_core::BASE_COST_RANGE;
#[cfg(test)]
const BASE_RANGE: KdfCostRange = KdfCostRange {
    min: TEST_COST_MIN,
    max: serk_core::BASE_COST_RANGE.max,
};
#[cfg(not(test))]
const MASTER_RANGE: KdfCostRange = serk_core::MASTER_COST_RANGE;
#[cfg(test)]
const MASTER_RANGE: KdfCostRange = KdfCostRange {
    min: TEST_COST_MIN,
    max: serk_core::MASTER_COST_RANGE.max,
};

/// 第 1 段（`kdf-params`）のコストの範囲（`serk-core` の `BASE_COST_RANGE`）。
pub fn base_range() -> KdfCostRange {
    BASE_RANGE
}

/// 第 2 段のコストの範囲（`serk-core` の `MASTER_COST_RANGE`）。
pub fn master_range() -> KdfCostRange {
    MASTER_RANGE
}

/// 目標に切り替える必要があるか：目標があり、範囲に収まり、今の値と違い、今の値より低くない。
pub fn wants_switch(state: &MasterKdfState) -> bool {
    let Some(target) = state.master_kdf_target.map(|t| t.cost()) else {
        return false;
    };
    let current = state.master_kdf.as_ref().map(MasterKdfDto::cost);
    master_range().contains(&target)
        && current != Some(target)
        && current.is_none_or(|c| target.at_least(&c))
}

/// 第 1 段のパラメータを範囲で検査する（鍵を導出する前）。
pub fn check_base(kdf: &serk_core::KdfParams) -> anyhow::Result<()> {
    base_range().check(&kdf.cost()).map_err(|_| {
        anyhow::anyhow!(
            "サーバが返した鍵導出のコスト（第 1 段: {} KiB・{} 回・並列度 {}）が、このクライアントの受け付ける範囲の外なので、\
             鍵を導出しません（サーバの設定か、クライアントの版を確かめてください）",
            kdf.memory_kib,
            kdf.iterations,
            kdf.parallelism
        )
    })
}

/// 第 2 段のコストを範囲で検査する。
pub fn check_master(cost: &KdfCost) -> anyhow::Result<()> {
    master_range().check(cost).map_err(|_| {
        anyhow::anyhow!(
            "サーバが返した鍵導出のコスト（第 2 段: {} KiB・{} 回・並列度 {}）が、このクライアントの受け付ける範囲の外なので、\
             鍵を導出しません（サーバの設定か、クライアントの版を確かめてください）",
            cost.memory_kib,
            cost.iterations,
            cost.parallelism
        )
    })
}

/// 第 2 段のパラメータを、範囲とソルトの長さを確かめてから読む。
pub fn params_of(dto: &MasterKdfDto) -> anyhow::Result<MasterKdfParams> {
    check_master(&dto.cost())?;
    let salt = URL_SAFE_NO_PAD
        .decode(&dto.salt)
        .map_err(|_| anyhow::anyhow!("第 2 段の鍵導出のソルトが不正です"))?;
    MasterKdfParams::new(dto.cost(), &salt)
        .map_err(|_| anyhow::anyhow!("第 2 段の鍵導出のソルトが 16 バイトではありません"))
}

/// 第 2 段のパラメータを JSON の形にする。
pub fn dto_of(p: &MasterKdfParams) -> MasterKdfDto {
    MasterKdfDto {
        memory_kib: p.memory_kib,
        iterations: p.iterations,
        parallelism: p.parallelism,
        salt: URL_SAFE_NO_PAD.encode(p.salt),
    }
}

/// 第 1 段の結果から、1 つの世代の Master Key を作る。
pub fn master_for(
    first: &FirstStage,
    master_kdf: Option<&MasterKdfDto>,
) -> anyhow::Result<MasterKey> {
    match master_kdf {
        None => first.master_key_v1(),
        Some(dto) => first.master_key_v2(&params_of(dto)?),
    }
    .map_err(|e| anyhow::anyhow!("鍵を導出できません: {e}"))
}

fn source_of(account: &Account) -> (Vec<KnownMasterKdf>, Option<KdfCandidate>) {
    (account.known_generations(), account.kdf_candidate.clone())
}

/// 世代ごとの Master Key（新しい世代から順に。最後に候補）。
pub struct Masters {
    /// 世代（候補なら `None`）と鍵。
    keys: Vec<(Option<i64>, MasterKey)>,
    /// 導出に使った `kdf_known` と候補（[`Masters::derive`] で作ったときだけ）。
    source: Option<Box<(Vec<KnownMasterKdf>, Option<KdfCandidate>)>>,
}

/// 鍵束に置く形の先頭の印（古い版は Master Key の 32 バイトだけを置いていた）。
const MAGIC: &[u8; 4] = b"SMK2";

impl Masters {
    /// 1 つの世代だけ。
    pub fn single(generation: i64, key: MasterKey) -> Self {
        Self {
            keys: vec![(Some(generation), key)],
            source: None,
        }
    }

    /// `account` の `kdf_known` の各世代と候補の Master Key を作る。
    pub fn derive(first: &FirstStage, account: &Account) -> anyhow::Result<Self> {
        let known = account.known_generations();
        // 鍵を入れる前に要る容量を取る（伸ばすときの再確保で、移動前の領域に鍵を残さない）。
        let mut keys =
            Vec::with_capacity(known.len() + usize::from(account.kdf_candidate.is_some()));
        for k in known {
            keys.push((
                Some(k.generation),
                master_for(first, k.master_kdf.as_ref())?,
            ));
        }
        if let Some(c) = &account.kdf_candidate {
            keys.push((None, master_for(first, Some(&c.master_kdf))?));
        }
        Ok(Self {
            keys,
            source: Some(Box::new(source_of(account))),
        })
    }

    /// `account` の `kdf_known` と候補から導出したものか（同じなら導出し直さなくてよい）。
    pub fn derived_from(&self, account: &Account) -> bool {
        self.source.as_deref() == Some(&source_of(account))
    }

    /// 新しい世代の鍵を先頭に足す（パスワードの変更で、古い世代は古いパスワードから、新しい世代は
    /// 新しいパスワードから導出した組を作るため。ADR 0016 の 2-6）。導出の元は持たない。
    pub fn with_newer(mut self, generation: i64, key: MasterKey) -> Self {
        self.keys.insert(0, (Some(generation), key));
        self.source = None;
        self
    }

    /// 試す順の Master Key。
    pub fn iter(&self) -> impl Iterator<Item = &MasterKey> {
        self.keys.iter().map(|(_, k)| k)
    }

    /// その世代の Master Key（候補は含めない）。
    pub fn get(&self, generation: i64) -> Option<&MasterKey> {
        self.keys
            .iter()
            .find(|(g, _)| *g == Some(generation))
            .map(|(_, k)| k)
    }

    /// 鍵束に置く形（`SMK2`、続けて 1 つごとに「世代あり 1 / 候補 0」の 1 バイト・世代 8 バイト・鍵 32 バイト）。
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(4 + self.keys.len() * 41));
        out.extend_from_slice(MAGIC);
        for (g, k) in &self.keys {
            out.push(u8::from(g.is_some()));
            out.extend_from_slice(&g.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(k.as_bytes());
        }
        out
    }

    /// 鍵束の値を読む。32 バイトだけなら、古い版が置いた v1（世代 0）の Master Key。
    pub fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        let bad = || {
            anyhow::anyhow!(
                "鍵束の Master Key の形式が不正です。`serk unlock` をやり直してください"
            )
        };
        if bytes.len() == 32 {
            return Ok(Self::single(
                0,
                MasterKey::from_slice(bytes).map_err(|_| bad())?,
            ));
        }
        let rest = bytes.strip_prefix(MAGIC.as_slice()).ok_or_else(bad)?;
        if rest.is_empty() || rest.len() % 41 != 0 {
            return Err(bad());
        }
        let mut keys = Vec::with_capacity(rest.len() / 41);
        for chunk in rest.chunks_exact(41) {
            let mut g = [0u8; 8];
            g.copy_from_slice(&chunk[1..9]);
            let generation = match chunk[0] {
                1 => Some(i64::from_be_bytes(g)),
                0 => None,
                _ => return Err(bad()),
            };
            keys.push((
                generation,
                MasterKey::from_slice(&chunk[9..]).map_err(|_| bad())?,
            ));
        }
        Ok(Self { keys, source: None })
    }
}

/// サーバの第 2 段の状態を `account.json` に取り込む（ADR 0012 の 6・6-1）。
///
/// - 新しい世代なら `kdf_known` に足す（旧い世代は残す。消すのはキャッシュを保存したあと）
/// - 手元の最も新しい世代より古い世代、同じ世代で違うパラメータ、手元より低い第 2 段のコスト、
///   範囲の外のコストは、取り込まずにエラーにする（サーバが値を下げて弱い鍵を作らせない）
/// - 候補は、サーバのパラメータ（ソルトを含む）と同じなら `kdf_known` に移り、違えば捨てる
pub fn reconcile(home: &Home, state: &MasterKdfState) -> anyhow::Result<Account> {
    let generation = state.master_key_generation;
    match &state.master_kdf {
        None => anyhow::ensure!(
            generation == 0,
            "サーバの応答が不正です（第 2 段の無いアカウントの世代が {generation}）"
        ),
        Some(dto) => {
            anyhow::ensure!(
                generation >= 1,
                "サーバの応答が不正です（第 2 段のあるアカウントの世代が {generation}）"
            );
            params_of(dto)?;
        }
    }
    let (account, ()) = home.update_master_kdf(|a| {
        let newest = a.newest_known();
        anyhow::ensure!(
            generation >= newest.generation,
            "サーバが返した鍵導出の世代（{generation}）が、手元で確かめた世代（{}）より古いので受け付けません\
             （巻き戻しの疑いがあります）",
            newest.generation
        );
        if generation == newest.generation {
            anyhow::ensure!(
                newest.master_kdf == state.master_kdf,
                "サーバが返した鍵導出のパラメータが、同じ世代（{generation}）で手元に控えたものと違うので受け付けません"
            );
        } else {
            if let Some(old) = &newest.master_kdf {
                let new = state
                    .master_kdf
                    .as_ref()
                    .context("サーバが第 2 段の無い鍵導出に戻しました。受け付けません")?;
                anyhow::ensure!(
                    new.cost().at_least(&old.cost()),
                    "サーバが返した鍵導出のコスト（{} KiB・{} 回・並列度 {}）が、手元に控えたもの（{} KiB・{} 回・並列度 {}）より\
                     低いので受け付けません",
                    new.memory_kib,
                    new.iterations,
                    new.parallelism,
                    old.memory_kib,
                    old.iterations,
                    old.parallelism
                );
            }
            // 空（v1 だけとみなしていた）なら、v1 の世代を書き出してから足す（キャッシュを開くのに要る）。
            a.kdf_known = a.known_generations();
            a.kdf_known.push(KnownMasterKdf {
                generation,
                master_kdf: state.master_kdf.clone(),
            });
            a.kdf_known
                .sort_by_key(|x| std::cmp::Reverse(x.generation));
        }
        // 候補は、サーバの値と同じならコミットされていた（上で `kdf_known` に入っている）。
        // 違えばコミットされなかった。どちらでも候補としては要らない。
        a.kdf_candidate = None;
        Ok(())
    })?;
    Ok(account)
}

/// 差分同期を最後のページまで取り、キャッシュを保存したあとに呼ぶ。最後のページの世代が
/// `kdf_known` の最も新しい世代と同じなら、それより旧い世代を消す（ADR 0012 の 6-1）。
pub fn prune_after_save(home: &Home, synced_generation: i64) -> anyhow::Result<()> {
    let Some(account) = home.load_account()? else {
        return Ok(());
    };
    let newest = account.newest_known().generation;
    if synced_generation != newest || account.kdf_known.iter().all(|k| k.generation >= newest) {
        return Ok(());
    }
    home.update_master_kdf(|a| {
        // ロックを待つあいだに世代が足されていれば、消さない。
        if a.newest_known().generation == synced_generation {
            a.kdf_known.retain(|k| k.generation >= synced_generation);
        }
        Ok(())
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masters_round_trip_through_the_keyring_format() {
        let m = Masters {
            keys: vec![
                (Some(3), MasterKey::from_bytes([3u8; 32])),
                (Some(2), MasterKey::from_bytes([2u8; 32])),
                (None, MasterKey::from_bytes([9u8; 32])),
            ],
            source: None,
        };
        let back = Masters::decode(&m.encode()).unwrap();
        assert_eq!(back.keys.len(), 3);
        assert_eq!(back.get(2).unwrap().as_bytes(), &[2u8; 32]);
        assert!(back.get(9).is_none());
        assert_eq!(back.iter().last().unwrap().as_bytes(), &[9u8; 32]);
        // 古い版の 32 バイトは、世代 0 の鍵として読む。
        let old = Masters::decode(&[7u8; 32]).unwrap();
        assert_eq!(old.get(0).unwrap().as_bytes(), &[7u8; 32]);
        for bad in [&b"SMK2"[..], &[1u8; 33][..], &b"SMK2\x02xxxxxxxx"[..]] {
            assert!(Masters::decode(bad).is_err());
        }
    }

    #[test]
    fn production_ranges_are_the_core_ranges() {
        // テストでは下限だけを緩める。上限は本番と同じ。
        assert_eq!(base_range().max, serk_core::BASE_COST_RANGE.max);
        assert_eq!(master_range().max, serk_core::MASTER_COST_RANGE.max);
        let over = KdfCost {
            memory_kib: serk_core::kdf::MASTER_COST_MAX.memory_kib + 1,
            iterations: 1,
            parallelism: 1,
        };
        assert!(check_master(&over).is_err());
    }
}
