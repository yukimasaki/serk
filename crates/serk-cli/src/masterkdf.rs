//! 鍵導出の第 2 段（ADR 0012）：サーバから受け取る値の検査、世代ごとの Master Key、
//! `account.json` の `kdf_known` と `kdf_candidate` の更新。
//!
//! - 第 1 段（`kdf-params`）のコストは [`base_range`]、第 2 段（`master-kdf`・`registration-params`）の
//!   コストは [`master_range`] で、鍵を導出する前に検査する（ADR 0012 の 4 節）
//! - 世代ごとの Master Key は [`Masters`] にまとめ、Vault ごとに新しい世代から順に試し、どれでも
//!   取り出せなければ候補を試す（6-1）
//! - サーバの今の値は [`reconcile`] で取り込む。手元に控えた値より古い世代・低いコストは断る
//! - 鍵の階層の版 2（ADR 0017 の 1）の世代では、Vault Key は Account Key でラップしてある。
//!   [`Masters`] は、その世代の Master Key で `kdf_known` に控えた Account Key を開いて持ち、Vault Key を
//!   包む鍵（[`WrapKey`]）として、版 1 の世代は Master Key、版 2 の世代は Account Key を返す
//! - Account Key の作り直し（ADR 0019）のあいだは、同じ世代の控えに保留の Account Key も持ち、Vault の
//!   `account_key_id` で今か保留の Account Key を選ぶ。版 2 の候補は、候補の Master Key で包んだ
//!   Account Key も控える（応答が届かなくても、オフラインで開ける）

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serk_core::{
    AccountKey, Envelope, FirstStage, KdfCost, KdfCostRange, MasterKdfParams, MasterKey,
    SymmetricKey,
};
use zeroize::Zeroizing;

use crate::api::{AccountKeyRewrap, MasterKdfState, WrapBinding};
use crate::state::{
    Account, Home, KdfCandidate, KnownAccountKey, KnownMasterKdf, MasterKdfDto, RetiredAccountKey,
};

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

/// Vault Key を包む鍵（ADR 0017 の 1）。版 1 の世代は Master Key、版 2 の世代は Account Key。
///
/// どちらでも AEAD と AAD（`record_kind = vault-key`、`vault_id`、鍵の世代）は同じで、どの鍵で
/// 包んだかはアカウントの版で決まる。Master Key の型に Account Key を入れないよう、別の型で持つ。
#[derive(Clone, Copy)]
pub enum WrapKey<'a> {
    /// 版 1：Master Key（世代）。
    Master { generation: i64, key: &'a MasterKey },
    /// 版 2：Account Key（ID）。
    Account { id: &'a str, key: &'a AccountKey },
}

impl WrapKey<'_> {
    /// Vault Key を包む。
    pub fn wrap_vault_key(
        &self,
        vault_id: &str,
        key_epoch: u64,
        vault_key: &SymmetricKey,
    ) -> anyhow::Result<Envelope> {
        match self {
            Self::Master { key, .. } => {
                serk_core::wrap_vault_key(key, vault_id, key_epoch, vault_key)
            }
            Self::Account { key, .. } => {
                serk_core::wrap_vault_key_with_account_key(key, vault_id, key_epoch, vault_key)
            }
        }
        .map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// 包んだ Vault Key を開く。鍵・AAD・暗号文のどれかが違えば [`serk_core::Error::Decryption`]。
    pub fn unwrap_vault_key(
        &self,
        vault_id: &str,
        key_epoch: u64,
        wrapped: &Envelope,
    ) -> serk_core::Result<SymmetricKey> {
        match self {
            Self::Master { key, .. } => {
                serk_core::unwrap_vault_key(key, vault_id, key_epoch, wrapped)
            }
            Self::Account { key, .. } => {
                serk_core::unwrap_vault_key_with_account_key(key, vault_id, key_epoch, wrapped)
            }
        }
    }

    /// Vault Key のラップを書く要求に付ける印（版 1 は世代、版 2 は Account Key の ID）。
    pub fn binding(&self) -> WrapBinding {
        match self {
            Self::Master { generation, .. } => WrapBinding::Master {
                generation: *generation,
            },
            Self::Account { id, .. } => WrapBinding::Account {
                account_key_id: (*id).to_owned(),
            },
        }
    }
}

/// 1 つの世代の Account Key（版 2 の世代だけ）。
enum AccountSlot {
    /// 版 1 の世代（Vault Key は Master Key で包む）。
    None,
    /// 版 2 の世代で、その世代の Master Key で開いた Account Key と ID。
    Opened(String, AccountKey),
    /// 版 2 の世代だが、控えた Account Key をその世代の Master Key で開けなかった（パスワードが違う、
    /// 控えが壊れている）。Vault Key を包む鍵には使わない。
    Unopened,
}

struct Entry {
    /// 世代（候補なら `None`）。
    generation: Option<i64>,
    master: MasterKey,
    account: AccountSlot,
    /// Account Key の作り直しの途中（ADR 0019 の 8）：その世代の Master Key で開いた保留の Account Key と ID。
    /// 開けなければ `None`（保留の ID でラップした Vault は開けない）。
    pending: Option<(String, AccountKey)>,
    /// 取りやめ・始め直しで消えたが、手元のキャッシュがまだ使う保留の Account Key（開けたものだけ）。
    retired: Vec<(String, AccountKey)>,
}

/// 世代ごとの Master Key（新しい世代から順に。最後に候補）と、版 2 の世代の Account Key。
pub struct Masters {
    keys: Vec<Entry>,
    /// 導出に使った `kdf_known` と候補（[`Masters::derive`] で作ったときだけ）。
    source: Option<Box<(Vec<KnownMasterKdf>, Option<KdfCandidate>)>>,
    account_encryption: Option<Box<crate::state::AccountEncryptionState>>,
}

/// 鍵束に置く形の先頭の印（古い版は Master Key の 32 バイトだけを置いていた）。
const MAGIC: &[u8; 4] = b"SMK2";

impl Masters {
    /// 1 つの世代だけ（版 1）。
    pub fn single(generation: i64, key: MasterKey) -> Self {
        Self {
            keys: vec![Entry {
                generation: Some(generation),
                master: key,
                account: AccountSlot::None,
                pending: None,
                retired: Vec::new(),
            }],
            source: None,
            account_encryption: None,
        }
    }

    /// `account` の `kdf_known` の各世代と候補の Master Key を作り、版 2 の世代の Account Key を開く。
    pub fn derive(first: &FirstStage, account: &Account) -> anyhow::Result<Self> {
        let known = account.known_generations();
        // 鍵を入れる前に要る容量を取る（伸ばすときの再確保で、移動前の領域に鍵を残さない）。
        let mut keys =
            Vec::with_capacity(known.len() + usize::from(account.kdf_candidate.is_some()));
        for k in &known {
            let master = master_for(first, k.master_kdf.as_ref())?;
            let account = open_account_key(&master, k)?;
            let pending = open_pending_account_key(&master, k)?;
            let retired = open_retired_account_keys(&master, k);
            keys.push(Entry {
                generation: Some(k.generation),
                master,
                account,
                pending,
                retired,
            });
        }
        if let Some(c) = &account.kdf_candidate {
            let master = master_for(first, Some(&c.master_kdf))?;
            keys.push(Entry {
                generation: None,
                account: open_candidate_account_key(&master, c),
                master,
                pending: None,
                retired: Vec::new(),
            });
        }
        Ok(Self {
            keys,
            source: Some(Box::new(source_of(account))),
            account_encryption: account_encryption_for(account),
        })
    }

    /// 鍵束から読んだ組（[`Masters::decode`]）に、`account` の `kdf_known` に控えた版 2 の世代の
    /// Account Key を開いて足す。鍵束に無い世代は、控えがあっても足さない。
    pub fn with_account_keys(mut self, account: &Account) -> anyhow::Result<Self> {
        let known = account.known_generations();
        for e in &mut self.keys {
            let Some(g) = e.generation else {
                e.account = match &account.kdf_candidate {
                    Some(c) => open_candidate_account_key(&e.master, c),
                    None => AccountSlot::None,
                };
                continue;
            };
            (e.account, e.pending, e.retired) = match known.iter().find(|k| k.generation == g) {
                Some(k) => (
                    open_account_key(&e.master, k)?,
                    open_pending_account_key(&e.master, k)?,
                    open_retired_account_keys(&e.master, k),
                ),
                None => (AccountSlot::None, None, Vec::new()),
            };
        }
        self.account_encryption = account_encryption_for(account);
        Ok(self)
    }

    /// `account` の `kdf_known` と候補から導出したものか（同じなら導出し直さなくてよい）。
    pub fn derived_from(&self, account: &Account) -> bool {
        self.source.as_deref() == Some(&source_of(account))
            && self.account_encryption.as_deref()
                == account
                    .account_encryption
                    .as_ref()
                    .filter(|s| account.account_id.as_deref() == Some(s.account_id.as_str()))
    }

    /// 新しい世代の鍵を先頭に足す（パスワードの変更で、古い世代は古いパスワードから、新しい世代は
    /// 新しいパスワードから導出した組を作るため。ADR 0016 の 2-6）。版 2 のアカウントでは、その世代の
    /// Account Key と ID も渡す。導出の元は持たない。
    pub fn with_newer(
        mut self,
        generation: i64,
        key: MasterKey,
        account: Option<(String, AccountKey)>,
    ) -> Self {
        self.keys.insert(
            0,
            Entry {
                generation: Some(generation),
                master: key,
                account: match account {
                    Some((id, key)) => AccountSlot::Opened(id, key),
                    None => AccountSlot::None,
                },
                pending: None,
                retired: Vec::new(),
            },
        );
        self.source = None;
        self
    }

    /// Vault Key を開くときに試す順の、Vault Key を包む鍵（新しい世代から。最後に候補）。版 2 の世代は
    /// Account Key（作り直しの途中なら、今の Account Key の次に保留の Account Key）、版 1 の世代は
    /// Master Key。候補は、Account Key を控えていればそれ、無ければ Master Key。候補の `generation` は -1
    /// （候補の鍵は書き込みには使わない）。
    ///
    /// 版 2 の控えがあるのに Account Key を開けなかった世代は、その世代の Master Key を試す。サーバの
    /// 不具合や改ざんで、版 1 の世代に開けない版 2 の控えが入っても、手元のキャッシュ（Master Key で
    /// ラップした Vault Key）を開けなくならないように。
    pub fn wrap_keys(&self) -> impl Iterator<Item = WrapKey<'_>> {
        self.keys.iter().flat_map(|e| {
            let first = match &e.account {
                AccountSlot::Opened(id, key) => WrapKey::Account { id, key },
                AccountSlot::None | AccountSlot::Unopened => WrapKey::Master {
                    generation: e.generation.unwrap_or(-1),
                    key: &e.master,
                },
            };
            let extra = e
                .pending
                .iter()
                .chain(&e.retired)
                .map(|(id, key)| WrapKey::Account { id, key });
            std::iter::once(first).chain(extra)
        })
    }

    /// [`Masters::wrap_keys`] のうち、Vault の `account_key_id`（ADR 0019 の 1）に合うもの。ID が
    /// あれば、Account Key はその ID のものだけを試す（作り直しのあいだ、今か保留かを ID で選ぶ）。
    /// Master Key は ID によらず試す。
    pub fn wrap_keys_for<'a>(
        &'a self,
        account_key_id: Option<&'a str>,
    ) -> impl Iterator<Item = WrapKey<'a>> + 'a {
        self.wrap_keys().filter(move |w| match (w, account_key_id) {
            (WrapKey::Account { id, .. }, Some(want)) => *id == want,
            _ => true,
        })
    }

    pub fn account_encryption(&self) -> Option<&crate::state::AccountEncryptionState> {
        self.account_encryption.as_deref()
    }

    /// その世代で Vault Key を包む鍵（今の Account Key か Master Key。候補は含めない）。その世代が
    /// 無ければ `None`、版 2 の世代で Account Key を開けていなければエラー。
    pub fn wrap_key(&self, generation: i64) -> anyhow::Result<Option<WrapKey<'_>>> {
        let Some(e) = self.keys.iter().find(|e| e.generation == Some(generation)) else {
            return Ok(None);
        };
        match &e.account {
            AccountSlot::None => Ok(Some(WrapKey::Master {
                generation,
                key: &e.master,
            })),
            AccountSlot::Opened(id, key) => Ok(Some(WrapKey::Account { id, key })),
            AccountSlot::Unopened => Err(anyhow::anyhow!(
                "Account Key を開けません（マスターパスワードか Secret Key が違うか、account.json の控えが壊れています）"
            )),
        }
    }

    /// その世代の保留の Account Key（作り直しの途中だけ）。
    pub fn pending_key(&self, generation: i64) -> Option<WrapKey<'_>> {
        self.keys
            .iter()
            .find(|e| e.generation == Some(generation))?
            .pending
            .as_ref()
            .map(|(id, key)| WrapKey::Account { id, key })
    }

    /// 新しく書く Vault Key（Vault の作成・ローテーション）を包む鍵。作り直しの途中なら保留の
    /// Account Key（ADR 0019 の 3）、そうでなければ [`Masters::wrap_key`]。
    pub fn write_key(&self, generation: i64) -> anyhow::Result<Option<WrapKey<'_>>> {
        match self.pending_key(generation) {
            Some(w) => Ok(Some(w)),
            None => self.wrap_key(generation),
        }
    }

    /// 鍵束の Master Key で確かめる [`Verify`]。`account` の控えで、同じ第 2 段のパラメータの世代の
    /// Master Key を使う（作り直しの確定は Master Key を変えない）。
    pub fn verifier<'a>(&'a self, account: &'a Account) -> impl Fn(&KnownMasterKdf) -> bool + 'a {
        move |k| {
            account
                .known_generations()
                .iter()
                .filter(|g| g.master_kdf == k.master_kdf)
                .filter_map(|g| self.get(g.generation))
                .any(|m| matches!(open_account_key(m, k), Ok(AccountSlot::Opened(..))))
        }
    }

    /// その世代の Master Key（候補は含めない）。
    pub fn get(&self, generation: i64) -> Option<&MasterKey> {
        self.keys
            .iter()
            .find(|e| e.generation == Some(generation))
            .map(|e| &e.master)
    }

    /// 鍵束に置く形（`SMK2`、続けて 1 つごとに「世代あり 1 / 候補 0」の 1 バイト・世代 8 バイト・鍵 32 バイト）。
    /// Account Key は置かない（読むときに `account.json` の控えから開き直す。[`Masters::with_account_keys`]）。
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(4 + self.keys.len() * 41));
        out.extend_from_slice(MAGIC);
        for e in &self.keys {
            out.push(u8::from(e.generation.is_some()));
            out.extend_from_slice(&e.generation.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(e.master.as_bytes());
        }
        out
    }

    /// 鍵束の値を読む。32 バイトだけなら、古い版が置いた v1（世代 0）の Master Key。版 2 の世代の
    /// Account Key は持たないので、[`Masters::with_account_keys`] で足す。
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
            keys.push(Entry {
                generation,
                master: MasterKey::from_slice(&chunk[9..]).map_err(|_| bad())?,
                account: AccountSlot::None,
                pending: None,
                retired: Vec::new(),
            });
        }
        Ok(Self {
            keys,
            source: None,
            account_encryption: None,
        })
    }
}

fn account_encryption_for(account: &Account) -> Option<Box<crate::state::AccountEncryptionState>> {
    account
        .account_encryption
        .as_ref()
        .filter(|state| account.account_id.as_deref() == Some(state.account_id.as_str()))
        .cloned()
        .map(Box::new)
}

/// `known` が版 2 の世代なら、控えた Account Key をその世代の Master Key で開く。開けなければ
/// [`AccountSlot::Unopened`]（パスワードの誤りは、Vault Key を開くときの確かめで知らせる）。
fn open_account_key(master: &MasterKey, known: &KnownMasterKdf) -> anyhow::Result<AccountSlot> {
    let Some(k) = known.account_key()? else {
        return Ok(AccountSlot::None);
    };
    let Ok(env) = k.wrapped.parse::<Envelope>() else {
        return Ok(AccountSlot::Unopened);
    };
    Ok(
        match serk_core::unwrap_account_key_with_master(master, k.id, &env) {
            Ok(key) => AccountSlot::Opened(k.id.to_owned(), key),
            Err(_) => AccountSlot::Unopened,
        },
    )
}

/// `known` に保留の Account Key（作り直しの途中）を控えていれば、その世代の Master Key で開く。
fn open_pending_account_key(
    master: &MasterKey,
    known: &KnownMasterKdf,
) -> anyhow::Result<Option<(String, AccountKey)>> {
    let Some(k) = known.pending_account_key()? else {
        return Ok(None);
    };
    Ok(open_wrapped(master, k).map(|key| (k.id.to_owned(), key)))
}

/// `known` に控えた、消えた保留の Account Key を開く（開けないものは飛ばす）。
fn open_retired_account_keys(
    master: &MasterKey,
    known: &KnownMasterKdf,
) -> Vec<(String, AccountKey)> {
    known
        .retired_account_keys
        .iter()
        .filter_map(|r| {
            let k = KnownAccountKey {
                id: &r.id,
                wrapped: &r.wrapped,
            };
            open_wrapped(master, k).map(|key| (r.id.clone(), key))
        })
        .collect()
}

/// 候補に控えた Account Key（版 2 の切り替え・パスワードの変更で、応答が届かなかったとき）を、候補の
/// Master Key で開く。控えが無ければ [`AccountSlot::None`]（候補の Master Key で Vault Key を試す）。
fn open_candidate_account_key(master: &MasterKey, candidate: &KdfCandidate) -> AccountSlot {
    match candidate.account_key() {
        None => AccountSlot::None,
        Some(k) => match open_wrapped(master, k) {
            Some(key) => AccountSlot::Opened(k.id.to_owned(), key),
            None => AccountSlot::Unopened,
        },
    }
}

fn open_wrapped(master: &MasterKey, k: KnownAccountKey<'_>) -> Option<AccountKey> {
    let env = k.wrapped.parse::<Envelope>().ok()?;
    serk_core::unwrap_account_key_with_master(master, k.id, &env).ok()
}

/// Account Key を `new_master` で包み直し、開き直して元の鍵と一致することを確かめてから返す
/// （版 2 のパスワードの変更と第 2 段の切り替え。ADR 0017 の 1。サーバは送られたラップが正しいかを
/// 確かめられないため）。
pub fn rewrap_account_key(
    new_master: &MasterKey,
    id: &str,
    key: &AccountKey,
) -> anyhow::Result<AccountKeyRewrap> {
    let wrapped = serk_core::wrap_account_key_with_master(new_master, id, key)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let back = serk_core::unwrap_account_key_with_master(new_master, id, &wrapped)
        .map_err(|_| anyhow::anyhow!("包み直した Account Key を取り出せません"))?;
    anyhow::ensure!(
        back == *key,
        "包み直した Account Key が元の鍵と一致しません"
    );
    Ok(AccountKeyRewrap {
        account_key_id: id.to_owned(),
        wrapped_account_key: wrapped.to_string(),
    })
}

/// Account Key の ID（16 バイトの乱数の小文字の 16 進、32 文字）か。
fn is_account_key_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// サーバの応答の鍵の階層を、`account.json` に控える形にする。形が合わなければエラー。
fn known_of(state: &MasterKdfState) -> anyhow::Result<KnownMasterKdf> {
    let bad = || anyhow::anyhow!("サーバの応答が不正です（鍵の階層の欄の組が合いません）");
    let known = match (
        state.key_hierarchy.unwrap_or(1),
        state.account_key_id.as_deref(),
        state.wrapped_account_key.as_deref(),
        &state.master_kdf,
    ) {
        (1, None, None, kdf) => KnownMasterKdf::v1(state.master_key_generation, kdf.clone()),
        (2, Some(id), Some(wrapped), Some(kdf)) => {
            anyhow::ensure!(
                is_account_key_id(id),
                "サーバの応答が不正です（Account Key の ID の形が違います）"
            );
            wrapped.parse::<Envelope>().map_err(|_| {
                anyhow::anyhow!("サーバの応答が不正です（包んだ Account Key の形が違います）")
            })?;
            KnownMasterKdf::v2(
                state.master_key_generation,
                kdf.clone(),
                id.to_owned(),
                wrapped.to_owned(),
            )
        }
        _ => return Err(bad()),
    };
    let pending = match (
        state.pending_account_key_id.as_deref(),
        state.pending_wrapped_account_key.as_deref(),
    ) {
        (None, None) => None,
        (Some(id), Some(wrapped)) if known.key_hierarchy == 2 => {
            anyhow::ensure!(
                is_account_key_id(id) && known.account_key_id.as_deref() != Some(id),
                "サーバの応答が不正です（保留の Account Key の ID の形が違います）"
            );
            wrapped.parse::<Envelope>().map_err(|_| {
                anyhow::anyhow!("サーバの応答が不正です（包んだ保留の Account Key の形が違います）")
            })?;
            Some((id.to_owned(), wrapped.to_owned()))
        }
        _ => return Err(bad()),
    };
    Ok(known.with_pending(pending))
}

/// サーバの第 2 段の状態を `account.json` に取り込む（ADR 0012 の 6・6-1）。
///
/// - 新しい世代なら `kdf_known` に足す（旧い世代は残す。消すのはキャッシュを保存したあと）
/// - 手元の最も新しい世代より古い世代、同じ世代で違うパラメータ、手元より低い第 2 段のコスト、
///   範囲の外のコストは、取り込まずにエラーにする（サーバが値を下げて弱い鍵を作らせない）
/// - 候補は、サーバのパラメータ（ソルトを含む）と同じなら `kdf_known` に移り、違えば捨てる
pub fn reconcile(home: &Home, state: &MasterKdfState) -> anyhow::Result<Account> {
    reconcile_with(home, state, None)
}

/// 新しい世代の版 2 の控えの Account Key を、その世代の Master Key で開けるか（[`reconcile_with`] に渡す）。
pub type Verify<'a> = &'a dyn Fn(&KnownMasterKdf) -> bool;

/// 版 2 で世代が進んで Account Key の ID が変わる応答を、新しい Account Key を開いて確かめられなかった
/// （鍵が無い・開けない）。マスターパスワードを入れたあとに、確かめてから取り込む。
#[derive(Debug, thiserror::Error)]
#[error(
    "サーバが返した新しい Account Key を、この端末の鍵で確かめられないので受け付けません。`serk unlock` で解錠し直してください"
)]
pub struct UnverifiedAccountKey;

/// エラーが [`UnverifiedAccountKey`] か。
pub fn is_unverified(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<UnverifiedAccountKey>())
}

/// 第 1 段から、その世代の Master Key を導出して確かめる [`Verify`]。
pub fn verify_with_first(first: &FirstStage) -> impl Fn(&KnownMasterKdf) -> bool + '_ {
    move |k| {
        master_for(first, k.master_kdf.as_ref())
            .ok()
            .is_some_and(|m| matches!(open_account_key(&m, k), Ok(AccountSlot::Opened(..))))
    }
}

/// [`reconcile`] に、版 2 で世代が進んで Account Key の ID が変わる応答（作り直しの確定）を確かめる
/// `verify` を渡す。確かめるのは、新しい Account Key のラップを、その世代の Master Key で開けること
/// （サーバが作った鍵は開けない）。`verify` が無い・開けなければ [`UnverifiedAccountKey`] で断り、控えは
/// 変えない。
pub fn reconcile_with(
    home: &Home,
    state: &MasterKdfState,
    verify: Option<Verify<'_>>,
) -> anyhow::Result<Account> {
    reconcile_seen(home, state, verify, None)
}

/// サーバの状態を取ってから `account.json` に取り込むまでに、ほかのプロセスが手元の控え（世代・保留の
/// Account Key など）を変えた。古い応答で、ほかのプロセスが保存した控えを上書き・破棄しないよう、取り込まずに
/// 断る。呼び出し側は状態を取り直す（[`crate::session::fetch_and_reconcile`]）。
#[derive(Debug, thiserror::Error)]
#[error("サーバの状態を取るあいだに、ほかの serk が鍵の控えを変えました。もう一度実行してください")]
pub struct StaleState;

/// エラーが [`StaleState`] か。
pub fn is_stale(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<StaleState>())
}

/// [`reconcile_with`] に、サーバの状態を取る前に読んだ手元の控え（`seen`）を渡す。取り込むときの控えが
/// `seen` と違えば [`StaleState`] で断り、何も変えない。
pub fn reconcile_seen(
    home: &Home,
    state: &MasterKdfState,
    verify: Option<Verify<'_>>,
    seen: Option<&[KnownMasterKdf]>,
) -> anyhow::Result<Account> {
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
    let incoming = known_of(state)?;
    let (account, ()) = home.update_master_kdf(|a| {
        if seen.is_some_and(|seen| a.known_generations() != seen) {
            return Err(anyhow::Error::new(StaleState));
        }
        // 捨てた Account Key を、今の・保留の Account Key として出し直す応答は受け付けない（巻き戻し）。
        for id in incoming.account_key_ids() {
            anyhow::ensure!(
                !a.discarded_account_key_ids.contains(id),
                "サーバが、捨てた Account Key（{id}）を出し直しました。巻き戻しの疑いがあるので受け付けません"
            );
        }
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
            match (newest.account_key()?, incoming.account_key()?) {
                (None, None) => {}
                // 版 2 の Account Key を控えていない（版を知らない CLI が書いた `account.json`）。サーバの
                // 控えを足す。包んだ Account Key は、この世代の Master Key でしか開けない（サーバには作れない）。
                (None, Some(_)) => {
                    a.kdf_known = a.known_generations();
                    if let Some(k) = a.kdf_known.iter_mut().find(|k| k.generation == generation) {
                        *k = incoming.clone();
                    }
                }
                (Some(mine), Some(theirs)) => {
                    anyhow::ensure!(
                        mine.id == theirs.id,
                        "サーバが返した Account Key の ID が、同じ世代（{generation}）で手元に控えたものと違うので受け付けません"
                    );
                    // 作り直しの保留（ADR 0019）は、始める・取りやめるときに世代を変えずに変わる。
                    take_pending(home, a, generation, &incoming)?;
                }
                (Some(_), None) => anyhow::bail!(
                    "サーバが返した鍵の階層が、同じ世代（{generation}）で手元に控えた版 2 から版 1 に戻っているので受け付けません"
                ),
            }
        } else {
            anyhow::ensure!(
                newest.account_key()?.is_none() || incoming.account_key()?.is_some(),
                "サーバが鍵の階層を版 2 から版 1 に戻しました。受け付けません"
            );
            // 版 2 になったあと世代が進んで Account Key の ID が変わるのは、Account Key の作り直しの確定
            // （ADR 0019 の 1）。新しい Account Key をその世代の Master Key で開けたときだけ受け付ける。手元の
            // 世代は残す（キャッシュを保存して消すまで、古い Account Key でラップした Vault を開ける。
            // ADR 0012 の 6-1）。
            if let (Some(mine), Some(theirs)) = (newest.account_key()?, incoming.account_key()?) {
                if mine.id != theirs.id && !verify.is_some_and(|v| v(&incoming)) {
                    return Err(anyhow::Error::new(UnverifiedAccountKey));
                }
            }
            // 新しい世代で今でも保留でもなくなった Account Key は、捨てた ID に控える。
            for old in newest.account_key_ids() {
                if !incoming.account_key_ids().any(|x| x == old) {
                    a.discard_account_key(old)?;
                }
            }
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
            a.kdf_known.push(incoming.clone());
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

/// 同じ世代の保留の Account Key（作り直しの途中）を、サーバの値に合わせる。取りやめ・始め直しで消えた
/// 保留の Account Key は、手元のキャッシュの Vault がまだその ID でラップしてあれば、消えた鍵として控えに
/// 残す（そのキャッシュをオフラインで開けるように。ほかの端末がその Vault を消してから取りやめると起きる）。
/// 要るかどうかは、削除を当てた新しいキャッシュを保存したあとに決め直す（[`prune_retired`]）。
fn take_pending(
    home: &Home,
    a: &mut Account,
    generation: i64,
    incoming: &KnownMasterKdf,
) -> anyhow::Result<()> {
    let mut known = a.known_generations();
    let Some(k) = known.iter_mut().find(|k| k.generation == generation) else {
        return Ok(());
    };
    if k.pending_account_key_id == incoming.pending_account_key_id
        && k.pending_wrapped_account_key == incoming.pending_wrapped_account_key
    {
        return Ok(());
    }
    if let Some(old) = k.pending_account_key_id.as_deref() {
        if incoming.pending_account_key_id.as_deref() != Some(old) {
            // 取りやめた・始め直した保留の Account Key は、捨てた ID に控える。
            a.discard_account_key(old)?;
        }
    }
    if let (Some(old), Some(wrapped)) = (
        k.pending_account_key_id.clone(),
        k.pending_wrapped_account_key.clone(),
    ) {
        let in_use = home
            .load_cache()?
            .vaults
            .values()
            .any(|v| v.account_key_id.as_deref() == Some(old.as_str()));
        if in_use
            && incoming.pending_account_key_id.as_deref() != Some(old.as_str())
            && !k.retired_account_keys.iter().any(|r| r.id == old)
        {
            k.retired_account_keys
                .push(RetiredAccountKey { id: old, wrapped });
        }
    }
    k.pending_account_key_id
        .clone_from(&incoming.pending_account_key_id);
    k.pending_wrapped_account_key
        .clone_from(&incoming.pending_wrapped_account_key);
    a.kdf_known = known;
    Ok(())
}

/// キャッシュを保存したあとに呼ぶ。消えた保留の Account Key のうち、保存したキャッシュのどの Vault も
/// 使っていないものを控えから消す。
pub fn prune_retired(home: &Home, cache: &crate::state::Cache) -> anyhow::Result<()> {
    let Some(account) = home.load_account()? else {
        return Ok(());
    };
    let used = |id: &str| {
        cache
            .vaults
            .values()
            .any(|v| v.account_key_id.as_deref() == Some(id))
    };
    if account
        .kdf_known
        .iter()
        .all(|k| k.retired_account_keys.iter().all(|r| used(&r.id)))
    {
        return Ok(());
    }
    home.update_master_kdf(|a| {
        for k in &mut a.kdf_known {
            k.retired_account_keys.retain(|r| used(&r.id));
        }
        Ok(())
    })?;
    Ok(())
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
        let entry = |generation, byte| Entry {
            generation,
            master: MasterKey::from_bytes([byte; 32]),
            account: AccountSlot::None,
            pending: None,
            retired: Vec::new(),
        };
        let m = Masters {
            keys: vec![entry(Some(3), 3), entry(Some(2), 2), entry(None, 9)],
            source: None,
            account_encryption: None,
        };
        let back = Masters::decode(&m.encode()).unwrap();
        assert_eq!(back.keys.len(), 3);
        assert_eq!(back.get(2).unwrap().as_bytes(), &[2u8; 32]);
        assert!(back.get(9).is_none());
        assert!(matches!(
            back.wrap_keys().last(),
            Some(WrapKey::Master { key, .. }) if key.as_bytes() == &[9u8; 32]
        ));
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
