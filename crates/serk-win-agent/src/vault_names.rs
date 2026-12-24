//! 保存した Vault の名前（#414）。承認ウィンドウで、Vault ID と並べて出す。
//!
//! 名前は、常駐サービスが預かっている鍵で Vault のメタデータを開いたか暗号化したときに、その中身から控える。CLI の
//! 申告は使わない。どの鍵で開いたかが分かるよう、鍵の ID ごとに持ち、鍵を消したら名前も消す。ロック中の承認でも
//! 出すので、アンロック鍵では封印せず、DPAPI で保護したファイルに置く。
//!
//! 毎回の承認が要る Vault の名前は、その名前を出した承認が通ったときだけ変える（ADR 0014 の 9-3）。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// ファイルの書式の版。
pub const VAULT_NAMES_VERSION: u32 = 1;
/// 保存する件数の上限。超えたら、新しい鍵の名前は控えない。
pub const MAX_VAULT_NAMES: usize = 1000;
/// 名前の長さの上限（文字）。画面には、もっと短く切って出す。
pub const MAX_VAULT_NAME_CHARS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultName {
    pub vault_id: String,
    pub name: String,
    /// 控えた順。同じ Vault の鍵が 2 つ以上あるとき（ローテーションの途中など）は、新しいほうを使う。
    pub order: u64,
}

impl Drop for VaultName {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultNames {
    pub version: u32,
    /// 鍵の ID ごとの名前。
    pub names: BTreeMap<String, VaultName>,
}

impl Default for VaultNames {
    fn default() -> Self {
        Self {
            version: VAULT_NAMES_VERSION,
            names: BTreeMap::new(),
        }
    }
}

pub(crate) fn clip(name: &str) -> Zeroizing<String> {
    Zeroizing::new(name.chars().take(MAX_VAULT_NAME_CHARS).collect())
}

impl VaultNames {
    /// Vault の名前。どの鍵で開いた名前かは問わず、最後に控えたものを返す。
    pub fn get(&self, vault_id: &str) -> Option<&str> {
        self.names
            .values()
            .filter(|n| n.vault_id == vault_id)
            .max_by_key(|n| n.order)
            .map(|n| n.name.as_str())
    }

    /// 名前を控えた写しを返す。変わらなければ、または上限を超えるなら `None`。
    ///
    /// 同じ Vault のほかの鍵の項目も同じ名前にそろえる。鍵を消したときに、画面に出していない名前へ
    /// 切り替わらないようにするため。
    pub fn with(&self, key_id: &str, vault_id: &str, name: &str) -> Option<Self> {
        let name = clip(name);
        let known = self.names.get(key_id);
        if known.is_some_and(|n| n.vault_id == vault_id)
            && self
                .names
                .values()
                .filter(|n| n.vault_id == vault_id)
                .all(|n| n.name == *name)
        {
            return None;
        }
        if known.is_none() && self.names.len() >= MAX_VAULT_NAMES {
            return None;
        }
        let order = self.names.values().map(|n| n.order).max().unwrap_or(0) + 1;
        let mut next = self.clone();
        for other in next.names.values_mut().filter(|n| n.vault_id == vault_id) {
            other.name.zeroize();
            other.name = name.to_string();
        }
        next.names.insert(
            key_id.to_owned(),
            VaultName {
                vault_id: vault_id.to_owned(),
                name: name.to_string(),
                order,
            },
        );
        Some(next)
    }

    /// `held` が真の鍵の名前だけを残した写し。変わらなければ `None`。
    pub fn retained(&self, held: impl Fn(&str) -> bool) -> Option<Self> {
        if self.names.keys().all(|id| held(id)) {
            return None;
        }
        let mut next = self.clone();
        next.names.retain(|id, _| held(id));
        Some(next)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let n: Self = serde_json::from_slice(bytes).map_err(|_| "形式が不正です".to_owned())?;
        if n.version != VAULT_NAMES_VERSION {
            return Err("バージョンが違います".to_owned());
        }
        Ok(n)
    }

    pub fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| "書けません".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_latest_name_of_a_vault_wins_and_follows_its_key() {
        let names = VaultNames::default().with("old", "v", "前").unwrap();
        let names = names.with("new", "v", "後").unwrap();
        assert_eq!(names.get("v"), Some("後"));
        assert_eq!(names.with("new", "v", "後"), None);
        let names = names.retained(|id| id == "old").unwrap();
        assert_eq!(names.get("v"), Some("後"), "残る鍵の名前もそろえてある");
        assert_eq!(names.retained(|_| true), None);
        assert_eq!(names.retained(|_| false).unwrap().get("v"), None);
    }

    #[test]
    fn names_and_entries_are_bounded() {
        let long = "あ".repeat(MAX_VAULT_NAME_CHARS + 10);
        let mut names = VaultNames::default().with("k", "v", &long).unwrap();
        assert_eq!(
            names.get("v").unwrap().chars().count(),
            MAX_VAULT_NAME_CHARS
        );
        assert_eq!(names.with("k", "v", &long), None, "切った名前とも比べる");
        for i in 1..MAX_VAULT_NAMES {
            names = names.with(&format!("k{i}"), "w", "x").unwrap();
        }
        assert_eq!(names.with("over", "z", "x"), None);
        assert!(names.with("k", "v", "変更").is_some());
    }

    #[test]
    fn json_round_trip_and_bad_input() {
        let names = VaultNames::default().with("k", "v", "名前").unwrap();
        assert_eq!(VaultNames::from_json(&names.to_json().unwrap()), Ok(names));
        assert!(VaultNames::from_json(b"{}").is_err());
        assert!(VaultNames::from_json(br#"{"version":2,"names":{}}"#).is_err());
    }
}
