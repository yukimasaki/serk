//! WebUI とのペアリングの、やり直しの番号（ADR 0020 の「ペアリングをやり直したとき（`--replace`）」）。
//!
//! origin とアカウント ID の組（`scope`）ごとに今の番号を持ち、ペアリング（`slot`）ごとに、登録したときの
//! 番号の控えを持つ。控えが今の番号と違うペアリングは、無いものとして扱う。`--replace` は、ロック中でも
//! 番号を上げるので、アンロック鍵では封印せず、ペアリングの鍵と同じ DPAPI のファイルに置く。
//! ペアリングの鍵のファイルの形は変えない（前の版の常駐サービスに戻しても、鍵は読める）。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::key_records::FIRST_PAIRING_NUMBER;

/// ファイルの書式の版。
pub const PAIRING_NUMBERS_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingNumbers {
    pub version: u32,
    /// `scope`（origin とアカウント ID の組）ごとの今の番号。
    pub current: BTreeMap<String, u64>,
    /// ペアリング（`slot`）を登録したときの番号。
    pub registered: BTreeMap<String, u64>,
}

impl Default for PairingNumbers {
    fn default() -> Self {
        Self {
            version: PAIRING_NUMBERS_VERSION,
            current: BTreeMap::new(),
            registered: BTreeMap::new(),
        }
    }
}

impl PairingNumbers {
    /// 今の番号。控えが無ければ最初の番号。
    pub fn current(&self, scope: &str) -> u64 {
        self.current
            .get(scope)
            .copied()
            .unwrap_or(FIRST_PAIRING_NUMBER)
    }

    /// 登録したときの番号。控えが無ければ最初の番号とみなす。
    pub fn registered(&self, slot: &str) -> u64 {
        self.registered
            .get(slot)
            .copied()
            .unwrap_or(FIRST_PAIRING_NUMBER)
    }

    /// ペアリングが今の番号で登録されたものか。
    pub fn is_current(&self, scope: &str, slot: &str) -> bool {
        self.registered(slot) == self.current(scope)
    }

    /// 番号を 1 つ上げて、上げた後の番号を返す。上がらなければ（上限）`None`。
    pub fn bump(&mut self, scope: &str) -> Option<u64> {
        let next = self.current(scope).checked_add(1)?;
        self.current.insert(scope.to_owned(), next);
        Some(next)
    }

    /// ペアリングを今の番号で登録したことを控える。
    pub fn register(&mut self, scope: &str, slot: &str) {
        let n = self.current(scope);
        self.registered.insert(slot.to_owned(), n);
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let n: Self = serde_json::from_slice(bytes).map_err(|_| "形式が不正です".to_owned())?;
        if n.version != PAIRING_NUMBERS_VERSION {
            return Err("バージョンが違います".to_owned());
        }
        Ok(n)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self).map_err(|_| "書けません".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_entries_mean_the_first_number() {
        let n = PairingNumbers::default();
        assert_eq!(n.current("s"), FIRST_PAIRING_NUMBER);
        assert!(n.is_current("s", "s-t"));
    }

    #[test]
    fn bump_invalidates_registered_pairings_until_registered_again() {
        let mut n = PairingNumbers::default();
        n.register("s", "s-a");
        assert_eq!(n.bump("s"), Some(FIRST_PAIRING_NUMBER + 1));
        assert!(!n.is_current("s", "s-a"));
        assert!(!n.is_current("s", "s-b"));
        n.register("s", "s-a");
        assert!(n.is_current("s", "s-a"));
        assert!(n.is_current("other", "other-a"));
    }

    #[test]
    fn json_round_trip_and_bad_input() {
        let mut n = PairingNumbers::default();
        n.bump("s");
        assert_eq!(PairingNumbers::from_json(&n.to_json().unwrap()), Ok(n));
        assert!(PairingNumbers::from_json(b"{}").is_err());
        assert!(
            PairingNumbers::from_json(br#"{"version":2,"current":{},"registered":{}}"#).is_err()
        );
    }
}
