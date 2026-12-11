//! 高機密の印から、常駐エージェントのポリシーの `require_prompt_every_time` を作る（#125、ADR 0004）。
//!
//! 印は Vault のメタデータ（Vault Key で暗号化）にあり、利用者が WebUI か CLI で付け外しする。守りの判定
//! （毎回の承認、拡張に出さない）はエージェントのポリシーだけで行うので、印をポリシーに入れるのは
//! `serk agent set-policy --from-marks` の明示の操作に限る（Windows Hello の承認を通る）。
//!
//! - 元にするのは利用者の policy.json（サービスのポリシーは利用者から読めない。ADR 0011 の 2）。
//!   書き換えるのは、このアカウントの Vault の `vaults.<id>.require_prompt_every_time` だけで、
//!   ほかの欄（`display_name`・`allow_timed_grant`・`expose_to_extension`）と、ほかのアカウントの
//!   Vault・`default_vault`・一番上の設定は元のファイルのまま残す。元のファイルは書き換えない
//! - 印のある Vault は真にする（`vaults` に無ければ足す）
//! - 印の無い Vault は、`vaults` にあれば偽にする（毎回の承認を外す変更は、`--allow-downgrade` を
//!   付けたときだけ送る）。無ければ足さない（`default_vault` に従う。
//!   `default_vault` を毎回の承認にしていれば、印が無くても毎回の承認のまま）
//!
//! 適用したら、適用した版番号と、このアカウントの Vault の扱いを控える（[`PolicyMarks`]）。
//! `serk agent status` は、控えとサービスの版番号と今の印を照らし、ずれを知らせる。自動では直さない。

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::state::PolicyMarks;

/// 1 つの Vault の扱いを変えたこと（利用者に出す）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkChange {
    pub vault_id: String,
    /// 変えたあとの `require_prompt_every_time`。
    pub prompt: bool,
}

/// [`apply_marks`] の結果。
#[derive(Debug)]
pub struct MarkedPolicy {
    /// 送るポリシーの本文。
    pub body: String,
    pub changes: Vec<MarkChange>,
    /// 適用したら控えるもの（版番号は 0。適用したあとに入れる）。
    pub record: PolicyMarks,
}

impl MarkedPolicy {
    /// 人が読む形（`--dry-run` の出力）。
    pub fn pretty(&self) -> anyhow::Result<String> {
        let v: Value = serde_json::from_str(&self.body)
            .map_err(|_| anyhow::anyhow!("ポリシーを書き出せません"))?;
        serde_json::to_string_pretty(&v).map_err(|_| anyhow::anyhow!("ポリシーを書き出せません"))
    }
}

/// policy.json の本文 `base` の、このアカウントの Vault（`marks` の ID と印）の
/// `require_prompt_every_time` を、印から作り直す。
pub fn apply_marks(base: &str, marks: &[(String, bool)]) -> anyhow::Result<MarkedPolicy> {
    let mut root: Value = serde_json::from_str(base).map_err(|e| {
        anyhow::anyhow!(
            "ポリシーの JSON を解釈できません（{} 行 {} 列）",
            e.line(),
            e.column()
        )
    })?;
    let obj = root.as_object_mut().ok_or_else(|| {
        anyhow::anyhow!("ポリシーは JSON のオブジェクト（{{ … }}）にしてください")
    })?;
    let default_prompt = obj
        .get("default_vault")
        .and_then(|d| d.get("require_prompt_every_time"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let vaults = obj
        .entry("vaults")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("ポリシーの vaults は JSON のオブジェクトにしてください"))?;

    let mut changes = Vec::new();
    let mut prompt = BTreeSet::new();
    let mut no_prompt = BTreeSet::new();
    for (id, marked) in marks {
        let entry = match vaults.get_mut(id) {
            Some(e) => Some(e.as_object_mut().ok_or_else(|| {
                anyhow::anyhow!("ポリシーの vaults の値は JSON のオブジェクトにしてください")
            })?),
            None => None,
        };
        let before = entry
            .as_ref()
            .and_then(|e| e.get("require_prompt_every_time"))
            .and_then(Value::as_bool);
        let effective_before = before.unwrap_or(entry.is_none() && default_prompt);
        match (entry, *marked) {
            (Some(e), m) => {
                e.insert("require_prompt_every_time".into(), Value::Bool(m));
            }
            (None, true) => {
                let mut e = Map::new();
                e.insert("require_prompt_every_time".into(), Value::Bool(true));
                vaults.insert(id.clone(), Value::Object(e));
            }
            // 印が無く、vaults にも無い：足さずに default_vault に従わせる
            (None, false) => {}
        }
        let explicit = vaults.contains_key(id);
        let effective = if explicit { *marked } else { default_prompt };
        if explicit {
            if *marked {
                prompt.insert(id.clone());
            } else {
                no_prompt.insert(id.clone());
            }
        }
        if effective != effective_before {
            changes.push(MarkChange {
                vault_id: id.clone(),
                prompt: effective,
            });
        }
    }
    // 送る本文は詰めて書く（元のファイルが 64 KiB の上限に近くても、作ったポリシーが上限を超えないように）
    let body =
        serde_json::to_string(&root).map_err(|_| anyhow::anyhow!("ポリシーを書き出せません"))?;
    Ok(MarkedPolicy {
        body,
        changes,
        record: PolicyMarks {
            version: 0,
            partial: false,
            inherited_prompt: BTreeSet::new(),
            prompt,
            no_prompt,
            default_prompt,
        },
    })
}

/// 印とポリシーのずれ（[`drift`] の結果）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    /// 印からポリシーを作っていないのに、印の付いた Vault がある。
    NotApplied { marked: usize },
    /// 印から作ったあとに、ポリシーが変わった（ほかの `set-policy` など）。照らせない。
    PolicyChanged { recorded: u64, current: u64 },
    /// 印があるが、部分更新の結果から承認ポリシーを確かめられない Vault。
    Unverified(Vec<String>),
    /// 印があるのに、ポリシーでは毎回の承認にならない（守りが印より弱い）。
    MarkedButNotPrompted(Vec<String>),
    /// 印が無いのに、ポリシーで毎回の承認にしている（守りが印より強い）。
    PromptedButNotMarked(Vec<String>),
    /// 印が分からない Vault がある（エージェントの方式で、名前を控えたあとに変わった）。
    Unknown(usize),
}

/// 控え・サービスの今の版番号・今の印（`None` は分からない）から、ずれを求める。
pub fn drift(
    record: Option<&PolicyMarks>,
    current_version: u64,
    marks: &[(String, Option<bool>)],
) -> Vec<Drift> {
    let mut out = Vec::new();
    let unknown = marks.iter().filter(|(_, m)| m.is_none()).count();
    match record {
        None => {
            let marked = marks.iter().filter(|(_, m)| *m == Some(true)).count();
            if marked > 0 {
                out.push(Drift::NotApplied { marked });
            }
        }
        Some(r) if r.version != current_version => out.push(Drift::PolicyChanged {
            recorded: r.version,
            current: current_version,
        }),
        Some(r) => {
            let mut weak = Vec::new();
            let mut strong = Vec::new();
            let mut unverified = Vec::new();
            for (id, mark) in marks {
                let prompted = r.prompt.contains(id)
                    || r.inherited_prompt.contains(id)
                    || (r.default_prompt && !r.no_prompt.contains(id));
                match mark {
                    Some(true) if !prompted && r.partial => unverified.push(id.clone()),
                    Some(true) if !prompted => weak.push(id.clone()),
                    // default_vault による毎回の承認は、利用者が決めた安全側の設定なので、ずれにしない
                    Some(false) if r.prompt.contains(id) => strong.push(id.clone()),
                    _ => {}
                }
            }
            if !weak.is_empty() {
                out.push(Drift::MarkedButNotPrompted(weak));
            }
            if !unverified.is_empty() {
                out.push(Drift::Unverified(unverified));
            }
            if !strong.is_empty() {
                out.push(Drift::PromptedButNotMarked(strong));
            }
        }
    }
    if unknown > 0 {
        out.push(Drift::Unknown(unknown));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marks(list: &[(&str, bool)]) -> Vec<(String, bool)> {
        list.iter().map(|(i, m)| ((*i).to_owned(), *m)).collect()
    }

    #[test]
    fn marks_set_only_require_prompt_and_keep_everything_else() {
        let base = r#"{
          "unlock_timeout_secs": 600,
          "default_vault": { "require_prompt_every_time": false },
          "vaults": {
            "prod": { "display_name": "本番", "allow_timed_grant": true },
            "dev": { "require_prompt_every_time": true, "expose_to_extension": true },
            "other-account": { "require_prompt_every_time": true }
          }
        }"#;
        let p = apply_marks(
            base,
            &marks(&[
                ("prod", true),
                ("dev", false),
                ("new", true),
                ("plain", false),
            ]),
        )
        .unwrap();
        let v: Value = serde_json::from_str(&p.body).unwrap();
        assert_eq!(v["unlock_timeout_secs"], 600);
        assert_eq!(v["vaults"]["prod"]["require_prompt_every_time"], true);
        assert_eq!(v["vaults"]["prod"]["display_name"], "本番");
        assert_eq!(v["vaults"]["prod"]["allow_timed_grant"], true);
        assert_eq!(v["vaults"]["dev"]["require_prompt_every_time"], false);
        assert_eq!(v["vaults"]["dev"]["expose_to_extension"], true);
        assert_eq!(v["vaults"]["new"]["require_prompt_every_time"], true);
        // 印の無い、vaults に無い Vault は足さない。ほかのアカウントの Vault はそのまま
        assert!(v["vaults"].get("plain").is_none());
        assert_eq!(
            v["vaults"]["other-account"]["require_prompt_every_time"],
            true
        );
        // 本文はポリシーの形のまま
        crate::agent::check_policy_body(p.body.as_bytes()).unwrap();

        let changed: Vec<_> = p
            .changes
            .iter()
            .map(|c| (c.vault_id.as_str(), c.prompt))
            .collect();
        assert_eq!(changed, [("prod", true), ("dev", false), ("new", true)]);
        assert_eq!(
            p.record.prompt,
            BTreeSet::from(["prod".into(), "new".into()])
        );
        assert_eq!(p.record.no_prompt, BTreeSet::from(["dev".into()]));
        assert!(!p.record.default_prompt);
    }

    #[test]
    fn unmarked_vaults_follow_default_vault_and_empty_base_works() {
        let p = apply_marks(
            r#"{"default_vault":{"require_prompt_every_time":true}}"#,
            &marks(&[("a", false), ("b", true)]),
        )
        .unwrap();
        let v: Value = serde_json::from_str(&p.body).unwrap();
        assert!(v["vaults"].get("a").is_none());
        // b は default_vault で、もともと毎回の承認なので、変わったことにしない
        assert!(p.changes.is_empty());
        assert!(p.record.default_prompt);

        let p = apply_marks("{}", &marks(&[("a", true)])).unwrap();
        let v: Value = serde_json::from_str(&p.body).unwrap();
        assert_eq!(v["vaults"]["a"]["require_prompt_every_time"], true);
        assert!(apply_marks("[]", &[]).is_err());
        assert!(apply_marks(r#"{"vaults":[]}"#, &[]).is_err());
        assert!(apply_marks(r#"{"vaults":{"a":1}}"#, &marks(&[("a", true)])).is_err());
    }

    #[test]
    fn drift_reports_each_kind() {
        let record = PolicyMarks {
            partial: false,
            inherited_prompt: BTreeSet::new(),
            version: 3,
            prompt: BTreeSet::from(["prod".into(), "old".into()]),
            no_prompt: BTreeSet::from(["dev".into()]),
            default_prompt: false,
        };
        let now = |list: &[(&str, Option<bool>)]| -> Vec<(String, Option<bool>)> {
            list.iter().map(|(i, m)| ((*i).to_owned(), *m)).collect()
        };
        // そろっている
        assert!(
            drift(
                Some(&record),
                3,
                &now(&[("prod", Some(true)), ("dev", Some(false))])
            )
            .is_empty()
        );
        // 印を付けたが、ポリシーに入れていない（あとから作った Vault を含む）。印を外したが、ポリシーは毎回の承認
        assert_eq!(
            drift(
                Some(&record),
                3,
                &now(&[
                    ("prod", Some(true)),
                    ("dev", Some(true)),
                    ("new", Some(true)),
                    ("old", Some(false)),
                    ("x", None)
                ])
            ),
            [
                Drift::MarkedButNotPrompted(vec!["dev".into(), "new".into()]),
                Drift::PromptedButNotMarked(vec!["old".into()]),
                Drift::Unknown(1),
            ]
        );
        // ポリシーが変わった
        assert_eq!(
            drift(Some(&record), 4, &now(&[("prod", Some(true))])),
            [Drift::PolicyChanged {
                recorded: 3,
                current: 4
            }]
        );
        // 印から作っていない
        assert_eq!(
            drift(None, 1, &now(&[("a", Some(true)), ("b", Some(false))])),
            [Drift::NotApplied { marked: 1 }]
        );
        assert!(drift(None, 1, &now(&[("a", Some(false))])).is_empty());
        // default_vault による毎回の承認は、ずれにしない
        let by_default = PolicyMarks {
            default_prompt: true,
            ..record
        };
        assert!(
            drift(
                Some(&by_default),
                3,
                &now(&[("new", Some(false)), ("new2", Some(true))])
            )
            .is_empty()
        );
    }
}
