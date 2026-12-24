//! 高機密の印から、常駐エージェントのポリシーの `require_prompt_every_time` を作る（#125、ADR 0004）。
//!
//! 印は Vault のメタデータ（Vault Key で暗号化）にあり、利用者が WebUI か CLI で付け外しする。守りの判定
//! （毎回の承認、拡張に出さない）はエージェントのポリシーだけで行うので、印をポリシーに入れるのは
//! `serk agent set-policy --from-marks` の明示の操作に限る（Windows Hello の承認を通る）。
//!
//! - 元にするのは利用者の policy.json（サービスのポリシーは利用者から読めない。ADR 0011 の 2）。
//!   書き換えるのは、このアカウントの Vault の `vaults.<id>.require_prompt_every_time` だけで、
//!   ほかの欄（`display_name`・`allow_timed_grant`・`extension_accounts`）と、ほかのアカウントの
//!   Vault・`default_vault`・一番上の設定は元のファイルのまま残す。元のファイルは書き換えない
//! - 印のある Vault は真にする（`vaults` に無ければ足す）
//! - 印の無い Vault は、`vaults` にあれば偽にする（毎回の承認を外す変更は、`--allow-downgrade` を
//!   付けたときだけ送る）。無ければ足さない（`default_vault` に従う。
//!   `default_vault` を毎回の承認にしていれば、印が無くても毎回の承認のまま）
//!
//! 適用したら、適用した版番号と、このアカウントの Vault の扱いを控える（[`PolicyMarks`]）。
//! `serk agent status` は、控えとサービスの版番号と今の印を照らし、ずれを知らせる。自動では直さない。
//! 高機密の Vault への取り込みは、同じ照合で毎回の承認を確かめられるまで止め、日常の書き込みは知らせて続ける。

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::agent::AgentError;
use crate::keys::Keys;
use crate::session::Ctx;
use crate::state::{CachedVault, PolicyMarks};
use crate::store::Store;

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

/// ポリシーを変えたときの、版番号の動き。
#[derive(Debug, Clone, Copy)]
pub enum PolicyChange {
    /// 印を反映した（`set-policy --from-marks`）。`previous` は、サービスが元にした版。
    Marks { previous: u64 },
    /// ほかの変更（ファイルからの `set-policy`、拡張に出す Vault、移行）で、版 `applied` になった。
    Other { applied: u64 },
}

/// ポリシーを変えたあとも残してよい控え。
///
/// 常駐サービスのデータを作り直すと、版番号は振り直される。前の控えを残すと、振り直した版が控えの版と
/// 同じになったときに、守られていない Vault を守られているとみなしてしまう。
/// - 印を反映したときは、控えがサービスの元にした版のものなら、続きとして引き継ぐ
/// - ほかの変更では、新しい版が控えの版より大きければ残す（版が違うので、ずれとして知らせる）
pub fn surviving_record(record: Option<PolicyMarks>, change: PolicyChange) -> Option<PolicyMarks> {
    record.filter(|r| match change {
        PolicyChange::Marks { previous } => r.version == previous,
        PolicyChange::Other { applied } => r.version < applied,
    })
}

/// 印とポリシーのずれ（[`drift`] の結果）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    /// サービスにポリシーが無いので、印のある Vault も承認なしで読める。
    NoPolicy(Vec<String>),
    /// 印のある Vault があるのに、印からポリシーを作った控えが無い。
    NotApplied(Vec<String>),
    /// 印から作ったあとに、ポリシーが変わった（ほかの `set-policy` など）。印のある Vault（`marked`）が
    /// 毎回の承認のままかは分からない。
    PolicyChanged {
        recorded: u64,
        current: u64,
        marked: Vec<String>,
    },
    /// 印があるが、部分更新の結果から承認ポリシーを確かめられない Vault。
    Unverified(Vec<String>),
    /// 印があるのに、ポリシーでは毎回の承認にならない（守りが印より弱い）。
    MarkedButNotPrompted(Vec<String>),
    /// 印が無いのに、ポリシーで毎回の承認にしている（守りが印より強い）。
    PromptedButNotMarked(Vec<String>),
    /// 印が分からず（エージェントの方式で、名前を控えたあとに変わった）、毎回の承認も確かめられない Vault。
    UnknownAndUnverified(Vec<String>),
    /// 印は分からないが、毎回の承認にしたと控えてある Vault の数。
    Unknown(usize),
}

/// 控え・サービスの今の版番号（`None` ならポリシーが無い）・今の印（`None` は分からない）から、ずれを求める。
pub fn drift(
    record: Option<&PolicyMarks>,
    current: Option<u64>,
    marks: &[(String, Option<bool>)],
) -> Vec<Drift> {
    let mut out = Vec::new();
    let having = |mark: Option<bool>| -> Vec<String> {
        marks
            .iter()
            .filter(|(_, m)| *m == mark)
            .map(|(id, _)| id.clone())
            .collect()
    };
    let marked = having(Some(true));
    // 今の版の控えだけが、ポリシーの中身を表す。
    let valid = record.filter(|r| Some(r.version) == current);
    match (current, record, valid) {
        (None, _, _) if !marked.is_empty() => out.push(Drift::NoPolicy(marked)),
        (Some(_), None, _) if !marked.is_empty() => out.push(Drift::NotApplied(marked)),
        (Some(current), Some(r), None) => out.push(Drift::PolicyChanged {
            recorded: r.version,
            current,
            marked,
        }),
        (_, _, Some(r)) => {
            let weak: Vec<_> = marked.into_iter().filter(|id| !r.prompts(id)).collect();
            if !weak.is_empty() {
                out.push(if r.partial {
                    Drift::Unverified(weak)
                } else {
                    Drift::MarkedButNotPrompted(weak)
                });
            }
            // default_vault による毎回の承認は、利用者が決めた安全側の設定なので、ずれにしない
            let mut strong = having(Some(false));
            strong.retain(|id| r.prompt.contains(id));
            if !strong.is_empty() {
                out.push(Drift::PromptedButNotMarked(strong));
            }
        }
        _ => {}
    }
    let (prompted, unverified): (Vec<_>, Vec<_>) = having(None)
        .into_iter()
        .partition(|id| valid.is_some_and(|r| r.prompts(id)));
    if !unverified.is_empty() {
        out.push(Drift::UnknownAndUnverified(unverified));
    }
    if !prompted.is_empty() {
        out.push(Drift::Unknown(prompted.len()));
    }
    out
}

/// 指定した Vault に毎回の承認を設定するコマンド。
pub(crate) fn apply_command(ids: &[String]) -> String {
    let mut command = String::from("serk agent set-policy --from-marks");
    for id in ids {
        command.push_str(" --vault ");
        command.push_str(id);
    }
    command
}

/// 印の分からない Vault を、1 つずつ確かめるコマンド。並べて渡すと、印の無い Vault が 1 つあるだけで止まる。
pub(crate) fn check_commands(ids: &[String]) -> String {
    ids.iter()
        .map(|id| format!("`{}`", apply_command(std::slice::from_ref(id))))
        .collect::<Vec<_>>()
        .join("、")
}

/// 利用者に出す「名前（ID）」。名前が分からなければ ID だけ。
pub(crate) fn named(label: &str, id: &str) -> String {
    if label == id {
        id.to_owned()
    } else {
        let label = crate::state::printable(label);
        format!("{label}（{id}）")
    }
}

/// 高機密の印のとおりに守られていると確かめられない理由。
enum Doubt {
    /// 印があり、毎回の承認を確かめられない。
    NotPrompted,
    /// 印を確かめられない。
    UnknownMark(anyhow::Error),
}

/// サービスにつないでいる端末で、`vault` が印のとおりに守られているかを、端末の控えと今の版番号で確かめる。
/// 印が無いか、毎回の承認にしたと控えてあれば `None`。
///
/// サービスは Vault ごとのポリシーを返さないので、控えの版が今の版と違えば、確かめられないものとして扱う。
/// `confirm` なら、分からない印を Vault の鍵で確かめる（承認の画面が出ることがある）。
///
/// これは事故を防ぐための確認で、攻撃への守りではない（守りはサービスのポリシーが決める）。
fn doubt(
    ctx: &Ctx,
    store: &Store,
    vault: &CachedVault,
    confirm: bool,
) -> anyhow::Result<Option<Doubt>> {
    let mut keys = store.keys();
    let Keys::Agent(agent) = &mut *keys else {
        return Ok(None);
    };
    let status = agent.link.status()?;
    if !agent.link.is_service() {
        return Ok(None);
    }
    if status.locked {
        return Err(AgentError::Locked.into());
    }
    let record = ctx.home.account()?.policy_marks;
    if record.is_some_and(|r| Some(r.version) == status.applied_policy() && r.prompts(&vault.id)) {
        return Ok(None);
    }
    let mark = match keys.vault_sensitive(vault)? {
        None if confirm => match keys.confirm_sensitive(vault) {
            Ok(mark) => mark,
            Err(e) => return Ok(Some(Doubt::UnknownMark(e))),
        },
        mark => mark,
    };
    Ok(match mark {
        Some(false) => None,
        Some(true) => Some(Doubt::NotPrompted),
        None => Some(Doubt::UnknownMark(anyhow::anyhow!(
            "名前と高機密の設定をまだ確認していません"
        ))),
    })
}

/// 取り込みの前：対象のすべてが、印のとおりに守られていることを確かめる。1 つでも確かめられなければ、
/// 全部を挙げて止める。
///
/// 本番の値がまとめて入り、入った時点から承認なしで読めてしまうのを防ぐ。
pub(crate) fn ensure_protected_for_import(
    ctx: &Ctx,
    store: &Store,
    vaults: &[CachedVault],
) -> anyhow::Result<()> {
    let mut problems = Vec::new();
    let mut unprotected = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for vault in vaults.iter().filter(|v| seen.insert(v.id.as_str())) {
        let Some(doubt) = doubt(ctx, store, vault, true)? else {
            continue;
        };
        let name = named(&store.vault_label(vault)?, &vault.id);
        problems.push(match doubt {
            Doubt::NotPrompted => {
                unprotected.insert(vault.id.clone());
                format!("{name}: 高機密の Vault ですが、毎回の承認を確認できません")
            }
            Doubt::UnknownMark(e) => format!("{name}: 高機密の設定を確認できません（{e:#}）"),
        });
    }
    if problems.is_empty() {
        return Ok(());
    }
    let next = if unprotected.is_empty() {
        String::new()
    } else {
        format!(
            "\n`{}` で毎回の承認を設定してから、もう一度実行してください（設定済みなら、承認ウィンドウは出ません）",
            apply_command(&unprotected.into_iter().collect::<Vec<_>>())
        )
    };
    anyhow::bail!("取り込みを始めていません。\n{}{next}", problems.join("\n"))
}

/// 日常の書き込み：毎回の承認を確かめられない高機密の Vault なら、知らせるだけで続ける。暗号化のあとに呼ぶ
/// （そのとき印を確かめてあるので、承認の画面を増やさない）。
pub(crate) fn warn_unprotected(ctx: &Ctx, store: &Store, vault: &CachedVault) {
    let marked = match doubt(ctx, store, vault, false) {
        Ok(None) => return,
        Ok(Some(Doubt::NotPrompted)) => true,
        Ok(Some(Doubt::UnknownMark(_))) | Err(_) => false,
    };
    let label = store
        .vault_label(vault)
        .unwrap_or_else(|_| vault.id.clone());
    let name = named(&label, &vault.id);
    let command = apply_command(std::slice::from_ref(&vault.id));
    crate::session::notify(&if marked {
        format!(
            "警告: 高機密の Vault {name} の毎回の承認を確認できません。承認なしで読める可能性があります。\
             `{command}` を実行してください"
        )
    } else {
        format!(
            "警告: Vault {name} の高機密の設定と毎回の承認を確認できません。高機密の Vault なら、\
             `{command}` を実行してください"
        )
    });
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
            "dev": { "require_prompt_every_time": true, "extension_accounts": [{ "origin": "https://serk.example.com", "account_id": "AQEBAQEBAQEBAQEBAQEBAQ" }] },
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
        assert_eq!(
            v["vaults"]["dev"]["extension_accounts"][0]["origin"],
            "https://serk.example.com"
        );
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
                Some(3),
                &now(&[("prod", Some(true)), ("dev", Some(false))])
            )
            .is_empty()
        );
        // 印を付けたが、ポリシーに入れていない（あとから作った Vault を含む）。印を外したが、ポリシーは毎回の承認
        assert_eq!(
            drift(
                Some(&record),
                Some(3),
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
                Drift::UnknownAndUnverified(vec!["x".into()]),
            ]
        );
        // ポリシーが変わった
        assert_eq!(
            drift(Some(&record), Some(4), &now(&[("prod", Some(true))])),
            [Drift::PolicyChanged {
                recorded: 3,
                current: 4,
                marked: vec!["prod".into()],
            }]
        );
        // 印から作っていない
        assert_eq!(
            drift(
                None,
                Some(1),
                &now(&[("a", Some(true)), ("b", Some(false))])
            ),
            [Drift::NotApplied(vec!["a".into()])]
        );
        assert!(drift(None, Some(1), &now(&[("a", Some(false))])).is_empty());
        // サービスにポリシーが無い。控えがあっても、今のポリシーは表さない
        for record in [None, Some(&record)] {
            assert_eq!(
                drift(record, None, &now(&[("prod", Some(true)), ("x", None)])),
                [
                    Drift::NoPolicy(vec!["prod".into()]),
                    Drift::UnknownAndUnverified(vec!["x".into()]),
                ]
            );
        }
        // 印が分からなくても、今の版で毎回の承認にしたと控えてあれば、守られていないとは言わない
        let unknown = now(&[("prod", None)]);
        assert_eq!(drift(Some(&record), Some(3), &unknown), [Drift::Unknown(1)]);
        assert!(matches!(
            drift(Some(&record), Some(4), &unknown).as_slice(),
            [Drift::PolicyChanged { .. }, Drift::UnknownAndUnverified(_)]
        ));
        // default_vault による毎回の承認は、ずれにしない
        let by_default = PolicyMarks {
            default_prompt: true,
            ..record
        };
        assert!(
            drift(
                Some(&by_default),
                Some(3),
                &now(&[("new", Some(false)), ("new2", Some(true))])
            )
            .is_empty()
        );
    }
}
