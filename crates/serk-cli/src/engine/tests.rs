use super::*;
use crate::testing::{MockResolver, TempDir};

const SECRET: &str = "SECRETVALUE-db";

fn manifest(dir: &Path, destination: &str, format: &str, vars: &str) -> Manifest {
    let text = format!(
        "schema = 1\ndefault_vault = \"app\"\n[targets.t]\nformat = \"{format}\"\n{destination}\n[targets.t.vars]\n{vars}\n"
    );
    Manifest::parse(&text, dir).unwrap()
}

const VARS: &str = r#"
DB = { ref = "local/db" }
KEY = { ref = "local/key", protect_overwrite = true }
OPT = { ref = "local/opt", required = false }
"#;

fn resolver() -> MockResolver {
    MockResolver::new(&[
        ("serk://app/local/db", SECRET),
        ("serk://app/local/key", "SECRETVALUE-key"),
    ])
}

fn file_manifest(dir: &Path) -> Manifest {
    manifest(dir, "output = \".env\"", "dotenv", VARS)
}

fn statuses(plan: &Plan) -> Vec<(&str, VarStatus)> {
    plan.entries()
        .iter()
        .map(|e| (e.name.as_str(), e.status))
        .collect()
}

fn run(manifest: &Manifest, only: Option<&str>, resolver: &MockResolver) -> Vec<String> {
    let only = only.map(|o| parse_only(o).unwrap());
    let plan = plan(manifest, "t", only.as_deref(), resolver, &FileInspector).unwrap();
    execute(&plan, resolver, &FileInspector).unwrap()
}

#[test]
fn plan_and_dry_run_do_not_touch_values() {
    let dir = TempDir::new();
    let resolver = resolver();
    let plan = plan(
        &file_manifest(dir.path()),
        "t",
        None,
        &resolver,
        &FileInspector,
    )
    .unwrap();
    assert_eq!(
        statuses(&plan),
        [
            ("DB", VarStatus::Send),
            ("KEY", VarStatus::Send),
            ("OPT", VarStatus::SkipOptional)
        ]
    );
    let shown = format!("{plan} {plan:?}");
    assert!(!shown.contains("SECRETVALUE"), "{shown}");
    assert!(shown.contains("serk://app/local/db"));
    assert!(shown.contains("skip-optional      OPT"));
    assert_eq!(resolver.resolved.get(), 0);
    assert!(dir.names().is_empty());
}

#[test]
fn missing_required_stops_before_writing() {
    let dir = TempDir::new();
    let resolver = MockResolver::new(&[("serk://app/local/key", "SECRETVALUE-key")]);
    let plan = plan(
        &file_manifest(dir.path()),
        "t",
        None,
        &resolver,
        &FileInspector,
    )
    .unwrap();
    assert!(plan.has_missing_required());
    let err = execute(&plan, &resolver, &FileInspector).unwrap_err();
    assert!(matches!(&err, EngineError::MissingRequired(v) if v == &["DB"]));
    assert!(dir.names().is_empty());
}

#[test]
fn writes_dotenv_atomically_with_owner_only_permission() {
    let dir = TempDir::new();
    std::fs::write(dir.path().join(".env"), "MANUAL=1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let permissions = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(dir.path().join(".env"), permissions).unwrap();
    }
    // KEY は配布先に無いので送られ、全体が作り直される。
    let sent = run(&file_manifest(dir.path()), None, &resolver());
    assert_eq!(sent, ["DB", "KEY"]);
    assert_eq!(
        dir.read(".env"),
        "DB='SECRETVALUE-db'\nKEY='SECRETVALUE-key'\n"
    );
    assert_eq!(dir.names(), [".env"], "一時ファイルが残っていない");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = std::fs::metadata(dir.path().join(".env")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
}

#[cfg(unix)]
#[test]
fn honors_read_only_mode() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = TempDir::new();
    let manifest = manifest(
        dir.path(),
        "output = \".env\"\nmode = \"0400\"",
        "dotenv",
        VARS,
    );
    run(&manifest, None, &resolver());
    run(&manifest, Some("DB"), &resolver());
    let meta = std::fs::metadata(dir.path().join(".env")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o400);
}

#[test]
fn protect_overwrite_keeps_existing_value() {
    let dir = TempDir::new();
    std::fs::write(dir.path().join(".env"), "KEY='keep-me'\nMANUAL=1\n").unwrap();
    let manifest = file_manifest(dir.path());
    let resolver = resolver();
    let plan = plan(&manifest, "t", None, &resolver, &FileInspector).unwrap();
    assert_eq!(plan.entries()[1].status, VarStatus::ProtectedExisting);
    assert_eq!(execute(&plan, &resolver, &FileInspector).unwrap(), ["DB"]);
    assert_eq!(
        dir.read(".env"),
        "KEY='keep-me'\nMANUAL=1\nDB='SECRETVALUE-db'\n"
    );
}

#[test]
fn only_updates_selected_vars_and_keeps_the_rest() {
    let dir = TempDir::new();
    std::fs::write(dir.path().join(".env"), "DB='old'\nKEY='old-key'\n").unwrap();
    let manifest = file_manifest(dir.path());
    assert_eq!(run(&manifest, Some("DB"), &resolver()), ["DB"]);
    assert_eq!(dir.read(".env"), "DB='SECRETVALUE-db'\nKEY='old-key'\n");
    // `--only` で名指ししても上書き禁止は外れない。何も送らないのでファイルも変わらない。
    assert!(run(&manifest, Some("KEY"), &resolver()).is_empty());
    assert_eq!(dir.read(".env"), "DB='SECRETVALUE-db'\nKEY='old-key'\n");
}

#[test]
fn only_rejects_unknown_and_empty_names() {
    let dir = TempDir::new();
    let manifest = file_manifest(dir.path());
    let only = parse_only("DB, NOPE").unwrap();
    let err = plan(&manifest, "t", Some(&only), &resolver(), &FileInspector).unwrap_err();
    assert!(matches!(err, EngineError::UnknownVars(v) if v == ["NOPE"]));
    assert!(parse_only("DB,,KEY").is_err());
    assert!(parse_only("").is_err());
    assert!(plan(&manifest, "t", Some(&[]), &resolver(), &FileInspector).is_err());
    assert!(plan(&manifest, "x", None, &resolver(), &FileInspector).is_err());
}

#[test]
fn unsafe_dotenv_values_stop_without_leaking() {
    for bad in [
        "SECRETVALUE\nx",
        "SECRETVALUE$HOME",
        "SECRETVALUE${A}",
        "SECRETVALUE\"",
    ] {
        let dir = TempDir::new();
        std::fs::write(dir.path().join(".env"), "DB='old'\n").unwrap();
        let resolver = MockResolver::new(&[
            ("serk://app/local/db", bad),
            ("serk://app/local/key", "fine"),
        ]);
        let manifest = file_manifest(dir.path());
        for only in [None, Some(vec!["DB".to_owned()])] {
            let plan = plan(&manifest, "t", only.as_deref(), &resolver, &FileInspector).unwrap();
            let err = execute(&plan, &resolver, &FileInspector).unwrap_err();
            let shown = format!("{err} {err:?}");
            assert!(shown.contains("DB"), "{shown}");
            assert!(!shown.contains("SECRETVALUE"), "{shown}");
        }
        assert_eq!(dir.read(".env"), "DB='old'\n");
    }
}

#[test]
fn json_file_escapes_and_merges() {
    let dir = TempDir::new();
    let manifest = manifest(dir.path(), "output = \"s.json\"", "json", VARS);
    let resolver = MockResolver::new(&[
        ("serk://app/local/db", "line1\n\"$HOME\""),
        ("serk://app/local/key", "k"),
    ]);
    std::fs::write(dir.path().join("s.json"), r#"{"KEY":"old","X":"1"}"#).unwrap();
    run(&manifest, None, &resolver);
    let written: BTreeMap<String, String> = serde_json::from_str(&dir.read("s.json")).unwrap();
    assert_eq!(written["DB"], "line1\n\"$HOME\"");
    assert_eq!(written["KEY"], "old");
    assert_eq!(written["X"], "1");
}

#[test]
fn unparseable_destination_protects_and_refuses_merge() {
    let dir = TempDir::new();
    std::fs::write(dir.path().join("s.json"), "not json").unwrap();
    let manifest = manifest(dir.path(), "output = \"s.json\"", "json", VARS);
    let resolver = resolver();
    let plan = plan(&manifest, "t", None, &resolver, &FileInspector).unwrap();
    assert_eq!(plan.entries()[1].status, VarStatus::ProtectedExisting);
    assert!(matches!(
        execute(&plan, &resolver, &FileInspector),
        Err(EngineError::Unparseable(_))
    ));
    assert_eq!(dir.read("s.json"), "not json");
}

#[cfg(unix)]
mod pipe {
    use super::*;

    /// 標準入力を `stdin.txt`、引数を `args.txt` に書くコマンド。
    const RECORD: &str = r#"pipe_to = ["sh", "-c", "cat > stdin.txt; printf '%s\n' \"$0\" \"$@\" > args.txt", "arg0", "arg1"]"#;

    struct Absent;

    impl DestinationInspector for Absent {
        fn presence(&self, _: &Destination, _: Format, _: &str) -> Presence {
            Presence::Absent
        }
    }

    #[test]
    fn passes_values_only_through_stdin() {
        for (format, expected) in [
            (
                "json",
                "{\n  \"DB\": \"SECRETVALUE-db\",\n  \"KEY\": \"SECRETVALUE-key\"\n}\n",
            ),
            ("dotenv", "DB='SECRETVALUE-db'\nKEY='SECRETVALUE-key'\n"),
        ] {
            let dir = TempDir::new();
            let manifest = manifest(dir.path(), RECORD, format, VARS);
            let resolver = resolver();
            let plan = plan(&manifest, "t", None, &resolver, &Absent).unwrap();
            execute(&plan, &resolver, &Absent).unwrap();
            assert_eq!(dir.read("stdin.txt"), expected);
            assert_eq!(dir.read("args.txt"), "arg0\narg1\n");
            assert_eq!(dir.names(), ["args.txt", "stdin.txt"]);
        }
    }

    #[test]
    fn protected_var_that_appears_after_planning_is_not_piped() {
        let dir = TempDir::new();
        let manifest = manifest(dir.path(), RECORD, "json", VARS);
        let resolver = resolver();
        let plan = plan(&manifest, "t", None, &resolver, &Absent).unwrap();
        let err = execute(&plan, &resolver, &FileInspector).unwrap_err();
        assert!(matches!(err, EngineError::ProtectedChanged(v) if v == ["KEY"]));
        assert!(dir.names().is_empty());
    }

    #[test]
    fn protected_var_is_not_sent_when_presence_is_unknown() {
        let dir = TempDir::new();
        let manifest = manifest(dir.path(), RECORD, "json", VARS);
        assert_eq!(run(&manifest, None, &resolver()), ["DB"]);
        assert!(!dir.read("stdin.txt").contains("KEY"));
    }

    #[test]
    fn failing_command_is_error_without_values() {
        for command in [
            "pipe_to = [\"false\"]",
            "pipe_to = [\"serk-no-such-command\"]",
        ] {
            let dir = TempDir::new();
            let manifest = manifest(dir.path(), command, "json", VARS);
            let resolver = resolver();
            let plan = plan(&manifest, "t", None, &resolver, &Absent).unwrap();
            let err = execute(&plan, &resolver, &Absent).unwrap_err();
            assert!(!format!("{err} {err:?}").contains("SECRETVALUE"));
        }
    }
}

#[test]
fn protected_var_added_after_planning_is_not_overwritten() {
    for only in [None, Some(vec!["KEY".to_owned(), "DB".to_owned()])] {
        let dir = TempDir::new();
        let manifest = file_manifest(dir.path());
        let resolver = resolver();
        let plan = plan(&manifest, "t", only.as_deref(), &resolver, &FileInspector).unwrap();
        std::fs::write(dir.path().join(".env"), "KEY='added-later'\n").unwrap();
        let err = execute(&plan, &resolver, &FileInspector).unwrap_err();
        assert!(matches!(err, EngineError::ProtectedChanged(v) if v == ["KEY"]));
        assert_eq!(dir.read(".env"), "KEY='added-later'\n");
    }
}

#[test]
fn ambiguous_dotenv_is_not_merged() {
    let dir = TempDir::new();
    let original = "A=\"x\\\"\nKEY=\"keep\"\n";
    std::fs::write(dir.path().join(".env"), original).unwrap();
    let resolver = resolver();
    let plan = plan(
        &file_manifest(dir.path()),
        "t",
        None,
        &resolver,
        &FileInspector,
    )
    .unwrap();
    assert_eq!(plan.entries()[1].status, VarStatus::ProtectedExisting);
    assert!(matches!(
        execute(&plan, &resolver, &FileInspector),
        Err(EngineError::Unparseable(_))
    ));
    assert_eq!(dir.read(".env"), original);
}

#[test]
fn check_reports_missing_required_across_targets() {
    let text = r#"
schema = 1
default_vault = "app"
[targets.a]
format = "dotenv"
output = ".env"
[targets.a.vars]
DB = { ref = "local/db" }
OPT = { ref = "local/opt", required = false }
[targets.b]
format = "json"
pipe_to = ["true"]
[targets.b.vars]
GONE = { ref = "prod/gone" }
"#;
    let manifest = Manifest::parse(text, Path::new(".")).unwrap();
    let resolver = resolver();
    let all = check(&manifest, None, &resolver).unwrap();
    assert!(!all.is_ok());
    let shown = all.to_string();
    assert!(shown.contains("missing-required  b.GONE"), "{shown}");
    assert!(shown.contains("missing-optional  a.OPT"), "{shown}");
    assert!(!shown.contains("SECRETVALUE"));
    assert!(check(&manifest, Some("a"), &resolver).unwrap().is_ok());
    assert!(check(&manifest, Some("x"), &resolver).is_err());
    assert_eq!(resolver.resolved.get(), 0);
}
