//! 「-」で始まる ID を、引数としてそのまま受け取る（#379）。
//!
//! Vault とアイテムの ID は 16 バイトの乱数の base64url（22 文字）なので、64 個に 1 個は「-」で始まり、clap は
//! オプションとみなして断る。CLI は次の操作を `serk agent deposit-vault <ID>` のような形で案内するので、
//! どの ID でもそのまま流せるようにする。
//!
//! 引数の中に「-」で始まる ID の形の語があるときだけ、それをふつうの語に置き換えて元の定義で一度解釈し、通れば、
//! ID を受け取る引数（[`ID_ARGS`]）に「-」で始まる値を許して解釈し直す。書き間違えたオプションの断り方と
//! `--help` は変わらない。

use std::ffi::OsString;

use clap::{Command, CommandFactory as _, FromArgMatches as _};

use crate::Cli;

/// Vault かアイテムの ID（または名前）を受け取る引数。サブコマンドの並びと、引数の ID。
///
/// 署名鍵の ID とアカウントの識別子は 16 進なので、ここに要らない。`import 1password --map` は、serk の Vault が
/// `=` のあとに来るので、そのまま受け取れる。
const ID_ARGS: &[(&[&str], &str)] = &[
    (&["vault", "edit"], "vault"),
    (&["vault", "refresh"], "vault"),
    (&["vault", "rotate-key"], "vault"),
    (&["vault", "copy-items"], "from"),
    (&["vault", "copy-items"], "to"),
    (&["vault", "move-items"], "from"),
    (&["vault", "move-items"], "to"),
    (&["agent", "deposit-vault"], "vault_id"),
    (&["agent", "set-policy"], "vault"),
    (&["agent", "forget"], "vault"),
    (&["agent", "extension-vaults"], "add"),
    (&["agent", "extension-vaults"], "remove"),
    (&["item", "get"], "item"),
    (&["item", "get"], "vault"),
    (&["item", "list"], "vault"),
    (&["item", "create"], "vault"),
    (&["item", "edit"], "item"),
    (&["item", "edit"], "vault"),
    (&["item", "delete"], "item"),
    (&["item", "delete"], "vault"),
    (&["item", "history"], "item"),
    (&["item", "history"], "vault"),
    (&["item", "restore"], "item"),
    (&["item", "restore"], "vault"),
    (&["import", "env"], "vault"),
    (&["import", "bitwarden"], "vault"),
];

/// 引数を解釈する。
pub fn parse<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let mut command = Cli::command();
    if let Some(ordinary) = with_ordinary_ids(&args) {
        // 書き間違いは、元の定義に断らせる。「-」で始まる値を許した定義では、値を書き忘れたオプションが、
        // 次の書き間違えたオプションを値として受け取ることがある。
        command.try_get_matches_from_mut(ordinary)?;
        command = ID_ARGS.iter().fold(Cli::command(), |command, (path, arg)| {
            allow_hyphen(command, path, arg)
        });
    }
    let mut matches = command.try_get_matches_from_mut(args)?;
    Cli::from_arg_matches_mut(&mut matches).map_err(|e| e.format(&mut command))
}

/// 「-」で始まる ID を、ふつうの語に置き換えた引数。そのような ID が無ければ `None`。
///
/// `--` のあとと、`--vault=<値>` の値は、元から「-」で始まってもよいので触らない。
fn with_ordinary_ids(args: &[OsString]) -> Option<Vec<OsString>> {
    let end = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    let mut found = false;
    let replaced = args
        .iter()
        .enumerate()
        .map(|(at, arg)| {
            if at < end && arg.to_str().is_some_and(|a| a.starts_with('-') && is_id(a)) {
                found = true;
                "<ID>".into()
            } else {
                arg.clone()
            }
        })
        .collect();
    found.then_some(replaced)
}

/// `path` のサブコマンドの引数 `arg` に、「-」で始まる値を許す。
fn allow_hyphen(command: Command, path: &[&'static str], arg: &'static str) -> Command {
    match path.split_first() {
        Some((name, rest)) => command.mut_subcommand(name, |sub| allow_hyphen(sub, rest, arg)),
        None => command.mut_arg(arg, |a| a.allow_hyphen_values(true)),
    }
}

/// Vault とアイテムの ID の形（16 バイトの base64url、パディングなし）か。
fn is_id(text: &str) -> bool {
    text.len() == 22
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// 「-」と「--」で始まる ID。
    const IDS: [&str; 2] = ["-bCdEfGhIjKlMnOpQrStUv", "--dEfGhIjKlMnOpQrStU_w"];
    const PLAIN: &str = "aBcDeFgHiJkLmNoPqRsTuv";

    /// ID を渡すすべてのコマンド。1 つ目は [`ID_ARGS`] の引数、2 つ目は流す形（`@` に ID を入れる）。
    const COMMANDS: &[(&str, &str)] = &[
        ("vault", "vault edit @ --name renamed"),
        ("vault", "vault edit --sensitive @"),
        ("vault", "vault refresh @"),
        ("vault", "vault rotate-key @"),
        ("vault", "vault rotate-key --abort @"),
        ("from", "vault copy-items @ dev --dry-run"),
        ("to", "vault copy-items --json dev @"),
        ("from to", "vault copy-items @ @ --include-trash"),
        ("from", "vault move-items @ dev"),
        ("to", "vault move-items dev @ --json"),
        ("vault_id", "agent deposit-vault @"),
        ("vault", "agent set-policy --from-marks --vault @"),
        (
            "vault",
            "agent set-policy --from-marks --vault dev --vault @",
        ),
        ("vault", "agent set-policy --vault @ --from-marks"),
        ("vault", "agent forget --vault @"),
        ("add", "agent extension-vaults --add @ --json"),
        ("remove", "agent extension-vaults --remove @"),
        ("add remove", "agent extension-vaults --add @ --remove @"),
        ("item", "item get @ --reveal"),
        ("item vault", "item get --field token @ --vault @"),
        ("vault", "item get api --vault @ --otp"),
        ("vault", "item list --vault @ --json"),
        ("vault", "item create api --vault @ --field token"),
        ("item", "item edit @ --title renamed"),
        ("vault", "item edit api --vault @ --remove token"),
        ("item", "item delete @ --purge"),
        ("vault", "item delete api --vault @"),
        ("item", "item history @"),
        ("vault", "item history --vault @ api"),
        ("item", "item restore @ --revision 2"),
        ("vault", "item restore api --vault @"),
        ("vault", "import env .env --title api --vault @"),
        ("vault", "import bitwarden export.json --vault @"),
        ("", "import 1password --map Private=@"),
    ];

    fn words<'a>(line: &'a str, id: &'a str) -> impl Iterator<Item = String> + 'a {
        std::iter::once("serk".to_owned())
            .chain(line.split(' ').map(move |word| word.replace('@', id)))
    }

    #[test]
    fn every_command_takes_an_id_that_starts_with_a_hyphen() {
        let mut failed = Vec::new();
        for (_, line) in COMMANDS {
            // ふつうの ID で通る形であること（表の書き間違いを見つける）。
            for id in IDS.iter().chain([&PLAIN]) {
                match parse(words(line, id)) {
                    Ok(cli) => {
                        let shown = format!("{:?}", cli.command);
                        if shown.matches(id).count() != line.matches('@').count() {
                            failed.push(format!("{line}（{id}）: {shown}"));
                        }
                    }
                    Err(e) => failed.push(format!("{line}（{id}）: {:?}", e.kind())),
                }
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// 表が、ID を受け取る引数をすべて含むこと。
    #[test]
    fn the_tables_cover_every_id_argument() {
        fn collect(command: &Command, path: &str, found: &mut BTreeSet<String>) {
            for arg in command.get_arguments() {
                let name = arg.get_id().as_str();
                let help = arg.get_help().map(ToString::to_string).unwrap_or_default();
                // 作るアイテムのタイトル、保管庫と Vault の組（`=` のあとに ID）は、ID だけの引数ではない。
                let excluded = matches!((path, name), (" item create", "item") | (_, "map"));
                let takes_value = arg.get_action().takes_values();
                let about_id = [
                    "Vault の ID",
                    "名前または ID",
                    "タイトルまたは ID",
                    "対象の Vault",
                ]
                .iter()
                .any(|text| help.contains(text))
                    || matches!(name, "vault" | "vault_id");
                if takes_value && about_id && !excluded {
                    found.insert(format!("{path} {name}"));
                }
            }
            for sub in command.get_subcommands() {
                collect(sub, &format!("{path} {}", sub.get_name()), found);
            }
        }
        let mut found = BTreeSet::new();
        collect(&Cli::command(), "", &mut found);
        let table: BTreeSet<_> = ID_ARGS
            .iter()
            .map(|(path, arg)| format!(" {} {arg}", path.join(" ")))
            .collect();
        assert_eq!(table, found);
        let tested: BTreeSet<_> = COMMANDS
            .iter()
            .flat_map(|(args, line)| {
                let path: Vec<_> = line.split(' ').take(2).collect();
                args.split_whitespace()
                    .map(move |arg| format!(" {} {arg}", path.join(" ")))
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(table, tested);
    }

    /// 書き間違えたオプションを、ID や名前として飲み込まない。同じ行に「-」で始まる ID があっても同じ。
    #[test]
    fn mistyped_options_are_still_errors() {
        for line in [
            "item get --revael",
            "item get --revael api",
            "item list --vault --jsno",
            "item list --jsno",
            "agent deposit-vault --jsno",
            "agent set-policy --from-marks --vault --dry-rn",
            "agent forget --vault --user-mod",
            "agent extension-vaults --add --jsno",
            "vault edit --senstive",
            "vault copy-items dev --dry-rn",
            "vault copy-items dev --dry-rn prod",
            "import bitwarden export.json --vault --jsno",
            "item get @ --revael",
            "item get --revael @",
            "item get api --vault @ --revael",
            "item list --vault @ --jsno",
            "item list --vault --jsno @",
            "vault copy-items @ --dry-rn",
            "vault copy-items --dry-rn @",
            "vault edit @ --senstive",
            "agent set-policy --from-marks --vault @ --vault --dry-rn",
            "agent extension-vaults --add @ --remove --jsno",
            // 値を取るオプションに、値を書き忘れた。
            "item get @ --vault --reveal",
            "agent extension-vaults --add @ --remove --json",
            // 値を書き忘れたオプションの次に、書き間違えたオプションと ID が続く。
            "vault edit --name --sensitve @",
            "item edit --title --vualt @",
            "item edit --tags --jsno @",
            "item delete --intent --prge @",
            // ID を受け取らない引数と、余った引数。
            "vault create @",
            "item create @ --field token",
            "item edit api --title @",
            "agent forget @",
            "agent ping @",
            "item get api @",
        ] {
            for id in IDS {
                let parsed = parse(words(line, id));
                assert!(
                    parsed.is_err(),
                    "{line}（{id}）: {:?}",
                    parsed.map(|c| c.command)
                );
            }
        }
        // ID の形でない、「-」で始まる語。
        for word in [
            "-short",
            &IDS[0][..21],
            &format!("{}x", IDS[0]),
            "-bCdEfGhIjKlMnOpQrStU.",
        ] {
            for line in ["agent deposit-vault @", "item list --vault @"] {
                assert!(parse(words(line, word)).is_err(), "{line}（{word}）");
            }
        }
    }

    /// どこに余計な語が入っても、受け取るのは、ふつうの ID のときと同じ解釈になるときだけ。
    #[test]
    fn an_accepted_line_means_the_same_as_with_an_ordinary_id() {
        // 2 語のものは、値を書き忘れたオプションと、書き間違えたオプション。
        let extras = [
            "--jsno",
            "--json",
            "--vault",
            "--name",
            "--title",
            "--tags",
            "--intent",
            "--field",
            "--add",
            "--dry-run",
            "-x",
            "-old",
            "@",
            "--name --jsno",
            "--title --jsno",
            "--tags --jsno",
            "--intent --jsno",
            "--field --jsno",
        ];
        let mut accepted = 0;
        for (_, line) in COMMANDS {
            let tokens: Vec<_> = line.split(' ').collect();
            for (at, extra) in (2..=tokens.len()).flat_map(|at| extras.map(|extra| (at, extra))) {
                let mut tokens = tokens.clone();
                tokens.insert(at, extra);
                let line = tokens.join(" ");
                for id in IDS {
                    let Ok(cli) = parse(words(&line, id)) else {
                        continue;
                    };
                    let ordinary = parse(words(&line, PLAIN))
                        .unwrap_or_else(|e| panic!("{line}（{id}）だけを受け取った: {e}"));
                    let shown = format!("{cli:?}").replace(id, PLAIN);
                    assert_eq!(shown, format!("{ordinary:?}"), "{line}（{id}）");
                    accepted += 1;
                }
            }
        }
        // 比べる行が無くなっていないこと。
        assert!(accepted > 50, "{accepted}");
    }

    /// 「-」で始まる名前は、今までどおり `=` か `--` で渡せる。「-」で始まる ID と一緒でもよい。
    #[test]
    fn hyphenated_names_keep_their_explicit_forms() {
        for line in [
            "item list --vault=-old",
            "item get -- -old",
            "item get @ --vault=-old",
            "item get --vault @ -- -old",
            "item get --vault=@ api",
            "vault copy-items -- @ -old",
        ] {
            let cli = parse(words(line, IDS[0])).unwrap_or_else(|e| panic!("{line}: {e}"));
            let shown = format!("{:?}", cli.command);
            assert_eq!(shown.contains("\"-old\""), line.contains("-old"), "{shown}");
        }
        // 子のコマンドの引数には触らない。
        let cli = parse(words("run -- printenv @", IDS[1])).unwrap();
        assert!(format!("{:?}", cli.command).contains(IDS[1]));
    }

    /// オプションの名前が ID の形と重なると、どちらか分からなくなる。
    #[test]
    fn no_option_looks_like_an_id() {
        fn check(command: &Command) {
            for arg in command.get_arguments() {
                let long = arg.get_long().unwrap_or_default();
                assert_ne!(long.len() + 2, IDS[0].len(), "--{long}");
            }
            command.get_subcommands().for_each(check);
        }
        check(&Cli::command());
    }
}
