//! 本物の常駐サービスのコードを、ほかの言語のテストから動かすための実行ファイル（テスト専用）。
//!
//! 標準入力の 1 行ごとに 1 つの要求（`{"to": ..., "body": ...}`）を受け、標準出力に 1 行で
//! `{"replies": [...], "approvals": [...]}` を返す。`approvals` は、自動で通した承認の画面。
//!
//! - `cli`：CLI からサービスへの 1 つの要求（プロトコルの 1 行）
//! - `connect`・`poll`・`host`：拡張がホストにつなぐ・ホストの定期の照会・拡張からの 1 つのメッセージ
//! - `remove_key_records`：記録のファイルを消す
//!
//! feature `test-support` を付けたときだけビルドでき、`cargo build` の既定の対象にも入らない。

use std::io::{BufRead as _, Write as _};

use serde_json::{Value, json};
use serk_win_agent::service::test_support::Harness;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let harness = Harness::service()?;
    let mut stdout = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line?)?;
        let body = &request["body"];
        let replies = match request["to"].as_str() {
            Some("cli") => vec![harness.cli(body)],
            Some("connect") => harness.connect_host(),
            Some("poll") => harness.poll_host(),
            Some("host") => harness.host(body),
            Some("remove_key_records") => {
                harness.remove_key_records();
                Vec::new()
            }
            _ => return Err("unknown destination".into()),
        };
        let approvals = harness.take_approvals();
        writeln!(
            stdout,
            "{}",
            json!({"replies": replies, "approvals": approvals})
        )?;
        stdout.flush()?;
    }
    Ok(())
}
