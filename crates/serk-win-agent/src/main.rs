//! `serk-win-agent` の起動。いまは骨格だけ。

use std::process::ExitCode;

fn main() -> ExitCode {
    if cfg!(windows) {
        eprintln!(
            "serk-win-agent {}: Named Pipe（{}）の待ち受けはまだ実装されていません",
            env!("CARGO_PKG_VERSION"),
            serk_win_agent::PIPE_NAME
        );
    } else {
        eprintln!("serk-win-agent は Windows 専用です");
    }
    ExitCode::FAILURE
}
