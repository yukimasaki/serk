//! `serk-win-agent`：Windows の常駐エージェント。
//!
//! 使い方：`serk-win-agent.exe [--pipe <name>] [--data-dir <dir>] [--hello-key-name <name>]`

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("serk-win-agent は Windows 専用です（x86_64-pc-windows-gnu でビルドしてください）");
    std::process::ExitCode::from(2)
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    serk_win_agent::win::agent::main()
}
