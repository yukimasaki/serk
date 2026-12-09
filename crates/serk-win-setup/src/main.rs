//! `serk-setup.exe`：serk の Windows 常駐エージェントを入れる（#44）。
//!
//! 使い方：`serk-setup.exe [--no-pause]`（起動すると UAC が 1 回出る）

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("serk-setup は Windows 専用です（x86_64-pc-windows-gnu でビルドしてください）");
    std::process::ExitCode::from(2)
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    serk_win_setup::win::main()
}
