//! serk の Windows 常駐エージェントと、WSL2 側 CLI との IPC プロトコル（ADR 0004）。
//!
//! いまはプロトコルの型とフレーミングだけを定義する。Windows Hello（WinRT）と
//! Named Pipe の実装は、`cfg(windows)` の下に後続の Issue で足す。
//! Linux / macOS では、同じプロトコルを Unix Domain Socket で提供する予定。

pub mod protocol;

/// Windows のエージェントが待ち受ける Named Pipe の名前。
pub const PIPE_NAME: &str = r"\\.\pipe\serk-agent";
