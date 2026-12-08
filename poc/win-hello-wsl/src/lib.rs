//! Windows Hello × WSL2 IPC 連携の PoC。
//!
//! - [`protocol`]：エージェントとブリッジが話す NDJSON（改行区切り JSON）のリクエストとレスポンス
//! - [`pipe`]：Named Pipe の名前と DACL（SDDL）の組み立て
//! - [`stats`]：往復レイテンシの集計
//! - `win`（Windows のみ）：Win32 / WinRT の呼び出し
//!
//! プラットフォームに依存しないロジックは Linux ホストでも `cargo test` で検証できる。

pub mod pipe;
pub mod protocol;
pub mod stats;

#[cfg(windows)]
pub mod win;
