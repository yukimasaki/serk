//! Windows だけの層：Named Pipe・Windows Hello・DPAPI・確認のウィンドウと、3 つの実行ファイルの本体。

pub mod agent;
pub mod approver;
mod attention;
pub mod bridge;
mod confirm;
#[cfg(feature = "webview-ui")]
mod confirm_webview;
mod dpapi;
pub mod enroll;
mod hello;
pub mod installer;
pub mod native_host;
pub mod pipe;
mod platform;
pub mod scm;
#[cfg(feature = "dev-tools")]
pub mod selftest;
#[cfg(feature = "dev-tools")]
pub mod service_admin;
pub mod service_host;
mod service_platform;
pub mod svcctl;
pub mod svcdir;
pub mod sys;
#[cfg(feature = "webview-ui")]
pub mod webview;
mod window_api;
