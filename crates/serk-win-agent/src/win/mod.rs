//! Windows だけの層：Named Pipe・Windows Hello・DPAPI・確認のウィンドウと、3 つの実行ファイルの本体。

pub mod agent;
pub mod approver;
pub mod bridge;
mod confirm;
mod dpapi;
mod hello;
mod pipe;
mod platform;
mod sys;
mod window_api;
