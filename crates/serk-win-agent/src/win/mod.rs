//! Windows だけの層：Named Pipe・Windows Hello・DPAPI と、2 つの実行ファイルの本体。

pub mod agent;
pub mod bridge;
mod dpapi;
mod hello;
mod pipe;
mod platform;
mod sys;
mod ui;
