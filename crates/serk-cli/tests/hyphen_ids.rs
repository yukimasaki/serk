//! 「-」で始まる ID を、実行ファイルが引数の誤りにしないこと（#379）。

#![allow(clippy::unwrap_used)]

use std::process::Command;

/// ログインしていない端末で流し、終了コードを返す（引数の誤りは 2、ほかの失敗は 1）。
fn serk(args: &[&str]) -> Option<i32> {
    let home = std::env::temp_dir().join(format!("serk-hyphen-ids-{}", std::process::id()));
    let status = Command::new(env!("CARGO_BIN_EXE_serk"))
        .args(args)
        .env("SERK_HOME", home)
        .output()
        .unwrap()
        .status;
    status.code()
}

#[test]
fn the_binary_accepts_an_id_that_starts_with_a_hyphen() {
    let id = "-bCdEfGhIjKlMnOpQrStUv";
    assert_eq!(serk(&["item", "list", "--vault", id]), Some(1));
    assert_eq!(serk(&["item", "get", id]), Some(1));
    assert_eq!(serk(&["item", "list", "--vault", "--jsno"]), Some(2));
}
