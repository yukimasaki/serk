//! サービスモードのブリッジと承認ヘルパーの置き場所の規則（ADR 0011 の 2。OS に依存しない）。
//!
//! - サービスの登録（SCM の `ImagePath`）から、サービスの実行ファイルのフォルダを取り出す（[`image_dir`]）
//! - ブリッジは、自分のフォルダがそのフォルダと同じで、`%ProgramFiles%\serk` であることを確かめてから
//!   サービスのパイプにつなぐ（[`check_bridge_dir`]）。ヘルパーは同じフォルダのものだけを起動する
//!
//! `%ProgramFiles%` は環境変数ではなく、管理者だけが書ける登録（`HKLM` の `ProgramFilesDir`）から読む
//! （Windows の層）。ここでは、読んだパスどうしを比べる。

/// `%ProgramFiles%` の下の、サービス・ブリッジ・ヘルパーを置くフォルダ。
pub const INSTALL_DIR: &str = "serk";

/// サービスの `ImagePath`（`"C:\Program Files\serk\serk-win-agent.exe" service run` など）から、
/// 実行ファイルのフォルダ（`C:\Program Files\serk`）を取り出す。
///
/// 受け付けるのは、ドライブ名から始まる絶対パスの `.exe` だけ。引用符で囲んでいなければ、最初の
/// `.exe` までを実行ファイルとみなす。環境変数（`%`）、UNC、`\\?\`、`/`、`.`・`..` の段は断る
/// （同じユーザーのコードが値を変えられる環境変数を展開しない。どのフォルダを指すかがあいまいなパスを使わない）。
pub fn image_dir(image_path: &str) -> Result<String, String> {
    let s = image_path.trim();
    let exe = if let Some(rest) = s.strip_prefix('"') {
        let end = rest
            .find('"')
            .ok_or("サービスの ImagePath の引用符が閉じていません")?;
        &rest[..end]
    } else {
        let lower = s.to_ascii_lowercase();
        let end = lower
            .find(".exe")
            .ok_or("サービスの ImagePath に .exe がありません")?
            + 4;
        if s[end..].chars().next().is_some_and(|c| c != ' ') {
            return Err("サービスの ImagePath の形が想定と違います".into());
        }
        &s[..end]
    };
    check_absolute_exe(exe)?;
    let (dir, _) = exe
        .rsplit_once('\\')
        .ok_or("サービスの ImagePath にフォルダがありません")?;
    if dir.len() < 3 {
        // `C:` だけ（ドライブの直下）は置き場所として認めない
        return Err("サービスの実行ファイルがドライブの直下にあります".into());
    }
    Ok(dir.to_string())
}

fn check_absolute_exe(exe: &str) -> Result<(), String> {
    let b = exe.as_bytes();
    let drive = b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\";
    if !drive {
        return Err("サービスの ImagePath が、ドライブ名から始まる絶対パスではありません".into());
    }
    if exe.contains(['%', '/', '"']) || exe.contains("\\\\") {
        return Err(
            "サービスの ImagePath に、使えない文字（% / \" か連続した \\）があります".into(),
        );
    }
    if exe[3..]
        .split('\\')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err("サービスの ImagePath に、空・.・.. の段があります".into());
    }
    if !exe.to_ascii_lowercase().ends_with(".exe") {
        return Err("サービスの ImagePath が .exe ではありません".into());
    }
    Ok(())
}

/// 2 つの Windows のパスが同じか（大文字と小文字を区別せず、末尾の `\` を無視する）。
///
/// NTFS の名前の比べ方（OS の大文字の表）とは、ASCII 以外の文字でずれることがある。ずれたときは
/// 「違う」と判定するので、安全側に倒れる。
pub fn same_windows_path(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('\\');
    let b = b.trim_end_matches('\\');
    a.chars().count() == b.chars().count()
        && a.chars()
            .zip(b.chars())
            .all(|(x, y)| x == y || x.to_lowercase().eq(y.to_lowercase()))
}

/// ブリッジのフォルダを確かめる：`own`（ブリッジ自身のフォルダ）が、`image`（サービスの `ImagePath` の
/// フォルダ）とも、`program_files` の下の [`INSTALL_DIR`] とも同じであること。
///
/// 3 つとも、リンクをたどった実際のパス（Windows の層で正規化したもの）を渡す。
pub fn check_bridge_dir(own: &str, image: &str, program_files: &str) -> Result<(), String> {
    let expected = format!("{}\\{INSTALL_DIR}", program_files.trim_end_matches('\\'));
    if !same_windows_path(image, &expected) {
        return Err(format!(
            "サービスの実行ファイルが、管理者の保護したフォルダ（{expected}）にありません（{image}）"
        ));
    }
    if !same_windows_path(own, image) {
        return Err(format!(
            "このブリッジ（{own}）が、サービスのフォルダ（{image}）にありません。\
             サービスのフォルダのブリッジを使ってください"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_dir_takes_the_folder_of_a_quoted_or_bare_exe() {
        assert_eq!(
            image_dir(r#""C:\Program Files\serk\serk-win-agent.exe" service run"#).unwrap(),
            r"C:\Program Files\serk"
        );
        assert_eq!(
            image_dir(r"C:\serk\serk-win-agent.exe service run").unwrap(),
            r"C:\serk"
        );
        assert_eq!(
            image_dir(r"D:\Tools\serk\SERK-WIN-AGENT.EXE").unwrap(),
            r"D:\Tools\serk"
        );
    }

    #[test]
    fn image_dir_refuses_ambiguous_or_environment_dependent_paths() {
        for bad in [
            r"%ProgramFiles%\serk\serk-win-agent.exe",
            r#""%SystemRoot%\serk.exe""#,
            r"\\server\share\serk-win-agent.exe",
            r"\\?\C:\serk\serk-win-agent.exe",
            r"serk-win-agent.exe",
            r"C:serk\serk-win-agent.exe",
            r"C:\serk-win-agent.exe",
            r"C:\a\..\serk\serk-win-agent.exe",
            r"C:\a\.\serk-win-agent.exe",
            r"C:\a\\serk-win-agent.exe",
            r"C:/serk/serk-win-agent.exe",
            r#""C:\Program Files\serk\serk-win-agent.exe"#,
            r"C:\Program Files\serk\serk-win-agent.exex",
            r#""C:\serk\serk-win-agent.dll""#,
            "",
        ] {
            assert!(image_dir(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn paths_compare_without_case_and_trailing_separator() {
        assert!(same_windows_path(
            r"C:\Program Files\serk",
            r"c:\PROGRAM FILES\Serk\"
        ));
        assert!(!same_windows_path(
            r"C:\Program Files\serk",
            r"C:\Program Files\serk2"
        ));
        assert!(!same_windows_path(
            r"C:\Program Files\serk",
            r"C:\Program Files"
        ));
    }

    #[test]
    fn bridge_dir_must_be_the_service_folder_under_program_files() {
        let pf = r"C:\Program Files";
        let dir = r"C:\Program Files\serk";
        assert!(check_bridge_dir(dir, dir, pf).is_ok());
        assert!(check_bridge_dir(r"c:\program files\SERK", dir, r"C:\Program Files\").is_ok());
        // ブリッジがほかのフォルダ（利用者が書ける %LOCALAPPDATA% など）にある
        let e = check_bridge_dir(r"C:\Users\u\AppData\Local\serk\bin", dir, pf).unwrap_err();
        assert!(e.contains("サービスのフォルダ"), "{e}");
        // サービスが Program Files の外に登録されている（ブリッジも同じフォルダでも断る）
        let outside = r"C:\serk";
        let e = check_bridge_dir(outside, outside, pf).unwrap_err();
        assert!(e.contains("保護したフォルダ"), "{e}");
    }
}
