//! Named Pipe の名前と DACL（SDDL）の組み立て（OS に依存しない）。

/// パイプ名の接頭辞。
pub const PIPE_PREFIX: &str = r"\\.\pipe\serk-agent-";

/// 現在ユーザーの SID 文字列からパイプ名を作る。
///
/// ユーザー名ではなく SID を使う。ユーザー名は空白や非 ASCII を含み得るうえ、
/// 改名やドメインの違いで同じ名前が別人を指すことがあるため。
pub fn pipe_name_for_sid(sid: &str) -> String {
    format!("{PIPE_PREFIX}{sid}")
}

/// ローカルの Named Pipe の名前（`\\.\pipe\<名前>`）だけを受け付ける。
///
/// `--pipe` に普通のファイルのパスや、`..` でパイプの名前空間の外へ出る名前を渡されると、
/// ブリッジがリクエスト（Vault 鍵を含み得る）をファイルに書いてしまうため。
/// `<名前>` は英数字と `-` `_` `.` だけにし、`.` や `..` だけの名前は断る。
pub fn is_local_pipe_name(name: &str) -> bool {
    const PREFIX: &str = r"\\.\pipe\";
    let Some(head) = name.get(..PREFIX.len()) else {
        return false;
    };
    let rest = &name[PREFIX.len()..];
    head.eq_ignore_ascii_case(PREFIX)
        && !rest.is_empty()
        && rest.len() <= 200
        && rest != "."
        && rest != ".."
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// SID 文字列として妥当な形か（`S-1-...` の数字とハイフンだけ）を確かめる。
/// SDDL に埋め込む前に検査し、SDDL の注入を防ぐ。
pub fn is_valid_sid_string(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// パイプに付ける SDDL。
///
/// - `O:<sid>`：所有者を現在ユーザーにする（ブリッジ側で所有者を照合する）
/// - `D:P`：保護された DACL（親からの継承を受けない）
/// - `(A;;GA;;;<sid>)`：現在ユーザーにだけフルアクセス
/// - `(A;;GA;;;SY)`：SYSTEM
///
/// Everyone・Authenticated Users・Anonymous・Builtin Users には何も与えない。
/// 既定の DACL では Everyone に読み取りが入るため、明示する。
pub fn pipe_sddl(sid: &str) -> Option<String> {
    is_valid_sid_string(sid).then(|| format!("O:{sid}D:P(A;;GA;;;{sid})(A;;GA;;;SY)"))
}

/// サービスモード（ADR 0011）のサービスの名前。
pub const SERVICE_NAME: &str = "serk-agent";
/// サービスを動かす仮想アカウント。
pub const SERVICE_ACCOUNT: &str = r"NT SERVICE\serk-agent";
/// サービスモードのパイプの名前（1 つ。接続ごとに相手の SID で状態を分ける）。
pub const SERVICE_PIPE_NAME: &str = r"\\.\pipe\serk-agent";

/// サービスのパイプに付ける SDDL（ADR 0011 の 1）。`service_sid` は `NT SERVICE\serk-agent` の SID。
///
/// - 所有者（`O:`）は書かず、サービスのトークンの既定の所有者（サービスの SID）に任せる。
///   ブリッジは、所有者がサービスの SID であることを照合する
/// - `D:P`：保護された DACL（親からの継承を受けない）
/// - `(A;;GA;;;<サービスの SID>)`・`(A;;GA;;;SY)`：サービスと SYSTEM
/// - `(A;;0x12019b;;;AU)`：認証済みのユーザーに、`FILE_CREATE_PIPE_INSTANCE` を除いた読み書き
///   （`FILE_GENERIC_READ | FILE_GENERIC_WRITE` から `FILE_CREATE_PIPE_INSTANCE` を外した値。
///   Win32-OpenSSH の `ssh-agent` のパイプと同じ）。利用者は同じ名前のインスタンスを作れない
pub fn service_pipe_sddl(service_sid: &str) -> Option<String> {
    is_valid_sid_string(service_sid)
        .then(|| format!("D:P(A;;GA;;;{service_sid})(A;;GA;;;SY)(A;;0x12019b;;;AU)"))
}

/// 鍵の作成を直列化する名前付き mutex の名前（同じログオンセッションの中で共有する）。
pub fn key_provision_mutex_name(sid: &str) -> String {
    format!(r"Local\serk-win-agent-key-provision-{sid}")
}

/// 解錠に使う Windows Hello の鍵の名前（既定は `serk-win-agent-unlock-v1`）として受け付ける形か。
///
/// `--hello-key-name` は、実機の確かめで普段使いの鍵と分けるための指定。ほかのアプリの鍵を
/// 使ったり作ったりしないよう、`serk-win-agent-` で始まり、英数字と `-` `_` `.` だけの 64 文字以内に限る。
pub fn is_hello_key_name(name: &str) -> bool {
    const PREFIX: &str = "serk-win-agent-";
    name.len() > PREFIX.len()
        && name.len() <= 64
        && name.starts_with(PREFIX)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    #[test]
    fn pipe_name_uses_sid() {
        assert_eq!(
            pipe_name_for_sid(SID),
            format!(r"\\.\pipe\serk-agent-{SID}")
        );
    }

    #[test]
    fn sddl_grants_only_user_and_system() {
        let sddl = pipe_sddl(SID).unwrap();
        assert!(sddl.starts_with(&format!("O:{SID}D:P")));
        assert!(sddl.contains(&format!("(A;;GA;;;{SID})")));
        assert!(sddl.contains("(A;;GA;;;SY)"));
        for broad in [";;;WD)", ";;;AU)", ";;;AN)", ";;;BU)"] {
            assert!(!sddl.contains(broad), "{broad} must not be granted");
        }
    }

    #[test]
    fn rejects_sddl_injection() {
        assert!(pipe_sddl("S-1-5-21)(A;;GA;;;WD").is_none());
        assert!(pipe_sddl("WD").is_none());
        assert!(pipe_sddl("S-1").is_none());
        assert!(pipe_sddl("S-1-5--1").is_none());
        assert!(pipe_sddl("S-1-5-18").is_some());
    }

    #[test]
    fn service_pipe_denies_instance_creation_to_users() {
        const SVC: &str = "S-1-5-80-2735047600-3948717911-204598915-3658855189-2808498730";
        let sddl = service_pipe_sddl(SVC).unwrap();
        assert_eq!(
            sddl,
            format!("D:P(A;;GA;;;{SVC})(A;;GA;;;SY)(A;;0x12019b;;;AU)")
        );
        // 所有者はサービスのトークンに任せる
        assert!(!sddl.contains("O:"));
        // AU の権利に FILE_CREATE_PIPE_INSTANCE（0x4）が入っていない
        assert_eq!(0x0012_019b_u32 & 0x4, 0);
        for broad in [";;;WD)", ";;;AN)", ";;;BU)"] {
            assert!(!sddl.contains(broad), "{broad} must not be granted");
        }
        assert!(service_pipe_sddl("S-1-5-80)(A;;GA;;;WD").is_none());
        assert!(is_local_pipe_name(SERVICE_PIPE_NAME));
        // user モードのパイプ（serk-agent-<SID>）とは別の名前
        assert!(!pipe_name_for_sid(SVC).eq_ignore_ascii_case(SERVICE_PIPE_NAME));
        assert_eq!(SERVICE_ACCOUNT, format!(r"NT SERVICE\{SERVICE_NAME}"));
    }

    #[test]
    fn mutex_name_is_serk_specific() {
        assert_eq!(
            key_provision_mutex_name(SID),
            format!(r"Local\serk-win-agent-key-provision-{SID}")
        );
    }

    #[test]
    fn only_local_pipe_names_are_accepted() {
        assert!(is_local_pipe_name(&pipe_name_for_sid(SID)));
        assert!(is_local_pipe_name(r"\\.\PIPE\serk-agent-e2e-1_2.x"));
        for bad in [
            r"C:\Users\someone\keys.txt",
            r"\\.\pipe\",
            r"\\.\pipe\..",
            r"\\.\pipe\..\C:\x",
            r"\\.\pipe\a/b",
            r"\\server\pipe\serk-agent",
            r"\\?\pipe\serk-agent",
            r"\\.\pip",
            r"\\.\pipe\a b",
        ] {
            assert!(!is_local_pipe_name(bad), "{bad}");
        }
    }

    #[test]
    fn hello_key_names() {
        assert!(is_hello_key_name("serk-win-agent-unlock-v1"));
        assert!(is_hello_key_name("serk-win-agent-trial-v1"));
        assert!(!is_hello_key_name("serk-win-agent-"));
        assert!(!is_hello_key_name("other-app-key"));
        assert!(!is_hello_key_name("serk-win-agent-a b"));
        assert!(!is_hello_key_name("serk-win-agent-\\x"));
        assert!(!is_hello_key_name(&format!(
            "serk-win-agent-{}",
            "a".repeat(50)
        )));
    }
}
