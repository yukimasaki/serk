//! Named Pipe の名前と DACL の組み立て。

/// パイプ名の接頭辞。
pub const PIPE_PREFIX: &str = r"\\.\pipe\serk-poc-";

/// 現在ユーザーの SID 文字列からパイプ名を作る。
///
/// ユーザー名ではなく SID を使う。ユーザー名は空白や非 ASCII を含み得るうえ、
/// 改名やドメインの違いで同じ名前が別人を指すことがあるため。
pub fn pipe_name_for_sid(sid: &str) -> String {
    format!("{PIPE_PREFIX}{sid}")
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
/// - `(A;;GA;;;SY)`：SYSTEM（OS が扱うため）
///
/// Everyone・Authenticated Users・Anonymous には何も与えない。
/// 既定の DACL では LocalSystem・Administrators・Everyone（読み取り）が入るため、明示する。
pub fn pipe_sddl(sid: &str) -> Option<String> {
    is_valid_sid_string(sid).then(|| format!("O:{sid}D:P(A;;GA;;;{sid})(A;;GA;;;SY)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    #[test]
    fn pipe_name_uses_sid() {
        assert_eq!(pipe_name_for_sid(SID), format!(r"\\.\pipe\serk-poc-{SID}"));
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
}
