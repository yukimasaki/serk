//! Linux ネイティブで鍵を置く場所：カーネルの鍵束（user keyring）。
//!
//! エージェントの無い環境では、`serk unlock` で導出した Master Key を、ディスクではなく
//! カーネルのメモリにある利用者の鍵束（`@u`）に、期限付き（既定 15 分）で置く。同じ利用者の
//! ほかの `serk` の実行から読め、期限が来るか `serk lock` で消える。再起動でも消える。
//!
//! Secret Key も同じ鍵束に置く（期限なし。`serk lock` では消さず、`logout` と `purge` で消す）。
//! 解錠のたびに 26 文字を打ち直さなくてよいようにするため。ディスクには書かない。
//!
//! 鍵には、所有者の利用者とその鍵を持つプロセスだけに権限を与える。同じ利用者の権限で動く
//! コードからは読める（エージェントの方式と同じく、ADR 0004 の守らない相手）。

use zeroize::Zeroizing;

/// 鍵束の失敗。鍵の中身は含めない。
#[derive(Debug, thiserror::Error)]
#[error("カーネルの鍵束を使えません（{0}）")]
pub struct KeyringError(pub String);

/// 鍵の名前（`serk:<アカウントの識別子>:<用途>`）。
pub fn name(tag: &str, what: &str) -> String {
    format!("serk:{tag}:{what}")
}

/// 鍵を置く。`timeout_secs` が `Some` なら、その秒数で消える。
pub fn put(name: &str, secret: &[u8], timeout_secs: Option<u64>) -> Result<(), KeyringError> {
    imp::put(name, secret, timeout_secs)
}

/// 鍵を読む。無い・期限切れなら `None`。
pub fn get(name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
    imp::get(name)
}

/// 鍵を消す。無ければ何もしない。消したら真。
pub fn remove(name: &str) -> Result<bool, KeyringError> {
    imp::remove(name)
}

#[cfg(target_os = "linux")]
mod imp {
    use linux_keyutils::{KeyError, KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, Permission};
    use zeroize::Zeroizing;

    use super::KeyringError;

    fn err(e: KeyError) -> KeyringError {
        KeyringError(format!("{e:?}"))
    }

    fn ring() -> Result<KeyRing, KeyringError> {
        KeyRing::from_special_id(KeyRingIdentifier::User, true).map_err(err)
    }

    fn missing(e: &KeyError) -> bool {
        matches!(
            e,
            KeyError::KeyDoesNotExist | KeyError::KeyExpired | KeyError::KeyRevoked
        )
    }

    pub fn put(name: &str, secret: &[u8], timeout: Option<u64>) -> Result<(), KeyringError> {
        let key = ring()?.add_key(name, secret).map_err(err)?;
        let perms = KeyPermissionsBuilder::builder()
            .posessor(Permission::ALL)
            .user(
                Permission::VIEW
                    | Permission::READ
                    | Permission::WRITE
                    | Permission::SEARCH
                    | Permission::SETATTR,
            )
            .build();
        key.set_perms(perms).map_err(err)?;
        if let Some(secs) = timeout {
            key.set_timeout(usize::try_from(secs).unwrap_or(usize::MAX))
                .map_err(err)?;
        }
        Ok(())
    }

    pub fn get(name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        let key = match ring()?.search(name) {
            Ok(k) => k,
            Err(e) if missing(&e) => return Ok(None),
            Err(e) => return Err(err(e)),
        };
        // 鍵は小さい（32 バイト程度）。ゼロ化されるバッファへ直接読む。
        let mut buf = Zeroizing::new(vec![0u8; 256]);
        let len = match key.read(buf.as_mut_slice()) {
            Ok(n) => n,
            Err(e) if missing(&e) => return Ok(None),
            Err(e) => return Err(err(e)),
        };
        if len > buf.len() {
            return Err(KeyringError("鍵が想定より大きいです".into()));
        }
        buf.truncate(len);
        Ok(Some(buf))
    }

    pub fn remove(name: &str) -> Result<bool, KeyringError> {
        let key = match ring()?.search(name) {
            Ok(k) => k,
            Err(e) if missing(&e) => return Ok(false),
            Err(e) => return Err(err(e)),
        };
        // invalidate は中身をすぐに捨てる（revoke は期限まで残る）。
        key.invalidate().map_err(err)?;
        Ok(true)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use zeroize::Zeroizing;

    use super::KeyringError;

    fn unsupported() -> KeyringError {
        KeyringError("この OS には対応していません".into())
    }

    pub fn put(_: &str, _: &[u8], _: Option<u64>) -> Result<(), KeyringError> {
        Err(unsupported())
    }

    pub fn get(_: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        Err(unsupported())
    }

    pub fn remove(_: &str) -> Result<bool, KeyringError> {
        Err(unsupported())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn put_get_remove_round_trip() {
        let n = name(&format!("test{}", std::process::id()), "probe");
        // 鍵束を使えない環境（コンテナなど）では確かめようがないので飛ばす。
        if put(&n, b"value-1", Some(60)).is_err() {
            eprintln!("鍵束を使えないので飛ばします");
            return;
        }
        assert_eq!(
            get(&n).unwrap().as_deref().map(Vec::as_slice),
            Some(&b"value-1"[..])
        );
        put(&n, b"value-2", Some(60)).unwrap();
        assert_eq!(
            get(&n).unwrap().as_deref().map(Vec::as_slice),
            Some(&b"value-2"[..])
        );
        assert!(remove(&n).unwrap());
        assert!(get(&n).unwrap().is_none());
        assert!(!remove(&n).unwrap());
    }
}
