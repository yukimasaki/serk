//! Linux ネイティブで鍵を置く場所：カーネルの鍵束（user keyring）。
//!
//! エージェントの無い環境では、`serk unlock` で導出した Master Key を、ディスクではなく
//! 利用者の鍵束（`@u`）にリンクしたアカウント専用の子鍵束に、期限付き（既定 15 分）で置く。同じ利用者の
//! ほかの `serk` の実行から読め、期限が来るか `serk lock` で消える。再起動でも消える。
//!
//! Secret Key は利用者の鍵束に直接置く（期限なし。`serk lock` では消さず、`logout` と `purge` で消す）。
//! 解錠のたびに 26 文字を打ち直さなくてよいようにするため。ディスクには書かない。
//!
//! 鍵には、所有者の利用者とその鍵を持つプロセスだけに権限を与える。同じ利用者の権限で動く
//! コードからは読める（エージェントの方式と同じく、ADR 0004 の守らない相手）。

use zeroize::Zeroizing;

use crate::state::Home;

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
    imp::put(name, secret, timeout_secs)?;
    #[cfg(all(test, target_os = "linux"))]
    test_cleanup::placed(test_cleanup::PlacedKey::Direct(name.to_owned()));
    Ok(())
}

// テストスレッドが終了するたびに鍵を片付け、テスト中の使用量を抑える。プロセスごと終了したときは
// カーネルがテスト用の鍵束（`@p`）を回収する。
#[cfg(all(test, target_os = "linux"))]
mod test_cleanup {
    use std::cell::RefCell;
    use std::collections::BTreeSet;

    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub(super) enum PlacedKey {
        Direct(String),
        Master(String),
    }

    struct Placed(RefCell<BTreeSet<PlacedKey>>);

    impl Drop for Placed {
        fn drop(&mut self) {
            for key in self.0.take() {
                match key {
                    PlacedKey::Direct(name) => {
                        let _ = super::imp::remove(&name);
                    }
                    PlacedKey::Master(tag) => {
                        let _ = super::imp::remove_master(&tag);
                    }
                }
            }
        }
    }

    thread_local! {
        static PLACED: Placed = const { Placed(RefCell::new(BTreeSet::new())) };
    }

    pub(super) fn placed(key: PlacedKey) {
        let _ = PLACED.try_with(|p| p.0.borrow_mut().insert(key));
    }
}

/// 期限の秒数を確かめる。カーネルの期限は 32 ビットの秒数なので、0 と `u32::MAX` を超える値は断る。
pub fn check_timeout(timeout: Option<u64>) -> Result<Option<usize>, KeyringError> {
    match timeout {
        None => Ok(None),
        Some(secs) if (1..=u64::from(u32::MAX)).contains(&secs) => usize::try_from(secs)
            .map(Some)
            .map_err(|_| KeyringError("ロック解除の時間が大きすぎます".into())),
        Some(_) => Err(KeyringError(format!(
            "ロック解除の時間は 1〜{} 秒で指定してください",
            u32::MAX
        ))),
    }
}

/// 鍵を読む。無い・期限切れなら `None`。
pub fn get(name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
    imp::get(name)
}

/// 鍵を消す。無ければ何もしない。消したら真。
pub fn remove(name: &str) -> Result<bool, KeyringError> {
    imp::remove(name)
}

/// 解錠時の 2 本の格納を、同じアカウントへのロック・ログアウトと直列化する。
pub fn unlock(
    home: &Home,
    tag: &str,
    secret_key: &[u8],
    master: &[u8],
    timeout: u64,
) -> anyhow::Result<()> {
    check_timeout(Some(timeout))?;
    let _lock = home.lock_keyring()?;
    put(&name(tag, "secret-key"), secret_key, None)?;
    imp::put_master(tag, master, timeout)?;
    Ok(())
}

pub fn put_master(home: &Home, tag: &str, secret: &[u8], timeout: u64) -> anyhow::Result<()> {
    let _lock = home.lock_keyring()?;
    Ok(imp::put_master(tag, secret, timeout)?)
}

pub fn get_master(home: &Home, tag: &str) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    let _lock = existing_keyring_lock(home)?;
    Ok(imp::get_master(tag)?)
}

pub fn remove_master(home: &Home, tag: &str) -> anyhow::Result<()> {
    let _lock = existing_keyring_lock(home)?;
    Ok(imp::remove_master(tag)?)
}

pub fn remove_account(home: &Home, tag: &str) -> anyhow::Result<()> {
    let _lock = existing_keyring_lock(home)?;
    let master = imp::remove_master(tag);
    let secret = remove(&name(tag, "secret-key"));
    master?;
    secret?;
    Ok(())
}

fn existing_keyring_lock(home: &Home) -> anyhow::Result<Option<crate::state::DirLock>> {
    use std::io::{Error, ErrorKind};

    match home.lock_keyring() {
        Ok(guard) => Ok(Some(guard)),
        // 旧版から移行する前にロックファイルを作れない場合も、鍵は読める期限内に
        // 使え、ロックで無効化できる。鍵を新しく格納する経路ではロック取得が必須。
        Err(e)
            if e.chain().any(|cause| {
                cause.downcast_ref::<Error>().is_some_and(|cause| {
                    matches!(
                        cause.kind(),
                        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                    )
                })
            }) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use linux_keyutils::{
        Key, KeyError, KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, KeySerialId, Permission,
    };
    use zeroize::Zeroizing;

    use keyutils_raw::{KEY_SPEC_THREAD_KEYRING, KeyringSerial};
    use rustix::io::Errno;

    use super::KeyringError;

    const MASTER: &str = "master-key";
    #[cfg(not(test))]
    const PARENT: KeyRingIdentifier = KeyRingIdentifier::User;
    #[cfg(test)]
    const PARENT: KeyRingIdentifier = KeyRingIdentifier::Process;

    fn err(e: KeyError) -> KeyringError {
        let hint = match e {
            KeyError::AccessDenied => {
                "利用者の鍵束に届きません。`keyctl show @u` で確認し、届かないときは、ログインのセッション\
                 （SSH やターミナル）から実行してください"
            }
            // ENOSYS（38）はカーネルに鍵束が無いとき。EPERM は seccomp で禁止されているとき。
            KeyError::OperationNotSupported
            | KeyError::PermissionDenied
            | KeyError::Unknown(38) => {
                "この環境ではカーネルの鍵束を使えません。コンテナでは keyctl のシステムコールが禁止されている\
                 ことがあります（Docker の既定の seccomp など）。鍵束を使えるホストで実行してください"
            }
            _ => "",
        };
        if hint.is_empty() {
            KeyringError(format!("{e:?}"))
        } else {
            KeyringError(format!("{e:?}。{hint}"))
        }
    }

    pub(super) fn ring() -> Result<KeyRing, KeyringError> {
        KeyRing::from_special_id(PARENT, true).map_err(err)
    }

    fn missing(e: &KeyError) -> bool {
        matches!(
            e,
            KeyError::KeyDoesNotExist | KeyError::KeyExpired | KeyError::KeyRevoked
        )
    }

    pub fn put(name: &str, secret: &[u8], timeout: Option<u64>) -> Result<(), KeyringError> {
        let secs = super::check_timeout(timeout)?;
        put_in(ring()?, name, secret, secs)
    }

    pub(super) fn put_in(
        destination: KeyRing,
        name: &str,
        secret: &[u8],
        secs: Option<usize>,
    ) -> Result<(), KeyringError> {
        put_with(destination, name, secret, |key| configure(key, secs))
    }

    fn configure(key: &Key, secs: Option<usize>) -> Result<(), KeyringError> {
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
        if let Some(secs) = secs {
            key.set_timeout(secs).map_err(err)?;
        }
        Ok(())
    }

    // 鍵を作るスレッドが必ず所持している鍵束（`@t`）で、権限と期限を設定する。
    // 設定してからリンクすれば、`@u` を所持していないセッションでも使え、
    // 期限や権限を設定できなかった鍵が格納先から読める状態にならない。
    pub(super) fn put_with(
        destination: KeyRing,
        name: &str,
        secret: &[u8],
        configure: impl FnOnce(&Key) -> Result<(), KeyringError>,
    ) -> Result<(), KeyringError> {
        let staging = KeyRing::from_special_id(KeyRingIdentifier::Thread, true).map_err(err)?;
        let key = staging.add_key(name, secret).map_err(err)?;
        let replaced = configure(&key).and_then(|()| {
            let previous = match destination.search(name) {
                Ok(previous) => Some(previous),
                Err(e) if missing(&e) => None,
                Err(e) => return Err(err(e)),
            };
            // カーネルは同名のリンクを原子的に置き換える。古いリンクの使用量を
            // 引き継ぐので、期限切れ直後でリンクが残っている場合も増えない。
            destination.link_key(key).map_err(err)?;
            Ok(previous)
        });
        match replaced {
            Ok(previous) => {
                // 格納済みの鍵は有効なので、作業用リンクだけを外す。外せなければ
                // スレッドの終了時に作業用の鍵束ごと回収される。
                let _ = staging.unlink_key(key);
                if let Some(previous) = previous {
                    // リンクの置換は完了しているため、回収済みでも書き込みは成功。
                    let _ = previous.invalidate();
                }
                Ok(())
            }
            Err(e) => {
                let _ = staging.unlink_key(key);
                let _ = key.invalidate();
                Err(e)
            }
        }
    }

    pub fn get(name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        get_from(ring()?, name)
    }

    fn get_from(
        destination: KeyRing,
        name: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        let key = match destination.search(name) {
            Ok(k) => k,
            Err(e) if missing(&e) => return Ok(None),
            Err(e) => return Err(err(e)),
        };
        read_key(key)
    }

    fn read_key(key: Key) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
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
        remove_from(ring()?, name)
    }

    pub(super) fn remove_from(destination: KeyRing, name: &str) -> Result<bool, KeyringError> {
        let key = match destination.search(name) {
            Ok(k) => k,
            Err(e) if missing(&e) => return Ok(false),
            Err(e) => return Err(err(e)),
        };
        // GC にリンクを掃除させると、そのリンクの使用量が鍵束に残る。
        // 鍵束への書き込み権限がない場合でも、鍵に対する権限で無効化を試みる。
        if destination
            .unlink_key(key)
            .is_err_and(|e| missing(&e) || e == KeyError::MissingFileOrDirectory)
        {
            return Ok(false);
        }
        match key.invalidate() {
            Ok(()) => Ok(true),
            Err(e) if missing(&e) => Ok(true),
            Err(e) => Err(err(e)),
        }
    }
    // 子鍵束を作る操作と、その ID を指定する操作は、keyutils-raw の安全なラッパーを使う。
    fn raw_error(code: i32) -> KeyError {
        match Errno::from_raw_os_error(code) {
            Errno::NOKEY => KeyError::KeyDoesNotExist,
            Errno::KEYEXPIRED => KeyError::KeyExpired,
            Errno::KEYREVOKED => KeyError::KeyRevoked,
            Errno::NOENT => KeyError::MissingFileOrDirectory,
            Errno::ACCESS => KeyError::AccessDenied,
            Errno::PERM => KeyError::PermissionDenied,
            Errno::DQUOT => KeyError::QuotaExceeded,
            Errno::NOTSUP => KeyError::OperationNotSupported,
            _ => KeyError::Unknown(code),
        }
    }

    fn search(
        ring: KeyringSerial,
        kind: &str,
        name: &str,
    ) -> Result<Option<KeyringSerial>, KeyringError> {
        if name.contains('\0') {
            return Err(err(KeyError::InvalidDescription));
        }
        match keyutils_raw::keyctl_search(ring, kind, name, None) {
            Ok(id) => Ok(Some(id)),
            Err(e) if missing(&raw_error(e.0)) => Ok(None),
            Err(e) => Err(err(raw_error(e.0))),
        }
    }

    fn key(id: KeyringSerial) -> Key {
        Key::from_id(KeySerialId(id.get()))
    }

    fn child_name(tag: &str) -> String {
        super::name(tag, "unlock-v2")
    }

    fn child(parent: KeyringSerial, name: &str) -> Result<Option<KeyringSerial>, KeyringError> {
        let Some(id) = search(parent, "keyring", name)? else {
            return Ok(None);
        };
        let metadata = key(id).metadata().map_err(err)?;
        if metadata.get_uid() != rustix::process::geteuid().as_raw() {
            return Err(KeyringError(
                "ロック解除用の鍵束の所有者が一致しません".into(),
            ));
        }
        Ok(Some(id))
    }

    pub(super) fn put_master(tag: &str, secret: &[u8], timeout: u64) -> Result<(), KeyringError> {
        MasterRing::open(PARENT)?.put(tag, secret, timeout)?;
        #[cfg(test)]
        super::test_cleanup::placed(super::test_cleanup::PlacedKey::Master(tag.to_owned()));
        Ok(())
    }

    pub(super) fn get_master(tag: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        MasterRing::open(PARENT)?.get(tag)
    }

    pub(super) fn remove_master(tag: &str) -> Result<(), KeyringError> {
        MasterRing::open(PARENT)?.remove(tag)
    }

    pub(super) struct MasterRing {
        ring: KeyRing,
        id: KeyringSerial,
    }

    // 呼び出し元が状態ディレクトリのロックを持つ。
    impl MasterRing {
        pub(super) fn open(id: KeyRingIdentifier) -> Result<Self, KeyringError> {
            Ok(Self {
                ring: KeyRing::from_special_id(id, true).map_err(err)?,
                id: KeyringSerial::new(id as i32)
                    .ok_or_else(|| err(KeyError::InvalidIdentifier))?,
            })
        }

        pub(super) fn put(
            &self,
            tag: &str,
            secret: &[u8],
            timeout: u64,
        ) -> Result<(), KeyringError> {
            let secs = super::check_timeout(Some(timeout))?;
            let description = child_name(tag);
            let current = child(self.id, &description)?;
            let previous = if let Some(current) = current {
                let previous = search(current, "user", MASTER)?;
                if previous.is_none() {
                    // GC 後に残ったリンクの使用量を、新しい鍵の割り当てより先に戻す。
                    keyutils_raw::keyctl_clear(current).map_err(|e| err(raw_error(e.0)))?;
                }
                previous
            } else {
                None
            };
            let staging = keyutils_raw::keyctl_get_keyring_id(KEY_SPEC_THREAD_KEYRING, true)
                .map_err(|e| err(raw_error(e.0)))?;
            let new = keyutils_raw::add_key("user", MASTER, secret, staging)
                .map_err(|e| err(raw_error(e.0)))?;
            let stored = configure(&key(new), secs).and_then(|()| match current {
                Some(current) => {
                    keyutils_raw::keyctl_link(new, current).map_err(|e| err(raw_error(e.0)))
                }
                None => self.publish_child(&description, staging, new),
            });
            let _ = keyutils_raw::keyctl_unlink(new, staging);
            if let Err(e) = stored {
                let _ = key(new).invalidate();
                return Err(e);
            }
            if let Some(previous) = previous {
                let _ = key(previous).invalidate();
            }
            // 古い版の有効な鍵は、新しい鍵の格納が済むまで読める状態で残す。
            let _ = remove_from(self.ring, &super::name(tag, MASTER));
            Ok(())
        }

        fn publish_child(
            &self,
            description: &str,
            staging: KeyringSerial,
            master: KeyringSerial,
        ) -> Result<(), KeyringError> {
            let child = keyutils_raw::add_key("keyring", description, &[], staging)
                .map_err(|e| err(raw_error(e.0)))?;
            let stored = (|| {
                // @u を所持していない同じ利用者のセッションからも子鍵束を操作できる。
                let perms = KeyPermissionsBuilder::builder()
                    .posessor(Permission::ALL)
                    .user(Permission::VIEW | Permission::SEARCH | Permission::WRITE)
                    .build();
                key(child).set_perms(perms).map_err(err)?;
                keyutils_raw::keyctl_link(master, child).map_err(|e| err(raw_error(e.0)))?;
                keyutils_raw::keyctl_link(child, self.id).map_err(|e| err(raw_error(e.0)))
            })();
            let _ = keyutils_raw::keyctl_unlink(child, staging);
            stored
        }

        pub(super) fn get(&self, tag: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
            let Some(child) = child(self.id, &child_name(tag))? else {
                return get_from(self.ring, &super::name(tag, MASTER));
            };
            match search(child, "user", MASTER)? {
                Some(id) => read_key(key(id)),
                None => Ok(None),
            }
        }

        pub(super) fn remove(&self, tag: &str) -> Result<(), KeyringError> {
            let legacy = remove_from(self.ring, &super::name(tag, MASTER));
            if let Some(id) = child(self.id, &child_name(tag))? {
                // 旧版の鍵の削除に失敗した場合は、空の子鍵束を残してフォールバックを防ぐ。
                if legacy.is_ok() {
                    let _ = keyutils_raw::keyctl_unlink(id, self.id);
                }
                retire(id)?;
            }
            legacy.map(|_| ())
        }
    }

    fn retire(id: KeyringSerial) -> Result<(), KeyringError> {
        let active = search(id, "user", MASTER)?;
        // GC が期限切れの鍵をすでに回収していても、clear はリンク使用量を 0 にする。
        let cleared = keyutils_raw::keyctl_clear(id);
        if let Some(active) = active {
            match key(active).invalidate() {
                Ok(()) => {}
                Err(e) if missing(&e) => {}
                Err(e) => return Err(err(e)),
            }
        }
        match cleared {
            Ok(()) => Ok(()),
            Err(e) if missing(&raw_error(e.0)) => Ok(()),
            Err(e) => Err(err(raw_error(e.0))),
        }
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

    pub(super) fn put_master(_: &str, _: &[u8], _: u64) -> Result<(), KeyringError> {
        Err(unsupported())
    }

    pub(super) fn get_master(_: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        Err(unsupported())
    }

    pub(super) fn remove_master(_: &str) -> Result<(), KeyringError> {
        Err(unsupported())
    }
}

#[cfg(all(test, target_os = "linux"))]
/// 鍵束のシステムコールそのものが使えない環境（コンテナの seccomp など）か。
/// そこでは鍵束の方式は動かないので、鍵束のテストは理由を出して飛ばす。
/// CI のランナー（セッションの鍵束が利用者の鍵束につながっていない）でも、鍵束のシステムコールは使える。
pub(crate) fn keyring_unavailable() -> bool {
    let probe = format!("serk:probe:{:?}", std::thread::current().id());
    match put(&probe, b"x", Some(5)) {
        Ok(()) => {
            let _ = remove(&probe);
            false
        }
        Err(e) => {
            let unavailable = e.0.contains("この環境ではカーネルの鍵束を使えません");
            if !unavailable {
                panic!("鍵束に置けません: {e}");
            }
            eprintln!("鍵束のシステムコールが使えないので飛ばします: {e}");
            true
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// 期限を 1 秒にした鍵が読めなくなるまで待つ。
    ///
    /// カーネルは鍵の期限をシステム時計で判定する。時計が巻き戻ると期限も延びるので、決まった秒数の
    /// 待ちにせず、読めなくなったかを繰り返し確かめる。待つ上限は、巻き戻らない `Instant` で測る。
    fn wait_until_expired<T, E: std::fmt::Debug>(mut read: impl FnMut() -> Result<Option<T>, E>) {
        let started = std::time::Instant::now();
        loop {
            match read() {
                Ok(None) => return,
                Ok(Some(_)) => {}
                Err(e) => panic!("鍵を読めません: {e:?}"),
            }
            assert!(
                started.elapsed() < std::time::Duration::from_secs(30),
                "期限を過ぎた鍵が読めたままです"
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    #[test]
    fn put_get_remove_round_trip() {
        if super::keyring_unavailable() {
            return;
        }
        let n = name(&format!("test{}", std::process::id()), "probe");
        put(&n, b"value-1", Some(60)).unwrap();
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

    #[test]
    fn out_of_range_timeouts_are_rejected_before_storing() {
        let n = name(&format!("test{}", std::process::id()), "timeout");
        for secs in [0, u64::from(u32::MAX) + 1, u64::MAX] {
            assert!(put(&n, b"v", Some(secs)).is_err(), "{secs}");
            assert!(get(&n).unwrap_or(None).is_none(), "{secs}");
        }
        assert!(check_timeout(Some(u64::from(u32::MAX))).is_ok());
        // 鍵束に置く前に断る（置いてから失敗させない）。
        for secs in [0, u64::from(u32::MAX) + 1, u64::MAX] {
            assert!(check_timeout(Some(secs)).is_err(), "{secs}");
        }
    }

    #[test]
    fn failed_configuration_preserves_the_previous_key() {
        let n = name(&format!("test{}", std::process::id()), "attrs");
        if keyring_unavailable() {
            return;
        }
        put(&n, b"old", None).unwrap();
        let r = imp::put_with(imp::ring().unwrap(), &n, b"new", |_| {
            Err(KeyringError("失敗".into()))
        });
        assert_eq!(r.unwrap_err().0, "失敗");
        assert_eq!(
            get(&n).unwrap().as_deref().map(Vec::as_slice),
            Some(&b"old"[..])
        );
    }

    fn disable_thread_keyring_writes() -> Result<(), linux_keyutils::KeyError> {
        use linux_keyutils::{
            Key, KeyPermissionsBuilder, KeyRingIdentifier, KeySerialId, Permission,
        };

        let ring_key = Key::from_id(KeySerialId(KeyRingIdentifier::Thread as i32));
        let perms = KeyPermissionsBuilder::builder()
            .posessor(Permission::ALL & !Permission::WRITE)
            .build();
        ring_key.set_perms(perms)
    }

    #[test]
    fn removal_invalidates_the_key_if_unlink_is_denied() {
        use linux_keyutils::{KeyError, KeyRing, KeyRingIdentifier};

        if keyring_unavailable() {
            return;
        }
        let ring = KeyRing::from_special_id(KeyRingIdentifier::Thread, true).unwrap();
        let name = "serk:test:deny-unlink";
        let key = ring.add_key(name, b"test").unwrap();
        disable_thread_keyring_writes().unwrap();
        assert_eq!(ring.unlink_key(key), Err(KeyError::AccessDenied));
        assert!(imp::remove_from(ring, name).unwrap());
        assert!(ring.search(&name).is_err());
    }

    #[test]
    fn put_succeeds_if_the_key_is_stored_but_staging_unlink_is_denied() {
        if keyring_unavailable() {
            return;
        }
        let name = "serk:test:deny-staging-unlink";
        imp::put_with(imp::ring().unwrap(), name, b"test", |_| {
            disable_thread_keyring_writes().unwrap();
            Ok(())
        })
        .unwrap();
        assert_eq!(
            get(name).unwrap().as_deref().map(Vec::as_slice),
            Some(&b"test"[..])
        );
        assert!(remove(name).unwrap());
    }

    #[test]
    fn new_unlock_replaces_the_legacy_key_for_this_account() {
        if keyring_unavailable() {
            return;
        }
        let temp = crate::testing::TempDir::new();
        let home = Home::new(temp.path());
        let tag = "test-migrate";
        let legacy = name(tag, "master-key");
        let other = name("test-unrelated", "master-key");
        put(&legacy, b"old", Some(60)).unwrap();
        put(&other, b"unrelated", Some(60)).unwrap();
        assert_eq!(
            get_master(&home, tag)
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"old"[..])
        );

        unlock(&home, tag, b"secret", b"new", 60).unwrap();
        assert!(get(&legacy).unwrap().is_none());
        assert_eq!(
            get_master(&home, tag)
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"new"[..])
        );

        // 移行時の中断で旧版の鍵が残っても、新しい鍵が期限切れならロック済みと扱う。
        put_master(&home, tag, b"new", 1).unwrap();
        put(&legacy, b"old", Some(60)).unwrap();
        wait_until_expired(|| get_master(&home, tag));
        assert!(get(&legacy).unwrap().is_some());
        remove_master(&home, tag).unwrap();
        assert!(get_master(&home, tag).unwrap().is_none());
        assert!(get(&legacy).unwrap().is_none());
        assert!(get(&name(tag, "secret-key")).unwrap().is_some());
        assert!(get(&other).unwrap().is_some());
        remove_account(&home, tag).unwrap();
        assert!(get(&name(tag, "secret-key")).unwrap().is_none());
    }

    #[test]
    fn keyring_operation_can_run_while_the_state_directory_is_locked_for_output() {
        let temp = crate::testing::TempDir::new();
        let home = Home::new(temp.path());
        let output = crate::output::SecretFile::lock(&temp.path().join("ref-map.json")).unwrap();
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| sent.send(home.lock_keyring().is_ok()).unwrap());
            let acquired = received.recv_timeout(std::time::Duration::from_secs(2));
            drop(output);
            assert_eq!(acquired, Ok(true));
        });
    }

    #[test]
    fn read_only_home_can_still_lock_a_legacy_key() {
        use std::fs::{Permissions, set_permissions};
        use std::os::unix::fs::PermissionsExt as _;

        if keyring_unavailable() || rustix::process::geteuid().is_root() {
            return;
        }
        let temp = crate::testing::TempDir::new();
        let home = Home::new(temp.path());
        let tag = "test-read-only";
        put(&name(tag, "master-key"), b"old", Some(60)).unwrap();
        set_permissions(temp.path(), Permissions::from_mode(0o500)).unwrap();
        let result = remove_master(&home, tag);
        set_permissions(temp.path(), Permissions::from_mode(0o700)).unwrap();

        result.unwrap();
        assert!(get_master(&home, tag).unwrap().is_none());
    }

    #[test]
    fn user_keyring_removes_links_on_lock() {
        use keyutils_raw::{KEY_SPEC_USER_KEYRING, keyctl_search};
        use linux_keyutils::{KeyError, KeyRing, KeyRingIdentifier};
        use rustix::io::Errno;

        // UID 全体でクォータを共有するため、利用者の鍵束に対する確認は 1 回ずつに絞る。
        if keyring_unavailable() {
            return;
        }
        let ring = KeyRing::from_special_id(KeyRingIdentifier::User, true).unwrap();
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let tag = format!("{:032x}", u128::from_ne_bytes(nonce));
        let direct_name = name(&tag, "test-lock");
        assert!(matches!(
            ring.search(&direct_name),
            Err(KeyError::KeyDoesNotExist)
        ));

        let master_ring = imp::MasterRing::open(KeyRingIdentifier::User).unwrap();
        assert!(master_ring.get(&tag).unwrap().is_none());
        struct Cleanup(KeyRing, String, imp::MasterRing, String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = imp::remove_from(self.0, &self.1);
                let _ = self.2.remove(&self.3);
            }
        }
        let cleanup = Cleanup(ring, direct_name, master_ring, tag);
        imp::put_in(ring, &cleanup.1, b"before-replacement", Some(60)).unwrap();
        let previous = ring.search(&cleanup.1).unwrap();
        imp::put_in(ring, &cleanup.1, b"test", Some(60)).unwrap();
        let key = ring.search(&cleanup.1).unwrap();
        assert_ne!(key.get_id(), previous.get_id());
        assert!(imp::remove_from(ring, &cleanup.1).unwrap());
        assert!(matches!(
            ring.unlink_key(key),
            Err(KeyError::KeyDoesNotExist | KeyError::MissingFileOrDirectory)
        ));
        assert!(matches!(
            ring.search(&cleanup.1),
            Err(KeyError::KeyDoesNotExist)
        ));

        let parent = KEY_SPEC_USER_KEYRING;
        let child_name = name(&cleanup.3, "unlock-v2");
        cleanup.2.put(&cleanup.3, b"test", 1).unwrap();
        assert!(keyctl_search(parent, "keyring", &child_name, None).is_ok());
        wait_until_expired(|| cleanup.2.get(&cleanup.3));
        cleanup.2.remove(&cleanup.3).unwrap();
        assert_eq!(
            keyctl_search(parent, "keyring", &child_name, None)
                .unwrap_err()
                .0,
            Errno::NOKEY.raw_os_error()
        );
    }

    #[test]
    fn expired_master_key_can_be_locked_or_replaced() {
        if keyring_unavailable() {
            return;
        }
        let temp = crate::testing::TempDir::new();
        let home = Home::new(temp.path());
        let tag = "test-expired-master";

        // 期限を迎えたあと、直接ロックするときと、再解錠してからロックするときを両方通す。
        for replace in [false, true] {
            put_master(&home, tag, b"test", 1).unwrap();
            wait_until_expired(|| get_master(&home, tag));
            if replace {
                put_master(&home, tag, b"replacement", 60).unwrap();
                assert!(get_master(&home, tag).unwrap().is_some());
            }
            remove_master(&home, tag).unwrap();
            assert!(get_master(&home, tag).unwrap().is_none());
        }
    }
}
