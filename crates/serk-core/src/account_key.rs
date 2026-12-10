//! Account Key と、それを包む 3 つの鍵（ADR 0017 の 1・3、ADR 0018 の 1・2）。
//!
//! ```text
//! Master Key ─────────────────────────────┐
//! PRF Wrap Key（PRF の出力 + Secret Key）──┼─ ラップ ─▶ Account Key ─ ラップ ─▶ Vault Key
//! Recovery Wrap Key（復旧キー + Secret Key）┘
//! ```
//!
//! - Account Key はアカウントごとに 1 つの 32 バイトの乱数で、クライアントが作る
//! - ラップの AAD は `vault_id` を空にし、`item_id` に何で包んだかを示す ID を入れる。
//!   Master Key のラップは Account Key の ID、PRF のラップはクレデンシャル ID（base64url、パディングなし）、
//!   復旧キーのラップは復旧キーの ID。別の ID のラップへの差し替えは復号に失敗する
//! - PRF Wrap Key と復旧キーの鍵は、HKDF の salt に Secret Key を入れる（ADR 0017 の 3、ADR 0018 の 2）
//! - 復旧キーの表記は Secret Key と同じ base32 の前に `RK-` を付ける。読むときは `RK` を必須にする
//!
//! エラーには入力を含めない（入力は秘密の値そのもの）。
//!
//! Account Key を開く関数に渡す ID（`account_key_id`）は、サーバが返した `users.account_key_id` の値を
//! そのまま渡す。PRF と復旧キーのラップの AAD には Account Key の ID が入らないので、ID とラップの組は
//! ここでは確かめられない（取り違えると、あとで Master Key のラップを作り直すときに別の ID が入る）。

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::envelope::{Aad, Envelope, RecordKind, decrypt, encrypt};
use crate::error::{Error, Result};
use crate::kdf::{expand, extract};
use crate::keys::{
    AccountKey, KEY_LEN, MasterKey, PrfOutput, RecoveryAuthKey, RecoveryKey, SecretKey,
    SymmetricKey,
};
use crate::secret_key::{SECRET_KEY_TEXT_LEN, is_separator};

/// PRF の入力（salt）を作るラベル。サービス全体で 1 つの定数（ADR 0017 の 3）。
pub const PRF_UNLOCK_LABEL: &[u8] = b"serk/v1/prf-unlock";
/// PRF Wrap Key の HKDF のラベル。後ろにクレデンシャル ID のバイト列を続ける。
pub const PRF_WRAP_KEY_LABEL: &[u8] = b"serk/v1/prf-wrap-key";
/// Recovery Wrap Key の HKDF のラベル（ADR 0018 の 2）。
pub const RECOVERY_WRAP_KEY_LABEL: &[u8] = b"serk/v1/recovery-wrap-key";
/// Recovery Auth Key の HKDF のラベル（ADR 0018 の 2）。
pub const RECOVERY_AUTH_KEY_LABEL: &[u8] = b"serk/v1/recovery-auth-key";

/// Account Key と復旧キーの ID のバイト数（16 バイトの乱数を小文字の 16 進にする）。
pub const KEY_ID_BYTES: usize = 16;
/// 復旧キーの表記の前置き。
pub const RECOVERY_KEY_PREFIX: &str = "RK-";
/// 区切りを含めた復旧キーの表記の長さ（`RK-` + 31）。
pub const RECOVERY_KEY_TEXT_LEN: usize = RECOVERY_KEY_PREFIX.len() + SECRET_KEY_TEXT_LEN;
/// クレデンシャル ID の長さの上限（WebAuthn の credential ID は 1023 バイトまで）。
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// 新しい Account Key を作る。
pub fn generate_account_key() -> Result<AccountKey> {
    AccountKey::generate()
}

/// Account Key・復旧キーの ID（16 バイトの乱数の小文字の 16 進、32 文字）を作る。
pub fn generate_key_id() -> Result<String> {
    let mut bytes = [0u8; KEY_ID_BYTES];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Random)?;
    let mut out = String::with_capacity(KEY_ID_BYTES * 2);
    for b in bytes {
        out.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        out.push(char::from(b"0123456789abcdef"[usize::from(b & 0x0f)]));
    }
    Ok(out)
}

/// ID が空でないことを確かめる（空の ID では、ラップをどの鍵にも結び付けられない）。
fn check_id(what: &'static str, id: &str) -> Result<()> {
    if id.is_empty() || id.len() > MAX_CREDENTIAL_ID_LEN * 2 {
        return Err(Error::LengthOutOfRange {
            what,
            min: 1,
            max: MAX_CREDENTIAL_ID_LEN * 2,
        });
    }
    Ok(())
}

fn check_credential_id(credential_id: &[u8]) -> Result<()> {
    if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID_LEN {
        return Err(Error::LengthOutOfRange {
            what: "credential_id",
            min: 1,
            max: MAX_CREDENTIAL_ID_LEN,
        });
    }
    Ok(())
}

fn account_key_aad(kind: RecordKind, id: &str) -> Aad {
    Aad::new("", id, kind)
}

fn wrap(
    key: &SymmetricKey,
    kind: RecordKind,
    id: &str,
    account_key: &AccountKey,
) -> Result<Envelope> {
    encrypt(key, account_key.as_bytes(), &account_key_aad(kind, id))
}

fn unwrap(
    key: &SymmetricKey,
    kind: RecordKind,
    id: &str,
    wrapped: &Envelope,
) -> Result<AccountKey> {
    let plaintext = decrypt(key, wrapped, &account_key_aad(kind, id))?;
    AccountKey::from_slice(plaintext.as_bytes())
}

/// Account Key を Master Key で包む（`users.wrapped_account_key`）。`account_key_id` は Account Key の ID。
pub fn wrap_account_key_with_master(
    master_key: &MasterKey,
    account_key_id: &str,
    account_key: &AccountKey,
) -> Result<Envelope> {
    check_id("account_key_id", account_key_id)?;
    wrap(
        &master_key.as_symmetric_key(),
        RecordKind::AccountKeyWrap,
        account_key_id,
        account_key,
    )
}

/// Master Key で包んだ Account Key を取り出す。鍵・ID・暗号文のどれかが違えば [`Error::Decryption`]。
pub fn unwrap_account_key_with_master(
    master_key: &MasterKey,
    account_key_id: &str,
    wrapped: &Envelope,
) -> Result<AccountKey> {
    check_id("account_key_id", account_key_id)?;
    unwrap(
        &master_key.as_symmetric_key(),
        RecordKind::AccountKeyWrap,
        account_key_id,
        wrapped,
    )
}

/// PRF の入力（`SHA-256("serk/v1/prf-unlock")`）。`navigator.credentials.get()` の
/// `extensions.prf.eval.first` に渡す。秘密の値ではない。
pub fn prf_unlock_input() -> [u8; KEY_LEN] {
    Sha256::digest(PRF_UNLOCK_LABEL).into()
}

/// PRF Wrap Key を作る（ADR 0017 の 3）。
///
/// `HKDF-SHA256(IKM = prf_output, salt = Secret Key, info = "serk/v1/prf-wrap-key" ‖ クレデンシャル ID)`
pub fn derive_prf_wrap_key(
    prf_output: &PrfOutput,
    secret_key: &SecretKey,
    credential_id: &[u8],
) -> Result<SymmetricKey> {
    check_credential_id(credential_id)?;
    let prk = extract(secret_key, prf_output.as_bytes());
    let mut info = Vec::with_capacity(PRF_WRAP_KEY_LABEL.len() + credential_id.len());
    info.extend_from_slice(PRF_WRAP_KEY_LABEL);
    info.extend_from_slice(credential_id);
    Ok(SymmetricKey::from_array(&*expand(&prk, &info)?))
}

fn credential_item_id(credential_id: &[u8]) -> Result<String> {
    check_credential_id(credential_id)?;
    Ok(URL_SAFE_NO_PAD.encode(credential_id))
}

/// Account Key を PRF Wrap Key で包む（`webauthn_credentials.prf_wrapped_account_key`）。
pub fn wrap_account_key_with_prf(
    prf_wrap_key: &SymmetricKey,
    credential_id: &[u8],
    account_key: &AccountKey,
) -> Result<Envelope> {
    wrap(
        prf_wrap_key,
        RecordKind::AccountKeyPrfWrap,
        &credential_item_id(credential_id)?,
        account_key,
    )
}

/// PRF Wrap Key で包んだ Account Key を取り出す。
pub fn unwrap_account_key_with_prf(
    prf_wrap_key: &SymmetricKey,
    credential_id: &[u8],
    wrapped: &Envelope,
) -> Result<AccountKey> {
    unwrap(
        prf_wrap_key,
        RecordKind::AccountKeyPrfWrap,
        &credential_item_id(credential_id)?,
        wrapped,
    )
}

/// 復旧キーから作る 2 つの鍵（ADR 0018 の 2）。
pub struct RecoveryKeys {
    /// Account Key を包む鍵。サーバへ送らない。
    pub wrap_key: SymmetricKey,
    /// 復旧を始めるときにサーバへ示す値。
    pub auth_key: RecoveryAuthKey,
}

impl core::fmt::Debug for RecoveryKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryKeys(**redacted**)")
    }
}

/// 復旧キーと Secret Key から、Recovery Wrap Key と Recovery Auth Key を作る。
///
/// `prk_r = HKDF-Extract(salt = Secret Key, IKM = 復旧キー)` から、別のラベルで Expand する。
pub fn derive_recovery_keys(
    recovery_key: &RecoveryKey,
    secret_key: &SecretKey,
) -> Result<RecoveryKeys> {
    let prk = extract(secret_key, recovery_key.as_bytes());
    Ok(RecoveryKeys {
        wrap_key: SymmetricKey::from_array(&*expand(&prk, RECOVERY_WRAP_KEY_LABEL)?),
        auth_key: RecoveryAuthKey::from_array(&*expand(&prk, RECOVERY_AUTH_KEY_LABEL)?),
    })
}

/// Account Key を Recovery Wrap Key で包む（`users.recovery_wrapped_account_key`）。
pub fn wrap_account_key_with_recovery(
    recovery_wrap_key: &SymmetricKey,
    recovery_key_id: &str,
    account_key: &AccountKey,
) -> Result<Envelope> {
    check_id("recovery_key_id", recovery_key_id)?;
    wrap(
        recovery_wrap_key,
        RecordKind::AccountKeyRecoveryWrap,
        recovery_key_id,
        account_key,
    )
}

/// Recovery Wrap Key で包んだ Account Key を取り出す。
pub fn unwrap_account_key_with_recovery(
    recovery_wrap_key: &SymmetricKey,
    recovery_key_id: &str,
    wrapped: &Envelope,
) -> Result<AccountKey> {
    check_id("recovery_key_id", recovery_key_id)?;
    unwrap(
        recovery_wrap_key,
        RecordKind::AccountKeyRecoveryWrap,
        recovery_key_id,
        wrapped,
    )
}

impl RecoveryKey {
    /// CSPRNG で新しい復旧キーを作る。
    pub fn generate() -> Result<Self> {
        Self::random()
    }

    /// `RK-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の形にする。
    pub fn to_text(&self) -> Zeroizing<String> {
        let body = SecretKey::from_array(self.as_bytes()).to_text();
        let mut out = Zeroizing::new(String::with_capacity(RECOVERY_KEY_TEXT_LEN));
        out.push_str(RECOVERY_KEY_PREFIX);
        out.push_str(&body);
        out
    }

    /// 文字列の表記を解釈する。形が違えば [`Error::MalformedRecoveryKey`]。
    pub fn parse(text: &str) -> Result<Self> {
        Self::parse_chars(text.chars())
    }

    /// 文字の並びから解釈する。
    ///
    /// 区切り（`-` と空白）を除いた最初の 2 文字が `RK`（大文字・小文字を問わない）でなければ読まない。
    /// 残りを Secret Key と同じ規則（ADR 0003 の 2-1）で読む。`RK` の無い Secret Key は 26 文字なので、
    /// 先頭が `RK` でも残りが 24 文字になり読めない。
    pub fn parse_chars<I: IntoIterator<Item = char>>(chars: I) -> Result<Self> {
        let mut iter = chars.into_iter().filter(|c| !is_separator(*c));
        for expected in ['R', 'K'] {
            match iter.next() {
                Some(c) if c.eq_ignore_ascii_case(&expected) => {}
                _ => return Err(Error::MalformedRecoveryKey),
            }
        }
        let body = SecretKey::parse_chars(iter).map_err(|_| Error::MalformedRecoveryKey)?;
        Ok(Self::from_array(body.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sk() -> SecretKey {
        SecretKey::from_bytes([7; 16])
    }

    #[test]
    fn master_wrap_round_trips_and_binds_the_id() {
        let master = MasterKey::from_bytes([1; KEY_LEN]);
        let ak = generate_account_key().unwrap();
        let id = generate_key_id().unwrap();
        assert_eq!(id.len(), 32);
        let wrapped = wrap_account_key_with_master(&master, &id, &ak).unwrap();
        assert_eq!(
            unwrap_account_key_with_master(&master, &id, &wrapped).unwrap(),
            ak
        );
        assert_eq!(
            unwrap_account_key_with_master(&master, "other", &wrapped),
            Err(Error::Decryption)
        );
        assert!(wrap_account_key_with_master(&master, "", &ak).is_err());
    }

    #[test]
    fn kinds_do_not_cross() {
        let key = SymmetricKey::from_bytes([2; KEY_LEN]);
        let ak = AccountKey::from_bytes([3; KEY_LEN]);
        let master = MasterKey::from_bytes([2; KEY_LEN]);
        // 同じ鍵と同じ ID の文字列でも、種類が違えば開けない
        let id = URL_SAFE_NO_PAD.encode(b"cred");
        let prf = wrap_account_key_with_prf(&key, b"cred", &ak).unwrap();
        assert_eq!(
            unwrap_account_key_with_master(&master, &id, &prf),
            Err(Error::Decryption)
        );
        assert_eq!(
            unwrap_account_key_with_recovery(&key, &id, &prf),
            Err(Error::Decryption)
        );
        assert_eq!(
            unwrap_account_key_with_prf(&key, b"cred", &prf).unwrap(),
            ak
        );
        assert_eq!(
            unwrap_account_key_with_prf(&key, b"cred2", &prf),
            Err(Error::Decryption)
        );
    }

    #[test]
    fn prf_wrap_key_depends_on_every_input() {
        let out = PrfOutput::from_bytes([9; KEY_LEN]);
        let a = derive_prf_wrap_key(&out, &sk(), b"cred").unwrap();
        assert_ne!(
            a,
            derive_prf_wrap_key(&out, &SecretKey::from_bytes([8; 16]), b"cred").unwrap()
        );
        assert_ne!(a, derive_prf_wrap_key(&out, &sk(), b"cred2").unwrap());
        assert_ne!(
            a,
            derive_prf_wrap_key(&PrfOutput::from_bytes([0; KEY_LEN]), &sk(), b"cred").unwrap()
        );
        assert!(derive_prf_wrap_key(&out, &sk(), b"").is_err());
        assert!(derive_prf_wrap_key(&out, &sk(), &[0; MAX_CREDENTIAL_ID_LEN + 1]).is_err());
    }

    #[test]
    fn recovery_keys_are_separated() {
        let keys = derive_recovery_keys(&RecoveryKey::from_bytes([5; 16]), &sk()).unwrap();
        assert_ne!(keys.wrap_key.as_bytes(), keys.auth_key.as_bytes());
        assert!(!format!("{keys:?}").contains('5'));
    }

    #[test]
    fn recovery_key_text_requires_the_prefix() {
        for _ in 0..50 {
            let key = RecoveryKey::generate().unwrap();
            let text = key.to_text();
            assert_eq!(text.len(), RECOVERY_KEY_TEXT_LEN);
            assert!(text.starts_with("RK-"));
            assert_eq!(RecoveryKey::parse(&text).unwrap(), key);
            assert_eq!(RecoveryKey::parse(&text.to_lowercase()).unwrap(), key);
            assert_eq!(RecoveryKey::parse(&text.replace('-', " ")).unwrap(), key);
            // 前置きの無い表記（Secret Key の形）は読まない
            assert!(RecoveryKey::parse(&text[3..]).is_err());
            // Secret Key の欄に入れても読まない
            assert!(SecretKey::parse(&text).is_err());
        }
        // 先頭が RK の Secret Key は、前置きと取り違えない
        let sk_text = "RKAAA-AAAAA-AAAAA-AAAAA-AAAAA-A";
        assert!(SecretKey::parse(sk_text).is_ok());
        assert!(RecoveryKey::parse(sk_text).is_err());
        assert!(RecoveryKey::parse("").is_err());
        assert!(RecoveryKey::parse("RK").is_err());
    }

    #[test]
    fn prf_unlock_input_is_the_hash_of_the_label() {
        let input = prf_unlock_input();
        assert_eq!(
            input.to_vec(),
            Sha256::digest(b"serk/v1/prf-unlock").to_vec()
        );
    }
}
