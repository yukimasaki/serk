//! DPAPI（`CryptProtectData` / `CryptUnprotectData`）。現在ユーザーの鍵で保護する。

use std::ffi::c_void;

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::core::HSTRING;
use zeroize::{Zeroize, Zeroizing};

use super::sys::win_err;

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

/// 出力のバッファを写し取り、ゼロ化してから `LocalFree` する。
///
/// SAFETY: `out` は DPAPI が LocalAlloc で返したバッファ
unsafe fn take_output(out: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
    if out.pbData.is_null() {
        return Zeroizing::new(Vec::new());
    }
    unsafe {
        let slice = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let copied = Zeroizing::new(slice.to_vec());
        slice.zeroize();
        let _ = LocalFree(Some(HLOCAL(out.pbData as *mut c_void)));
        copied
    }
}

/// データを保護する。`entropy` を渡したら、取り出すときにも同じ値が要る。
pub fn protect(data: &[u8], entropy: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let input = blob(data);
    let ent = entropy.map(blob);
    let mut out = CRYPT_INTEGER_BLOB::default();
    let descr = HSTRING::from("serk-win-agent unlock key");
    // SAFETY: 入力のバッファは呼び出しのあいだ生きている。出力は take_output で解放する
    unsafe {
        CryptProtectData(
            &input,
            &descr,
            ent.as_ref().map(|e| e as *const _),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
        .map_err(|e| win_err("CryptProtectData", &e))?;
        Ok(take_output(out).to_vec())
    }
}

/// 保護したデータを取り出す。
pub fn unprotect(data: &[u8], entropy: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>, String> {
    let input = blob(data);
    let ent = entropy.map(blob);
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: 入力のバッファは呼び出しのあいだ生きている。出力は take_output で解放する
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            ent.as_ref().map(|e| e as *const _),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
        .map_err(|e| win_err("CryptUnprotectData", &e))?;
        Ok(take_output(out))
    }
}
