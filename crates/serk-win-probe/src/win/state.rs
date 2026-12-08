//! #22 の確かめの前の状態を控え、終わったら戻す。
//!
//! #22 の `serk login` は、`serk` と同じフォルダのブリッジを `%LOCALAPPDATA%\serk\bin\serk-wsl-bridge.exe`
//! に写す（中身が違えば上書きする）。普段使いの CLI もこのブリッジを使うので、確かめの前に有無と中身を
//! 控え、終わったら元に戻す。控えは道具のフォルダの `saved` に置く。
//!
//! 試用のエージェントは `--hello-key-name serk-win-agent-trial-v1` で起動するので、普段使いの
//! Windows Hello の鍵（`serk-win-agent-unlock-v1`）には触らない。`restore-state` は試用の鍵だけを消す。

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::hello::{TRIAL_AGENT_KEY_NAME, delete_named_key};
use crate::report::{Report, Verdict};

const BRIDGE_LABEL: &str = r"%LOCALAPPDATA%\serk\bin\serk-wsl-bridge.exe";
const SAVED_DIR: &str = "saved";
const STATE_FILE: &str = "state.txt";
const SAVED_BRIDGE: &str = "serk-wsl-bridge.exe";

struct Paths {
    serk: PathBuf,
    bin: PathBuf,
    bridge: PathBuf,
    saved: PathBuf,
}

fn paths() -> Result<Paths, String> {
    let local = std::env::var_os("LOCALAPPDATA").ok_or("環境変数 LOCALAPPDATA がありません")?;
    let serk = PathBuf::from(local).join("serk");
    let bin = serk.join("bin");
    let bridge = bin.join("serk-wsl-bridge.exe");
    let saved = super::exe_dir()?.join(SAVED_DIR);
    Ok(Paths {
        serk,
        bin,
        bridge,
        saved,
    })
}

fn sha256_file(p: &Path) -> Result<String, String> {
    let bytes = std::fs::read(p).map_err(|e| format!("読めない: {e}"))?;
    Ok(Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// 確かめの前の状態を控える。
pub fn save_state(r: &mut Report) {
    let p = match paths() {
        Ok(p) => p,
        Err(e) => return r.add(Verdict::Error, "控え", e),
    };
    if p.saved.exists() {
        return r.add(
            Verdict::Error,
            "控え",
            "前の save-state の控えが残っている。先に restore-state を流す（上書きすると元の状態が分からなくなる）",
        );
    }
    if let Err(e) = std::fs::create_dir(&p.saved) {
        return r.add(
            Verdict::Error,
            "控え",
            format!("控えのフォルダを作れない: {e}"),
        );
    }
    let mut state = format!(
        "serk_existed={}\nbin_existed={}\nbridge_existed={}\n",
        p.serk.exists(),
        p.bin.exists(),
        p.bridge.exists()
    );
    if p.bridge.exists() {
        let copied = std::fs::copy(&p.bridge, p.saved.join(SAVED_BRIDGE))
            .map_err(|e| format!("写せない: {e}"))
            .and_then(|_| sha256_file(&p.bridge));
        match copied {
            Ok(hash) => {
                state.push_str(&format!("bridge_sha256={hash}\n"));
                r.add(
                    Verdict::Info,
                    "控え",
                    format!("{BRIDGE_LABEL} があったので、中身を控えた"),
                );
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&p.saved);
                return r.add(
                    Verdict::Error,
                    "控え",
                    format!("{BRIDGE_LABEL} を控えられない: {e}"),
                );
            }
        }
    } else {
        r.add(
            Verdict::Info,
            "控え",
            format!("{BRIDGE_LABEL} は無かった（restore-state で消す）"),
        );
    }
    if let Err(e) = std::fs::write(p.saved.join(STATE_FILE), state) {
        let _ = std::fs::remove_dir_all(&p.saved);
        return r.add(Verdict::Error, "控え", format!("控えを書けない: {e}"));
    }
    match super::hello::key_status(TRIAL_AGENT_KEY_NAME) {
        Ok(s) => r.add(
            Verdict::Info,
            "控え",
            format!(
                "試用の鍵 {TRIAL_AGENT_KEY_NAME}：OpenAsync = {}（restore-state で消す）",
                super::svc::key_status_name(s)
            ),
        ),
        Err(e) => r.add(Verdict::Info, "控え", e),
    }
    r.add(Verdict::Ok, "控え", "確かめの前の状態を控えた");
}

fn read_state(p: &Paths) -> Result<std::collections::BTreeMap<String, String>, String> {
    let text = std::fs::read_to_string(p.saved.join(STATE_FILE))
        .map_err(|e| format!("控えを読めない（save-state を流したか）: {e}"))?;
    Ok(text
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect())
}

/// 控えた状態に戻し、試用の鍵を消す。すべて戻せたら控えを消す。
pub fn restore_state(r: &mut Report) {
    let p = match paths() {
        Ok(p) => p,
        Err(e) => return r.add(Verdict::Error, "戻す", e),
    };
    let state = match read_state(&p) {
        Ok(s) => s,
        Err(e) => return r.add(Verdict::Error, "戻す", e),
    };
    let flag = |k: &str| state.get(k).map(String::as_str) == Some("true");
    let mut ok = true;
    if flag("bridge_existed") {
        let want = state.get("bridge_sha256").cloned().unwrap_or_default();
        let restored = std::fs::create_dir_all(&p.bin)
            .and_then(|_| std::fs::copy(p.saved.join(SAVED_BRIDGE), &p.bridge))
            .map_err(|e| format!("写し戻せない: {e}"))
            .and_then(|_| sha256_file(&p.bridge));
        match restored {
            Ok(hash) if !want.is_empty() && hash == want => r.add(
                Verdict::Ok,
                "戻す",
                format!("{BRIDGE_LABEL} を確かめの前の中身に戻した（SHA-256 が一致）"),
            ),
            Ok(_) => {
                ok = false;
                r.add(
                    Verdict::Error,
                    "戻す",
                    format!("{BRIDGE_LABEL} を写し戻したが、中身が控えと一致しない"),
                );
            }
            Err(e) => {
                ok = false;
                r.add(Verdict::Error, "戻す", format!("{BRIDGE_LABEL}: {e}"));
            }
        }
    } else if p.bridge.exists() {
        match std::fs::remove_file(&p.bridge) {
            Ok(()) => r.add(
                Verdict::Ok,
                "戻す",
                format!("確かめの前は無かった {BRIDGE_LABEL} を消した"),
            ),
            Err(e) => {
                ok = false;
                r.add(
                    Verdict::Error,
                    "戻す",
                    format!("{BRIDGE_LABEL} を消せない: {e}"),
                );
            }
        }
    } else {
        r.add(
            Verdict::Ok,
            "戻す",
            format!("{BRIDGE_LABEL} は確かめの前と同じく無い"),
        );
    }
    // 確かめの前に無かったフォルダは、空なら消す（中身があれば、ほかで使っているので残す）
    for (dir, key, label) in [
        (&p.bin, "bin_existed", r"%LOCALAPPDATA%\serk\bin"),
        (&p.serk, "serk_existed", r"%LOCALAPPDATA%\serk"),
    ] {
        if !flag(key) && dir.exists() {
            let empty = std::fs::read_dir(dir)
                .map(|mut it| it.next().is_none())
                .unwrap_or(false);
            if empty && std::fs::remove_dir(dir).is_ok() {
                r.add(
                    Verdict::Info,
                    "戻す",
                    format!("確かめの前は無かった {label} を消した"),
                );
            } else {
                r.add(
                    Verdict::Info,
                    "戻す",
                    format!("確かめの前は無かった {label} は、空ではないので残した"),
                );
            }
        }
    }
    delete_named_key(r, TRIAL_AGENT_KEY_NAME);
    if ok {
        match std::fs::remove_dir_all(&p.saved) {
            Ok(()) => r.add(Verdict::Info, "戻す", "控えを消した"),
            Err(e) => r.add(Verdict::Error, "戻す", format!("控えを消せない: {e}")),
        }
    } else {
        r.add(
            Verdict::Error,
            "戻す",
            "戻せなかったものがあるので、控え（道具のフォルダの saved）を残した",
        );
    }
}

/// 控えが残っていないか（verify-clean 用）。
pub fn saved_exists() -> Result<bool, String> {
    Ok(paths()?.saved.exists())
}
