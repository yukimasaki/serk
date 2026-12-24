//! 承認の窓の枠（タイトルバーの配色とアイコン）を、OS に依らずに組み立てる部分（#289）。
//!
//! `win::confirm_webview` が、ここで作った画素を `HICON` にして窓に付け、色を DWM の属性に渡す。
//! 色は承認の画面の見た目（`web/src/brand/tokens.css`）に合わせる。
//!
//! - タイトルバーの地の色：窓の面（`--brand-window`）
//! - タイトルバーの文字の色：本文（`--brand-ink`）
//! - 枠の色：溝（明るいテーマは `--brand-well`、暗いテーマは `--brand-button-2`）
//! - アイコン：青のグラデーションの角丸の四角に、白の鍵穴（serk は秘密を預かる道具なので）

use crate::confirm_text::{ConfirmItem, ConfirmText};

/// タイトルバーの地の色（明るいテーマ。`--brand-window` = `#ebeff1`）。
pub const CAPTION_LIGHT: u32 = 0xebeff1;
/// タイトルバーの地の色（暗いテーマ。`#363430`）。
pub const CAPTION_DARK: u32 = 0x363430;
/// タイトルバーの文字の色（明るいテーマ。`--brand-ink` = `#13191d`）。
pub const TEXT_LIGHT: u32 = 0x13191d;
/// タイトルバーの文字の色（暗いテーマ。`#f6f3ef`）。
pub const TEXT_DARK: u32 = 0xf6f3ef;
/// 枠の色（明るいテーマ。`--brand-well` = `#acb4b8`）。
pub const BORDER_LIGHT: u32 = 0xacb4b8;
/// 枠の色（暗いテーマ。`#5b5753`）。
pub const BORDER_DARK: u32 = 0x5b5753;

/// 窓の幅と高さから、画面の表示域を除いた分（枠とタイトルバー。96 dpi のとき）。
const FRAME: (i32, i32) = (16, 39);
/// 画面の表示域の幅と、高さの範囲（96 dpi のとき）。
const CLIENT_WIDTH: i32 = 560;
const CLIENT_HEIGHTS: (i32, i32) = (240, 648);

/// 承認ウィンドウの大きさ（96 dpi のとき。枠とタイトルバーを含む）。
///
/// 高さは、中身がスクロールなしで収まる見込みの大きさ（`web/src/approval/approval.css` の寸法から数える）。上限を
/// 超える一覧と、見込みより長く折り返した値は、画面の中でスクロールする。
pub fn window_size(text: &ConfirmText) -> (i32, i32) {
    let (min, max) = CLIENT_HEIGHTS;
    (
        CLIENT_WIDTH + FRAME.0,
        content_height(text).clamp(min, max) + FRAME.1,
    )
}

/// 中身の高さの見込み。
fn content_height(text: &ConfirmText) -> i32 {
    // 1 行に入る文字数（全角。半角は半分に数える）から、行の数を見積もる
    let rows = |s: &str, per_row: i32| {
        let half: i32 = s.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum();
        (half + per_row * 2 - 1).div_euclid(per_row * 2).max(1)
    };
    let items = |list: &[ConfirmItem]| match list.len() as i32 {
        0 => 0,
        n => {
            let lines: i32 = list
                .iter()
                .map(|i| rows(&i.label, 16).max(rows(&i.value, 17)))
                .sum();
            24 + lines * 21 + (n - 1) * 6
        }
    };
    let single = text.is_single_vault();
    let mut height = 66 + 84;
    let shown: Vec<_> = text.vaults.iter().filter(|g| !g.folded).collect();
    if single {
        height += 188 + items(&text.items) + items(&text.lead_items);
    } else if !shown.is_empty() || !text.items.is_empty() {
        height += 16 + items(&text.items) + items(&text.lead_items);
        height += if shown.iter().map(|g| g.vaults.len()).sum::<usize>() >= 5 {
            32
        } else {
            0
        };
        let sections = shown.len()
            + usize::from(!text.items.is_empty())
            + usize::from(!text.lead_items.is_empty());
        height += 9 * (sections.max(1) as i32 - 1);
    }
    if !single {
        let shared = text.requester.as_ref().is_some_and(|r| r.peer.is_none()) && shown.len() == 1;
        for g in &shown {
            height += if g.label.is_some() { 33 } else { 0 };
            height += if g.peer.is_some() && !shared { 28 } else { 0 };
            height += if g.vaults.is_empty() || g.more > 0 {
                38
            } else {
                0
            };
            for v in &g.vaults {
                let mut row = 63;
                row += if v.sensitive { 21 } else { 0 };
                row += if v.name_alert { 24 } else { 0 };
                row += match v.effects.len() as i32 {
                    0 => 0,
                    n => 6 + n * 22,
                };
                height += row.max(72);
            }
        }
    }
    height += if text.code.is_some() { 126 } else { 0 };
    if let Some(c) = &text.command {
        height += 22 + 26 * c.command.as_deref().map_or(1, |s| rows(s, 18)).min(3);
        height += c
            .reason
            .as_deref()
            .map_or(0, |s| 6 + 22 * rows(s, 27).min(3));
    }
    height += if text.timed.is_some() { 54 } else { 0 };
    height += 36 * text.notices.len() as i32;
    if let Some(r) = &text.requester {
        height += if text.command.is_some() || text.code.is_some() {
            55
        } else {
            40
        };
        let group_peer = match shown.as_slice() {
            [only] => only.peer.as_ref(),
            _ => None,
        };
        height += match r.peer.as_ref().or(group_peer) {
            None => 0,
            Some(p) => {
                22 * p
                    .origin
                    .as_deref()
                    .map_or(1, |o| if o.len() > 44 { 1 + rows(o, 34) } else { 1 })
            }
        };
        height += if r.verified_pid.is_some() { 25 } else { 0 };
    }
    let details = !text.details.is_empty()
        || text.timed.is_some()
        || text.vaults.iter().any(|g| g.folded)
        || text.command.as_ref().is_some_and(|c| c.pid.is_some());
    height + if details { 31 } else { 0 }
}

/// アイコンの大きさ（大・小。タイトルバーとタスクバーが使う）。
pub const ICON_SIZES: [u32; 2] = [32, 16];

/// `0xRRGGBB` を COLORREF（`0x00BBGGRR`）にする。
pub const fn colorref(rgb: u32) -> u32 {
    ((rgb & 0x0000_00ff) << 16) | (rgb & 0x0000_ff00) | ((rgb >> 16) & 0x0000_00ff)
}

/// タイトルバーの地の色（COLORREF）。
pub const fn caption_color(dark: bool) -> u32 {
    colorref(if dark { CAPTION_DARK } else { CAPTION_LIGHT })
}

/// タイトルバーの文字の色（COLORREF）。
pub const fn text_color(dark: bool) -> u32 {
    colorref(if dark { TEXT_DARK } else { TEXT_LIGHT })
}

/// 枠の色（COLORREF）。
pub const fn border_color(dark: bool) -> u32 {
    colorref(if dark { BORDER_DARK } else { BORDER_LIGHT })
}

/// アイコンの角丸の四角のグラデーションの上端（承認の画面の対象のタイルの明るい側と同じ）。
const TILE_TOP: [f32; 3] = [0x1b as f32, 0x86 as f32, 0xd1 as f32];
/// 同下端。
const TILE_BOTTOM: [f32; 3] = [0x00 as f32, 0x57 as f32, 0x8c as f32];
/// 角丸の四角の角の半径（大きさに対する割合）。
const CORNER: f32 = 0.22;
/// 1 画素あたりの標本の数（縦横。縁を滑らかにする）。
const SAMPLES: u32 = 4;

/// 点が角丸の四角（`w` × `h`、角の半径 `r`）の中か。
fn inside_round_rect(x: f32, y: f32, w: f32, h: f32, r: f32) -> bool {
    if x < 0.0 || y < 0.0 || x > w || y > h {
        return false;
    }
    let dx = x - x.clamp(r, w - r);
    let dy = y - y.clamp(r, h - r);
    dx * dx + dy * dy <= r * r
}

/// 点が鍵穴（上の丸と、下に広がる足）の中か。`size` はアイコンの大きさ。
fn inside_keyhole(x: f32, y: f32, size: f32) -> bool {
    let cx = size * 0.5;
    // 上の丸
    let (cy, r) = (size * 0.40, size * 0.165);
    if (x - cx) * (x - cx) + (y - cy) * (y - cy) <= r * r {
        return true;
    }
    // 下の足（丸の下端に重ねる）
    let (top, bottom) = (size * 0.50, size * 0.74);
    if y >= top && y <= bottom {
        let t = (y - top) / (bottom - top);
        let half = size * (0.06 + 0.05 * t);
        if (x - cx).abs() <= half {
            return true;
        }
    }
    false
}

/// アイコンの画素（32bpp の DIB の並び）。行は上から下、画素は B, G, R, A の順。
///
/// 色は透明度を掛けておく（premultiplied alpha。`DrawIconEx` はこの並びをそのまま `AlphaBlend`
/// に渡す）。`size` が 0 なら空。
pub fn icon_bgra(size: u32) -> Vec<u8> {
    let n = size as usize;
    let mut out = vec![0u8; n * n * 4];
    if size == 0 {
        return out;
    }
    let s = size as f32;
    let samples = (SAMPLES * SAMPLES) as f32;
    for py in 0..size {
        for px in 0..size {
            let (mut tile, mut glyph) = (0u32, 0u32);
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let x = px as f32 + (sx as f32 + 0.5) / SAMPLES as f32;
                    let y = py as f32 + (sy as f32 + 0.5) / SAMPLES as f32;
                    if inside_round_rect(x, y, s, s, s * CORNER) {
                        tile += 1;
                        if inside_keyhole(x, y, s) {
                            glyph += 1;
                        }
                    }
                }
            }
            if tile == 0 {
                continue;
            }
            let alpha = tile as f32 / samples;
            // 被覆の中での鍵穴の割合（縁で色が薄くならないように）
            let ink = glyph as f32 / tile as f32;
            let t = py as f32 / (size.saturating_sub(1)).max(1) as f32;
            let i = ((py * size + px) * 4) as usize;
            for (channel, i_out) in [2usize, 1, 0].into_iter().enumerate() {
                let base = TILE_TOP[channel] + (TILE_BOTTOM[channel] - TILE_TOP[channel]) * t;
                let color = base + (255.0 - base) * ink;
                out[i + i_out] = (color * alpha).round().clamp(0.0, 255.0) as u8;
            }
            out[i + 3] = (alpha * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }
    out
}

/// 1bpp の 1 行のバイト数（16 ビットの境目まで。`CreateBitmap` の並び）。
pub const fn mask_stride(size: u32) -> usize {
    (size.div_ceil(16) * 2) as usize
}

/// アイコンの AND マスク（1bpp。行は下から上、1 は透明）。
pub fn icon_mask(size: u32) -> Vec<u8> {
    let stride = mask_stride(size);
    let mut out = vec![0u8; stride * size as usize];
    let bgra = icon_bgra(size);
    for py in 0..size as usize {
        let row = &bgra[py * size as usize * 4..][..size as usize * 4];
        // ビットマップの行は下から上
        let out_row = (size as usize - 1 - py) * stride;
        for px in 0..size as usize {
            if row[px * 4 + 3] < 128 {
                out[out_row + px / 8] |= 0x80 >> (px % 8);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colorref_swaps_red_and_blue() {
        assert_eq!(colorref(0x1b86d1), 0xd1861b);
        assert_eq!(colorref(0xebeff1), 0xf1efeb);
        assert_eq!(colorref(0x181c21), 0x211c18);
    }

    #[test]
    fn colors_follow_the_approval_screen() {
        assert_eq!(caption_color(false), 0xf1efeb);
        assert_eq!(caption_color(true), 0x303436);
        assert_eq!(text_color(false), 0x1d1913);
        assert_eq!(text_color(true), 0xeff3f6);
        assert_eq!(border_color(false), 0xb8b4ac);
        assert_eq!(border_color(true), 0x53575b);
    }

    /// 画面の見本（`screens.fixture.json`）を幅 560 の Chromium で出して測った高さと、見込みが大きくずれないこと。
    #[test]
    fn window_height_follows_the_measured_screens() {
        let fixture: std::collections::BTreeMap<String, ConfirmText> = serde_json::from_str(
            include_str!("../../../web/src/approval/screens.fixture.json"),
        )
        .unwrap();
        for (name, measured) in [
            ("unlock", 190),
            ("creator_enrollment", 212),
            ("extension_vaults", 475),
            ("extension_vaults_two_accounts", 446),
            ("deposit", 431),
            ("created_deposit", 476),
            ("pairing", 390),
            ("normal", 569),
            ("extension", 514),
            ("forget", 550),
            ("sensitive", 578),
            ("store", 509),
            ("policy_enable", 626),
            ("marks", 393),
            ("policy", 787),
            ("policy_extension", 1012),
        ] {
            let height = content_height(&fixture[name]);
            assert!((-4..=24).contains(&(height - measured)), "{name}: {height}");
        }
        assert_eq!(window_size(&fixture["unlock"]), (576, 279));
        assert_eq!(window_size(&fixture["policy"]), (576, 687));
    }

    #[test]
    fn icon_has_the_size_and_a_transparent_corner() {
        for size in ICON_SIZES {
            let bgra = icon_bgra(size);
            assert_eq!(bgra.len(), (size * size * 4) as usize);
            // 左上の角は四角の外（透明）
            assert_eq!(bgra[3], 0);
            // 真ん中は中の色（不透明）
            let center = ((size / 2 * size + size / 2) * 4) as usize;
            assert_eq!(bgra[center + 3], 255);
        }
    }

    #[test]
    fn icon_colors_are_premultiplied() {
        for size in ICON_SIZES {
            for px in icon_bgra(size).chunks_exact(4) {
                let a = px[3] as u32;
                assert!(px[0] as u32 <= a, "{px:?}");
                assert!(px[1] as u32 <= a, "{px:?}");
                assert!(px[2] as u32 <= a, "{px:?}");
            }
        }
    }

    #[test]
    fn mask_marks_the_corners_transparent() {
        for size in ICON_SIZES {
            let mask = icon_mask(size);
            assert_eq!(mask.len(), mask_stride(size) * size as usize);
            // 出力の先頭の行は、窓の下の行（どちらの角も透明）
            assert_eq!(mask[0] & 0x80, 0x80);
            // 真ん中は不透明
            let stride = mask_stride(size);
            let center = (size as usize / 2) * stride + (size as usize / 2) / 8;
            assert_eq!(mask[center] & (0x80 >> ((size as usize / 2) % 8)), 0);
        }
    }
}
