//! 承認の窓の枠（タイトルバーの配色とアイコン）を、OS に依らずに組み立てる部分（#289）。
//!
//! `win::confirm_webview` が、ここで作った画素を `HICON` にして窓に付け、色を DWM の属性に渡す。
//! 色は承認の画面の見た目（`web/src/approval/approval.css` の M3E のトークン）に合わせる。
//!
//! - タイトルバーの地の色：画面の背景（`--md-sys-color-surface-container-low`）
//! - タイトルバーの文字の色：本文（`--md-sys-color-on-surface`）
//! - 枠の色：カードの縁（`--md-sys-color-outline-variant`）
//! - アイコン：青のグラデーションの角丸の四角に、白の鍵穴（serk は秘密を預かる道具なので）

/// タイトルバーの地の色（明るいテーマ。`--md-sys-color-surface-container-low` = `#f1f4fa`）。
pub const CAPTION_LIGHT: u32 = 0xf1f4fa;
/// タイトルバーの地の色（暗いテーマ。`#181c21`）。
pub const CAPTION_DARK: u32 = 0x181c21;
/// タイトルバーの文字の色（明るいテーマ。`--md-sys-color-on-surface` = `#181c21`）。
pub const TEXT_LIGHT: u32 = 0x181c21;
/// タイトルバーの文字の色（暗いテーマ。`#e0e2e9`）。
pub const TEXT_DARK: u32 = 0xe0e2e9;
/// 枠の色（明るいテーマ。`--md-sys-color-outline-variant` = `#c0c7d2`）。
pub const BORDER_LIGHT: u32 = 0xc0c7d2;
/// 枠の色（暗いテーマ。`#404751`）。
pub const BORDER_DARK: u32 = 0x404751;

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
        assert_eq!(colorref(0xf1f4fa), 0xfaf4f1);
        assert_eq!(colorref(0x181c21), 0x211c18);
    }

    #[test]
    fn colors_follow_the_approval_screen() {
        assert_eq!(caption_color(false), 0xfaf4f1);
        assert_eq!(caption_color(true), 0x211c18);
        assert_eq!(text_color(false), 0x211c18);
        assert_eq!(text_color(true), 0xe9e2e0);
        assert_eq!(border_color(false), 0xd2c7c0);
        assert_eq!(border_color(true), 0x514740);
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
