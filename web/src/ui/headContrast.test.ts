import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { MATERIALS } from "../brand/traits";

type Oklch = [l: number, c: number, h: number];

const parse = (value: string): Oklch => {
  const [l, c, h] = value.replace(/^oklch\(|\)$/g, "").split(/\s+/).map(Number);
  return [l!, c!, h!];
};

/** `color-mix(in oklch, a, b p%)`。色相は近いほうへ回す。 */
function mix(a: Oklch, b: Oklch, percent: number): Oklch {
  const t = percent / 100;
  const turn = ((b[2] - a[2] + 540) % 360) - 180;
  return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + turn * t];
}

/** WCAG の相対輝度（sRGB に収めてから計算する）。`lamp` は `filter: brightness()` の値。 */
function luminance([l, c, h]: Oklch, lamp: number): number {
  const a = c * Math.cos((h * Math.PI) / 180);
  const b = c * Math.sin((h * Math.PI) / 180);
  const L = (l + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const M = (l - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const S = (l - 0.0894841775 * a - 1.291485548 * b) ** 3;
  const linear = [
    4.0767416621 * L - 3.3077115913 * M + 0.2309699292 * S,
    -1.2684380046 * L + 2.6097574011 * M - 0.3413193965 * S,
    -0.0041960863 * L - 0.7034186147 * M + 1.707614701 * S,
  ].map((v) => {
    // brightness() は、ガンマのかかった sRGB の値に掛かる
    const x = Math.min(1, Math.max(0, v));
    const s = Math.min(1, (x <= 0.0031308 ? 12.92 * x : 1.055 * x ** (1 / 2.4) - 0.055) * lamp);
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * linear[0]! + 0.7152 * linear[1]! + 0.0722 * linear[2]!;
}

function contrast(a: Oklch, b: Oklch, lamp: number): number {
  const [x, y] = [luminance(a, lamp), luminance(b, lamp)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

const css = (path: string) => readFileSync(resolve(__dirname, path), "utf8");

/** 見出しに敷く図形の色に、模様の色を混ぜる割合 */
function share(source: string, selector: string): number {
  const at = source.indexOf(`${selector} {`);
  const m = /color-mix\(in oklch, var\(--brand-vault\), var\(--brand-vault-inlay\) (\d+)%\)/.exec(source.slice(at));
  if (at < 0 || !m) throw new Error(`${selector} の色の指定が見つかりません`);
  return Number(m[1]);
}

const face = share(css("../brand/brand.css"), ".brand-backdrop-face");
const pattern = share(css("../styles/vault.css"), ".detail-head .brand-backdrop-inlay");

describe("詳細の見出しのコントラスト（12 色、ライトとダーク）", () => {
  it.each(MATERIALS.flatMap((m) => [1, 0.92].map((lamp) => [m.name, lamp, m] as const)))("%s（明るさ %s）", (_name, lamp, m) => {
    const [base, inlay, on] = [parse(m.color), parse(m.inlay), parse(m.on)];
    // 小さい文字は図形に重ねないので、素材の色の上だけ
    expect(contrast(on, base, lamp)).toBeGreaterThanOrEqual(4.5);
    // タイトル（大きい文字）とアイコンは、図形と模様の上にも載る
    expect(contrast(on, mix(base, inlay, face), lamp)).toBeGreaterThanOrEqual(3);
    expect(contrast(on, mix(base, inlay, pattern), lamp)).toBeGreaterThanOrEqual(3);
  });

  it("見出しのボタンは、素材の上の文字の色を引き継ぐ", () => {
    expect(css("../styles/app.css")).toMatch(
      /\.detail-tools \[data-slot="button"\]:is\(\[data-variant="ghost"\], \[data-variant="text"\]\) \{\s*color: inherit;/,
    );
  });

  it("スクロールして残る操作バーは、素材の色の上に素材の文字の色を載せる", () => {
    const source = css("../styles/vault.css");
    expect(source).toMatch(/\.detail-tools-bar \{[^}]*color: var\(--brand-on-vault\);/);
    expect(source).toMatch(
      /\.detail-tools-bar\[data-scrolled\]::before \{[^}]*background: var\(--brand-vault\);\s*filter: brightness\(var\(--brand-lamp\)\);/,
    );
  });
});
