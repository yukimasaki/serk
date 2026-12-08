import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

// jsdom はレイアウトを計算しないので、CSS の決まりそのものを確かめる。
const css = readFileSync(resolve(__dirname, "../index.css"), "utf8");

describe("レイアウト", () => {
  it("幅 720px 以下でも、一覧に高さの上限を付けて中でスクロールさせる（仮想スクロールが効くように）", () => {
    const mobile = css.slice(css.indexOf("@media (max-width: 720px)"));
    const block = mobile.slice(0, mobile.indexOf("\n}\n"));
    expect(block).toMatch(/\.list\s*{[^}]*\bheight:\s*\d+(vh|px|rem)/);
    expect(css).toMatch(/\.item-list\s*{[^}]*overflow-y:\s*auto/);
  });
});
