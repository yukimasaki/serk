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

  it("設定の行は折り返し、注記は選択欄の下の行に置き、選択欄は行の幅を超えない（幅 320px でもはみ出さない）", () => {
    const rule = (selector: string) => {
      const m = css.match(new RegExp(`${selector.replace(".", "\\.")}\\s*{([^}]*)}`));
      return m?.[1] ?? "";
    };
    expect(rule(".settings-row")).toMatch(/flex-wrap:\s*wrap/);
    expect(rule(".settings-note")).toMatch(/flex-basis:\s*100%/);
    expect(rule(".settings-row select")).toMatch(/max-width:\s*100%/);
    expect(rule(".settings-row select")).not.toMatch(/min-width:\s*\d+rem/);
  });

  it("幅 720px 以下では、列を中身の最小幅で広げず、上部のバーを折り返す", () => {
    const mobile = css.slice(css.indexOf("@media (max-width: 720px)"));
    const block = mobile.slice(0, mobile.indexOf("\n}\n"));
    expect(block).toMatch(/\.shell\s*{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/);
    expect(block).toMatch(/\.topbar\s*{[^}]*flex-wrap:\s*wrap/);
  });
});
