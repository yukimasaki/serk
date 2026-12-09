import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

// jsdom はレイアウトを計算しないので、CSS の決まりそのものを確かめる。
const css = readFileSync(resolve(__dirname, "../index.css"), "utf8");
const shell = readFileSync(resolve(__dirname, "shell/AppShell.tsx"), "utf8");

describe("レイアウト", () => {
  it("一覧はペインの高さいっぱいに広がり、中でスクロールする（仮想スクロールが効くように）", () => {
    expect(css).toMatch(/\.list\s*{[^}]*\bheight:\s*100%/);
    expect(css).toMatch(/\.item-list\s*{[^}]*overflow-y:\s*auto/);
    // 外枠は画面の高さに収め、ペインの行は中身の高さで伸びない
    expect(shell).toMatch(/h-dvh/);
    expect(shell).toMatch(/grid-rows-\[auto_auto_minmax\(0,1fr\)\]/);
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

  it("狭い幅では、列を中身の最小幅で広げず、上部のバーを折り返す", () => {
    expect(shell).toMatch(/"grid min-h-0 grid-cols-\[minmax\(0,1fr\)\]"/);
    expect(shell).toMatch(/flex-wrap/);
  });
});
