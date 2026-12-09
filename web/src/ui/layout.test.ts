import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

// jsdom はレイアウトを計算しないので、CSS とクラスの決まりそのものを確かめる。
const css = readFileSync(resolve(__dirname, "../index.css"), "utf8");
const shell = readFileSync(resolve(__dirname, "shell/AppShell.tsx"), "utf8");
const listPane = readFileSync(resolve(__dirname, "vault/ItemListPane.tsx"), "utf8");

describe("レイアウト", () => {
  it("一覧はペインの高さいっぱいに広がり、中でスクロールする（仮想スクロールが効くように）", () => {
    // 外枠は画面の高さに収め、ペインの行は中身の高さで伸びない
    expect(shell).toMatch(/h-dvh/);
    expect(shell).toMatch(/grid-rows-\[auto_minmax\(0,1fr\)\]/);
    expect(listPane).toMatch(/flex h-full min-h-0 flex-col/);
    expect(listPane).toMatch(/className="relative h-full overflow-y-auto/);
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

  it("狭い幅では、列を中身の最小幅で広げず、一覧の上の操作を折り返す", () => {
    expect(shell).toMatch(/"grid min-h-0 grid-cols-\[minmax\(0,1fr\)\]"/);
    expect(listPane).toMatch(/flex flex-wrap items-center/);
  });
});
