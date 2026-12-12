import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

// jsdom はレイアウトを計算しないので、CSS とクラスの決まりそのものを確かめる。
const shell = readFileSync(resolve(__dirname, "shell/AppShell.tsx"), "utf8");
const listPane = readFileSync(resolve(__dirname, "vault/ItemListPane.tsx"), "utf8");

describe("レイアウト", () => {
  it("一覧はペインの高さいっぱいに広がり、中でスクロールする（仮想スクロールが効くように）", () => {
    // 外枠は画面の高さに収め、ペインの行は中身の高さで伸びない
    expect(shell).toMatch(/h-dvh/);
    expect(shell).toMatch(/grid-rows-\[auto_minmax\(0,1fr\)\]/);
    expect(listPane).toMatch(/flex h-full min-h-0 flex-col/);
    expect(listPane).toMatch(/className="relative min-h-0 flex-1 overflow-y-auto/);
  });

  it("狭い幅では、列を中身の最小幅で広げず、一覧の上の操作を折り返す", () => {
    expect(shell).toMatch(/"grid min-h-0 grid-cols-\[minmax\(0,1fr\)\]"/);
    expect(listPane).toMatch(/flex flex-wrap items-center/);
  });
});
