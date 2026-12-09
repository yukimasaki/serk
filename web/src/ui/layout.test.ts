import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

// jsdom はレイアウトを計算しないので、CSS とクラスの決まりそのものを確かめる。
const settings = readFileSync(resolve(__dirname, "SettingsPanel.tsx"), "utf8");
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
    expect(settings).toMatch(/data-slot="settings-row"\s+className="flex [^"]*flex-wrap/);
    expect(settings).toMatch(/className="basis-full /);
    expect(settings).toMatch(/<span className="max-w-full">/);
    // 選択欄の外枠も行の幅を超えない（固定の最小幅を付けない）
    expect(settings.match(/size="sm"\s+className="w-32 max-w-full"/g)?.length).toBe(2);
    expect(settings).not.toMatch(/min-w-[1-9]/);
  });

  it("狭い幅では、列を中身の最小幅で広げず、一覧の上の操作を折り返す", () => {
    expect(shell).toMatch(/"grid min-h-0 grid-cols-\[minmax\(0,1fr\)\]"/);
    expect(listPane).toMatch(/flex flex-wrap items-center/);
  });
});
