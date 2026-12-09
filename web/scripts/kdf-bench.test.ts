// @vitest-environment node
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./kdf-bench.js", import.meta.url));
const run = (...args: string[]) => spawnSync(process.execPath, [script, ...args], { encoding: "utf8" });

describe("kdf-bench.js（1 件だけを測る）", () => {
  it.each([
    ["1", "2.5", "1.5"],
    ["64", "0", "1"],
    ["64", "3"],
    ["4194304", "1", "1"],
    ["64", "1e1", "1"],
  ])("1 以上の整数でない・u32 に収まらない引数 %s %s %s は、測らずに 2 で終わる", (...args) => {
    const result = run(...args);
    expect(result.status).toBe(2);
    expect(result.stdout).toBe("");
  });

  it("導出に失敗したら、記録して 1 で終わる", () => {
    // wasm32 は 2 GiB の作業領域を確保できない。
    const result = run("2048", "1", "1");
    expect(result.status).toBe(1);
    expect(JSON.parse(result.stdout)).toMatchObject({ memoryMib: 2048, iterations: 1, parallelism: 1 });
    expect(JSON.parse(result.stdout).error).toContain("鍵導出に失敗しました");
  });

  it("指定どおりのコストを測って 0 で終わる", () => {
    const result = run("1", "2", "1");
    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout)).toMatchObject({ memoryMib: 1, iterations: 2, parallelism: 1 });
  });
});
