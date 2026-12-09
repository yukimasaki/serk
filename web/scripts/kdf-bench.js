// 第 2 段の鍵導出（ADR 0012）を、WebUI と同じ serk-wasm で流し、時間と WASM のメモリを測る。
//
// 使い方（web/ で）:
//   bun run wasm                          # src/wasm/pkg を作る
//   node scripts/kdf-bench.js             # 既定のコストの並びを、1 件ずつ別のプロセスで測る
//   node scripts/kdf-bench.js 256 3 1     # メモリ 256 MiB・反復 3 回・並列度 1 だけを測る
//
// 1 件だけを測るときは、引数が正の整数でない・u32 に収まらないと 2 で、導出に失敗すると 1 で終わる。
// 既定の並びでは、失敗したコストも記録して残りを続ける（2 GiB は wasm32 では導出できない）。
//
// WASM の線形メモリは伸びるだけで縮まないので、1 件ずつ新しいプロセスで測る。
// 第 1 段は最小のコスト（64 KiB・1 回）にして、時間のほとんどが第 2 段になるようにする。
// ブラウザで測る手順は docs/kdf-benchmark.md にある。
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const DEFAULT_CASES = [
  [64, 3, 1],
  [128, 3, 1],
  [256, 3, 1],
  [512, 3, 1],
  [1024, 3, 1],
  [1024, 10, 1],
  [1024, 3, 4],
  [2048, 3, 1],
];

const MIB = 1024 * 1024;
const U32_MAX = 0xffff_ffff;

/** 引数を、WASM の u32 にそのまま渡せる正の整数として読む。読めなければ null。 */
function parseCase(args) {
  if (args.length !== 3) return null;
  const [memoryMib, iterations, parallelism] = args.map((arg) => (/^[0-9]+$/.test(arg) ? Number(arg) : NaN));
  const valid = (n, max) => Number.isSafeInteger(n) && n >= 1 && n <= max;
  if (!valid(memoryMib, Math.floor(U32_MAX / 1024)) || !valid(iterations, U32_MAX) || !valid(parallelism, U32_MAX)) {
    return null;
  }
  return { memoryMib, iterations, parallelism };
}

async function measure({ memoryMib, iterations, parallelism }) {
  const pkg = new URL("../src/wasm/pkg/", import.meta.url);
  const { initSync, KdfFirstStage } = await import(new URL("serk_wasm.js", pkg).href);
  const wasm = initSync({ module: readFileSync(new URL("serk_wasm_bg.wasm", pkg)) });

  const password = new TextEncoder().encode("benchmark password");
  const secretKey = new Uint8Array(16).fill(1);
  const salt = new Uint8Array(16).fill(2);
  const masterSalt = new Uint8Array(16).fill(3);

  const stage = KdfFirstStage.derive(password, secretKey, 64, 1, 1, salt);
  const before = wasm.memory.buffer.byteLength;
  const started = performance.now();
  try {
    const keyring = stage.keyring_v2(memoryMib * 1024, iterations, parallelism, masterSalt);
    keyring.clear();
    keyring.free();
  } finally {
    stage.clear();
    stage.free();
  }
  const elapsedMs = performance.now() - started;

  return {
    memoryMib,
    iterations,
    parallelism,
    seconds: Number((elapsedMs / 1000).toFixed(2)),
    wasmMemoryMib: Math.round(wasm.memory.buffer.byteLength / MIB),
    wasmMemoryBeforeMib: Math.round(before / MIB),
    rssMib: Math.round(process.memoryUsage().rss / MIB),
  };
}

const args = process.argv.slice(2);
if (args.length > 0) {
  const benchCase = parseCase(args);
  if (benchCase === null) {
    console.error("使い方: node scripts/kdf-bench.js <メモリ（MiB）> <反復回数> <並列度>（どれも 1 以上の整数）");
    process.exit(2);
  }
  try {
    console.log(JSON.stringify(await measure(benchCase)));
  } catch (error) {
    console.log(JSON.stringify({ ...benchCase, error: String(error) }));
    process.exit(1);
  }
} else {
  console.log(`node ${process.version}`);
  for (const [memoryMib, iterations, parallelism] of DEFAULT_CASES) {
    const child = spawnSync(
      process.execPath,
      [fileURLToPath(import.meta.url), String(memoryMib), String(iterations), String(parallelism)],
      { encoding: "utf8" },
    );
    const line = child.stdout.trim() || JSON.stringify({ memoryMib, iterations, parallelism, error: child.stderr.trim() });
    console.log(child.status === 0 ? line : `${line}（終了コード ${child.status}）`);
  }
}
