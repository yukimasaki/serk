// 第 2 段の鍵導出（ADR 0012）を、WebUI と同じ serk-wasm で流し、時間と WASM のメモリを測る。
//
// 使い方（web/ で）:
//   bun run wasm                          # src/wasm/pkg を作る
//   node scripts/kdf-bench.js             # 既定のコストの並びを、1 件ずつ別のプロセスで測る
//   node scripts/kdf-bench.js 256 3 1     # メモリ 256 MiB・反復 3 回・並列度 1 だけを測る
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

async function measure(memoryMib, iterations, parallelism) {
  const pkg = new URL("../src/wasm/pkg/", import.meta.url);
  const { initSync, Keyring } = await import(new URL("serk_wasm.js", pkg).href);
  const wasm = initSync({ module: readFileSync(new URL("serk_wasm_bg.wasm", pkg)) });

  const password = new TextEncoder().encode("benchmark password");
  const secretKey = new Uint8Array(16).fill(1);
  const salt = new Uint8Array(16).fill(2);
  const masterSalt = new Uint8Array(16).fill(3);

  const before = wasm.memory.buffer.byteLength;
  const started = performance.now();
  const keyring = Keyring.derive_v2(
    password,
    secretKey,
    64,
    1,
    1,
    salt,
    memoryMib * 1024,
    iterations,
    parallelism,
    masterSalt,
  );
  const elapsedMs = performance.now() - started;
  keyring.clear();
  keyring.free();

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

const args = process.argv.slice(2).map(Number);
if (args.length === 3) {
  try {
    console.log(JSON.stringify(await measure(args[0], args[1], args[2])));
  } catch (error) {
    console.log(JSON.stringify({ memoryMib: args[0], iterations: args[1], parallelism: args[2], error: String(error) }));
  }
} else {
  console.log(`node ${process.version}`);
  for (const [memoryMib, iterations, parallelism] of DEFAULT_CASES) {
    const child = spawnSync(
      process.execPath,
      [fileURLToPath(import.meta.url), String(memoryMib), String(iterations), String(parallelism)],
      { encoding: "utf8" },
    );
    process.stdout.write(child.stdout || `${JSON.stringify({ memoryMib, iterations, parallelism, error: child.stderr })}\n`);
  }
}
