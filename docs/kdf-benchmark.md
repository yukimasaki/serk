# 第 2 段の鍵導出の計測（ADR 0012 の 2-2）

第 2 段のコストの上限（`serk-core` の `kdf::MASTER_COST_MAX`）は、サポートするクライアントのうち最も弱い、WebUI の WASM が導出できる値に合わせる。この文書は、その値を測る手順と、測った値を書く。

## Node.js で測る

WebUI と同じ `serk-wasm` のビルド（`web/src/wasm/pkg`）を Node.js で読み込み、`KdfFirstStage.derive` のあと `keyring_v2` を流す（時間は `keyring_v2` だけを測る）。第 1 段は最小のコスト（64 KiB・1 回）にして、時間のほとんどが第 2 段になるようにしている。WASM の線形メモリは伸びるだけで縮まないので、1 件ずつ新しいプロセスで測る。

```sh
cd web
bun run wasm                       # release の serk-wasm を作る
node scripts/kdf-bench.js          # 既定のコストの並びを測る
node scripts/kdf-bench.js 256 3 1  # メモリ 256 MiB・反復 3 回・並列度 1 だけを測る
```

1 件だけを測るときは、引数が 1 以上の整数でない（u32 に収まらない）と終了コード 2、導出に失敗すると 1 で終わる。既定の並びでは、失敗したコストも記録して残りを続ける。出力の `seconds` は第 2 段の導出にかかった時間、`wasmMemoryMib` は導出のあとの WASM の線形メモリ、`rssMib` はプロセス全体の常駐メモリ。

### 測った値（2026-12-09、Node.js v24、デスクトップの CPU）

| 第 2 段のコスト（メモリ・反復・並列度） | 時間 | WASM の線形メモリ |
|---|---|---|
| 64 MiB・3・1 | 0.20 秒 | 65 MiB |
| 128 MiB・3・1 | 0.39 秒 | 129 MiB |
| 256 MiB・3・1 | 0.91 秒 | 257 MiB |
| 512 MiB・3・1 | 1.98 秒 | 513 MiB |
| 1 GiB・3・1 | 3.80 秒 | 1025 MiB |
| 1 GiB・10・1 | 11.68 秒 | 1025 MiB |
| 1 GiB・3・4 | 3.77 秒 | 1025 MiB |
| 2 GiB・3・1 | 導出できない（作業領域を予約できず「鍵導出に失敗しました」） | — |

- 時間はメモリと反復回数にほぼ比例する。WASM はスレッドを使わないので、並列度を上げても時間は変わらない
- 2 GiB は、wasm32 の `Vec` が `isize::MAX`（2 GiB 未満）までしか確保できないため、ブラウザでも導出できない。作業領域は `try_reserve_exact` で予約するので、確保できないときはトラップせずにエラーを返す。1 GiB が、2 のべき乗で選べる最大の値になる
- 実際のログインでは、これに第 1 段（既定は 64 MiB・3 回、上の表の 1 行目と同じくらい）が加わる

## ブラウザで測る

上限は、サポートするブラウザで測ってから決め直す。携帯端末のブラウザは、1 つのタブ（WebUI では鍵束を置く Web Worker）に使わせるメモリが Node.js より小さいことがある。

1. `cd web && bun run dev` で開発サーバを起動し、表示された URL をブラウザで開く
2. 開発者ツールのコンソールで、次を流す（1 件ごとにページを再読み込みする。線形メモリは縮まないため）

```js
const m = await import("/src/wasm/pkg/serk_wasm.js");
const w = await m.default();
const bench = (mib, t, p) => {
  const stage = m.KdfFirstStage.derive(
    new TextEncoder().encode("benchmark password"), new Uint8Array(16).fill(1),
    64, 1, 1, new Uint8Array(16).fill(2),
  );
  const started = performance.now();
  const kr = stage.keyring_v2(mib * 1024, t, p, new Uint8Array(16).fill(3));
  const seconds = (performance.now() - started) / 1000;
  kr.clear(); kr.free(); stage.clear(); stage.free();
  return { mib, t, p, seconds, wasmMemoryMib: w.memory.buffer.byteLength / 1048576 };
};
bench(1024, 3, 1);
```

3. 導出できなかったとき（「鍵導出に失敗しました」のエラー、タブが落ちる）は、メモリを半分にして測り直す
4. 測ったブラウザ・端末・時間・線形メモリを、この文書の表に足す。サポートするブラウザのうち最も小さい値が 1 GiB を下回れば、`MASTER_COST_MAX` を下げる。上限を下げるのは、サーバの目標（`SERK_KDF_TARGET`）を新しい上限より上に設定したサーバが無いうちにする
