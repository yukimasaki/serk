import { mergeConfig } from "vitest/config";
import base from "./vitest.config";

// 本物の serk-server と常駐サービスのコードをつなぐテスト。先に 2 つの実行ファイルをビルドしておく
// （`cargo build -p serk-server` と `cargo build -p serk-win-agent --features test-support --example agent-harness`）。
const config = mergeConfig(base, { test: { testTimeout: 60_000 } });
config.test!.include = ["agent-flow/**/*.test.ts"];
export default config;
