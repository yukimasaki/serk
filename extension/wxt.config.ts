import { resolve } from "node:path";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "wxt";

// 拡張の画面と処理は `src/core`・`src/ui` に置き、WXT に依らない（ADR 0002 の 4）。WXT は
// 入口（`src/entrypoints`）とビルドだけに使う。WebUI と共有するコード（API のクライアント、
// 鍵導出の検査、確認済みの基準、serk-wasm）は `@web` で `web/src` から読む。
export default defineConfig({
  srcDir: "src",
  modules: ["@wxt-dev/module-react"],
  imports: false,
  manifest: {
    name: "serk",
    description: "serk のログイン情報を使うためのブラウザ拡張",
    // 127 で Mutation Events が既定で無くなった（写しを作って送るあいだに、ページの同期の処理が走らない。ADR 0014 の 4）。
    minimum_chrome_version: "127",
    // webNavigation：候補を出すフレームと、トップから入力欄までのフレームの URL・ドキュメントの ID を、
    // content script の申告ではなくブラウザから取る（ADR 0014 の 4）。
    permissions: ["storage", "alarms", "idle", "webNavigation"],
    // ポップアップ（候補）をキーボードで開く。ページの DOM の外で選ばせる（ADR 0014 の 4）。
    commands: {
      _execute_action: { suggested_key: { default: "Alt+Shift+L" } },
    },
    // サーバの URL は利用者が入れるので、ログインのときにその origin だけを求める。
    optional_host_permissions: ["https://*/*", "http://localhost/*", "http://127.0.0.1/*", "http://[::1]/*"],
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
    },
  },
  vite: () => ({
    plugins: [tailwindcss()],
    resolve: { alias: { "@web": resolve(__dirname, "../web/src") } },
  }),
});
