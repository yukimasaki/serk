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
    // 拡張の ID を hnfmbjiopnedcjldcldgicgjefldoilo に固定する公開鍵（パッケージ化していない読み込みでも同じ ID になる）。
    // 常駐エージェントのホストのマニフェスト（installer/native-messaging/serk-native-host.json）の allowed_origins は
    // この ID だけ（ADR 0014 の 6）。対の秘密鍵は持たない（ストアで配るときは、ストアの ID に合わせて両方を変える）
    key: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtIrSU1OIoxe4LtFkt4xGhNZYsosKg3ezq5p8fl5GW1EnRv+2yvRkrF77xmvdsKNBmJ8Q3GzQk+xTdXcpxKvrZwnjM2VY3eo1kNOxC+9gPkuZyCkQYoQyCH/0dqCedf1sHE9LacpgzSy5oTNucDjRLYJ1RDyQVneLdteyGcFKJJ1lCqucGWsN1fuYt9HFTYIKogkiGGbBuWPTKJAg7JsFGrEzEzP24NBHE9DSucp88xrd37L8sF7BRjGmAnuUC9HMiFY4iRGgjkuU8455cFIhzDhVwyn+a/2VQ46Aq4fEJjBLURClpSggMeQZrdJc+3UbHm6pXkhAZHTfNxPIrGUUZwIDAQAB",
    description: "serk のログイン情報を使うためのブラウザ拡張機能",
    // 127 で Mutation Events が既定で無くなった（写しを作って送るあいだに、ページの同期の処理が走らない。ADR 0014 の 4）。
    minimum_chrome_version: "127",
    // webNavigation：候補を出すフレームと、トップから入力欄までのフレームの URL・ドキュメントの ID を、
    // content script の申告ではなくブラウザから取る（ADR 0014 の 4）。
    // nativeMessaging：Windows の常駐エージェントのホスト（serk.agent）につなぎ、Windows Hello で解錠する（ADR 0014 の 6）。
    // offscreen・clipboardRead・clipboardWrite：コピーした値を、ポップアップを閉じたあとにクリップボードから消す。
    // 読むのは、消す前に、中身がコピーした値のままかを確かめる 1 回だけ（ADR 0014 の 5、#430）。
    permissions: ["storage", "alarms", "idle", "webNavigation", "nativeMessaging", "offscreen", "clipboardRead", "clipboardWrite"],
    // ポップアップ（候補）をキーボードで開く。ページの DOM の外で選ばせる（ADR 0014 の 4）。
    commands: {
      _execute_action: { suggested_key: { default: "Alt+Shift+L" } },
    },
    // サーバの URL は利用者が入れるので、ログインのときにその origin だけを求める。
    optional_host_permissions: ["https://*/*", "http://localhost/*", "http://127.0.0.1/*", "http://[::1]/*"],
    // WebUI の確認値専用。送信元の origin に任意ホスト権限があることも受信側で照合する。
    externally_connectable: {
      matches: [
        "https://*/setup/creator-checkpoint",
        "http://localhost/setup/creator-checkpoint",
        "http://127.0.0.1/setup/creator-checkpoint",
        "http://[::1]/setup/creator-checkpoint",
      ],
    },
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
    },
  },
  vite: () => ({
    plugins: [tailwindcss()],
    resolve: {
      alias: { "@web": resolve(__dirname, "../web/src") },
      // 共通の部品（web/src/brand）も、拡張の React を使う（2 つになると、部品の hooks が動かない）。
      dedupe: ["react", "react-dom"],
    },
  }),
});
