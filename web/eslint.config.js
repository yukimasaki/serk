import js from "@eslint/js";
import { defineConfig } from "eslint/config";
import reactHooks from "eslint-plugin-react-hooks";
import reactRefresh from "eslint-plugin-react-refresh";
import globals from "globals";
import tseslint from "typescript-eslint";

export default defineConfig(
  { ignores: ["dist", "dist-approval", "node_modules", "src/wasm/pkg"] },
  {
    files: ["**/*.{ts,tsx,js}"],
    extends: [js.configs.recommended, tseslint.configs.recommended],
    languageOptions: {
      ecmaVersion: 2022,
      globals: { ...globals.browser, ...globals.node },
    },
    plugins: {
      "react-hooks": reactHooks,
      "react-refresh": reactRefresh,
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
      "react-refresh/only-export-components": ["warn", { allowConstantExport: true }],
    },
  },
  {
    // shadcn-m3e から写した部品（#93）。部品と cva の定義を同じファイルから出す、上流の形のまま置く
    files: ["src/components/m3e/**/*.{ts,tsx}"],
    rules: { "react-refresh/only-export-components": "off" },
  },
  {
    // 承認と解錠の画面（#67）は、暗号・サーバの API・Vault を扱わない。WebView2 の描画のプロセスに
    // 鍵や平文が入らないよう、それらのモジュールを読めないようにする（設計書の 5-1）
    files: ["src/approval/**/*.{ts,tsx}"],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["**/wasm", "**/wasm/**", "**/api", "**/api/**", "**/vault", "**/vault/**"],
              message: "承認の画面から、暗号・API・Vault のモジュールは読めません（docs/design/67-webview2-approval.md の 5-1）",
            },
          ],
        },
      ],
    },
  },
);
