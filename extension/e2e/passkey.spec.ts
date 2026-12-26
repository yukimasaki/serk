/**
 * パスキーを登録したアカウントの拡張のログイン（ADR 0015 の 3-2）。WebUI でパスキーを登録し（Chrome
 * DevTools Protocol の仮想の認証器）、拡張のポップアップでログインすると、拡張が承認の画面をタブで開く。
 * そのタブでパスキーで承認すると、拡張が問い合わせで受け取り、Vault を選ぶ画面に進む。
 *
 * 承認の画面は serk-server が配る WebUI なので、先に WebUI をビルドしておく（`web` で `vite build`）。
 * `SERK_E2E_SHOTS` にフォルダを渡すと、画面を撮って置く。
 */
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";
import { initSync } from "@web/wasm/pkg/serk_wasm.js";
import { seedAccount } from "../src/test/seed";
import { launch, prepareExtension, startSerkServer, tempDir, type Browser } from "./harness";

const here = fileURLToPath(new URL(".", import.meta.url));
initSync({ module: readFileSync(resolve(here, "../../web/src/wasm/pkg/serk_wasm_bg.wasm")) });

const EMAIL = "passkey-e2e@example.com";
const PASSWORD = "e2e master password";
const AUTHENTICATOR = {
  protocol: "ctap2",
  transport: "internal",
  hasResidentKey: true,
  hasUserVerification: true,
  isUserVerified: true,
  automaticPresenceSimulation: true,
} as const;

const shots = process.env.SERK_E2E_SHOTS;

/** 画面を撮る（ラベルの動きが終わってから）。`SERK_E2E_SHOTS` が無ければ撮らない。 */
async function shot(page: Page, name: string): Promise<void> {
  if (!shots) return;
  mkdirSync(shots, { recursive: true });
  await page.waitForTimeout(700);
  await page.screenshot({ path: `${shots}/${name}.png` });
}

async function virtualAuthenticator(context: BrowserContext, page: Page) {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: AUTHENTICATOR });
  return { cdp, authenticatorId };
}

test("パスキーを登録したアカウントは、承認の画面で承認してから拡張にログインする", async () => {
  test.skip(!existsSync(resolve(here, "../../web/dist/index.html")), "WebUI をビルドしていない（web で vite build）");
  const tmp = tempDir();
  const server = await startSerkServer(tmp.path);
  let browser: Browser | null = null;
  try {
    const seeded = await seedAccount(server.url, EMAIL, PASSWORD, [
      { name: "ログイン情報", items: [{ title: "Example", username: "alice", password: "site-password-1" }] },
    ]);
    const extensionDir = prepareExtension(tmp.path);
    browser = await launch(extensionDir, `${tmp.path}/profile`);
    const { context, extensionId } = browser;
    // サーバのパスキーの既定のオリジンは `http://localhost:<ポート>`（ループバックで待ち受けるとき）。
    const web = server.url.replace("127.0.0.1", "localhost");

    const credentials = await test.step("WebUI で最初のパスキーを登録する", async () => {
      const page = await context.newPage();
      const { cdp, authenticatorId } = await virtualAuthenticator(context, page);
      await page.goto(web);
      await page.getByLabel("メールアドレス", { exact: true }).fill(EMAIL);
      await page.getByRole("button", { name: "次へ" }).click();
      await page.getByLabel("マスターパスワード", { exact: true }).fill(PASSWORD);
      await page.getByLabel("Secret Key", { exact: true }).fill(seeded.secretKey);
      await page.getByRole("button", { name: "ログイン", exact: true }).click();
      await page.getByRole("button", { name: "設定" }).click();
      await page.getByRole("button", { name: "パスキーを追加" }).click();
      await page.getByLabel("マスターパスワード", { exact: true }).fill(PASSWORD);
      await page.getByLabel("Secret Key", { exact: true }).fill(seeded.secretKey);
      await page.getByRole("button", { name: "登録", exact: true }).click();
      await page.getByRole("alertdialog", { name: "ほかのデバイスをログアウトしますか？" }).getByRole("button", { name: "登録してログアウト" }).click();
      const codes = page.getByRole("region", { name: "復旧コード" });
      await codes.getByRole("checkbox", { name: "復旧コードを保管しました" }).check();
      await codes.getByRole("button", { name: "完了" }).click();
      await expect(page.getByText("残り 10 個")).toBeVisible();
      const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
      expect(credentials).toHaveLength(1);
      await page.close();
      return credentials;
    });

    const popup = await context.newPage();
    await popup.setViewportSize({ width: 360, height: 560 });
    await popup.goto(`chrome-extension://${extensionId}/popup.html`);

    const approval = await test.step("拡張でログインすると、承認の画面がタブで開き、コードが出る", async () => {
      await popup.getByLabel("サーバの URL").fill(server.url);
      await popup.getByLabel("メールアドレス").fill(EMAIL);
      await popup.getByLabel("マスターパスワード").fill(PASSWORD);
      await popup.getByLabel("Secret Key", { exact: true }).fill(seeded.secretKey);
      const opened = context.waitForEvent("page");
      await popup.getByRole("button", { name: "ログイン", exact: true }).click();
      const tab = await opened;
      await expect(popup.getByTestId("approval-code")).toHaveText(/^[0-9A-Z]{4}-[0-9A-Z]{4}$/);
      await expect(popup.getByRole("status")).toHaveText("承認待ち");
      await shot(popup, "01-popup-approving");
      await tab.waitForLoadState();
      expect(tab.url().startsWith(`${web}/login/approve`)).toBe(true);
      return tab;
    });

    await test.step("承認の画面でパスキーで承認すると、拡張が Vault を選ぶ画面に進む", async () => {
      const { cdp, authenticatorId } = await virtualAuthenticator(context, approval);
      for (const credential of credentials) await cdp.send("WebAuthn.addCredential", { authenticatorId, credential });
      await approval.getByRole("button", { name: "次へ" }).click();
      const code = (await popup.getByTestId("approval-code").textContent())!;
      await expect(approval.getByText(code)).toBeVisible();
      await expect(approval.getByText("Chrome 拡張機能")).toBeVisible();
      await shot(approval, "02-approval-page");
      await approval.getByRole("button", { name: "パスキーで承認" }).click();
      await expect(approval.getByRole("heading", { name: "承認しました" })).toBeVisible();
      await expect(popup.getByText("拡張機能で使う Vault")).toBeVisible();
      await shot(popup, "03-popup-select");
      await popup.getByLabel("ログイン情報").check();
      await popup.getByRole("button", { name: "保存" }).click();
      await expect(popup.getByRole("list", { name: "アイテム" })).toContainText("Example");
      await shot(popup, "04-popup-unlocked");
    });

    await test.step("承認を待つのをやめると、ログインの画面に戻る", async () => {
      await popup.getByRole("button", { name: "設定" }).click();
      await popup.getByRole("button", { name: "ログアウト" }).click();
      await popup.getByLabel("サーバの URL").fill(server.url);
      await popup.getByLabel("メールアドレス").fill(EMAIL);
      await popup.getByLabel("マスターパスワード").fill(PASSWORD);
      const secretKey = popup.getByLabel("Secret Key", { exact: true });
      if (await secretKey.isVisible()) await secretKey.fill(seeded.secretKey);
      const opened = context.waitForEvent("page");
      await popup.getByRole("button", { name: "ログイン", exact: true }).click();
      await (await opened).close();
      await expect(popup.getByTestId("approval-code")).toBeVisible();
      await popup.getByRole("button", { name: "キャンセル" }).click();
      await expect(popup.getByRole("button", { name: "ログイン", exact: true })).toBeVisible();
    });
  } finally {
    await browser?.context.close();
    await server.stop();
    tmp.remove();
  }
});
