/**
 * コピーした値が、クリップボードから消えること（#430）。ポップアップを閉じ、service worker を止めても 30 秒で消え、
 * ロックするとすぐ消える。あとから別のものがコピーされていたら残す。保存場所に、値は置かれない。
 *
 * ヘッドレスの Chromium のクリップボードはブラウザの中だけのもので、手元のクリップボードには触れない。
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import { initSync } from "@web/wasm/pkg/serk_wasm.js";
import { seedAccount } from "../src/test/seed";
import { launch, prepareExtension, startProbePage, startSerkServer, tempDir, type Browser } from "./harness";

const here = fileURLToPath(new URL(".", import.meta.url));
initSync({ module: readFileSync(resolve(here, "../../web/src/wasm/pkg/serk_wasm_bg.wasm")) });

const EMAIL = "clipboard@example.com";
const PASSWORD = "e2e master password";
const SITE_PASSWORD = "site-password-1";

test("コピーしたパスワードは、ポップアップを閉じて service worker が止まっても 30 秒で消え、別のものは残す", async () => {
  const tmp = tempDir();
  const server = await startSerkServer(tmp.path);
  const probe = await startProbePage();
  let browser: Browser | null = null;
  try {
    const seeded = await seedAccount(server.url, EMAIL, PASSWORD, [
      { name: "ログイン情報", items: [{ title: "Example", username: "alice", password: SITE_PASSWORD }] },
    ]);
    browser = await launch(prepareExtension(tmp.path), `${tmp.path}/profile`);
    const { context, extensionId, worker } = browser;
    await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: new URL(probe.url).origin });
    const reader = await context.newPage();
    await reader.goto(probe.url);
    /** 別のページからクリップボードを読む（読むあいだだけ、そのページを前に出す）。 */
    const clipboard = async () => {
      await reader.bringToFront();
      return reader.evaluate(() => navigator.clipboard.readText());
    };
    const openPopup = async (): Promise<Page> => {
      const popup = await context.newPage();
      await popup.goto(`chrome-extension://${extensionId}/popup.html`);
      return popup;
    };
    /** 利用者が別のものをコピーした。 */
    const copyOther = async (text: string) => {
      await reader.bringToFront();
      await reader.evaluate((t) => navigator.clipboard.writeText(t), text);
    };
    const session = () => browser!.context.serviceWorkers()[0]!.evaluate(() => chrome.storage.session.get("clipboardClear"));
    const copyPassword = async (popup: Page) => {
      await popup.getByRole("button", { name: "Exampleのパスワードをコピー" }).click();
      await expect(popup.getByText("コピーしました")).toBeAttached();
    };

    const first = await openPopup();
    await first.getByLabel("サーバの URL").fill(server.url);
    await first.getByLabel("メールアドレス").fill(EMAIL);
    await first.getByLabel("マスターパスワード").fill(PASSWORD);
    await first.getByLabel("Secret Key", { exact: true }).fill(seeded.secretKey);
    await first.getByRole("button", { name: "ログイン", exact: true }).click();
    await first.getByLabel("ログイン情報").check();
    await first.getByRole("button", { name: "保存" }).click();

    await test.step("ポップアップを閉じ、service worker を止めても、30 秒で消える", async () => {
      const copiedAt = Date.now();
      await copyPassword(first);
      const stored = await worker.evaluate(async () =>
        JSON.stringify([await chrome.storage.session.get("clipboardClear"), await chrome.storage.local.get(null)]),
      );
      expect(stored).toContain('"clipboardClear"');
      expect(stored).not.toContain(SITE_PASSWORD);
      const cdp = await context.newCDPSession(first);
      await cdp.send("ServiceWorker.enable");
      const stopped = worker.evaluate(() => new Promise(() => undefined)).catch(() => "stopped");
      await cdp.send("ServiceWorker.stopAllWorkers");
      expect(await stopped).toBe("stopped");
      await first.close();
      expect(await clipboard()).toBe(SITE_PASSWORD);
      await expect.poll(clipboard, { timeout: 60 * 1000, intervals: [1000] }).toBe("");
      expect(Date.now() - copiedAt).toBeGreaterThanOrEqual(29 * 1000);
    });

    await test.step("ロックすると、すぐ消える", async () => {
      const popup = await openPopup();
      await copyPassword(popup);
      expect(await clipboard()).toBe(SITE_PASSWORD);
      const lockedAt = Date.now();
      await popup.bringToFront();
      await popup.getByRole("button", { name: "ロック", exact: true }).click();
      await expect.poll(clipboard, { timeout: 10 * 1000 }).toBe("");
      expect(Date.now() - lockedAt).toBeLessThan(15 * 1000);
      await popup.close();
    });

    await test.step("別のものがコピーされていたら、30 秒たっても、ロックしても残す", async () => {
      const popup = await openPopup();
      await popup.getByLabel("マスターパスワード").fill(PASSWORD);
      await popup.getByRole("button", { name: "ロックを解除" }).click();
      await copyPassword(popup);
      await copyOther("another text");
      expect(await session()).toHaveProperty("clipboardClear");
      // 確かめ終わると、照合の値も消える。
      await expect.poll(session, { timeout: 60 * 1000, intervals: [1000] }).toEqual({});
      expect(await clipboard()).toBe("another text");

      await popup.bringToFront();
      await copyPassword(popup);
      await copyOther("one more text");
      await popup.bringToFront();
      await popup.getByRole("button", { name: "ロック", exact: true }).click();
      await expect.poll(session, { timeout: 10 * 1000 }).toEqual({});
      expect(await clipboard()).toBe("one more text");
    });
  } finally {
    await browser?.context.close().catch(() => undefined);
    await probe.stop();
    await server.stop();
    tmp.remove();
  }
});
