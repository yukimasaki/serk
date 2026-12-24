/**
 * 拡張を Chromium に読み込ませ、手元の serk-server に対して、ログイン・Vault の選択・同期・
 * service worker の再起動・鍵のローテーションへの追従・ロック・ブラウザを閉じたあとの解錠を通す。
 * あわせて、content script から拡張の保存場所が読めず、変更の知らせも届かないことを確かめる
 * （ADR 0014 の未決 1）。
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";
import { initSync } from "@web/wasm/pkg/serk_wasm.js";
import { seedAccount, type Seeded } from "../src/test/seed";
import { launch, prepareExtension, startProbePage, startSerkServer, tempDir, type Browser } from "./harness";

const here = fileURLToPath(new URL(".", import.meta.url));
initSync({ module: readFileSync(resolve(here, "../../web/src/wasm/pkg/serk_wasm_bg.wasm")) });

const EMAIL = "e2e@example.com";
const PASSWORD = "e2e master password";

type Probe = {
  local: Record<string, unknown> | null;
  session: Record<string, unknown> | null;
  localError: string | null;
  sessionError: string | null;
  changes: { area: string; keys: string[]; values: string }[];
  listenerError: string | null;
};

async function readProbe(page: Page): Promise<Probe> {
  await expect.poll(() => page.evaluate(() => document.documentElement.dataset.serkProbe ?? null)).not.toBeNull();
  // 読み取りの結果が出そろうのを待つ。
  await expect
    .poll(async () => {
      const p = JSON.parse((await page.evaluate(() => document.documentElement.dataset.serkProbe))!) as Probe;
      return (p.local !== null || p.localError !== null) && (p.session !== null || p.sessionError !== null);
    })
    .toBe(true);
  return JSON.parse((await page.evaluate(() => document.documentElement.dataset.serkProbe))!) as Probe;
}

async function openPopup(context: BrowserContext, extensionId: string): Promise<Page> {
  const page = await context.newPage();
  await page.goto(`chrome-extension://${extensionId}/popup.html`);
  return page;
}

/** 設定の画面の Vault の一覧を確かめ、元の画面に戻る。 */
async function expectVaults(popup: Page, text: string): Promise<void> {
  await popup.getByRole("button", { name: "設定" }).click();
  await expect(popup.getByRole("list", { name: "Vault" })).toContainText(text);
  await popup.getByRole("button", { name: "戻る" }).click();
}

/** 拡張の service worker を止める（使われないと止められるのと同じ）。 */
async function stopServiceWorker(context: BrowserContext, page: Page): Promise<void> {
  const cdp = await context.newCDPSession(page);
  await cdp.send("ServiceWorker.enable");
  const stopped = context.serviceWorkers()[0]!.evaluate(() => undefined).catch(() => undefined);
  await cdp.send("ServiceWorker.stopAllWorkers");
  await stopped;
  await cdp.detach();
}

test("ログインから同期・ロック・ブラウザを閉じたあとの解錠まで", async () => {
  const tmp = tempDir();
  const server = await startSerkServer(tmp.path);
  const probe = await startProbePage();
  let browser: Browser | null = null;
  try {
    const seeded: Seeded = await seedAccount(server.url, EMAIL, PASSWORD, [
      {
        name: "ログイン情報",
        items: [
          { title: "Example", username: "alice", password: "site-password-1" },
          { title: "Forum", username: "alice", password: "site-password-2" },
        ],
      },
      { name: "本番の API キー", items: [{ title: "Prod key", username: "ops", password: "prod-secret-1" }] },
    ]);
    const loginVaultId = seeded.vaults[0]!.id;
    const extensionDir = prepareExtension(tmp.path);
    const profile = `${tmp.path}/profile`;
    browser = await launch(extensionDir, profile);
    const { context, extensionId } = browser;
    // 拡張の ID は wxt.config.ts の key で固定してある。常駐エージェントのホストのマニフェストの
    // allowed_origins（installer/native-messaging/serk-native-host.json）と同じ（ADR 0014 の 6）
    expect(extensionId).toBe("hnfmbjiopnedcjldcldgicgjefldoilo");

    // service worker が保存場所を絞り終えるのを待つ（ポップアップを 1 回開く）。
    const first = await openPopup(context, extensionId);
    await expect(first.getByRole("button", { name: "ログイン", exact: true })).toBeVisible();
    await first.close();
    // content script を先に走らせ、変更の知らせを待たせておく。
    const page = await context.newPage();
    await page.goto(probe.url);
    const before = await readProbe(page);

    await test.step("ログインし、選ぶ画面でログイン情報の Vault だけを選ぶ", async () => {
      const popup = await openPopup(context, extensionId);
      await popup.getByLabel("サーバの URL").fill(server.url);
      await popup.getByLabel("メールアドレス").fill(EMAIL);
      await popup.getByLabel("マスターパスワード").fill(PASSWORD);
      await popup.getByLabel("Secret Key", { exact: true }).fill(seeded.secretKey);
      await popup.getByRole("button", { name: "ログイン", exact: true }).click();
      await expect(popup.getByText("拡張機能で使う Vault")).toBeVisible();
      await expect(popup.getByText(/ログイン情報の Vault だけを選択/)).toBeVisible();
      await expect(popup.getByLabel("本番の API キー")).toBeVisible();
      await popup.getByLabel("ログイン情報").check();
      await popup.getByRole("button", { name: "保存" }).click();
      await expectVaults(popup, "ログイン情報2 件");
      await expect(popup.getByRole("list", { name: "アイテム" })).toContainText("Example");
      await expect(popup.getByRole("list", { name: "アイテム" })).not.toContainText("Prod key");
      await popup.close();
    });

    await test.step("content script には、保存場所の値も変更の知らせも届かない（ADR 0014 の未決 1）", async () => {
      const after = await readProbe(page);
      expect(before.listenerError).toBeNull();
      expect(before.localError ?? "").not.toBe("");
      expect(before.sessionError ?? "").not.toBe("");
      expect(after.changes).toEqual([]);
      // ログインのあとに読み込んだページでも、読めない。
      await page.reload();
      const reloaded = await readProbe(page);
      expect(reloaded.local).toBeNull();
      expect(reloaded.session).toBeNull();
      expect(reloaded.localError).toContain("Access to storage is not allowed from this context");
      expect(reloaded.sessionError).toContain("Access to storage is not allowed from this context");
    });

    await test.step("service worker が止められても、ロックの期限までは解錠したまま戻る", async () => {
      const popup = await openPopup(context, extensionId);
      await stopServiceWorker(context, popup);
      await popup.reload();
      await expect(popup.getByRole("list", { name: "アイテム" })).toContainText("Forum");
      await popup.close();
    });

    await test.step("別の端末が鍵をローテーションしたら、古い鍵を捨て、解錠し直すと読める", async () => {
      await seeded.other.rotate(loginVaultId);
      const popup = await openPopup(context, extensionId);
      await popup.getByRole("button", { name: "同期" }).click();
      await expect(popup.getByText("別のデバイスで Vault の鍵が変更されました")).toBeVisible();
      await expect(popup.getByRole("region", { name: "ロックされている Vault" })).toContainText("名前を確認できません");
      await expectVaults(popup, "ロック中");
      await expect(popup.getByRole("list", { name: "アイテム" })).not.toContainText("Example");
      await popup.getByLabel("マスターパスワード").fill(PASSWORD);
      await popup.getByRole("button", { name: "ロックを解除" }).click();
      await expectVaults(popup, "ログイン情報2 件");
      await expect(popup.getByRole("list", { name: "アイテム" })).toContainText("Example");
      await popup.close();
    });

    await test.step("ロックすると鍵が消え、マスターパスワードで解除できる", async () => {
      const popup = await openPopup(context, extensionId);
      await popup.getByRole("button", { name: "ロック", exact: true }).click();
      await expect(popup.getByRole("button", { name: "ロックを解除" })).toBeVisible();
      const session = await browser!.worker.evaluate(() => chrome.storage.session.get(null));
      expect(session).not.toHaveProperty("unlock");
      await popup.getByLabel("マスターパスワード").fill("wrong password");
      await popup.getByRole("button", { name: "ロックを解除" }).click();
      await expect(popup.getByRole("alert")).toContainText("マスターパスワードか Secret Key が正しくありません");
      await popup.getByLabel("マスターパスワード").fill(PASSWORD);
      await popup.getByRole("button", { name: "ロックを解除" }).click();
      await expect(popup.getByRole("list", { name: "アイテム" })).toContainText("Example");
      await popup.close();
    });

    await test.step("操作しないまま自動ロックの時間が経つとロックする", async () => {
      const popup = await openPopup(context, extensionId);
      await popup.getByRole("button", { name: "設定" }).click();
      await popup.getByLabel("自動ロック").selectOption("1");
      await popup.close();
      await expect
        .poll(async () => (await browser!.worker.evaluate(() => chrome.storage.session.get("unlock"))).unlock ?? null, {
          timeout: 120 * 1000,
          intervals: [5000],
        })
        .toBeNull();
      const again = await openPopup(context, extensionId);
      await expect(again.getByText("一定時間操作がなかったため、ロックしました。")).toBeVisible();
      await again.getByLabel("マスターパスワード").fill(PASSWORD);
      await again.getByRole("button", { name: "ロックを解除" }).click();
      await expect(again.getByRole("list", { name: "アイテム" })).toContainText("Example");
      await again.getByRole("button", { name: "設定" }).click();
      await again.getByLabel("自動ロック").selectOption("15");
      await again.close();
    });

    await test.step("ロック・解錠・鍵の取り替え・設定の変更のあいだも、content script に変更の知らせは届かない", async () => {
      const probed = await readProbe(page);
      expect(probed.listenerError).toBeNull();
      expect(probed.changes).toEqual([]);
    });

    await test.step("ブラウザを閉じると鍵が消え、開き直すとロックの解除からになる", async () => {
      await browser!.context.close();
      browser = await launch(extensionDir, profile);
      // 開き直した直後（ポップアップを開く前）のページからも、置いた値は読めない。
      const early = await browser.context.newPage();
      await early.goto(probe.url);
      const probed = await readProbe(early);
      expect(probed.local).toBeNull();
      expect(probed.localError).toContain("Access to storage is not allowed from this context");
      await early.close();
      const popup = await openPopup(browser.context, browser.extensionId);
      await expect(popup.getByRole("button", { name: "ロックを解除" })).toBeVisible();
      // Secret Key は置いてあるので、マスターパスワードだけを聞く。
      await expect(popup.getByLabel("Secret Key", { exact: true })).toHaveCount(0);
      await popup.getByLabel("マスターパスワード").fill(PASSWORD);
      await popup.getByRole("button", { name: "ロックを解除" }).click();
      await expect(popup.getByRole("list", { name: "アイテム" })).toContainText("Example");
      await popup.getByRole("button", { name: "設定" }).click();
      await popup.getByRole("button", { name: "ログアウト" }).click();
      await expect(popup.getByRole("button", { name: "ログイン", exact: true })).toBeVisible();
    });
  } finally {
    await browser?.context.close().catch(() => undefined);
    await probe.stop();
    await server.stop();
    tmp.remove();
  }
});
