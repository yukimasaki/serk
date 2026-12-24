/**
 * content script から拡張の保存場所が読めないことの確かめ（ADR 0014 の 5。#111 のコメント）。
 *
 * - 拡張を入れた直後：service worker が保存場所を絞る前に開いたページの content script でも、秘密の値は読めない
 *   （まだ何も置いていない）。製品の content script は保存場所を読まない
 * - ブラウザを開き直したあと：絞った設定がブラウザをまたいで残るかを、service worker を外した写しで確かめる
 *   （同じ場所に置くので拡張の ID と保存場所は同じ。service worker が起きないので、絞るのは前の起動の設定だけ）
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";
import { initSync } from "@web/wasm/pkg/serk_wasm.js";
import { seedAccount } from "../src/test/seed";
import { launch, launchContext, prepareExtension, removeBackground, startProbePage, startSerkServer, tempDir } from "./harness";

const here = fileURLToPath(new URL(".", import.meta.url));
initSync({ module: readFileSync(resolve(here, "../../web/src/wasm/pkg/serk_wasm_bg.wasm")) });

const EMAIL = "storage@example.com";
const PASSWORD = "e2e master password";
const DENIED = "Access to storage is not allowed from this context";

type Probe = { local: Record<string, unknown> | null; localError: string | null; session: Record<string, unknown> | null; sessionError: string | null };

async function probeOn(context: BrowserContext, url: string): Promise<Probe> {
  const page: Page = await context.newPage();
  await page.goto(url);
  await expect
    .poll(async () => {
      const raw = await page.evaluate(() => document.documentElement.dataset.serkProbe ?? null);
      if (!raw) return false;
      const p = JSON.parse(raw) as Probe;
      return (p.local !== null || p.localError !== null) && (p.session !== null || p.sessionError !== null);
    })
    .toBe(true);
  const probe = JSON.parse((await page.evaluate(() => document.documentElement.dataset.serkProbe))!) as Probe;
  await page.close();
  return probe;
}

test("製品の content script は保存場所を読まない", () => {
  const bundle = readFileSync(resolve(here, "../.output/chrome-mv3/content-scripts/content.js"), "utf8");
  expect(bundle).not.toMatch(/\bstorage\.(local|session|sync)\b/);
});

test("拡張を入れた直後、絞る前に開いたページからも、秘密の値は読めない", async () => {
  const tmp = tempDir();
  const probe = await startProbePage();
  try {
    const dir = prepareExtension(tmp.path);
    // service worker を待たずに、すぐページを開く。
    const context = await launchContext(dir, `${tmp.path}/profile`);
    const got = await probeOn(context, probe.url);
    // 読めた（絞る前）なら、中身は空。読めなければ断られている。
    if (got.local !== null) expect(got.local).toEqual({});
    else expect(got.localError).toContain(DENIED);
    if (got.session !== null) expect(got.session).toEqual({});
    else expect(got.sessionError).toContain(DENIED);
    test.info().annotations.push({ type: "install", description: `local=${got.local === null ? "denied" : "readable(empty)"}` });
    await context.close();
  } finally {
    await probe.stop();
    tmp.remove();
  }
});

test("ブラウザを開き直したあと、service worker が起きる前でも、置いた値は読めない", async () => {
  const tmp = tempDir();
  const server = await startSerkServer(tmp.path);
  const probe = await startProbePage();
  try {
    const seeded = await seedAccount(server.url, EMAIL, PASSWORD, [{ name: "ログイン情報", items: [] }]);
    const dir = prepareExtension(tmp.path);
    const profile = `${tmp.path}/profile`;

    // 1 回目：ログインして、Secret Key とリフレッシュトークンを chrome.storage.local に置く。
    const first = await launch(dir, profile);
    const popup = await first.context.newPage();
    await popup.goto(`chrome-extension://${first.extensionId}/popup.html`);
    await popup.getByLabel("サーバの URL").fill(server.url);
    await popup.getByLabel("メールアドレス").fill(EMAIL);
    await popup.getByLabel("マスターパスワード").fill(PASSWORD);
    await popup.getByLabel("Secret Key", { exact: true }).fill(seeded.secretKey);
    await popup.getByRole("button", { name: "ログイン", exact: true }).click();
    await popup.getByLabel("ログイン情報").check();
    await popup.getByRole("button", { name: "保存" }).click();
    await popup.getByRole("button", { name: "設定" }).click();
    await expect(popup.getByRole("list", { name: "Vault" })).toContainText("ログイン情報");
    const stored = await first.worker.evaluate(() => chrome.storage.local.get("account"));
    expect(stored).toHaveProperty("account");
    await first.context.close();

    // 2 回目：service worker を外した写しで開き直す。絞るのは前の起動で残った設定だけ。
    const restore = removeBackground(dir);
    try {
      const context = await launchContext(dir, profile);
      expect(context.serviceWorkers()).toEqual([]);
      const got = await probeOn(context, probe.url);
      expect(context.serviceWorkers()).toEqual([]);
      expect(got.local).toBeNull();
      expect(got.localError).toContain(DENIED);
      await context.close();
    } finally {
      restore();
    }

    // 比べるため：絞ったことの無いプロファイルでは、同じ写しの content script が読める（確かめの仕組みが働いている）。
    const restore2 = removeBackground(dir);
    try {
      const context = await launchContext(dir, `${tmp.path}/fresh`);
      const got = await probeOn(context, probe.url);
      expect(got.localError).toBeNull();
      expect(got.local).toEqual({});
      await context.close();
    } finally {
      restore2();
    }
  } finally {
    await probe.stop();
    await server.stop();
    tmp.remove();
  }
});
