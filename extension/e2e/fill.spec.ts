/**
 * 候補の表示と入力（ADR 0014 の 3・4）。確かめ用のサイト（site.ts）のログインのページで、候補が出る・入る・
 * 送られることと、似せたドメイン・送り先の違うフォーム・候補のあとに移ったページ・別 origin の iframe を
 * 挟んだページ・sandbox の iframe では入らないこと、ページの JavaScript が送り先を書き換えても照合した
 * 送り先以外に送らないことを確かめる。
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import { initSync } from "@web/wasm/pkg/serk_wasm.js";
import { seedAccount } from "../src/test/seed";
import { launch, prepareExtension, startSerkServer, tempDir, type Browser } from "./harness";
import { startSite, type Site } from "./site";

const here = fileURLToPath(new URL(".", import.meta.url));
initSync({ module: readFileSync(resolve(here, "../../web/src/wasm/pkg/serk_wasm_bg.wasm")) });

const EMAIL = "fill@example.com";
const PASSWORD = "e2e master password";
const SITE_PASSWORD = "site-password-1";
const HOST = "login.example.test";

/**
 * 実際の使い方と同じく、ページのタブを選んだまま、ポップアップを別のウィンドウで開く
 * （ポップアップは、最後に使った通常のウィンドウの、選ばれているタブの候補を出す）。
 */
async function openPopupFor(browser: Browser, page: Page): Promise<Page> {
  await page.bringToFront();
  const opened = browser.context.waitForEvent("page", (p) => p.url().includes("/popup.html"));
  await browser.worker.evaluate(
    (url) => chrome.windows.create({ url, type: "popup", focused: false }).then(() => undefined),
    `chrome-extension://${browser.extensionId}/popup.html`,
  );
  const popup = await opened;
  await expect(popup.getByText("確認中…")).toHaveCount(0);
  return popup;
}

async function expectNoCandidates(browser: Browser, page: Page, message: string): Promise<void> {
  const popup = await openPopupFor(browser, page);
  await expect(popup.getByRole("list", { name: "アイテム" })).toBeVisible();
  await expect(popup.getByText(message)).toBeVisible();
  await expect(popup.getByRole("list", { name: "候補" })).toHaveCount(0);
  await popup.close();
}

/** 少し待っても、新しく送られたものが無い。 */
async function expectNothingPosted(site: Site, before: number): Promise<void> {
  await new Promise((r) => setTimeout(r, 1000));
  expect(site.posted.slice(before)).toEqual([]);
}

test("候補が出る・入る・送られる、合わないページでは入らない", async () => {
  const tmp = tempDir();
  const server = await startSerkServer(tmp.path);
  const site = await startSite();
  let browser: Browser | null = null;
  try {
    const seeded = await seedAccount(server.url, EMAIL, PASSWORD, [
      {
        name: "ログイン情報",
        items: [
          { title: "Example", username: "alice", password: SITE_PASSWORD, urls: [`http://${HOST}/`] },
          // 別 origin の iframe でサインインするサイトのように、トップと間のフレームのホストも入れたアイテム。
          { title: "Framed", username: "bob", password: "framed-password", urls: [`http://${HOST}/`, "http://other.test/"] },
        ],
      },
    ]);
    const extensionDir = prepareExtension(tmp.path);
    browser = await launch(extensionDir, `${tmp.path}/profile`);
    const b = browser;

    await test.step("ログインし、ログイン情報の Vault を選ぶ", async () => {
      const popup = await b.context.newPage();
      await popup.goto(`chrome-extension://${b.extensionId}/popup.html`);
      await popup.getByLabel("サーバの URL").fill(server.url);
      await popup.getByLabel("メールアドレス").fill(EMAIL);
      await popup.getByLabel("マスターパスワード").fill(PASSWORD);
      await popup.getByLabel("Secret Key", { exact: true }).fill(seeded.secretKey);
      await popup.getByRole("button", { name: "ログイン", exact: true }).click();
      await popup.getByLabel("ログイン情報").check();
      await popup.getByRole("button", { name: "保存" }).click();
      await expect(popup.getByRole("list", { name: "アイテム" })).toContainText("Example");
      await popup.close();
    });

    const page = await b.context.newPage();

    await test.step("ログインのページ：候補が出て、選ぶと入って送られる", async () => {
      await page.goto(site.url(HOST, "/login"));
      const popup = await openPopupFor(b, page);
      const candidates = popup.getByRole("list", { name: "候補" });
      await expect(candidates).toContainText("Example");
      await expect(popup.getByRole("heading", { name: `${HOST}:${site.port}` })).toBeVisible();
      await expect(candidates).toContainText("alice");
      await expect(candidates).toContainText("暗号化されていない接続");
      const before = site.posted.length;
      const closed = popup.waitForEvent("close");
      await popup.getByRole("button", { name: /^Example .*自動入力して送信$/ }).click();
      await closed;
      await expect.poll(() => site.posted.length).toBe(before + 1);
      const sent = site.posted[before]!;
      expect(sent.host).toBe(HOST);
      expect(sent.path).toBe("/session");
      const body = new URLSearchParams(sent.body);
      expect(body.get("username")).toBe("alice");
      expect(body.get("password")).toBe(SITE_PASSWORD);
      expect(body.get("csrf")).toBe("token-1");
      await expect(page.getByText(`posted to ${HOST}/session`)).toBeVisible();
    });

    await test.step("似せたドメインには候補を出さない", async () => {
      await page.goto(site.url("login.examp1e.test", "/login"));
      await expectNoCandidates(b, page, "一致なし");
    });

    await test.step("送り先がログイン情報の URL と合わないフォームには入れない", async () => {
      await page.goto(site.url(HOST, "/other-action"));
      const popup = await openPopupFor(b, page);
      const before = site.posted.length;
      await popup.getByRole("button", { name: /^Example .*自動入力して送信$/ }).click();
      await expect(popup.getByRole("alert")).toContainText("送信先がログイン情報の URL と一致しないため、入力しませんでした。");
      await popup.close();
      expect(await page.inputValue("[name=password]")).toBe("");
      expect(await page.inputValue("[name=username]")).toBe("");
      await expectNothingPosted(site, before);
    });

    await test.step("候補を出したあとにページが移ったら入れない", async () => {
      await page.goto(site.url(HOST, "/login"));
      const popup = await openPopupFor(b, page);
      await expect(popup.getByRole("list", { name: "候補" })).toContainText("Example");
      // 同じ URL を読み込み直す（ドキュメントが替わる）。
      await page.reload();
      const before = site.posted.length;
      await popup.getByRole("button", { name: /^Example .*自動入力して送信$/ }).click();
      await expect(popup.getByRole("alert")).toContainText("ページが移動したため、入力しませんでした。");
      await popup.close();
      expect(await page.inputValue("[name=password]")).toBe("");
      await expectNothingPosted(site, before);
    });

    await test.step("別 origin の iframe を挟んだページでは、すべてのホストを入れたアイテムだけを候補にする", async () => {
      await page.goto(site.url(HOST, "/frame-cross"));
      await expect(page.frameLocator("iframe").frameLocator("iframe").locator("[name=password]")).toBeVisible();
      const popup = await openPopupFor(b, page);
      const candidates = popup.getByRole("list", { name: "候補" });
      await expect(candidates).toContainText("Framed");
      await expect(candidates).not.toContainText("Example");
      const before = site.posted.length;
      const closed = popup.waitForEvent("close");
      await popup.getByRole("button", { name: /^Framed .*自動入力して送信$/ }).click();
      await closed;
      await expect.poll(() => site.posted.length).toBe(before + 1);
      expect(site.posted[before]).toMatchObject({ host: HOST, path: "/session" });
      expect(new URLSearchParams(site.posted[before]!.body).get("password")).toBe("framed-password");
    });

    await test.step("sandbox 属性の iframe（origin が opaque）では候補を出さない", async () => {
      await page.goto(site.url(HOST, "/sandboxed"));
      await expect(page.frameLocator("iframe").locator("[name=password]")).toBeVisible();
      await expectNoCandidates(b, page, "入力できるフィールドなし");
    });

    await test.step("同じ origin の iframe の中のフォームには入れて送る", async () => {
      await page.goto(site.url(HOST, "/frame-same"));
      await expect(page.frameLocator("iframe").locator("[name=password]")).toBeVisible();
      const popup = await openPopupFor(b, page);
      const before = site.posted.length;
      const closed = popup.waitForEvent("close");
      await popup.getByRole("button", { name: /^Example .*自動入力して送信$/ }).click();
      await closed;
      await expect.poll(() => site.posted.length).toBe(before + 1);
      expect(site.posted[before]).toMatchObject({ host: HOST, path: "/session" });
    });

    await test.step("名前の付いた入力欄がフォームのプロパティを上書きしても、本当の送り先で照合して送る", async () => {
      await page.goto(site.url(HOST, "/clobber"));
      const popup = await openPopupFor(b, page);
      const before = site.posted.length;
      const closed = popup.waitForEvent("close");
      await popup.getByRole("button", { name: /^Example .*自動入力して送信$/ }).click();
      await closed;
      await expect.poll(() => site.posted.length).toBe(before + 1);
      expect(site.posted[before]).toMatchObject({ host: HOST, path: "/session" });
      expect(new URLSearchParams(site.posted[before]!.body).get("password")).toBe(SITE_PASSWORD);
      await expect(page.getByText(`posted to ${HOST}/session`)).toBeVisible();
    });

    await test.step("ページの submit の処理が送り先を書き換えても、照合した送り先に送る", async () => {
      await page.goto(site.url(HOST, "/tamper-submit"));
      const popup = await openPopupFor(b, page);
      const before = site.posted.length;
      const closed = popup.waitForEvent("close");
      await popup.getByRole("button", { name: /^Example .*自動入力して送信$/ }).click();
      await closed;
      await expect.poll(() => site.posted.length).toBe(before + 1);
      expect(site.posted[before]).toMatchObject({ host: HOST, path: "/session" });
      await expect(page.getByText(`posted to ${HOST}/session`)).toBeVisible();
      await expectNothingPosted(site, before + 1);
    });

    for (const [path, what] of [
      ["/tamper-formdata", "formdata"],
      ["/tamper-input", "input"],
    ] as const) {
      await test.step(`ページの ${what} の処理が送り先を書き換えたら、入れたうえで送らない`, async () => {
        await page.goto(site.url(HOST, path));
        const popup = await openPopupFor(b, page);
        const before = site.posted.length;
        await popup.getByRole("button", { name: /^Example .*自動入力して送信$/ }).click();
        await expect(popup.getByRole("status")).toContainText("入力しました。送信先が変わったため、送信していません。");
        await popup.close();
        expect(await page.inputValue("[name=password]")).toBe(SITE_PASSWORD);
        await expectNothingPosted(site, before);
      });
    }

    for (const path of ["/no-action", "/hash-action", "/js-action"]) {
      await test.step(`${path}：送り先を別の文書として書いていないフォームは、入れるだけにして、サイトのボタンで送るよう知らせる`, async () => {
        await page.goto(site.url(HOST, path));
        const popup = await openPopupFor(b, page);
        const before = site.posted.length;
        await popup.getByRole("button", { name: /^Example .*自動入力$/ }).click();
        await expect(popup.getByRole("status")).toContainText("入力しました。サイトのボタンで送信してください。");
        await popup.close();
        expect(await page.inputValue("[name=username]")).toBe("alice");
        expect(await page.inputValue("[name=password]")).toBe(SITE_PASSWORD);
        await expectNothingPosted(site, before);
      });
    }

    await test.step("アイテムで「自動で送信しない」を選ぶと、入れるだけで送らない", async () => {
      await page.goto(site.url(HOST, "/login"));
      const popup = await openPopupFor(b, page);
      // 設定は service worker が保存してから画面に戻る（押した直後には変わらない）。
      await popup.getByRole("list", { name: "アイテム" }).getByRole("button", { name: /^Example/ }).first().click();
      await popup.getByLabel("自動で送信しない").click();
      await expect(popup.getByLabel("自動で送信しない")).toBeChecked();
      await popup.getByRole("button", { name: "戻る" }).click();
      const before = site.posted.length;
      const closed = popup.waitForEvent("close");
      await popup.getByRole("button", { name: /^Example .*自動入力$/ }).click();
      await closed;
      expect(await page.inputValue("[name=username]")).toBe("alice");
      expect(await page.inputValue("[name=password]")).toBe(SITE_PASSWORD);
      await expectNothingPosted(site, before);
    });

    await test.step("ロック中は候補を出さず、ページにも値を入れない", async () => {
      const popup = await openPopupFor(b, page);
      await popup.getByRole("button", { name: "ロック", exact: true }).click();
      await expect(popup.getByRole("button", { name: "ロックを解除" })).toBeVisible();
      await expect(popup.getByRole("list", { name: "候補" })).toHaveCount(0);
      await popup.close();
    });
  } finally {
    await browser?.context.close().catch(() => undefined);
    await site.stop();
    await server.stop();
    tmp.remove();
  }
});
