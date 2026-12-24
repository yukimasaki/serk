/**
 * 拡張機能の承認ページ（`ExtensionApproval`）の e2e。本物の serk-server を使う。
 * ログインの承認・使う Vault の変更の承認・拒否を確かめる。
 *
 * 要求は拡張のポップアップではなくサーバの API を直接呼んで作る（ポップアップからの流れは
 * `passkey.spec.ts` が確かめる）。承認の画面は、WebUI にログインし、ロックを解除したあとに開く。
 * ログインの 2 段階認証は復旧コードで通し、パスキーは承認のときだけ使う。
 */
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";
import { initSync } from "@web/wasm/pkg/serk_wasm.js";
import { ApiClient, type ExtensionApprovalStarted } from "@web/api/client";
import { seedAccount } from "../src/test/seed";
import { launch, prepareExtension, startSerkServer, tempDir } from "./harness";

const here = fileURLToPath(new URL(".", import.meta.url));
initSync({ module: readFileSync(resolve(here, "../../web/src/wasm/pkg/serk_wasm_bg.wasm")) });

const EMAIL = "approval-e2e@example.com";
const PASSWORD = "e2e master password";
const EXTENSION_ID = "hnfmbjiopnedcjldcldgicgjefldoilo";
const AUTHENTICATOR = {
  protocol: "ctap2",
  transport: "internal",
  hasResidentKey: true,
  hasUserVerification: true,
  isUserVerified: true,
  automaticPresenceSimulation: true,
} as const;

type Seeded = Awaited<ReturnType<typeof seedAccount>>;
type Passkey = Awaited<ReturnType<typeof registerPasskey>>;

const shots = process.env.SERK_E2E_SHOTS;
// 拡張機能の承認はアカウントの鍵階層 2 を要する（ADR 0017）。第 2 段の目標を設定して作る。
const SERVER_SETTINGS = { SERK_KDF_TARGET: "262144,4,1", SERK_KEY_HIERARCHY_V2: "true" };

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

async function registerPasskey(context: BrowserContext, page: Page, web: string, seeded: Seeded) {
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
  const recoveryCodes = Array.from((await codes.innerText()).matchAll(/[A-Z0-9]{4}(?:-[A-Z0-9]{4}){3}/g), (m) => m[0]!);
  expect(recoveryCodes).toHaveLength(10);
  await codes.getByRole("checkbox", { name: "復旧コードを保管しました" }).check();
  await codes.getByRole("button", { name: "完了" }).click();
  await expect(page.getByText("残り 10 個")).toBeVisible();
  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  expect(credentials).toHaveLength(1);
  return { cdp, authenticatorId, credentials, recoveryCodes };
}

/** メールアドレスとパスワードでログインし、2 段階認証を復旧コードで通す。 */
async function signIn(page: Page, seeded: Seeded, recoveryCode: string) {
  await expect(page.getByLabel("メールアドレス", { exact: true })).toBeVisible();
  await page.getByLabel("メールアドレス", { exact: true }).fill(EMAIL);
  await page.getByRole("button", { name: "次へ" }).click();
  await page.getByLabel("マスターパスワード", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Secret Key", { exact: true }).fill(seeded.secretKey);
  await page.getByRole("button", { name: "ログイン", exact: true }).click();
  await page.getByRole("button", { name: "復旧コードを使用" }).click();
  await page.getByLabel("復旧コード", { exact: true }).fill(recoveryCode);
  await page.getByRole("button", { name: "ログイン", exact: true }).click();
}

/** パスキーを登録したあと、WebUI にログインし、ロックを解除する。 */
async function loginAndUnlock(page: Page, web: string, seeded: Seeded, recoveryCode: string) {
  await page.goto(web);
  await signIn(page, seeded, recoveryCode);
  await expect(page.getByRole("button", { name: "新規 Vault" })).toBeVisible();

  await page.getByRole("button", { name: "設定" }).click();
  await page.getByRole("button", { name: "ロック" }).click();
  await expect(page.getByRole("heading", { name: "ロック中" })).toBeVisible();
  await page.getByLabel("Secret Key", { exact: true }).fill(seeded.secretKey);
  await page.getByLabel("マスターパスワード", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "ロックを解除" }).click();
  await expect(page.getByRole("button", { name: "新規 Vault" })).toBeVisible();
}

/** 承認 URL を開き、ログインと確認コードの入力を通して承認の画面を出す。 */
async function openApproval(
  context: BrowserContext,
  started: ExtensionApprovalStarted,
  seeded: Seeded,
  recoveryCode: string,
): Promise<Page> {
  const page = await context.newPage();
  await page.goto(started.verification_uri_complete);
  await page.waitForLoadState();
  if (await page.getByLabel("メールアドレス", { exact: true }).isVisible()) {
    await signIn(page, seeded, recoveryCode);
  }
  await expect(page.getByLabel("確認コード", { exact: true })).toBeVisible();
  await page.getByLabel("確認コード", { exact: true }).fill(started.user_code);
  await page.getByRole("button", { name: "次へ" }).click();
  return page;
}

/** 承認の画面で使うパスキーを、このタブの仮想認証器に置く。2 回目以降は前回の署名の回数を引き継ぐ。 */
async function usePasskey(context: BrowserContext, page: Page, passkey: Passkey, signCount?: number) {
  const session = await virtualAuthenticator(context, page);
  for (const credential of passkey.credentials) {
    await session.cdp.send("WebAuthn.addCredential", {
      authenticatorId: session.authenticatorId,
      credential: signCount === undefined ? credential : { ...credential, signCount },
    });
  }
  return session;
}

test("拡張機能のログインを承認すると、要求した側が Vault のトークンを受け取る", async () => {
  test.skip(!existsSync(resolve(here, "../../web/dist/index.html")), "WebUI をビルドしていない（web で vite build）");
  const tmp = tempDir();
  const server = await startSerkServer(tmp.path, SERVER_SETTINGS);
  let browser: Awaited<ReturnType<typeof launch>> | null = null;
  try {
    const seeded = await seedAccount(server.url, EMAIL, PASSWORD, [
      { name: "個人用", items: [{ title: "Example", username: "alice", password: "site-password-1" }] },
      { name: "仕事用", items: [] },
    ], { keyHierarchy: 2 });
    const extensionDir = prepareExtension(tmp.path);
    browser = await launch(extensionDir, `${tmp.path}/profile`);
    const { context } = browser;
    const web = server.url.replace("127.0.0.1", "localhost");

    const page = await context.newPage();
    const passkey = await registerPasskey(context, page, web, seeded);
    await loginAndUnlock(page, web, seeded, passkey.recoveryCodes[0]!);

    const api = new ApiClient({ baseUrl: server.url, credentials: "omit" });
    const started = await api.extensionApprovalStart({
      email: EMAIL,
      device_name: "test device",
      extension_id: EXTENSION_ID,
      vault_ids: [seeded.vaults[0]!.id, seeded.vaults[1]!.id],
    });

    const approval = await openApproval(context, started, seeded, passkey.recoveryCodes[1]!);
    await expect(approval.getByRole("heading", { name: "新しい拡張機能のログイン" })).toBeVisible();
    await expect(approval.getByText("個人用")).toBeVisible();
    await expect(approval.getByText("仕事用")).toBeVisible();
    await expect(approval.getByRole("button", { name: "拒否" })).toHaveAttribute("data-first-focus", "true");
    expect(await approval.evaluate(() => document.activeElement?.textContent?.trim())).toBe("拒否");
    await shot(approval, "approval-login-confirm");

    const session = await usePasskey(context, approval, passkey);
    expect(session.authenticatorId).toBeTruthy();
    await approval.getByRole("button", { name: "承認" }).click();
    await expect(approval.getByRole("heading", { name: "承認しました" })).toBeVisible();
    await shot(approval, "approval-login-approved");

    const issued = await api.extensionApprovalPoll(started.pending_login_id, started.poll_secret);
    expect("access_token" in issued).toBe(true);
    expect((issued as { access_token: string }).access_token).toBeTruthy();
    // サーバは Vault の ID の順に並べて返す
    expect((issued as { vault_ids: string[] }).vault_ids).toEqual([seeded.vaults[0]!.id, seeded.vaults[1]!.id].sort());
  } finally {
    await browser?.context.close();
    await server.stop();
    tmp.remove();
  }
});

test("拒否すると、要求した側が受け取れない", async () => {
  test.skip(!existsSync(resolve(here, "../../web/dist/index.html")), "WebUI をビルドしていない（web で vite build）");
  const tmp = tempDir();
  const server = await startSerkServer(tmp.path, SERVER_SETTINGS);
  let browser: Awaited<ReturnType<typeof launch>> | null = null;
  try {
    const seeded = await seedAccount(server.url, EMAIL, PASSWORD, [
      { name: "個人用", items: [{ title: "Example", username: "alice", password: "site-password-1" }] },
    ], { keyHierarchy: 2 });
    const extensionDir = prepareExtension(tmp.path);
    browser = await launch(extensionDir, `${tmp.path}/profile`);
    const { context } = browser;
    const web = server.url.replace("127.0.0.1", "localhost");

    const page = await context.newPage();
    const passkey = await registerPasskey(context, page, web, seeded);
    await loginAndUnlock(page, web, seeded, passkey.recoveryCodes[0]!);

    const api = new ApiClient({ baseUrl: server.url, credentials: "omit" });
    const started = await api.extensionApprovalStart({
      email: EMAIL,
      device_name: "test device",
      extension_id: EXTENSION_ID,
      vault_ids: [seeded.vaults[0]!.id],
    });

    const approval = await openApproval(context, started, seeded, passkey.recoveryCodes[1]!);
    await expect(approval.getByRole("heading", { name: "新しい拡張機能のログイン" })).toBeVisible();

    await approval.getByRole("button", { name: "拒否" }).click();
    await expect(approval.getByRole("heading", { name: "拒否しました" })).toBeVisible();
    await shot(approval, "approval-login-denied");

    await expect(api.extensionApprovalPoll(started.pending_login_id, started.poll_secret)).rejects.toMatchObject({
      status: 410,
      code: "login_expired",
    });
  } finally {
    await browser?.context.close();
    await server.stop();
    tmp.remove();
  }
});

test("使う Vault の変更の承認で、追加・解除・変更なしが分かれる", async () => {
  test.skip(!existsSync(resolve(here, "../../web/dist/index.html")), "WebUI をビルドしていない（web で vite build）");
  const tmp = tempDir();
  const server = await startSerkServer(tmp.path, SERVER_SETTINGS);
  let browser: Awaited<ReturnType<typeof launch>> | null = null;
  try {
    const seeded = await seedAccount(server.url, EMAIL, PASSWORD, [
      { name: "個人用", items: [{ title: "Example", username: "alice", password: "site-password-1" }] },
      { name: "仕事用", items: [] },
      { name: "共有用", items: [] },
    ], { keyHierarchy: 2 });
    const extensionDir = prepareExtension(tmp.path);
    browser = await launch(extensionDir, `${tmp.path}/profile`);
    const { context } = browser;
    const web = server.url.replace("127.0.0.1", "localhost");

    const page = await context.newPage();
    const passkey = await registerPasskey(context, page, web, seeded);
    await loginAndUnlock(page, web, seeded, passkey.recoveryCodes[0]!);

    const api = new ApiClient({ baseUrl: server.url, credentials: "omit" });
    const started = await api.extensionApprovalStart({
      email: EMAIL,
      device_name: "test device",
      extension_id: EXTENSION_ID,
      vault_ids: [seeded.vaults[0]!.id, seeded.vaults[1]!.id],
    });
    const approval = await openApproval(context, started, seeded, passkey.recoveryCodes[1]!);
    const session = await usePasskey(context, approval, passkey);
    expect(session.authenticatorId).toBeTruthy();
    await approval.getByRole("button", { name: "承認" }).click();
    await expect(approval.getByRole("heading", { name: "承認しました" })).toBeVisible();

    const issued = await api.extensionApprovalPoll(started.pending_login_id, started.poll_secret);
    const extApi = new ApiClient({ baseUrl: server.url, credentials: "omit" });
    extApi.setTokens(issued as { session_id: string; token_type: string; access_token: string; access_expires_at: number; refresh_token: string; refresh_token_expires_at?: number; refresh_expires_at: number });

    const sc = await extApi.extensionApprovalScopeChange({
      extension_id: EXTENSION_ID,
      vault_ids: [seeded.vaults[1]!.id, seeded.vaults[2]!.id],
    });
    if (sc.status === "unchanged") throw new Error("scope change が unchanged になった");

    const approval2 = await openApproval(context, sc, seeded, passkey.recoveryCodes[2]!);
    await expect(approval2.getByRole("heading", { name: "拡張機能で使う Vault の変更" })).toBeVisible();
    const list = approval2.getByRole("list", { name: "Vault" });
    const row = (name: string) => list.locator("li").filter({ hasText: name });
    await expect(list.getByRole("listitem")).toHaveCount(3);
    await expect(row("共有用")).toContainText("追加");
    await expect(row("個人用")).toContainText("解除");
    await expect(row("仕事用")).toContainText("変更なし");
    await shot(approval2, "approval-scope-confirm");

    const session2 = await usePasskey(context, approval2, passkey, 2);
    expect(session2.authenticatorId).toBeTruthy();
    await approval2.getByRole("button", { name: "変更" }).click();
    await expect(approval2.getByRole("heading", { name: "変更しました" })).toBeVisible();
    await shot(approval2, "approval-scope-approved");

    // 変更を取り込んだ要求側は、追加した Vault だけを含むトークンを受け取る
    const reissued = await extApi.extensionApprovalPoll(sc.pending_login_id, sc.poll_secret);
    expect("access_token" in reissued).toBe(true);
    expect((reissued as { vault_ids: string[] }).vault_ids).toEqual([seeded.vaults[1]!.id, seeded.vaults[2]!.id].sort());
  } finally {
    await browser?.context.close();
    await server.stop();
    tmp.remove();
  }
});
