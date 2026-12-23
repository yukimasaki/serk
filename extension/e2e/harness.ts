/**
 * e2e の準備：serk-server を空の DB で起こす、拡張のビルドに e2e だけの設定を足した写しを作る、
 * 確かめ用のページを配るサーバを起こす、拡張を読み込んだ Chromium を起こす。
 */
import { spawn, type ChildProcess } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, type BrowserContext, type Worker } from "@playwright/test";

const here = fileURLToPath(new URL(".", import.meta.url));
const root = resolve(here, "..");

export type ServerHandle = { url: string; stop(): Promise<void> };

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as { port: number }).port;
  await new Promise<void>((r) => server.close(() => r()));
  return port;
}

/** serk-server を空の SQLite で起こし、health が返るまで待つ。`settings` は足す環境変数。 */
export async function startSerkServer(dir: string, settings: Record<string, string> = {}): Promise<ServerHandle> {
  const port = await freePort();
  const bin = process.env.SERK_SERVER_BIN ?? resolve(root, "../target/debug/serk-server");
  const child: ChildProcess = spawn(bin, [], {
    env: { ...process.env, SERK_BIND: `127.0.0.1:${port}`, SERK_DATABASE_URL: `sqlite://${join(dir, "e2e.db")}?mode=rwc`, ...settings },
    stdio: "ignore",
  });
  const url = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    try {
      const res = await fetch(`${url}/api/v1/health`);
      if (res.ok) break;
    } catch {
      // まだ起きていない。
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  return {
    url,
    stop: async () => {
      child.kill();
      await new Promise((r) => child.once("exit", r));
    },
  };
}

/** 確かめ用のページ（content script を走らせる先）を配る。 */
export async function startProbePage(): Promise<{ url: string; stop(): Promise<void> }> {
  const server: Server = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><title>probe</title><p>probe</p>");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}/probe`, stop: () => new Promise((r) => server.close(() => r())) };
}

/**
 * ビルドした拡張（.output/chrome-mv3）を写し、e2e だけの設定を足す。
 * - 手元のサーバへの権限を最初から与える（権限を求めるブラウザの画面は、自動では押せないため）
 * - 確かめ用の content script（probe.js）をすべてのページに読み込ませる（製品の content script はそのまま）
 */
export function prepareExtension(dir: string): string {
  const out = join(dir, "extension");
  cpSync(join(root, ".output/chrome-mv3"), out, { recursive: true });
  cpSync(join(here, "probe.js"), join(out, "probe.js"));
  const manifestPath = join(out, "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  manifest.host_permissions = ["http://127.0.0.1/*"];
  manifest.content_scripts = [
    ...(manifest.content_scripts ?? []),
    { matches: ["<all_urls>"], js: ["probe.js"], run_at: "document_start" },
  ];
  writeFileSync(manifestPath, JSON.stringify(manifest));
  return out;
}

/**
 * 写した拡張から service worker を外す（同じ場所に置くので、拡張の ID と保存場所は変わらない）。
 * service worker が起きて保存場所を絞る前に、content script から読めるかを確かめるため。
 */
export function removeBackground(extensionDir: string): () => void {
  const manifestPath = join(extensionDir, "manifest.json");
  const original = readFileSync(manifestPath, "utf8");
  const manifest = JSON.parse(original);
  delete manifest.background;
  writeFileSync(manifestPath, JSON.stringify(manifest));
  return () => writeFileSync(manifestPath, original);
}

export type Browser = { context: BrowserContext; worker: Worker; extensionId: string };

const BROWSER_ARGS = [
  // 確かめ用のサイト（`*.test`）を手元のサーバに向ける。
  "--host-resolver-rules=MAP *.test 127.0.0.1",
  // http のサイトを https に上げ直す試みをしない（確かめ用のサイトは http）。
  "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable",
];

export async function launch(extensionDir: string, userDataDir: string): Promise<Browser> {
  const context = await launchContext(extensionDir, userDataDir);
  let [worker] = context.serviceWorkers();
  worker ??= await context.waitForEvent("serviceworker");
  const extensionId = new URL(worker.url()).host;
  return { context, worker, extensionId };
}

/** 拡張を読み込んだ Chromium を起こす（service worker を待たない）。 */
export function launchContext(extensionDir: string, userDataDir: string): Promise<BrowserContext> {
  return chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless: true,
    args: [`--disable-extensions-except=${extensionDir}`, `--load-extension=${extensionDir}`, ...BROWSER_ARGS],
  });
}

export function tempDir(): { path: string; remove(): void } {
  const path = mkdtempSync(join(tmpdir(), "serk-e2e-"));
  return { path, remove: () => rmSync(path, { recursive: true, force: true }) };
}
