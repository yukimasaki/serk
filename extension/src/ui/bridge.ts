/**
 * ポップアップから service worker への要求と、サーバへのアクセスの許可（`chrome.permissions`）。
 * テストでは差し替える。
 */
import type { Request, Response } from "../core/messages";
import { hostPermission } from "../core/serverUrl";

export type Bridge = {
  send(req: Request): Promise<Response>;
  /** サーバの origin へのアクセスが許可済みか（求めない）。 */
  hasHost(origin: string): Promise<boolean>;
  /** サーバの origin へのアクセスを求める（ボタンを押したときに呼ぶ）。許可されたら `true`。 */
  requestHost(origin: string): Promise<boolean>;
  /** 候補を出すタブ（最後に使った通常のウィンドウの、選ばれているタブ）。無ければ `null`。 */
  activeTab(): Promise<number | null>;
  /** ポップアップを閉じる。 */
  close(): void;
};

export const chromeBridge: Bridge = {
  async send(req) {
    const res = (await chrome.runtime.sendMessage(req)) as Response | undefined;
    if (!res) throw new Error("拡張機能と通信できません。");
    return res;
  },
  async hasHost(origin) {
    return chrome.permissions.contains({ origins: [hostPermission(origin)] });
  },
  async requestHost(origin) {
    const origins = [hostPermission(origin)];
    if (await chrome.permissions.contains({ origins })) return true;
    return chrome.permissions.request({ origins });
  },
  async activeTab() {
    // ポップアップ自身のウィンドウではなく、最後に使った通常のウィンドウのタブ（ショートカットで開いたときも同じ）。
    const win = await chrome.windows.getLastFocused({ windowTypes: ["normal"] });
    if (win.id === undefined) return null;
    const [tab] = await chrome.tabs.query({ active: true, windowId: win.id });
    return tab?.id ?? null;
  },
  close() {
    window.close();
  },
};
