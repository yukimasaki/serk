/**
 * ポップアップから service worker への要求と、サーバへのアクセスの許可（`chrome.permissions`）。
 * テストでは差し替える。
 */
import type { Request, Response } from "../core/messages";
import { hostPermission } from "../core/serverUrl";

export type Bridge = {
  send(req: Request): Promise<Response>;
  /** サーバの origin へのアクセスを求める（ボタンを押したときに呼ぶ）。許可されたら `true`。 */
  requestHost(origin: string): Promise<boolean>;
};

export const chromeBridge: Bridge = {
  async send(req) {
    const res = (await chrome.runtime.sendMessage(req)) as Response | undefined;
    if (!res) throw new Error("拡張と通信できません。");
    return res;
  },
  async requestHost(origin) {
    const origins = [hostPermission(origin)];
    if (await chrome.permissions.contains({ origins })) return true;
    return chrome.permissions.request({ origins });
  },
};
