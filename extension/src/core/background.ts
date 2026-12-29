/**
 * service worker の入口の中身（`chrome` の API と `Controller` をつなぐ）。WXT の入口から呼ぶ。
 */
import { NATIVE_HOST } from "./agentLink";
import { externalRequest, forwardToHost } from "./checkpointTransfer";
import { Controller } from "./controller";
import { isTrustedSender, parseRequest, type Response } from "./messages";
import { hostPermission } from "./serverUrl";
import { clearClipboardIfMatches } from "./offscreenClipboard";
import { loadWasm } from "./wasm";
import wasmUrl from "@web/wasm/pkg/serk_wasm_bg.wasm?url";

/** ロックの期限に鳴らす。 */
const LOCK_ALARM = "serk-lock";
/** 定期の確認（期限の確かめ直しと同期）。 */
const TICK_ALARM = "serk-tick";
/** コピーした値を消す期限に鳴らす（#430）。 */
const CLIPBOARD_ALARM = "serk-clipboard";

export function startBackground(): void {
  const controller = new Controller({
    local: chrome.storage.local,
    session: chrome.storage.session,
    now: () => Date.now(),
    loadWasm: () => loadWasm(chrome.runtime.getURL(wasmUrl)),
    scheduleLock: (at) => void chrome.alarms.create(LOCK_ALARM, { when: Math.max(at, Date.now() + 1000) }),
    clearLockSchedule: () => void chrome.alarms.clear(LOCK_ALARM),
    hasHostPermission: (origin) => chrome.permissions.contains({ origins: [hostPermission(origin)] }),
    deviceName: "Chrome 拡張機能",
    extensionId: chrome.runtime.id,
    clipboard: {
      clearIfMatches: clearClipboardIfMatches,
      schedule: (at) => void chrome.alarms.create(CLIPBOARD_ALARM, { when: at }),
      cancel: () => void chrome.alarms.clear(CLIPBOARD_ALARM),
      isDeviceLocked: async () => (await chrome.idle.queryState(60)) === "locked",
    },
    // 2 段階認証の承認の画面（ADR 0015 の 3-2）
    openTab: async (url) => {
      await chrome.tabs.create({ url });
    },
    // Windows の常駐エージェントのホスト（ADR 0014 の 6）。登録されていなければ、すぐにつなぎが切れる
    connectNative: () => {
      const port = chrome.runtime.connectNative(NATIVE_HOST);
      return {
        postMessage: (m) => port.postMessage(m),
        onMessage: (listener) => port.onMessage.addListener(listener),
        onDisconnect: (listener) =>
          port.onDisconnect.addListener(() => {
            // 登録が無いときの lastError を読んで、未処理のエラーとして出さない
            void chrome.runtime.lastError;
            listener();
          }),
        disconnect: () => port.disconnect(),
      };
    },
    pages: {
      async getAllFrames(tabId) {
        try {
          return (await chrome.webNavigation.getAllFrames({ tabId })) ?? null;
        } catch {
          return null;
        }
      },
      // 控えたドキュメントにだけ届くよう、`documentId` を付けて送る（ADR 0014 の 4）。
      send: (tabId, frameId, documentId, message) => chrome.tabs.sendMessage(tabId, message, { frameId, documentId }),
    },
  });

  const extensionOrigin = new URL(chrome.runtime.getURL("/")).origin;
  chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse: (r: Response | undefined) => void) => {
    if (!isTrustedSender(sender, chrome.runtime.id, extensionOrigin)) return false;
    const req = parseRequest(message);
    if (!req) return false;
    void controller.handle(req).then(sendResponse);
    return true;
  });

  chrome.runtime.onMessageExternal.addListener((message: unknown, sender, sendResponse) => {
    const request = externalRequest(message, sender);
    if (!request || !sender.origin) return false;
    void forwardToHost(sender.origin, request)
      .then(async (result) => {
        await notifyCheckpoint(controller, request, result);
        sendResponse(result);
      })
      .catch((err: unknown) => sendResponse({
        ok: false, error: { message: err instanceof Error ? err.message : "Windows サービスに接続できません。" },
      }));
    return true;
  });

  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === LOCK_ALARM || alarm.name === TICK_ALARM) void controller.onAlarm();
    // 期限のときに消せなかったら、定期の確認でやり直す。
    if (alarm.name === CLIPBOARD_ALARM || alarm.name === TICK_ALARM) void controller.onClipboardAlarm();
  });
  chrome.idle.onStateChanged.addListener((state) => {
    if (state === "locked") void controller.onDeviceLocked();
    if (state === "active") void controller.onDeviceActive();
  });
  void chrome.alarms.get(TICK_ALARM).then((alarm) => {
    if (!alarm) void chrome.alarms.create(TICK_ALARM, { periodInMinutes: 1 });
  });

  // ブラウザの起動で service worker を起こし、ページの content script より先に保存場所を絞る
  // （起動の直後は、まだ絞っていない保存場所を content script が読めることがある。ADR 0014 の 5）。
  chrome.runtime.onStartup.addListener(() => void controller.start().catch(() => undefined));
  chrome.runtime.onInstalled.addListener(() => void controller.start().catch(() => undefined));

  void controller.start().catch(() => undefined);
}

/** チェックポイント登録の中継結果を `Controller` に返す。完了応答だけを扱う。 */
async function notifyCheckpoint(controller: Controller, request: object, result: unknown): Promise<void> {
  const type = (request as { type?: unknown }).type;
  if (type !== "checkpoint_offer" && type !== "checkpoint_finish") return;
  const reply = result as { ok?: boolean; result?: { stored?: boolean; remaining_unverified?: number } } | null;
  if (reply?.ok !== true) {
    if (type === "checkpoint_finish") await controller.checkpointCompleted(false);
    return;
  }
  if (reply.result?.stored === true) {
    await controller.checkpointCompleted(true, reply.result.remaining_unverified);
  }
}
