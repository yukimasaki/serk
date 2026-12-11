import { CREATOR_CHECKPOINT_PATH } from "@web/lib/creatorCheckpointTransfer";
import { NATIVE_HOST } from "./agentLink";
import { hostPermission } from "./serverUrl";

export function checkpointRequest(message: unknown, sender: chrome.runtime.MessageSender): object | null {
  if (sender.id || sender.frameId !== 0 || !sender.url || !sender.origin
      || !message || typeof message !== "object") return null;
  const url = new URL(sender.url);
  if (url.origin !== sender.origin || url.pathname !== CREATOR_CHECKPOINT_PATH) return null;
  const request = message as { type?: string; requestId?: unknown; reply?: unknown };
  if (request.type === "checkpoint_offer") {
    if (typeof request.requestId !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(request.requestId)) return null;
    return {
      id: 1,
      type: request.type,
      checkpoint_origin: sender.origin,
      checkpoint_request_id: request.requestId,
    };
  }
  if (request.type === "checkpoint_finish") {
    const reply = request.reply as Record<string, unknown> | undefined;
    if (!reply || typeof reply.request_id !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(reply.request_id)
        || typeof reply.sender !== "string" || reply.sender.length !== 43
        || typeof reply.nonce !== "string" || reply.nonce.length !== 32
        || typeof reply.ciphertext !== "string" || reply.ciphertext.length > 6000
        || typeof reply.authentication !== "string" || reply.authentication.length !== 43) return null;
    return {
      id: 1,
      type: request.type,
      checkpoint_origin: sender.origin,
      checkpoint_reply: {
        request_id: reply.request_id,
        sender: reply.sender,
        nonce: reply.nonce,
        ciphertext: reply.ciphertext,
        authentication: reply.authentication,
      },
    };
  }
  return null;
}

export async function forwardCheckpoint(origin: string, message: object): Promise<unknown> {
  if (!(await chrome.permissions.contains({ origins: [hostPermission(origin)] }))) {
    throw new Error("このサーバを Chrome 拡張に登録してください。");
  }
  const port = chrome.runtime.connectNative(NATIVE_HOST);
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      port.disconnect();
      reject(new Error("Windows サービスの応答がタイムアウトしました。"));
    }, 150_000);
    port.onDisconnect.addListener(() => {
      const error = chrome.runtime.lastError;
      clearTimeout(timeout);
      reject(new Error(error?.message || "Windows サービスとの接続が終了しました。"));
    });
    port.onMessage.addListener((response: unknown) => {
      const result = response as { type?: string; id?: number } | null;
      if (result?.type !== "result" || result.id !== 1) return;
      clearTimeout(timeout);
      resolve(response);
      port.disconnect();
    });
    try {
      port.postMessage(message);
    } catch (err) {
      clearTimeout(timeout);
      port.disconnect();
      reject(err);
    }
  });
}
