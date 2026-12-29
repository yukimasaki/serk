import { CREATOR_CHECKPOINT_PATH } from "@web/lib/creatorCheckpointTransfer";
import { NATIVE_HOST } from "./agentLink";
import { hostPermission } from "./serverUrl";

const ID_SHAPE = /^[A-Za-z0-9_-]{22}$/;
const VALUE_SHAPE = /^[A-Za-z0-9_-]{43}$/;

/** メッセージが `keys` だけを持つか（ほかのフィールドは中継しない）。 */
function onlyKeys(value: object, keys: string[]): boolean {
  return Object.keys(value).every((key) => keys.includes(key));
}

/**
 * WebUI の専用ページから届いた要求を、ホストへ送るメッセージにする。受け付けなければ `null`。
 *
 * 送信元の検査（拡張自身でない・最上位のフレーム・URL と origin の一致・専用のパス）は、種類によらず
 * ここ 1 か所で行う。origin はページの申告ではなく、ブラウザが検証した `sender.origin` を使う。
 * 長さと形を検査し、決まったフィールドだけを送る。
 */
export function externalRequest(message: unknown, sender: chrome.runtime.MessageSender): object | null {
  if (sender.id || sender.frameId !== 0 || !sender.url || !sender.origin
      || !message || typeof message !== "object") return null;
  const url = new URL(sender.url);
  if (url.origin !== sender.origin || url.pathname !== CREATOR_CHECKPOINT_PATH) return null;
  const request = message as { type?: string; requestId?: unknown; reply?: unknown; commitment?: unknown; browserPublic?: unknown; browserRandom?: unknown };
  if (request.type === "checkpoint_offer") {
    if (typeof request.requestId !== "string" || !ID_SHAPE.test(request.requestId)) return null;
    return {
      id: 1,
      type: request.type,
      checkpoint_origin: sender.origin,
      checkpoint_request_id: request.requestId,
    };
  }
  if (request.type === "checkpoint_finish") {
    const reply = request.reply as Record<string, unknown> | undefined;
    if (!reply || typeof reply.request_id !== "string" || !ID_SHAPE.test(reply.request_id)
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
  if (request.type === "pair_commit") {
    if (!onlyKeys(request, ["type", "requestId", "commitment"])) return null;
    if (typeof request.requestId !== "string" || !ID_SHAPE.test(request.requestId)
        || typeof request.commitment !== "string" || !VALUE_SHAPE.test(request.commitment)) return null;
    return {
      id: 1,
      type: request.type,
      pair_origin: sender.origin,
      pair_request_id: request.requestId,
      pair_commitment: request.commitment,
    };
  }
  if (request.type === "pair_reveal") {
    if (!onlyKeys(request, ["type", "requestId", "browserPublic", "browserRandom"])) return null;
    if (typeof request.requestId !== "string" || !ID_SHAPE.test(request.requestId)
        || typeof request.browserPublic !== "string" || !VALUE_SHAPE.test(request.browserPublic)
        || typeof request.browserRandom !== "string" || !VALUE_SHAPE.test(request.browserRandom)) return null;
    return {
      id: 1,
      type: request.type,
      pair_origin: sender.origin,
      pair_request_id: request.requestId,
      pair_public: request.browserPublic,
      pair_random: request.browserRandom,
    };
  }
  if (request.type === "pair_cancel") {
    if (!onlyKeys(request, ["type", "requestId"])) return null;
    if (typeof request.requestId !== "string" || !ID_SHAPE.test(request.requestId)) return null;
    return {
      id: 1,
      type: request.type,
      pair_origin: sender.origin,
      pair_request_id: request.requestId,
    };
  }
  return null;
}

/** 拡張のポップアップから、確認値の登録の要求を始めるホストへのメッセージ（ADR 0020 の `checkpoint_begin`）。 */
export function checkpointBeginMessage(
  origin: string, accountId: string, accountKeyId: string,
): Record<string, unknown> {
  return {
    id: 1,
    type: "checkpoint_begin",
    checkpoint_origin: origin,
    checkpoint_account_id: accountId,
    account_key_id: accountKeyId,
  };
}

export async function forwardToHost(origin: string, message: object): Promise<unknown> {
  if (!(await chrome.permissions.contains({ origins: [hostPermission(origin)] }))) {
    // WebUI がこの文と一致するかで、許可の案内を出し分けている（`web/src/lib/creatorCheckpointTransfer.ts`）。文だけを変えない。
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
