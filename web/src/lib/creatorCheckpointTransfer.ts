import type { LocalTransferOffer } from "../vault/localTransfer";

/** 確認値のローカル登録を、拡張で許可したページに限定する。 */
export const CREATOR_CHECKPOINT_PATH = "/setup/creator-checkpoint";
const EXTENSION_ID = "hnfmbjiopnedcjldcldgicgjefldoilo";

type Runtime = {
  sendMessage: (extensionId: string, message: unknown) => Promise<unknown>;
};

export function localCheckpointTransport(registration = false): {
  offer: (requestId: string) => Promise<LocalTransferOffer>;
  finish: (reply: unknown) => Promise<void>;
} {
  const chrome = (globalThis as { chrome?: { runtime?: Runtime } }).chrome;
  const runtime = chrome?.runtime;
  if (!runtime?.sendMessage) throw new Error("Chrome 拡張に接続できません。");
  const exchange = async (message: unknown) => {
    const response = await runtime.sendMessage(EXTENSION_ID, message) as {
      ok?: boolean;
      result?: { offer?: LocalTransferOffer; stored?: boolean };
      error?: { message?: string };
    } | undefined;
    if (response?.ok !== true) throw new Error(response?.error?.message || "Windows サービスに接続できません。");
    return response.result;
  };
  return {
    async offer(requestId) {
      const result = await exchange({ type: "checkpoint_offer", requestId });
      if (result?.offer?.request?.request_id !== requestId
          || result.offer.request.scope?.origin !== window.location.origin
          || result.offer.request.scope?.subject?.purpose !== (registration ? "creator_registration" : "creator_checkpoint")) {
        throw new Error("Windows サービスの要求を確認できません。");
      }
      return result.offer;
    },
    async finish(reply) {
      const result = await exchange({ type: "checkpoint_finish", reply });
      if (result?.stored !== true) throw new Error("署名鍵の確認値を登録できません。");
    },
  };
}
