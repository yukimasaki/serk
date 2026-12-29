import type { LocalTransferOffer } from "../vault/localTransfer";

/** 確認値のローカル登録を、拡張で許可したページに限定する。 */
export const CREATOR_CHECKPOINT_PATH = "/setup/creator-checkpoint";
const EXTENSION_ID = "hnfmbjiopnedcjldcldgicgjefldoilo";

type Runtime = {
  sendMessage: (extensionId: string, message: unknown) => Promise<unknown>;
};

/** 拡張が無い（またはこのページからはつながらない）。 */
export const EXTENSION_MISSING = "Chrome 拡張機能をインストールしてください。";
/** 拡張はあるが、この要求を知らない版。 */
export const EXTENSION_OUTDATED = "Chrome 拡張機能を更新してください。";

/** 拡張が、このサーバへの通信の許可を持っていない。 */
export const EXTENSION_HOST_PERMISSION = "このサーバを Chrome 拡張機能に登録してください。";
/** 拡張機能が返す文。拡張機能は文だけを返すので、文で見分ける。用語をそろえる前の文も受け付ける。 */
const HOST_PERMISSION_REPLIES: readonly string[] = [
  EXTENSION_HOST_PERMISSION,
  "このサーバを Chrome 拡張に登録してください。",
];

/** 拡張に、このサーバへの通信の許可が無い（拡張のポップアップで許可する）。 */
export class ExtensionHostPermissionError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "ExtensionHostPermissionError";
  }
}

type ExchangeError = { message?: string };

/**
 * 拡張に 1 つのメッセージを送り、応答の中身を返す。拡張が無い・古い・権限が無いときは、
 * それぞれ違う文言のエラーにする。
 */
async function exchange(message: unknown): Promise<unknown> {
  const chrome = (globalThis as { chrome?: { runtime?: Runtime } }).chrome;
  const runtime = chrome?.runtime;
  if (!runtime?.sendMessage) throw new Error(EXTENSION_MISSING);
  let response: unknown;
  try {
    response = await runtime.sendMessage(EXTENSION_ID, message);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    // 拡張はあるが、応答せずに port が閉じた（古い拡張は知らない要求に応えない）。
    if (detail.toLowerCase().includes("message port closed")) {
      throw new Error(EXTENSION_OUTDATED, { cause: err });
    }
    // 受け取る拡張が無い（インストールしていない・このページを許可していない）。
    throw new Error(EXTENSION_MISSING, { cause: err });
  }
  if (response === undefined) throw new Error(EXTENSION_OUTDATED);
  const result = response as { ok?: boolean; result?: unknown; error?: ExchangeError } | null;
  if (result?.ok !== true) {
    const message = result?.error?.message || "Windows サービスに接続できません。";
    if (HOST_PERMISSION_REPLIES.includes(message)) throw new ExtensionHostPermissionError(EXTENSION_HOST_PERMISSION);
    throw new Error(message);
  }
  return result.result;
}

export function localCheckpointTransport(registration = false): {
  offer: (requestId: string) => Promise<LocalTransferOffer>;
  finish: (reply: unknown) => Promise<void>;
} {
  return {
    async offer(requestId) {
      const result = await exchange({ type: "checkpoint_offer", requestId }) as {
        offer?: LocalTransferOffer;
      } | undefined;
      const purposes = registration
        ? ["creator_registration", "creator_registration_key_states"]
        : ["creator_checkpoint", "creator_key_states"];
      if (result?.offer?.request?.request_id !== requestId
          || result.offer.request.scope?.origin !== window.location.origin
          || !purposes.includes(result.offer.request.scope?.subject?.purpose as string)) {
        throw new Error("Windows サービスの要求を確認できません。");
      }
      return result.offer;
    },
    async finish(reply) {
      const result = await exchange({ type: "checkpoint_finish", reply }) as {
        stored?: boolean;
      } | undefined;
      if (result?.stored !== true) throw new Error("署名鍵のチェックポイントを登録できません。");
    },
  };
}

/** WebUI のペアリングの返事（`pair_commit`）。 */
export type PairCommitReply = {
  service_public: string;
  service_random: string;
  account_tag: string;
  replace: boolean;
  expires_at_ms: number;
};

/** `#` の後ろ（確認値の登録と、ペアリングの URL で共通）。 */
export type CheckpointFragment = {
  requestId: string | null;
  registration: boolean;
  /** 形の正しいペアリングの指定（無ければ `null`。新しい形を始めない）。 */
  pair: { requestId: string; servicePublic: string; replace: boolean } | null;
};

/** URL の `#` の後ろを読む。`pair` は要求の ID とサービスの公開鍵 B の形が正しいときだけ返す。 */
export function checkpointFragment(hash: string): CheckpointFragment {
  const params = new URLSearchParams(hash.slice(1));
  const pairId = params.get("pair");
  const service = params.get("service");
  return {
    requestId: params.get("request"),
    registration: params.get("register") === "1",
    pair: pairId !== null && /^[A-Za-z0-9_-]{22}$/.test(pairId)
      && service !== null && /^[A-Za-z0-9_-]{43}$/.test(service)
      ? { requestId: pairId, servicePublic: service, replace: params.get("replace") === "1" }
      : null,
  };
}

/** 読んだ `#` の後ろを URL から消す（サーバに送らず、履歴にも残さない）。 */
export function clearFragment(): void {
  if (window.location.hash) {
    window.history.replaceState(null, "", window.location.pathname + window.location.search);
  }
}

/** 拡張を中継して、ペアリングの 3 つの要求を送る（#277）。 */
export function webuiPairingTransport(): {
  commit: (requestId: string, commitment: string) => Promise<PairCommitReply>;
  reveal: (requestId: string, browserPublic: string, browserRandom: string) => Promise<{ receipt: string }>;
  cancel: (requestId: string) => Promise<void>;
} {
  return {
    async commit(requestId, commitment) {
      const result = await exchange({ type: "pair_commit", requestId, commitment }) as {
        service_public?: string;
      } | undefined;
      if (typeof result?.service_public !== "string") throw new Error("Windows サービスの応答を確認できません。");
      return result as PairCommitReply;
    },
    async reveal(requestId, browserPublic, browserRandom) {
      const result = await exchange({ type: "pair_reveal", requestId, browserPublic, browserRandom }) as {
        receipt?: string;
      } | undefined;
      if (typeof result?.receipt !== "string") throw new Error("Windows サービスの登録確認コードがありません。");
      return { receipt: result.receipt };
    },
    async cancel(requestId) {
      await exchange({ type: "pair_cancel", requestId });
    },
  };
}
