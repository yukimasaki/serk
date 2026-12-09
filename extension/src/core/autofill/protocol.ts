/**
 * service worker と content script のあいだのメッセージ（ADR 0014 の 4）。
 *
 * service worker は `chrome.tabs.sendMessage` に `documentId` を付けて、候補を出したドキュメントにだけ送る。
 * content script は鍵も値も持たず、入力欄を見つけて送り先を答え、渡された値を入れるだけ。
 * content script から service worker へは送らない（service worker は拡張のページからのメッセージだけを受ける）。
 */

/** 入力欄を探す。応答は `ScanResult`。 */
export type ScanMessage = { serk: "scan" };

/** 入力欄の今の送り先を求める。応答は `DestinationResult`。 */
export type DestinationMessage = { serk: "destination"; token: string };

/**
 * 値を入れる（`submit` なら、そのあと送る）。応答は `FillResult`。
 *
 * content script は、受け取った処理の中で（ページの JavaScript を挟まずに）、送り先が `destination` のままかを
 * 確かめてから入れる。送るときは、入れたあとにもう一度確かめ、照合した `destination` に固定して送る。
 */
export type FillMessage = {
  serk: "fill";
  token: string;
  /** 照合した送り先。フォームに属さない入力欄では `null`。 */
  destination: string | null;
  username: string;
  password: string;
  submit: boolean;
};

export type ContentMessage = ScanMessage | DestinationMessage | FillMessage;

export type ScanResult = {
  /** content script が走るドキュメントの origin（sandbox の iframe などで opaque なら `"null"`）。 */
  origin: string;
  /** ログインの入力欄（パスワードの入力欄）。見つからなければ `null`。 */
  field: {
    /** 入力欄を指す使い捨ての値（ページからは読めない）。 */
    token: string;
    /** フォームの送り先。フォームに属さなければ `null`。 */
    destination: string | null;
    /** 送り先をフォームの `action`（または送るボタンの `formaction`）の属性で書いているか。 */
    explicit: boolean;
  } | null;
};

export type DestinationResult = {
  /** 入力欄が無くなった・見えなくなったら `false`。 */
  found: boolean;
  destination: string | null;
  /** 送り先を属性で書いているか（`ScanResult` と同じ）。 */
  explicit: boolean;
};

/**
 * - `submitted`：入れて送った
 * - `filled`：入れた（送らない指定）
 * - `filledNotSubmitted`：入れたが、送らなかった（`reason`）
 * - `destinationChanged`：送り先が照合したものと違ったので、入れなかった
 * - `missing`：入力欄が無くなった・見えなくなった
 */
export type FillResult =
  | { result: "submitted" | "filled" | "destinationChanged" | "missing" }
  | { result: "filledNotSubmitted"; reason: NotSubmittedReason };

/**
 * - `noForm`：フォームに属さない（JavaScript で送るサイト）
 * - `method`：POST ではない（GET では値が URL に入る）
 * - `destinationChanged`：入れたあとに送り先が変わった
 * - `unsupported`：送れない中身（ファイルなど）がある
 * - `noAction`：フォームに `action`（送るボタンに `formaction`）の属性が無い（JavaScript で送るサイトのため、送らない）
 */
export type NotSubmittedReason = "noForm" | "method" | "destinationChanged" | "unsupported" | "noAction";

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

/** content script が受け取ったメッセージの形を確かめる。違えば `null`。 */
export function parseContentMessage(value: unknown): ContentMessage | null {
  if (!isObject(value)) return null;
  switch (value.serk) {
    case "scan":
      return { serk: "scan" };
    case "destination":
      return typeof value.token === "string" ? { serk: "destination", token: value.token } : null;
    case "fill":
      if (typeof value.token !== "string" || typeof value.username !== "string" || typeof value.password !== "string") return null;
      if (value.destination !== null && typeof value.destination !== "string") return null;
      if (typeof value.submit !== "boolean") return null;
      return value as unknown as FillMessage;
    default:
      return null;
  }
}

export function parseScanResult(value: unknown): ScanResult | null {
  if (!isObject(value) || typeof value.origin !== "string") return null;
  if (value.field === null) return { origin: value.origin, field: null };
  const f = value.field;
  if (!isObject(f) || typeof f.token !== "string") return null;
  if (f.destination !== null && typeof f.destination !== "string") return null;
  if (typeof f.explicit !== "boolean") return null;
  return { origin: value.origin, field: { token: f.token, destination: f.destination as string | null, explicit: f.explicit } };
}

export function parseDestinationResult(value: unknown): DestinationResult | null {
  if (!isObject(value) || typeof value.found !== "boolean" || typeof value.explicit !== "boolean") return null;
  if (value.destination !== null && typeof value.destination !== "string") return null;
  return { found: value.found, destination: value.destination as string | null, explicit: value.explicit };
}

const RESULTS = new Set(["submitted", "filled", "destinationChanged", "missing"]);
const REASONS = new Set(["noForm", "method", "destinationChanged", "unsupported", "noAction"]);

export function parseFillResult(value: unknown): FillResult | null {
  if (!isObject(value) || typeof value.result !== "string") return null;
  if (RESULTS.has(value.result)) return { result: value.result as "submitted" | "filled" | "destinationChanged" | "missing" };
  if (value.result === "filledNotSubmitted" && typeof value.reason === "string" && REASONS.has(value.reason)) {
    return { result: "filledNotSubmitted", reason: value.reason as NotSubmittedReason };
  }
  return null;
}
