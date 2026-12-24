/**
 * 候補を出す・入れる前の照合（ADR 0014 の 3・4）。`chrome` に依らない。
 *
 * URL の照合の規則は `serk-core` の `match_item`（`serk-wasm`）にだけあり、ここではフレームの列を作り、
 * アイテムからログインの値を取り出し、照合の関数に渡す。
 */
import type { ItemPayload } from "@web/vault/types";

/** `chrome.webNavigation.getAllFrames` のフレーム（使うものだけ）。 */
export type FrameInfo = {
  frameId: number;
  parentFrameId: number;
  url: string;
  documentId: string;
  documentLifecycle?: string;
};

/** 照合の関数（`serk-wasm` の `match_item`）。`"host"`・`"domain"`、合わなければ `undefined`。 */
export type MatchFn = (itemUrls: string[], hostOnly: boolean, frameUrls: string[]) => string | undefined;

export type LoginValues = { urls: string[]; username: string; password: string };

/** ログインのアイテムの値。無いフィールドは空。ログインでなければ `null`。 */
export function loginFields(payload: ItemPayload): LoginValues | null {
  if (payload.kind !== "login") return null;
  const urls: string[] = [];
  let username: string | null = null;
  let password: string | null = null;
  for (const section of payload.sections) {
    for (const field of section.fields) {
      if (field.type === "url" && field.value.trim() !== "") urls.push(field.value.trim());
      else if (field.name === "username" && username === null) username = field.value;
      else if (field.name === "password" && password === null) password = field.value;
    }
  }
  return { urls, username: username ?? "", password: password ?? "" };
}

/** 入力の対象にできるログインの値。ログインでないか、URL かパスワードが無ければ `null`。 */
export function loginValues(payload: ItemPayload): LoginValues | null {
  const login = loginFields(payload);
  return login && login.urls.length > 0 && login.password !== "" ? login : null;
}

/**
 * トップのページから `frameId` のフレームまでのフレームの列（トップ → … → そのフレーム）。
 * 途中のフレームが見つからない・使われていない（`documentLifecycle` が `active` でない）なら `null`。
 */
export function frameChain(frames: FrameInfo[], frameId: number): FrameInfo[] | null {
  const byId = new Map(frames.map((f) => [f.frameId, f]));
  const chain: FrameInfo[] = [];
  let current = byId.get(frameId);
  while (current) {
    if (current.documentLifecycle !== undefined && current.documentLifecycle !== "active") return null;
    chain.unshift(current);
    if (current.frameId === 0) return chain;
    if (chain.length > frames.length) return null;
    current = byId.get(current.parentFrameId);
  }
  return null;
}

/** http・https の URL の origin。それ以外・解釈できなければ `null`。 */
export function httpOrigin(url: string): string | null {
  try {
    const u = new URL(url);
    return u.protocol === "http:" || u.protocol === "https:" ? u.origin : null;
  } catch {
    return null;
  }
}

/** URL のホスト（ASCII。国際化ドメイン名は `xn--` のまま）。 */
export function asciiHost(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

/**
 * フレームの列の各フレームで、content script が答えた origin が、ブラウザの API の URL の origin と同じか。
 * sandbox 属性の iframe や `Content-Security-Policy: sandbox` のページは origin が opaque（`"null"`）になり、
 * URL の origin と食い違うので、候補にしない（ADR 0014 の 3）。
 */
export function originsConsistent(chain: FrameInfo[], origins: Map<number, string>): boolean {
  return chain.every((f) => {
    const expected = httpOrigin(f.url);
    return expected !== null && origins.get(f.frameId) === expected;
  });
}

export function isInsecure(urls: (string | null)[]): boolean {
  return urls.some((u) => u !== null && u.startsWith("http:"));
}
