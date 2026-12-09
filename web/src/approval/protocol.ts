// 承認の画面と Rust のやりとり（#67。設計は docs/design/67-webview2-approval.md の 6-2）。
//
// WebView2 の `PostWebMessageAsJson` と `window.chrome.webview.postMessage` で、JSON を 1 件ずつ送る。
// 画面が受け取るのは表示する文面と状態だけで、画面から送るのは `ready` と押したボタンの種類だけ。
// 鍵・署名・ノンス・`choice` の値は扱わない。形の違うメッセージは捨てる。

/** Rust から受け取るメッセージ。 */
export type Incoming =
  | { type: "show"; heading: string; lines: string[]; approve: string; timed: string | null }
  | { type: "guard"; gen: number }
  | { type: "armed"; gen: number }
  | { type: "verifying" };

/** 押したボタン。 */
export type Button = "approve" | "timed" | "deny";

/** Rust へ送るメッセージ。 */
export type Outgoing = { type: "ready" } | { type: "choose"; button: Button; gen: number };

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isGen(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

/** 受け取ったデータを確かめる。形が違えば `null`（捨てる）。 */
export function parseIncoming(data: unknown): Incoming | null {
  if (!isObject(data)) {
    return null;
  }
  switch (data.type) {
    case "show": {
      const { heading, lines, approve, timed } = data;
      if (
        typeof heading !== "string" ||
        !Array.isArray(lines) ||
        !lines.every((l) => typeof l === "string") ||
        typeof approve !== "string" ||
        !(typeof timed === "string" || timed === null)
      ) {
        return null;
      }
      return { type: "show", heading, lines: lines as string[], approve, timed };
    }
    case "guard":
    case "armed":
      return isGen(data.gen) ? { type: data.type, gen: data.gen } : null;
    case "verifying":
      return { type: "verifying" };
    default:
      return null;
  }
}

/** Rust とのつなぎ（テストでは差し替える）。 */
export interface Bridge {
  /** Rust へ送る。 */
  post(message: Outgoing): void;
  /** Rust からのメッセージを受ける。戻り値で受けるのをやめる。 */
  subscribe(handler: (data: unknown) => void): () => void;
}

/** WebView2 の `window.chrome.webview`（必要なところだけ）。 */
interface WebViewHost {
  postMessage(message: unknown): void;
  addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
  removeEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
}

function webViewHost(): WebViewHost | null {
  const chrome = (globalThis as { chrome?: { webview?: WebViewHost } }).chrome;
  return chrome?.webview ?? null;
}

/** WebView2 の中で動いていれば、そのつなぎ。外（ブラウザで開いたなど）なら `null`。 */
export function webViewBridge(): Bridge | null {
  const host = webViewHost();
  if (host === null) {
    return null;
  }
  return {
    post: (message) => host.postMessage(message),
    subscribe: (handler) => {
      const listener = (event: { data: unknown }) => handler(event.data);
      host.addEventListener("message", listener);
      return () => host.removeEventListener("message", listener);
    },
  };
}
