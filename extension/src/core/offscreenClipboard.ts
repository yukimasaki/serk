/**
 * クリップボードの中身を読み、コピーした値のままなら空にする（#430）。
 *
 * service worker からはクリップボードを読めないので、offscreen document の中で行う。offscreen document は
 * フォーカスを持てず `navigator.clipboard` を使えないので、`document.execCommand` を使う（`clipboardRead` と
 * `clipboardWrite` の権限が要る）。読んだ中身は、この文書の中で比べるだけで、保存も、ログやメッセージに出すことも
 * しない。文書は、比べたらすぐ閉じる。
 */
import { matchesDigest, parseDigest, type ClipboardDigest } from "./clipboardDigest";

const PAGE = "offscreen.html";
const REQUEST = "serk-clear-clipboard";

/** `kept`：コピーした値とは違うので残した。`failed`：読めないか、空か、書き込めない（消していない）。 */
export type ClearResult = "cleared" | "kept" | "failed";

/** service worker から呼ぶ。重ねて呼ばない（`ClipboardClearer` が 1 つずつ呼ぶ）。 */
export async function clearClipboardIfMatches(digests: ClipboardDigest[]): Promise<void> {
  if (!(await chrome.offscreen.hasDocument())) {
    await chrome.offscreen.createDocument({
      url: PAGE,
      reasons: ["CLIPBOARD" as chrome.offscreen.Reason],
      justification: "コピーしたパスワードをクリップボードから消すため",
    });
  }
  try {
    const result: unknown = await chrome.runtime.sendMessage({ [REQUEST]: digests });
    if (result !== "cleared" && result !== "kept") throw new Error("clipboard");
  } finally {
    await chrome.offscreen.closeDocument().catch(() => undefined);
  }
}

/** 中身の文字列。読めなければ `null`。ページには入れない。 */
function readClipboard(): string | null {
  let text: string | null = null;
  const read = (e: ClipboardEvent) => {
    e.preventDefault();
    text = e.clipboardData?.getData("text/plain") ?? null;
  };
  document.addEventListener("paste", read, { once: true });
  const ok = document.execCommand("paste");
  document.removeEventListener("paste", read);
  return ok ? text : null;
}

function emptyClipboard(): boolean {
  let written = false;
  const empty = (e: ClipboardEvent) => {
    e.preventDefault();
    e.clipboardData?.setData("text/plain", "");
    written = true;
  };
  document.addEventListener("copy", empty, { once: true });
  const ok = document.execCommand("copy");
  document.removeEventListener("copy", empty);
  return ok && written;
}

/**
 * 読めなかったときは消さない。空のときも `failed` にして、あとでやり直させる。端末のロック中などに、中身があるのに
 * 空で返る場合と見分けられないため（本当に空なら、やり直しても何も起きない）。
 */
export async function clearIfMatches(digests: ClipboardDigest[]): Promise<ClearResult> {
  const text = readClipboard();
  if (!text) return "failed";
  if (!(await matchesDigest(text, digests))) return "kept";
  return emptyClipboard() ? "cleared" : "failed";
}

/** offscreen document の中身。 */
export function startOffscreen(): void {
  chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse: (result: ClearResult) => void) => {
    if (sender.id !== chrome.runtime.id || sender.tab !== undefined) return false;
    if (typeof message !== "object" || message === null) return false;
    const digests = (message as Record<string, unknown>)[REQUEST];
    if (!Array.isArray(digests)) return false;
    const parsed = digests.map(parseDigest).filter((d) => d !== null);
    void clearIfMatches(parsed).then(sendResponse, () => sendResponse("failed"));
    return true;
  });
}
