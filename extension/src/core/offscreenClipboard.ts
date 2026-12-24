/**
 * クリップボードを空にする（#430）。service worker からは書き込めない Chrome（156 まで）でも動くよう、offscreen
 * document の中で行う。offscreen document はフォーカスを持てず `navigator.clipboard` を使えないので、
 * `document.execCommand("copy")` で空の文字列を書く（`clipboardWrite` の権限が要る。読む権限は持たない）。
 */
const PAGE = "offscreen.html";
const CLEAR = "serk-clear-clipboard";

/** service worker から呼ぶ。空にできなければ例外。重ねて呼ばない（`ClipboardClearer` が 1 つずつ呼ぶ）。 */
export async function clearClipboard(): Promise<void> {
  if (!(await chrome.offscreen.hasDocument())) {
    await chrome.offscreen.createDocument({
      url: PAGE,
      reasons: ["CLIPBOARD" as chrome.offscreen.Reason],
      justification: "コピーしたパスワードをクリップボードから消すため",
    });
  }
  try {
    if ((await chrome.runtime.sendMessage({ [CLEAR]: true })) !== true) throw new Error("clipboard");
  } finally {
    await chrome.offscreen.closeDocument().catch(() => undefined);
  }
}

/** offscreen document の中身。 */
export function startOffscreen(): void {
  chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse: (cleared: boolean) => void) => {
    if (sender.id !== chrome.runtime.id || sender.tab !== undefined) return false;
    if (typeof message !== "object" || message === null || !(CLEAR in message)) return false;
    let written = false;
    const empty = (e: ClipboardEvent) => {
      e.preventDefault();
      e.clipboardData?.setData("text/plain", "");
      written = true;
    };
    document.addEventListener("copy", empty, { once: true });
    const ok = document.execCommand("copy");
    document.removeEventListener("copy", empty);
    sendResponse(ok && written);
    return false;
  });
}
