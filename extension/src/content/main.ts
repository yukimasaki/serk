/**
 * content script の入口の中身（`chrome` の API と `PageAgent` をつなぐ）。WXT の入口から呼ぶ。
 *
 * この拡張の service worker が `chrome.tabs.sendMessage` で送ったメッセージだけを受ける。
 * 保存場所（`chrome.storage`）は読まない。
 */
import { parseContentMessage } from "../core/autofill/protocol";
import { PageAgent } from "./page";

export function startContent(): void {
  const agent = new PageAgent(
    document,
    () => self.origin,
    // `crypto.randomUUID` は安全なコンテキスト（https）でしか使えないので、`getRandomValues` で作る。
    () => Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join(""),
  );
  chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse: (r: unknown) => void) => {
    // service worker からのメッセージだけ（ほかのタブの content script からは届かないが、送り手を確かめる）。
    if (sender.id !== chrome.runtime.id || sender.tab !== undefined) return false;
    const msg = parseContentMessage(message);
    if (!msg) return false;
    switch (msg.serk) {
      case "scan":
        sendResponse(agent.scan());
        break;
      case "destination":
        sendResponse(agent.destination(msg.token));
        break;
      case "fill":
        sendResponse(agent.fill(msg));
        break;
    }
    return false;
  });
}
