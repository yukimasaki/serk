/**
 * サーバの URL の検査。
 *
 * `https` だけを受け付ける。`http` は、同じ端末のサーバ（`localhost`・`127.0.0.1`・`[::1]`）だけ。
 * 通信路の暗号化が無い接続で、トークンと暗号文をネットワークに流さないため。
 */

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** 入力を origin（`https://serk.example.com`）にする。受け付けなければ `null`。 */
export function normalizeServerUrl(text: string): string | null {
  let url: URL;
  try {
    url = new URL(text.trim());
  } catch {
    return null;
  }
  if (url.username !== "" || url.password !== "") return null;
  if (url.protocol === "https:") return url.origin;
  if (url.protocol === "http:" && LOOPBACK.has(url.hostname)) return url.origin;
  return null;
}

/** origin のホストへの権限（`chrome.permissions` の match pattern。ポートは書けない）。 */
export function hostPermission(origin: string): string {
  const url = new URL(origin);
  return `${url.protocol}//${url.hostname}/*`;
}
