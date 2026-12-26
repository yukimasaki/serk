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

/** 承認の画面の URL に付くクエリ。無し（2 段階認証）か、拡張のログインと、拡張に出す Vault の変更（#415）。 */
const APPROVAL_SEARCH = new Set(["", "?flow=extension"]);

/**
 * `url` が、ログイン先のサーバ（`serverOrigin`）の承認の画面（`/login/approve`、ADR 0015 の 3-2）か。
 * サーバが返した URL のうち、これを満たすものだけをタブで開く（偽のサーバに任意のページを開かせない）。
 * ループバックの名前どうし（`localhost` と `127.0.0.1` など）は、スキームとポートが同じなら同じとみなす
 * （サーバの既定の公開名は `localhost`、拡張に入れる URL は `127.0.0.1` のことがあるため）。
 */
export function isApprovalPage(serverOrigin: string, url: string): boolean {
  let page: URL;
  let server: URL;
  try {
    page = new URL(url);
    server = new URL(serverOrigin);
  } catch {
    return false;
  }
  if (page.username !== "" || page.password !== "") return false;
  if (page.pathname !== "/login/approve" || !APPROVAL_SEARCH.has(page.search)) return false;
  if (page.origin === server.origin) return true;
  return (
    page.protocol === server.protocol &&
    page.port === server.port &&
    LOOPBACK.has(page.hostname) &&
    LOOPBACK.has(server.hostname)
  );
}
