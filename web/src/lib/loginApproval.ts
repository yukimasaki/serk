/** 承認ページの route（サーバの `verification_uri`）。 */
export const LOGIN_APPROVAL_PATH = "/login/approve";

/**
 * URL のフラグメント（`#code=ABCD-EFGH`）から承認のコードを読む。読んだらフラグメントを URL から
 * 消す（履歴とブックマークに残さない）。コードの形をしていない文字は、画面に出さないように捨てる。
 */
export function takeCodeFromFragment(location: Location = window.location, history: History = window.history): string {
  const params = new URLSearchParams(location.hash.replace(/^#/, ""));
  const code = params.get("code") ?? "";
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
  return /^[A-Z0-9]{4}-?[A-Z0-9]{4}$/i.test(code) ? code : "";
}
