/** サーバの時刻（UNIX ミリ秒）を表示する。 */
export function formatTime(ms: number): string {
  return new Date(ms).toLocaleString("ja-JP");
}
