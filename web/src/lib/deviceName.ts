/** 端末の名前の文字数の上限（Unicode のコードポイントで数える）。サーバの `DEVICE_NAME_MAX_CHARS` と同じ。 */
export const DEVICE_NAME_MAX_CHARS = 100;

/** 端末の名前が空のときに出す名前。サーバの `DEFAULT_DEVICE_NAME` と同じ文字列にする。 */
export const DEFAULT_DEVICE_NAME = "不明なデバイス";

/**
 * 端末の名前を、画面に出せる形にそろえる（#221）。サーバの `normalize_device_name` と同じ規則：
 * 制御文字（Cc）と書式文字（Cf。U+202E などの双方向の制御、ゼロ幅の文字）を取り除き、前後の空白を
 * 削り、100 文字に切り、切ったあとの末尾の空白を削る。空なら既定の名前にする。
 *
 * サーバは保存する前にそろえるが、そろえる前に保存した名前が DB に残っているので、表示の側でも通す。
 */
export function normalizeDeviceName(raw: string | null | undefined): string {
  const kept = (raw ?? "").replace(/[\p{Cc}\p{Cf}]/gu, "").trim();
  const cut = [...kept].slice(0, DEVICE_NAME_MAX_CHARS).join("").trimEnd();
  return cut === "" ? DEFAULT_DEVICE_NAME : cut;
}
