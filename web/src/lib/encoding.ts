/** base64url（パディングなし）に変える。サーバの `URL_SAFE_NO_PAD` と同じ形。 */
export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** base64url（パディングの有無は問わない）を読む。読めなければ例外。 */
export function fromBase64Url(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*={0,2}$/.test(text)) {
    throw new Error("base64url ではありません");
  }
  const base64 = text.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/** 文字列を UTF-8 のバイト列にする。使い終わったら `fill(0)` する。 */
export function utf8(text: string): Uint8Array {
  return encoder.encode(text);
}

/** WASM から受け取った平文の JSON を読み、元のバッファはゼロで埋める。 */
export function readJsonAndWipe<T>(bytes: Uint8Array): T {
  try {
    return JSON.parse(decoder.decode(bytes)) as T;
  } finally {
    bytes.fill(0);
  }
}

/** 値を JSON の UTF-8 バイト列にする。WASM に渡したら `fill(0)` する。 */
export function jsonBytes(value: unknown): Uint8Array {
  return encoder.encode(JSON.stringify(value));
}

/** Vault・アイテムの ID（AAD に入る。英数字・`-`・`_` の 1〜128 文字）を乱数で作る。 */
export function randomId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

/** 乱数のバイト列。 */
export function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}
