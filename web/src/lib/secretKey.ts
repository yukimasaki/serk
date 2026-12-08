/**
 * Secret Key（128bit）の表記。
 *
 * RFC 4648 の base32（大文字、パディングなし、26 文字）を、読みやすいように 5 文字ずつ `-` で区切る。
 * 入力では、区切り・空白・小文字を受け付ける。
 */

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export const SECRET_KEY_BYTES = 16;
const SECRET_KEY_CHARS = Math.ceil((SECRET_KEY_BYTES * 8) / 5);

/** 16 バイトを `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の形にする。 */
export function formatSecretKey(bytes: Uint8Array): string {
  if (bytes.length !== SECRET_KEY_BYTES) {
    throw new Error("Secret Key の長さが不正です");
  }
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out.match(/.{1,5}/g)?.join("-") ?? out;
}

/** 入力された Secret Key を 16 バイトに戻す。形が違えば `null`。 */
export function parseSecretKey(text: string): Uint8Array | null {
  const chars = text.toUpperCase().replace(/[\s-]/g, "");
  if (chars.length !== SECRET_KEY_CHARS) return null;
  const out = new Uint8Array(SECRET_KEY_BYTES);
  let bits = 0;
  let value = 0;
  let index = 0;
  for (const c of chars) {
    const v = ALPHABET.indexOf(c);
    if (v < 0) return null;
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      if (index < SECRET_KEY_BYTES) out[index] = (value >>> (bits - 8)) & 0xff;
      index++;
      bits -= 8;
    }
    value &= (1 << bits) - 1;
  }
  // 余りのビット（26 文字 × 5 - 128 = 2 ビット）は 0 でなければならない。
  if (index !== SECRET_KEY_BYTES || value !== 0) return null;
  return out;
}
