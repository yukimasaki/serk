/**
 * コピーした値のままかを、値を置かずに確かめるための照合の値（#430）。
 *
 * 値ごとに作る塩と、PBKDF2 の結果だけを `chrome.storage.session` に置く。何度も試す手間を増やすためで、6 桁の
 * ワンタイムパスワードのように候補の少ない値は、それでも総当たりで戻せる（ADR 0014 の 5）。
 */
export type ClipboardDigest = { salt: string; hash: string };

/** 1 回で 0.1 秒ほど。コピーのときと、消すときに 1 回ずつ計算する。 */
const ITERATIONS = 600_000;
const SALT_BYTES = 16;
const HASH_BYTES = 32;

const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

async function derive(text: string, salt: string): Promise<string> {
  // OS のクリップボードを通ると、改行の書き方が変わることがある。
  const value = new TextEncoder().encode(text.replace(/\r\n?/g, "\n"));
  try {
    const key = await crypto.subtle.importKey("raw", value, "PBKDF2", false, ["deriveBits"]);
    const params = { name: "PBKDF2", hash: "SHA-256", salt: new TextEncoder().encode(salt), iterations: ITERATIONS };
    return hex(new Uint8Array(await crypto.subtle.deriveBits(params, key, HASH_BYTES * 8)));
  } finally {
    value.fill(0);
  }
}

export async function digestOf(text: string): Promise<ClipboardDigest> {
  const salt = hex(crypto.getRandomValues(new Uint8Array(SALT_BYTES)));
  return { salt, hash: await derive(text, salt) };
}

/** `text` が、`digests` のどれかの値と同じか。 */
export async function matchesDigest(text: string, digests: ClipboardDigest[]): Promise<boolean> {
  if (text === "") return false;
  const hashes = await Promise.all(digests.map((d) => derive(text, d.salt)));
  return digests.some((d, i) => d.hash === hashes[i]);
}

export function parseDigest(value: unknown): ClipboardDigest | null {
  if (typeof value !== "object" || value === null) return null;
  const { salt, hash } = value as Record<string, unknown>;
  const isHex = (v: unknown, bytes: number): v is string => typeof v === "string" && v.length === bytes * 2 && /^[0-9a-f]+$/.test(v);
  return isHex(salt, SALT_BYTES) && isHex(hash, HASH_BYTES) ? { salt, hash } : null;
}
