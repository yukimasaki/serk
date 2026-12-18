/** ペアリングの確認コードの候補を作る（#277）。 */

/** 6 桁のコードを 3 桁ずつに分けて出す（例：482 915）。 */
export function formattedCode(code: string): string {
  return `${code.slice(0, 3)} ${code.slice(3)}`;
}

/**
 * 正しいコードと、重ならない 2 つのでたらめなコードを作り、並びを乱す。正しいものがどこに来るかも、
 * ほかの 2 つの値も、`crypto.getRandomValues` で決める。
 */
export function codeOptions(correct: string): string[] {
  const values = new Set<string>([correct]);
  const random = new Uint32Array(1);
  while (values.size < 3) {
    crypto.getRandomValues(random);
    values.add(String((random[0] ?? 0) % 1_000_000).padStart(6, "0"));
  }
  const list = [...values];
  for (let i = list.length - 1; i > 0; i--) {
    crypto.getRandomValues(random);
    const j = (random[0] ?? 0) % (i + 1);
    const a = list[i]!;
    list[i] = list[j]!;
    list[j] = a;
  }
  return list;
}
