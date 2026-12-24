/**
 * Vault ID から、その Vault の図形（色・輪郭・模様・模様の向き）を決める。
 *
 * 同じ ID は、WebUI・拡張機能・承認ウィンドウのどれでも、どの版でも、必ず同じ図形になる。この計算と、
 * 下の配列の並び順・中身を変えると、利用者が見慣れた図形が変わるので、変えない
 * （`traits.test.ts` が見本の ID の結果を固定している）。
 *
 * 図形は見分けるための補助で、同じ Vault であることの証明にはならない（似た図形になる別の ID を作れる）。
 * 確かめる場所では、省略しない Vault ID（`VaultId`）を必ず並べる。
 */

export type Corner = 0 | 1 | 2 | 3;

export type VaultTraits = {
  /** `MATERIALS` の番号（0〜11）。 */
  material: number;
  /** 左上・右上・右下・左下の角の形（0 = 大きな丸、1 = 小さな丸、2 = 面取り、3 = えぐり）。 */
  corners: readonly [Corner, Corner, Corner, Corner];
  /** `INLAYS`（`inlays.tsx`）の番号（0〜15）。 */
  inlay: number;
  /** 模様の向き。90 度ずつ回す回数（0〜3）。 */
  rotation: Corner;
};

type Material = {
  name: string;
  /** 本体の色。 */
  color: string;
  /** 模様の色。 */
  inlay: string;
  /** 本体の色に載せる文字の色。 */
  on: string;
};

const LIGHT_TEXT = "oklch(0.99 0 0)";
const DARK_TEXT = "oklch(0.2 0.02 60)";

/** 12 色の素材。色に意味は無い（ID から決まるだけ）。 */
export const MATERIALS: readonly Material[] = [
  { name: "pine", color: "oklch(0.43 0.075 160)", inlay: "oklch(0.8 0.09 155)", on: LIGHT_TEXT },
  { name: "indigo", color: "oklch(0.38 0.085 262)", inlay: "oklch(0.74 0.09 240)", on: LIGHT_TEXT },
  { name: "rose", color: "oklch(0.78 0.075 15)", inlay: "oklch(0.48 0.12 15)", on: DARK_TEXT },
  { name: "sky", color: "oklch(0.74 0.075 225)", inlay: "oklch(0.42 0.08 245)", on: DARK_TEXT },
  { name: "terracotta", color: "oklch(0.52 0.125 40)", inlay: "oklch(0.88 0.06 60)", on: LIGHT_TEXT },
  { name: "oxblood", color: "oklch(0.37 0.09 10)", inlay: "oklch(0.76 0.09 25)", on: LIGHT_TEXT },
  { name: "sand", color: "oklch(0.86 0.04 85)", inlay: "oklch(0.5 0.05 70)", on: DARK_TEXT },
  { name: "olive", color: "oklch(0.48 0.08 118)", inlay: "oklch(0.88 0.09 110)", on: LIGHT_TEXT },
  { name: "slate", color: "oklch(0.48 0.03 245)", inlay: "oklch(0.82 0.03 230)", on: LIGHT_TEXT },
  { name: "apricot", color: "oklch(0.81 0.105 62)", inlay: "oklch(0.52 0.12 40)", on: DARK_TEXT },
  { name: "celadon", color: "oklch(0.78 0.065 175)", inlay: "oklch(0.4 0.06 185)", on: DARK_TEXT },
  { name: "ink", color: "oklch(0.27 0.02 260)", inlay: "oklch(0.72 0.11 60)", on: LIGHT_TEXT },
];

/** 見分けるためのハッシュ（32 ビットを 2 つ）。暗号の用途には使わない。 */
function hash(id: string): [number, number] {
  let a = 0x9e3779b9;
  let b = 0x85ebca6b;
  for (let i = 0; i < id.length; i++) {
    const c = id.charCodeAt(i);
    a = Math.imul(a ^ c, 2654435761);
    a = (a << 13) | (a >>> 19);
    b = Math.imul(b ^ c, 1597334677);
    b = (b << 17) | (b >>> 15);
  }
  a = Math.imul(a ^ (a >>> 16) ^ b, 2246822507);
  b = Math.imul(b ^ (b >>> 13) ^ a, 3266489909);
  return [(a ^ (a >>> 16)) >>> 0, (b ^ (b >>> 16)) >>> 0];
}

export function vaultTraits(vaultId: string): VaultTraits {
  const [a, b] = hash(vaultId);
  const twoBits = (shift: number) => ((b >>> shift) & 3) as Corner;
  return {
    material: a % MATERIALS.length,
    corners: [twoBits(0), twoBits(2), twoBits(4), twoBits(6)],
    inlay: (b >>> 8) & 15,
    rotation: twoBits(12),
  };
}

/** 角の形ごとの半径（`Corner` の順）。 */
const CORNER_RADIUS = [30, 9, 19, 17] as const;

/** 64 × 64 の中に描く輪郭（SVG の path の `d`）。 */
export function outlinePath([tl, tr, br, bl]: VaultTraits["corners"]): string {
  const min = 2;
  const max = 62;
  const corner = (type: Corner, x: number, y: number) => {
    const r = CORNER_RADIUS[type];
    if (type === 2) return `L${x} ${y}`;
    return `A${r} ${r} 0 0 ${type === 3 ? 0 : 1} ${x} ${y}`;
  };
  const [rtl, rtr, rbr, rbl] = [CORNER_RADIUS[tl], CORNER_RADIUS[tr], CORNER_RADIUS[br], CORNER_RADIUS[bl]];
  return (
    `M${min} ${min + rtl}${corner(tl, min + rtl, min)}` +
    `L${max - rtr} ${min}${corner(tr, max, min + rtr)}` +
    `L${max} ${max - rbr}${corner(br, max - rbr, max)}` +
    `L${min + rbl} ${max}${corner(bl, min, max - rbl)}Z`
  );
}
