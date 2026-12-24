import { INLAYS } from "./inlays";
import { MATERIALS, outlinePath, vaultTraits } from "./traits";

/**
 * 見本の ID と、決めた図形（素材・角・模様・向き）。ここの期待値が変わると、利用者の Vault の図形が
 * 変わる。テストを通すために書き換えない。
 */
const GOLDEN: [string, string, number[], number, number][] = [
  ["Zx5g1IYGEbFNJo52OPh7YQ", "pine", [0, 1, 0, 1], 1, 0],
  ["X3VrK2FKD5t6vS3l3Eo2IQ", "rose", [0, 0, 1, 1], 10, 0],
  ["ms3xXMhj1JnxkUgBoZkdJA", "indigo", [3, 3, 3, 3], 8, 2],
  ["HfPRnAqizhsKFUE0DcnP9w", "celadon", [1, 1, 0, 1], 14, 0],
  ["TvSIukCGrF23Edqvdh9ImA", "terracotta", [2, 2, 2, 2], 15, 2],
  ["4laoLsLs8pntrb1UbJVLfA", "sky", [2, 1, 2, 1], 4, 3],
  ["LTxjGjZWqzLMZkmbCGQhYw", "oxblood", [0, 0, 0, 0], 6, 0],
  ["uVWXUsTNqRHemE7ctEq1kA", "sand", [3, 1, 1, 3], 0, 2],
  ["yMUPNOW5jY28rGP0fiwKjQ", "olive", [1, 3, 1, 3], 7, 0],
  ["VN8RivI0chJKoND3RGWK1w", "slate", [1, 1, 1, 1], 9, 2],
  ["a", "sky", [2, 2, 1, 2], 4, 2],
  ["-", "ink", [3, 2, 1, 0], 15, 3],
  ["_", "pine", [0, 1, 0, 1], 1, 3],
  ["0", "ink", [1, 3, 2, 1], 8, 3],
  ["vault-1", "oxblood", [0, 2, 0, 0], 5, 0],
  ["AAAAAAAAAAAAAAAAAAAAAA", "sky", [0, 1, 2, 2], 5, 1],
  ["a".repeat(128), "slate", [3, 1, 2, 0], 3, 0],
  ["_-".repeat(64), "indigo", [1, 0, 0, 3], 0, 1],
];

describe("Vault の図形", () => {
  it.each(GOLDEN)("%s の図形は変わらない", (id, material, corners, inlay, rotation) => {
    const traits = vaultTraits(id);
    expect(MATERIALS[traits.material]?.name).toBe(material);
    expect(traits.corners).toEqual(corners);
    expect(traits.inlay).toBe(inlay);
    expect(traits.rotation).toBe(rotation);
  });

  it("素材の並びと色は変わらない", () => {
    expect(MATERIALS.map((m) => `${m.name} ${m.color} ${m.inlay}`)).toMatchInlineSnapshot(`
      [
        "pine oklch(0.43 0.075 160) oklch(0.8 0.09 155)",
        "indigo oklch(0.38 0.085 262) oklch(0.74 0.09 240)",
        "rose oklch(0.78 0.075 15) oklch(0.48 0.12 15)",
        "sky oklch(0.74 0.075 225) oklch(0.42 0.08 245)",
        "terracotta oklch(0.52 0.125 40) oklch(0.88 0.06 60)",
        "oxblood oklch(0.37 0.09 10) oklch(0.76 0.09 25)",
        "sand oklch(0.86 0.04 85) oklch(0.5 0.05 70)",
        "olive oklch(0.48 0.08 118) oklch(0.88 0.09 110)",
        "slate oklch(0.48 0.03 245) oklch(0.82 0.03 230)",
        "apricot oklch(0.81 0.105 62) oklch(0.52 0.12 40)",
        "celadon oklch(0.78 0.065 175) oklch(0.4 0.06 185)",
        "ink oklch(0.27 0.02 260) oklch(0.72 0.11 60)",
      ]
    `);
  });

  it("4 種類の角を、決めた輪郭で描く", () => {
    expect(outlinePath([0, 1, 2, 3])).toBe(
      "M2 32A30 30 0 0 1 32 2L53 2A9 9 0 0 1 62 11L62 43L43 62L19 62A17 17 0 0 0 2 45Z",
    );
  });

  it("使える文字と長さのどの ID でも、範囲の中の図形になる", () => {
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (let length = 1; length <= 128; length++) {
      for (let start = 0; start < chars.length; start++) {
        const id = Array.from({ length }, (_, i) => chars[(start + i * 7) % chars.length]).join("");
        const { material, corners, inlay, rotation } = vaultTraits(id);
        expect(MATERIALS[material]).toBeDefined();
        expect(INLAYS[inlay]).toBeDefined();
        expect(rotation).toBeLessThan(4);
        expect(outlinePath(corners)).not.toMatch(/NaN|undefined/);
      }
    }
  });
});
