import type { CSSProperties } from "react";
import { MATERIALS, vaultTraits } from "./traits";

/** CSS の変数を含む `style`。React は CSSOM で設定するので、CSP の `style-src 'self'` のままで使える。 */
export type StyleWithVars = CSSProperties & Record<`--brand-${string}`, string | number>;

/**
 * Vault の素材の色を、CSS の変数で渡す `style`。Vault のアイテムの行やカードに付けると、中で
 * `var(--brand-vault)`（面）・`var(--brand-vault-inlay)`（模様）・`var(--brand-on-vault)`（文字）が使える。
 */
export function vaultMaterialStyle(vaultId: string): StyleWithVars {
  const material = MATERIALS[vaultTraits(vaultId).material]!;
  return {
    "--brand-vault": material.color,
    "--brand-vault-inlay": material.inlay,
    "--brand-on-vault": material.on,
  };
}

/** クラス名をつなぐ。 */
export function classes(...names: (string | false | undefined)[]): string {
  return names.filter(Boolean).join(" ");
}
