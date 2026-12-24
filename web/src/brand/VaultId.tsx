import { Fragment } from "react";
import { classes } from "./material";

/**
 * Vault ID の枠。省略せずに、4 文字ごとに間を空けて見せる。
 *
 * 間は余白で作り、空白の文字を入れない（選んでコピーした値を、そのまま Vault ID として使えるように）。
 * 読み上げには、区切らない ID を渡す。
 */
export function VaultId({
  vaultId,
  size = "medium",
  className,
}: {
  vaultId: string;
  size?: "medium" | "small";
  className?: string;
}) {
  const groups = vaultId.match(/.{1,4}/gsu) ?? [];
  return (
    <span className={classes("brand-vault-id", size === "small" && "brand-vault-id-small", className)}>
      <span className="brand-sr-only">Vault ID {vaultId}</span>
      <span aria-hidden="true">
        {groups.map((group, i) => (
          <Fragment key={i}>
            {i > 0 && <wbr />}
            <span className="brand-vault-id-group">{group}</span>
          </Fragment>
        ))}
      </span>
    </span>
  );
}
