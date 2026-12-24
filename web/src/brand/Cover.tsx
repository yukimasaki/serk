import { classes } from "./material";

/** 蓋の取っ手（縦の溝）。位置と大きさは `className` で決める。 */
export function CoverGrip({ count = 3, className }: { count?: number; className?: string }) {
  return (
    <span className={classes("brand-grip", className)} aria-hidden="true">
      {Array.from({ length: count }, (_, i) => (
        <i key={i} />
      ))}
    </span>
  );
}

/**
 * 蓋に彫った確認コード。`code` は空白で区切った文字列（例：`d19b f3f0 8278 2c87`）。
 * `lines` を 2 にすると、区切りの半分で行を分ける。文字の大きさは `className` で変えられる。
 */
export function VerificationCode({
  code,
  lines = 1,
  className,
}: {
  code: string;
  lines?: 1 | 2;
  className?: string;
}) {
  const groups = code.trim().split(/\s+/);
  const half = Math.ceil(groups.length / lines);
  const rest = groups.slice(half).join(" ");
  return (
    <span className={classes("brand-code brand-carved", className)}>
      {groups.slice(0, half).join(" ")}
      {rest && (
        <>
          {" "}
          <br />
          {rest}
        </>
      )}
    </span>
  );
}

/** 確認コードの帯。窓の端から端まで敷く。 */
export function VerificationCodeBand({ code, className }: { code: string; className?: string }) {
  return (
    <div className={classes("brand-lift brand-cover brand-code-band", className)}>
      <div>
        <p className="brand-code-label">確認コード</p>
        <VerificationCode code={code} />
      </div>
      <CoverGrip />
    </div>
  );
}
