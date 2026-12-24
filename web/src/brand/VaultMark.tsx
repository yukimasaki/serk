import { useId } from "react";
import { INLAYS } from "./inlays";
import { classes, type StyleWithVars, vaultMaterialStyle } from "./material";
import { outlinePath, vaultTraits } from "./traits";

/**
 * 図形の位置。
 * - `resting`：面に置いてある（一覧の行など、溝の無い所）
 * - `seated`：溝に収まっている（使える・変更なし）
 * - `adding`：右上に浮き、これから溝に入る
 * - `removing`：右下に浮き、これから溝から外れる
 * - `removed`：外れて見えなくなった（`removing` のあと）
 * - `raised`：溝から大きく浮いている（承認を待っている 1 つの Vault）
 *
 * 値を変えると、図形が次の位置まで動く（`prefers-reduced-motion` では動かずに切り替わる）。
 */
export type VaultMarkState = "resting" | "seated" | "adding" | "removing" | "removed" | "raised";

type Position = { x: number; y: number; height: number };

/** 図形の大きさ（px）に合わせた、位置のずれ（px）と高さ。 */
function position(state: VaultMarkState, size: number): Position {
  const shift = (size * 9) / 52;
  switch (state) {
    case "resting":
      return { x: 0, y: 0, height: 4 };
    case "seated":
      return { x: 0, y: 0, height: 0 };
    case "adding":
      return { x: shift, y: -shift, height: 14 };
    case "removing":
      return { x: shift, y: shift, height: 14 };
    case "removed":
      return { x: shift, y: (size * 60) / 52, height: 14 };
    case "raised":
      return { x: (size * 15) / 96, y: (size * -19) / 96, height: 26 * (size / 96) ** 0.38 };
  }
}

const px = (value: number) => `${Math.round(value * 100) / 100}px`;

/** 図形の大きさを渡す `style`。 */
function sizeStyle(size: number): StyleWithVars {
  return { "--brand-size": px(size) };
}

type MarkProps = {
  vaultId: string;
  /** 1 辺の長さ（px）。 */
  size: number;
  state?: VaultMarkState;
  className?: string;
};

/**
 * Vault の図形。飾りとして読み上げから外すので、Vault の名前と、追加・解除などの状態は、必ず隣に文字で出す。
 */
export function VaultMark({ vaultId, size, state = "resting", className }: MarkProps) {
  const id = useId();
  const { corners, inlay, rotation } = vaultTraits(vaultId);
  const d = outlinePath(corners);
  const { x, y, height } = position(state, size);
  const style: StyleWithVars = {
    ...vaultMaterialStyle(vaultId),
    ...sizeStyle(size),
    "--brand-h": Math.round(height * 100) / 100,
    // 側面の厚み（SVG の座標）。小さい図形でも、画面の上で 0.35px 分は見せる
    "--brand-thickness": (Math.max(0.35, size / 110) * 64) / size,
    translate: `${px(x)} ${px(y)}`,
  };
  return (
    <span className={classes("brand-mark", className)} data-state={state} style={style} aria-hidden="true">
      <svg viewBox="0 0 64 64" focusable="false">
        <defs>
          <clipPath id={`${id}clip`}>
            <path d={d} />
          </clipPath>
          <linearGradient id={`${id}edge`} x1="0.1" y1="0" x2="0.8" y2="1">
            <stop offset="0" stopColor="#fff" stopOpacity="0.75" />
            <stop offset="0.38" stopColor="#fff" stopOpacity="0.06" />
            <stop offset="0.62" stopColor="#000" stopOpacity="0.04" />
            <stop offset="1" stopColor="#000" stopOpacity="0.34" />
          </linearGradient>
          <linearGradient id={`${id}face`} x1="0.1" y1="0" x2="0.8" y2="1">
            <stop offset="0" stopColor="#fff" stopOpacity="0.16" />
            <stop offset="0.55" stopColor="#fff" stopOpacity="0" />
            <stop offset="1" stopColor="#000" stopOpacity="0.1" />
          </linearGradient>
        </defs>
        <path className="brand-mark-side" d={d} strokeWidth="3" strokeLinejoin="round" />
        <path className="brand-mark-face" d={d} strokeWidth="3" strokeLinejoin="round" />
        <g clipPath={`url(#${id}clip)`}>
          <g className="brand-mark-inlay" transform={`rotate(${rotation * 90} 32 32)`}>
            {INLAYS[inlay]}
          </g>
        </g>
        <path
          d={d}
          fill={`url(#${id}face)`}
          stroke={`url(#${id}edge)`}
          strokeWidth="1"
          strokeLinejoin="round"
          transform="translate(32 32) scale(1.012) translate(-32 -32)"
        />
      </svg>
    </span>
  );
}

/** Vault を受け入れる溝。図形と同じ輪郭。 */
export function VaultSlot({ vaultId, size, className }: Omit<MarkProps, "state">) {
  const id = useId();
  const d = outlinePath(vaultTraits(vaultId).corners);
  return (
    <span className={classes("brand-slot", className)} style={sizeStyle(size)} aria-hidden="true">
      <svg viewBox="0 0 64 64" focusable="false">
        <defs>
          <clipPath id={`${id}clip`}>
            <path d={d} transform="translate(32 32) scale(1.055) translate(-32 -32)" />
          </clipPath>
          <filter id={`${id}blur`} x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="1.6" />
          </filter>
        </defs>
        <path className="brand-slot-rim" d={d} transform="translate(.5 1.1)" strokeWidth="5" strokeLinejoin="round" />
        <path className="brand-slot-wall" d={d} strokeWidth="5" strokeLinejoin="round" />
        <g clipPath={`url(#${id}clip)`}>
          <path
            className="brand-slot-floor"
            d={d}
            transform="translate(1.4 4)"
            filter={`url(#${id}blur)`}
            strokeWidth="4"
            strokeLinejoin="round"
          />
        </g>
      </svg>
    </span>
  );
}

/** 溝に載った図形。`state` で、収まっている・追加・解除・浮いているを見せる。 */
export function VaultDock({ vaultId, size, state = "seated", className }: MarkProps) {
  return (
    <span className={classes("brand-dock", className)} style={sizeStyle(size)} aria-hidden="true">
      <VaultSlot vaultId={vaultId} size={size} />
      <VaultMark vaultId={vaultId} size={size} state={state} />
    </span>
  );
}

/**
 * 見出しやカードの面に大きく敷く図形。大きさと位置は `className` で決める（親に `overflow: hidden` を付ける）。
 */
export function VaultBackdrop({ vaultId, className }: { vaultId: string; className?: string }) {
  const { corners, inlay, rotation } = vaultTraits(vaultId);
  return (
    <svg
      className={classes("brand-backdrop", className)}
      viewBox="0 0 64 64"
      style={vaultMaterialStyle(vaultId)}
      aria-hidden="true"
      focusable="false"
    >
      <path className="brand-backdrop-face" d={outlinePath(corners)} />
      <g className="brand-backdrop-inlay" transform={`rotate(${rotation * 90} 32 32)`}>
        <svg viewBox="0 0 64 64" width="64" height="64" overflow="hidden">
          {INLAYS[inlay]}
        </svg>
      </g>
    </svg>
  );
}
