// 承認の画面のアイコン（#149）。自前の SVG で、ほかの製品のロゴは使わない。色は currentColor。

type IconProps = { className?: string };

const stroke = {
  fill: "none",
  stroke: "currentColor",
  strokeLinecap: "round",
  strokeLinejoin: "round",
} as const;

/** 呼び出し元（プログラム）。 */
export function TerminalIcon({ className }: IconProps) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className={className} {...stroke} strokeWidth={2.2}>
      <path d="M8 11l5.5 5L8 21" />
      <path d="M16 22h8" />
    </svg>
  );
}

/** ブラウザ拡張の解錠（パズルのピース）。 */
export function ExtensionIcon({ className }: IconProps) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className={className} {...stroke} strokeWidth={2}>
      <path d="M7 11h5.2a3 3 0 1 1 5.6 0H23v5.2a3 3 0 1 1 0 5.6V26H17.8a3 3 0 1 0-5.6 0H7v-5.2a3 3 0 1 0 0-5.6z" />
    </svg>
  );
}

/** Vault（金庫）。 */
export function VaultIcon({ className }: IconProps) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className={className} {...stroke} strokeWidth={2}>
      <rect x="5" y="5.5" width="22" height="20" rx="3.5" />
      <circle cx="16" cy="15.5" r="5" />
      <path d="M16 10.5v1.6M16 18.9v1.6M11 15.5h1.6M19.4 15.5H21" />
      <circle cx="16" cy="15.5" r="1.2" fill="currentColor" stroke="none" />
      <path d="M9 25.5v2M23 25.5v2" />
    </svg>
  );
}

/** 鍵（端末鍵・預けた鍵）。 */
export function KeyIcon({ className }: IconProps) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className={className} {...stroke} strokeWidth={2}>
      <circle cx="11" cy="16" r="5" />
      <path d="M16 16h11M23 16v4M27 16v3" />
    </svg>
  );
}

/** 呼び出し元から対象への矢印。 */
export function ArrowIcon({ className }: IconProps) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className={className} {...stroke} strokeWidth={2}>
      <path d="M3.5 8h9M9 4.5L12.5 8 9 11.5" />
    </svg>
  );
}

/** 高機密の印（盾）。 */
export function ShieldIcon({ className }: IconProps) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className={className} {...stroke} strokeWidth={1.6}>
      <path d="M8 1.8l5 2v3.8c0 3.1-2.1 5.6-5 6.6-2.9-1-5-3.5-5-6.6V3.8z" />
      <path d="M8 5.2v3.3" />
      <circle cx="8" cy="10.6" r=".5" fill="currentColor" />
    </svg>
  );
}

/** Windows Hello で本人確認する主ボタンの印（顔を枠で囲んだもの）。 */
export function HelloIcon({ className }: IconProps) {
  return (
    <svg viewBox="0 0 20 20" aria-hidden="true" className={className} {...stroke} strokeWidth={1.7}>
      <path d="M2.5 6.5v-2a2 2 0 0 1 2-2h2M13.5 2.5h2a2 2 0 0 1 2 2v2M17.5 13.5v2a2 2 0 0 1-2 2h-2M6.5 17.5h-2a2 2 0 0 1-2-2v-2" />
      <path d="M7.3 7.6v1.2M12.7 7.6v1.2" />
      <path d="M7 12.4c1.7 1.5 4.3 1.5 6 0" />
    </svg>
  );
}

/** ［詳細］の開閉。 */
export function ChevronIcon({ className }: IconProps) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className={className} {...stroke} strokeWidth={1.8}>
      <path d="M6 3.5L10.5 8 6 12.5" />
    </svg>
  );
}

/** 時間付きの承認の範囲。 */
export function ClockIcon({ className }: IconProps) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className={className} {...stroke} strokeWidth={1.6}>
      <circle cx="8" cy="8" r="6.2" />
      <path d="M8 4.6V8l2.3 1.6" />
    </svg>
  );
}

/** 受取先の指紋。 */
export function FingerprintIcon({ className }: IconProps) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className={className} {...stroke} strokeWidth={1.7}>
      <path d="M5.5 9.5a7 7 0 0 1 13 0" />
      <path d="M8 19.5c1-1.6 1.5-3.5 1.5-5.5a2.5 2.5 0 0 1 5 0c0 1.2-.1 2.4-.4 3.5" />
      <path d="M12 14c0 3-.9 5.1-2.2 6.8" />
      <path d="M6.4 16.8c.6-1 .9-1.9.9-2.8a4.7 4.7 0 0 1 9.4 0c0 2-.3 3.8-1 5.5" />
      <path d="M19.4 13.2c0 1.6-.2 3.1-.6 4.5" />
    </svg>
  );
}
