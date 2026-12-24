import type { ReactNode } from "react";

/**
 * 図形の中の模様（16 種）。64 × 64 の中に描く。塗りは親の `fill`、線は親の `color` を使う。
 * 並び順は `traits.ts` の `inlay` の番号。変えると、利用者の Vault の図形が変わる。
 */
export const INLAYS: readonly ReactNode[] = [
  <circle cx="32" cy="32" r="12" />,
  <path
    fillRule="evenodd"
    d="M32 17a15 15 0 1 0 0 30a15 15 0 1 0 0-30M32 25.5a6.5 6.5 0 1 1 0 13a6.5 6.5 0 1 1 0-13"
  />,
  <>
    <path d="M17 34a15 15 0 0 1 30 0z" />
    <rect x="17" y="38" width="30" height="6" />
  </>,
  <path d="M32 32V16A16 16 0 0 0 16 32zM32 32v16A16 16 0 0 0 48 32z" />,
  <path d="M-6 44L44-6h16L-6 60z" />,
  <>
    <rect x="17" y="18" width="30" height="6" />
    <rect x="17" y="29" width="30" height="6" />
    <rect x="17" y="40" width="30" height="6" />
  </>,
  <path d="M27 16h10v11h11v10H37v11H27V37H16V27h11z" />,
  <>
    <circle cx="24" cy="24" r="5" />
    <circle cx="40" cy="24" r="5" />
    <circle cx="24" cy="40" r="5" />
    <circle cx="40" cy="40" r="5" />
  </>,
  <path d="M32 14L50 32L32 50L14 32z" />,
  <path
    fill="none"
    stroke="currentColor"
    strokeWidth="6"
    d="M16 44A28 28 0 0 1 44 16M29 45A16 16 0 0 1 45 29"
  />,
  <path d="M18 46V18A28 28 0 0 1 46 46z" />,
  <rect x="32" y="-4" width="40" height="72" />,
  <>
    <circle cx="23" cy="32" r="8" />
    <circle cx="41" cy="32" r="8" />
  </>,
  <path d="M32 17L48 45H16z" />,
  <path d="M16 48V37h11V27h10V16h11v32z" />,
  <path d="M32 32V17A15 15 0 1 0 47 32z" />,
];
