/**
 * WebUI・拡張機能・承認ウィンドウで共通の見た目の部品（#414）。
 *
 * CSS は、画面の CSS の入口で `brand.css` を `@import` する（この index からは読み込まない）。
 * 画面のルートの要素に `brand-root` を付けると、文字・背景・フォーカスの枠が付く。
 */
export { CoverGrip, VerificationCode, VerificationCodeBand } from "./Cover";
export { vaultMaterialStyle } from "./material";
export { VaultId } from "./VaultId";
export { VaultBackdrop, VaultDock, VaultMark, type VaultMarkState, VaultSlot } from "./VaultMark";
