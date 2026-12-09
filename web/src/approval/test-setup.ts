// 承認の画面のテストの準備（vite.approval.config.ts）。WebUI のテストと違い、serk-wasm を読まない。
import "@testing-library/jest-dom/vitest";

// jsdom には Web Animations API（`Element.animate`）が無い。M3E の部品の波紋（ripple）が押したときに
// 呼ぶので、何もしないアニメーションを返す（WebUI の test-setup.ts と同じ）。
if (typeof Element !== "undefined" && typeof Element.prototype.animate !== "function") {
  Element.prototype.animate = function animate() {
    return {
      cancel() {},
      finish() {},
      currentTime: 0,
      finished: Promise.resolve(),
      addEventListener() {},
      removeEventListener() {},
    } as unknown as Animation;
  };
}
