import { defineContentScript } from "wxt/utils/define-content-script";
import { startContent } from "../content/main";

// ログインの入力欄を探し、選ばれた値を入れる（ADR 0014 の 1・4）。iframe の中の入力欄にも入れるため、
// すべてのフレームで走らせる。http・https 以外のページでは候補を出さないので、走らせない。
export default defineContentScript({
  matches: ["http://*/*", "https://*/*"],
  allFrames: true,
  runAt: "document_idle",
  main() {
    startContent();
  },
});
