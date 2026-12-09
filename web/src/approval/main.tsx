// 承認と解錠の画面の入口（approval.html）。WebView2 の中でだけ動く（#67）。
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { ApprovalApp } from "./ApprovalApp";
import "./approval.css";
import { webViewBridge } from "./protocol";

const root = document.getElementById("root");
const bridge = webViewBridge();
if (root !== null && bridge !== null) {
  createRoot(root).render(
    <StrictMode>
      <ApprovalApp bridge={bridge} />
    </StrictMode>,
  );
}
