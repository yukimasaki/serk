import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { FORGOT_PASSWORD_PATH } from "./lib/forgotPassword";
import { LOGIN_APPROVAL_PATH, takeCodeFromFragment } from "./lib/loginApproval";
import { LoginApproval } from "./ui/LoginApproval";
import "./styles/app.css";

const root = document.getElementById("root");
if (!root) {
  throw new Error("#root が見つかりません");
}

// CLI と拡張のログインの承認の画面（ADR 0015 の 3-2）は、ログインの状態と関係なく開く。
// コードはレンダリングの前に一度だけフラグメントから読み、URL から消す。
const approval = window.location.pathname === LOGIN_APPROVAL_PATH;
const initialCode = approval ? takeCodeFromFragment() : "";
const cli = new URLSearchParams(window.location.search).get("flow") === "cli";

const forgot = window.location.pathname === FORGOT_PASSWORD_PATH;

createRoot(root).render(
  <StrictMode>
    {approval ? <LoginApproval initialCode={initialCode} cli={cli} /> : <App forgot={forgot} />}
  </StrictMode>,
);
