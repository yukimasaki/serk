import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { CREATOR_CHECKPOINT_PATH } from "./lib/creatorCheckpointTransfer";
import { CreatorCheckpointSetup } from "./ui/CreatorCheckpointSetup";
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
const checkpoint = window.location.pathname === CREATOR_CHECKPOINT_PATH;
const checkpointParams = new URLSearchParams(window.location.hash.slice(1));
const checkpointRequestId = checkpoint ? checkpointParams.get("request") : null;
const creatorRegistration = checkpoint && checkpointParams.get("register") === "1";
if (checkpoint && window.location.hash) {
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
}

createRoot(root).render(
  <StrictMode>
    {approval ? <LoginApproval initialCode={initialCode} cli={cli} /> :
      checkpoint ? <CreatorCheckpointSetup requestId={checkpointRequestId} registration={creatorRegistration} /> : <App forgot={forgot} />}
  </StrictMode>,
);
