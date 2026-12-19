import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { CREATOR_CHECKPOINT_PATH, checkpointFragment, clearFragment } from "./lib/creatorCheckpointTransfer";
import { CreatorCheckpointSetup } from "./ui/CreatorCheckpointSetup";
import { WebuiPairingSetup } from "./ui/WebuiPairingSetup";
import { FORGOT_PASSWORD_PATH } from "./lib/forgotPassword";
import { LOGIN_APPROVAL_PATH, takeCodeFromFragment } from "./lib/loginApproval";
import { ExtensionApproval } from "./ui/ExtensionApproval";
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
const flow = new URLSearchParams(window.location.search).get("flow");
const cli = flow === "cli";

const forgot = window.location.pathname === FORGOT_PASSWORD_PATH;
const checkpoint = window.location.pathname === CREATOR_CHECKPOINT_PATH;
// 確認値の登録とペアリング（#277）は `#` の後ろで指定する。読んだらすぐ URL から消す
// （形が違うペアリングの指定では、新しい形を始めない）。
const fragment = checkpoint ? checkpointFragment(window.location.hash) : null;
if (checkpoint) clearFragment();

createRoot(root).render(
  <StrictMode>
    {approval ? (flow === "extension"
      ? <ExtensionApproval initialCode={initialCode} />
      : <LoginApproval initialCode={initialCode} cli={cli} />) :
      checkpoint ? (fragment?.pair
        ? <WebuiPairingSetup {...fragment.pair} />
        : <CreatorCheckpointSetup requestId={fragment?.requestId ?? null} registration={fragment?.registration ?? false} />) : <App forgot={forgot} />}
  </StrictMode>,
);
