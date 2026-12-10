import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ApiClient } from "../api/client";
import { RecoveryFlow } from "./RecoveryFlow";

const recoveryKey = "RK-6DQ5F-Q5UUW-LIO6D-JLJFT-YLI6B-4";
const secretKey = "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-4";

function enterKeys() {
  fireEvent.change(screen.getByLabelText("メールアドレス"), { target: { value: "recovery@example.com" } });
  fireEvent.change(screen.getByLabelText("復旧キー"), { target: { value: recoveryKey } });
  fireEvent.change(screen.getByLabelText("Secret Key"), { target: { value: secretKey } });
}

afterEach(() => vi.unstubAllGlobals());

it("ページを離れて戻ったら、入力した復旧キーと Secret Key を表示しない", async () => {
  render(<RecoveryFlow api={new ApiClient()} onBack={vi.fn()} onRecovered={vi.fn()} />);
  enterKeys();
  fireEvent(window, new Event("pagehide"));
  fireEvent(window, new PageTransitionEvent("pageshow", { persisted: true }));
  expect(screen.getByLabelText("復旧キー")).toHaveValue("");
  expect(screen.getByLabelText("Secret Key")).toHaveValue("");
});

it("2 段階認証の応答を失った試行は、キーの入力からやり直せる", async () => {
  vi.stubGlobal("fetch", vi.fn(async (path: string) => {
    if (path.endsWith("/start")) {
      return Response.json({
        recovery_id: "0123456789abcdef0123456789abcdef",
        recovery_secret: "test-session-secret",
        second_factor_required: true,
      }, { status: 202 });
    }
    return Response.json({ error: "second_factor_not_pending" }, { status: 409 });
  }));
  render(<RecoveryFlow api={new ApiClient()} onBack={vi.fn()} onRecovered={vi.fn()} />);
  enterKeys();
  fireEvent.click(screen.getByRole("button", { name: "続行" }));
  fireEvent.click(await screen.findByRole("button", { name: "復旧コードを使用" }));
  fireEvent.change(screen.getByLabelText("復旧コード"), { target: { value: "1234-5678-90AB-CDEF" } });
  fireEvent.click(screen.getByRole("button", { name: "復旧コードで認証" }));

  expect(await screen.findByRole("alert")).toHaveTextContent("認証結果を確認できませんでした");
  expect(screen.getByLabelText("復旧キー")).toHaveValue("");
  expect(screen.getByLabelText("Secret Key")).toHaveValue("");
});
