import { act, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { ApiClient } from "../api/client";
import { saveDeviceAccount } from "../lib/deviceAccount";
import { AuthScreen } from "./AuthScreen";

beforeEach(() => localStorage.clear());

async function saved(email: string) {
  await act(async () => {
    await saveDeviceAccount(email, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-A");
  });
}

function show(relogin: { email: string } | null) {
  render(<AuthScreen api={new ApiClient()} notice={null} relogin={relogin} onLogin={() => undefined} />);
}

describe("復旧コードでログインし直す（ADR 0015 の 4）", () => {
  it("ほかのアカウントを保存していれば、3 つとも入力させ、メールアドレスはログインし直すアカウントにしておく", async () => {
    await saved("other@example.com");
    show({ email: "user@example.com" });
    expect(screen.getByLabelText("メールアドレス")).toHaveValue("user@example.com");
    expect(screen.getByLabelText("Secret Key")).toBeInTheDocument();
  });

  it("ログインし直すアカウントを保存していれば、マスターパスワードだけで入る", async () => {
    await saved("user@example.com");
    show({ email: "User@example.com" });
    expect(screen.getByText("user@example.com")).toBeInTheDocument();
    expect(screen.queryByLabelText("Secret Key")).not.toBeInTheDocument();
  });
});
