import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FakeServer } from "../test/fakeServer";
import { ForgotPassword } from "./ForgotPassword";

let server: FakeServer;

beforeEach(() => {
  server = new FakeServer();
  server.install();
});

afterEach(() => vi.unstubAllGlobals());

describe("マスターパスワードを忘れた場合の画面（ADR 0016 の 4-1）", () => {
  it("復旧キーを主操作にし、緊急キットのログインと戻るリンクを分ける", () => {
    const recover = vi.fn();
    render(<ForgotPassword onRecover={recover} />);
    expect(screen.getByRole("heading", { level: 1, name: /^マスターパスワードを\s*忘れた場合$/ })).toBeVisible();

    const primary = screen.getByRole("button", { name: "復旧キーを使用" });
    expect(screen.getAllByRole("button")).toEqual([primary]);
    expect(primary).toHaveAttribute("data-variant", "filled");
    fireEvent.click(primary);
    expect(recover).toHaveBeenCalledOnce();

    const kit = screen.getByRole("region", { name: "緊急キット" });
    const kitLogin = within(kit).getByRole("link", { name: "緊急キットでログイン" });
    expect(kitLogin).toHaveAttribute("href", "/");
    expect(kitLogin).toHaveAccessibleDescription(/記入したマスターパスワードと Secret Key.*パスキー登録済みの場合.*パスキーまたは未使用の復旧コード/);
    expect(within(kit).queryByRole("link", { name: "ログインに戻る" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "ログインに戻る" })).toHaveAttribute("href", "/");
  });

  it("招待制のサーバでは、作り直すのに新しい招待コードが要ることを出す", async () => {
    server.inviteOnly = true;
    render(<ForgotPassword />);
    expect(await screen.findByText("新しい招待コードが必要です")).toBeInTheDocument();
  });

  it("登録を閉じたサーバでは、作り直せないことを出す", async () => {
    server.signupsAllowed = false;
    render(<ForgotPassword />);
    expect(await screen.findByText("このサーバは登録を受け付けていません")).toBeInTheDocument();
  });
});
