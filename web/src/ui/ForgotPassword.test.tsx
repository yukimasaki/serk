import { render, screen } from "@testing-library/react";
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
  it("招待制のサーバでは、作り直すのに新しい招待のコードが要ることを出す", async () => {
    server.inviteOnly = true;
    render(<ForgotPassword />);
    expect(await screen.findByText("新しい招待のコードが必要です")).toBeInTheDocument();
  });

  it("登録を閉じたサーバでは、作り直せないことを出す", async () => {
    server.signupsAllowed = false;
    render(<ForgotPassword />);
    expect(await screen.findByText("このサーバは登録を受け付けていません")).toBeInTheDocument();
  });
});
