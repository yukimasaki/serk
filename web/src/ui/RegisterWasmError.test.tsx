import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { FakeServer } from "../test/fakeServer";
import * as wasm from "../wasm";

vi.mock("../wasm", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../wasm")>();
  return { ...actual, loadWasm: vi.fn(actual.loadWasm) };
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("新規登録で WASM の読み込みに失敗したとき", () => {
  it("エラーを出し、もう一度押せば続けられる", async () => {
    new FakeServer().install();
    vi.mocked(wasm.loadWasm).mockRejectedValueOnce(new wasm.WasmLoadError());
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("メールアドレス");
    fireEvent.change(screen.getByLabelText("メールアドレス"), { target: { value: "user@example.com" } });
    fireEvent.change(screen.getByLabelText("マスターパスワード"), { target: { value: "correct horse battery" } });
    fireEvent.change(screen.getByLabelText("マスターパスワード（確認）"), { target: { value: "correct horse battery" } });
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("読み込みに失敗しました");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(await screen.findByTestId("secret-key")).toBeInTheDocument();
  });
});
