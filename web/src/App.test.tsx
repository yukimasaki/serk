import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { FakeServer } from "./test/fakeServer";

let server: FakeServer;
const writeText = vi.fn(async () => undefined);

beforeEach(() => {
  server = new FakeServer();
  server.install();
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
  writeText.mockClear();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function type(label: string | RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

async function registerAndLogin(): Promise<string> {
  render(<App />);
  fireEvent.click(screen.getByRole("button", { name: "新規登録" }));
  type("メールアドレス", "user@example.com");
  type("マスターパスワード", "correct horse battery");
  type("マスターパスワード（確認）", "correct horse battery");
  fireEvent.click(screen.getByRole("button", { name: "登録" }));
  const secretKey = (await screen.findByTestId("secret-key")).textContent ?? "";
  expect(secretKey).toMatch(/^[A-Z2-7]{5}-/);
  fireEvent.click(screen.getByRole("button", { name: "保管しました" }));

  expect(screen.getByLabelText("メールアドレス")).toHaveValue("user@example.com");
  type("マスターパスワード", "correct horse battery");
  type("Secret Key", secretKey);
  fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
  await screen.findByRole("button", { name: "新規 Vault" });
  return secretKey;
}

describe("App", () => {
  it("登録・ログインして Vault とアイテムを作成し、伏せ字の切り替え・コピー・検索ができる", async () => {
    const secretKey = await registerAndLogin();

    fireEvent.click(screen.getByRole("button", { name: "新規 Vault" }));
    type("Vault 名", "開発");
    fireEvent.click(screen.getByRole("button", { name: "作成" }));
    expect(await screen.findByRole("button", { name: "開発" })).toHaveAttribute("aria-current", "page");

    fireEvent.click(screen.getByRole("button", { name: "新規アイテム" }));
    type("タイトル", "GitHub トークン");
    type("フィールド 1 の名前", "token");
    type("フィールド 1 の値", "ghp_secret");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));

    const detail = await screen.findByRole("article");
    expect(within(detail).getByRole("heading", { name: "GitHub トークン" })).toBeInTheDocument();
    expect(within(detail).queryByText("ghp_secret")).not.toBeInTheDocument();
    expect(within(detail).getByText("••••••••")).toBeInTheDocument();

    fireEvent.click(within(detail).getByRole("button", { name: "tokenを表示" }));
    expect(within(detail).getByText("ghp_secret")).toBeInTheDocument();
    fireEvent.click(within(detail).getByRole("button", { name: "tokenを非表示" }));
    expect(within(detail).queryByText("ghp_secret")).not.toBeInTheDocument();

    await act(async () => {
      fireEvent.click(within(detail).getByRole("button", { name: "tokenをコピー" }));
    });
    expect(writeText).toHaveBeenCalledWith("ghp_secret");

    const list = screen.getByRole("region", { name: "アイテム" });
    type("検索", "github");
    expect(within(list).getByText("GitHub トークン")).toBeInTheDocument();
    type("検索", "ghp_secret");
    expect(within(list).getByText("一致するアイテムがありません")).toBeInTheDocument();
    type("検索", "");

    // ロックすると内容が消え、ロック解除で戻る。
    fireEvent.click(screen.getByRole("button", { name: "ロック" }));
    expect(await screen.findByRole("heading", { name: "ロック中" })).toBeInTheDocument();
    expect(screen.queryByText("GitHub トークン")).not.toBeInTheDocument();
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ロック解除" }));
    expect(await screen.findByText("GitHub トークン")).toBeInTheDocument();
  });

  it("編集・履歴からの復元・ゴミ箱からの復元ができる", async () => {
    await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "新規 Vault" }));
    type("Vault 名", "v");
    fireEvent.click(screen.getByRole("button", { name: "作成" }));
    await screen.findByRole("button", { name: "新規アイテム" });
    fireEvent.click(screen.getByRole("button", { name: "新規アイテム" }));
    type("タイトル", "旧タイトル");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: "旧タイトル" });

    fireEvent.click(screen.getByRole("button", { name: "編集" }));
    type("タイトル", "新タイトル");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: "新タイトル" });

    fireEvent.click(screen.getByRole("button", { name: "履歴" }));
    fireEvent.click(await screen.findByRole("button", { name: /旧タイトル/ }));
    fireEvent.click(screen.getByRole("button", { name: "この版に復元" }));
    expect(await screen.findByRole("heading", { name: "旧タイトル" })).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("履歴から復元しました。");

    fireEvent.click(screen.getByRole("button", { name: "削除" }));
    await screen.findByText("ゴミ箱に移動しました。", { exact: false });
    fireEvent.click(screen.getByRole("button", { name: "ゴミ箱" }));
    fireEvent.click(await screen.findByRole("button", { name: /旧タイトル/ }));
    fireEvent.click(screen.getByRole("button", { name: "復元" }));
    await screen.findByText("復元しました。", { exact: false });
    fireEvent.click(screen.getByRole("button", { name: "v" }));
    expect(await screen.findByRole("button", { name: /旧タイトル/ })).toBeInTheDocument();
  });

  it("ログインに失敗したらエラーを表示する", async () => {
    render(<App />);
    type("メールアドレス", "nobody@example.com");
    type("マスターパスワード", "whatever password");
    type("Secret Key", "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A");
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("いずれかが正しくありません");
  });
});
