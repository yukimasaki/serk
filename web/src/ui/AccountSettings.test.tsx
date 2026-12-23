import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { clipboardGuard } from "../lib/clipboard";
import { DELETE_OUTCOME_UNKNOWN, newSecretKey, OutcomeUnknownError, type VaultSession } from "../vault/session";
import { loadWasm } from "../wasm";
import { AccountRows, DeleteAccountRow } from "./AccountSettings";
import { KIT_OUTDATED } from "./accountKit";

function stubSession(overrides: Record<string, unknown> = {}) {
  return {
    email: "user@example.com",
    accountId: "acct-1",
    locked: false,
    api: {},
    subscribe: () => () => {},
    changePassword: vi.fn(async () => {}),
    changeEmail: vi.fn(async () => "new@example.com"),
    deleteAccount: vi.fn(async () => {}),
    ...overrides,
  } as unknown as VaultSession;
}

afterEach(() => vi.restoreAllMocks());

/** 開いたフォームの［変更］（ほかの行の［変更］と分ける）。 */
function submitIn(title: string) {
  fireEvent.click(within(screen.getByRole("form", { name: title })).getByRole("button", { name: "変更" }));
}

function fill(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

describe("マスターパスワードの変更の画面", () => {
  it("新しいパスワードが一致しなければ送らず、変えたら緊急キットが古くなったことと［緊急キットを印刷］を出す", async () => {
    await loadWasm();
    const session = stubSession();
    render(<AccountRows session={session} />);
    fireEvent.click(screen.getAllByRole("button", { name: "変更" })[1]!);
    const sk = newSecretKey();
    fill("今のマスターパスワード", "current password!");
    fill("Secret Key", sk);
    fill("新しいマスターパスワード", "new long password");
    fill("新しいマスターパスワード（確認）", "new long passwor");
    submitIn("マスターパスワードを変更");
    expect(await screen.findByRole("alert")).toHaveTextContent("一致しません");
    expect(session.changePassword).not.toHaveBeenCalled();

    fill("新しいマスターパスワード（確認）", "new long password");
    submitIn("マスターパスワードを変更");
    expect(await screen.findByText("マスターパスワードを変更しました")).toBeInTheDocument();
    expect(screen.getByText(KIT_OUTDATED)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "緊急キットを印刷" })).toBeEnabled();
    expect(session.changePassword).toHaveBeenCalledWith("current password!", sk, "new long password", expect.any(Function));
  });

  it("アカウント ID を出し、コピーできる", async () => {
    const copyPlain = vi.spyOn(clipboardGuard, "copyPlain").mockResolvedValue(undefined);
    render(<AccountRows session={stubSession({ accountId: "AQEBAQEBAQEBAQEBAQEBAQ" })} />);
    expect(screen.getByText("アカウント ID")).toBeInTheDocument();
    expect(screen.getByText("AQEBAQEBAQEBAQEBAQEBAQ")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "アカウント ID をコピー" }));
    expect(await screen.findByText("コピーしました")).toBeInTheDocument();
    expect(copyPlain).toHaveBeenCalledWith("AQEBAQEBAQEBAQEBAQEBAQ");
  });

  it("古いサーバ（account_id が無い）では、アカウントの行を出さない", () => {
    const { container } = render(<AccountRows session={stubSession({ accountId: null })} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("メールアドレスの変更の画面", () => {
  it("変えたら、緊急キットが古くなったことを出す", async () => {
    await loadWasm();
    const session = stubSession();
    render(<AccountRows session={session} />);
    fireEvent.click(screen.getAllByRole("button", { name: "変更" })[0]!);
    fill("新しいメールアドレス", "new@example.com");
    fill("マスターパスワード", "current password!");
    fill("Secret Key", newSecretKey());
    submitIn("メールアドレスを変更");
    expect(await screen.findByText("メールアドレスを変更しました")).toBeInTheDocument();
    expect(screen.getByText(KIT_OUTDATED)).toBeInTheDocument();
  });
});

describe("アカウントの削除の画面", () => {
  const exits = () => ({ onDeleted: vi.fn(), onRecoveryLogin: vi.fn(), onForget: vi.fn() });

  it("確認の題は問いの形で、メールアドレスが違えば消さない", async () => {
    const session = stubSession();
    const exit = exits();
    render(<DeleteAccountRow session={session} {...exit} />);
    fireEvent.click(screen.getByRole("button", { name: "削除" }));
    expect(screen.getByText("アカウントと、すべての Vault・アイテム・履歴を削除しますか？")).toBeInTheDocument();
    fill("メールアドレス", "other@example.com");
    fill("マスターパスワード", "pw");
    fill("Secret Key", "sk");
    fireEvent.click(screen.getByRole("button", { name: "アカウントを削除" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("一致しません");
    expect(session.deleteAccount).not.toHaveBeenCalled();

    fill("メールアドレス", "USER@example.com");
    fireEvent.click(screen.getByRole("button", { name: "アカウントを削除" }));
    await vi.waitFor(() => expect(exit.onDeleted).toHaveBeenCalled());
  });

  it("結果が分からなければ［ログアウト］を出し、再試行もできる", async () => {
    const session = stubSession({
      deleteAccount: vi.fn(async () => {
        throw new OutcomeUnknownError(DELETE_OUTCOME_UNKNOWN);
      }),
    });
    const exit = exits();
    render(<DeleteAccountRow session={session} {...exit} />);
    fireEvent.click(screen.getByRole("button", { name: "削除" }));
    fill("メールアドレス", "user@example.com");
    fill("マスターパスワード", "pw");
    fill("Secret Key", "sk");
    fireEvent.click(screen.getByRole("button", { name: "アカウントを削除" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(DELETE_OUTCOME_UNKNOWN);
    expect(screen.getByRole("button", { name: "再試行" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    expect(exit.onForget).toHaveBeenCalled();
  });
});
