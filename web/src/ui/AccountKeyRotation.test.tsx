import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AccountKeyRotationProgress, Snapshot, VaultSession } from "../vault/session";
import { StepUpUnavailableError } from "../api/stepUp";
import { ACCOUNT_KEY_HELP_URL, AccountKeyRow } from "./AccountKeyRotation";

function stubSession(overrides: Record<string, unknown> = {}, rotation: Snapshot["accountKeyRotation"] = null) {
  const snapshot = { locked: false, accountKeyRotation: rotation } as Snapshot;
  return {
    accountId: "acct-1",
    keyHierarchy: 2,
    locked: false,
    api: { passkeys: vi.fn(async () => [{ id: 7, name: "Windows Hello", created_at: 0, last_used_at: null }]) },
    subscribe: () => () => {},
    getSnapshot: () => snapshot,
    beginAccountKeyRotation: vi.fn(async () => ({ passkeys: 0 })),
    continueAccountKeyRotation: vi.fn(async (onProgress: (p: AccountKeyRotationProgress) => void) => {
      onProgress({ vaultsDone: 1, vaultsTotal: 2, items: { done: 3, total: 10 } });
    }),
    accountKeyRotationState: vi.fn(async () => ({ pendingId: "a".repeat(32), switched: 0, total: 2, started: false })),
    abortAccountKeyRotation: vi.fn(async () => {}),
    ...overrides,
  } as unknown as VaultSession;
}

afterEach(() => vi.restoreAllMocks());

function fill(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

describe("アカウントの鍵の再生成の画面", () => {
  it("行に、漏えいを疑ったときの手順へのリンク（ヘルプ）を出す", () => {
    render(<AccountKeyRow session={stubSession()} />);
    const link = screen.getByRole("link", { name: "ヘルプ" });
    expect(link).toHaveAttribute("href", ACCOUNT_KEY_HELP_URL);
    expect(ACCOUNT_KEY_HELP_URL).toMatch(/docs\/help\/account-key-rotation\.md$/);
  });

  it("途中の行にも、ヘルプのリンクを出す", () => {
    render(<AccountKeyRow session={stubSession({}, { remaining: 1 })} />);
    expect(screen.getByRole("link", { name: "ヘルプ" })).toHaveAttribute("href", ACCOUNT_KEY_HELP_URL);
  });

  it("起きることを示し、パスキーを選ぶまで始めない。選んだら始めて、Vault ごとに進めて完了を出す", async () => {
    const session = stubSession();
    render(<AccountKeyRow session={session} />);
    fireEvent.click(screen.getByRole("button", { name: "再生成" }));
    const form = await screen.findByRole("form", { name: "アカウントの鍵を再生成しますか？" });
    expect(within(form).getByText("ほかのデバイスはログアウトします")).toBeInTheDocument();
    expect(within(form).getByText("パスキーでのロック解除と復旧キーは使えなくなります")).toBeInTheDocument();
    await within(form).findByText("Windows Hello");
    fill("マスターパスワード", "current password!");
    fill("Secret Key", "secret");
    const submit = within(form).getByRole("button", { name: "再生成" });
    // 削除するパスキーか「疑わしいパスキーはない」を選ぶまでは始められない。
    expect(submit).toBeDisabled();
    fireEvent.click(within(form).getByRole("checkbox", { name: "Windows Hello" }));
    expect(submit).toBeEnabled();
    // 「疑わしいパスキーはない」を選ぶと、ほかの選択は外れる。
    fireEvent.click(within(form).getByRole("checkbox", { name: "疑わしいパスキーはない" }));
    expect(within(form).getByRole("checkbox", { name: "Windows Hello" })).not.toBeChecked();
    fireEvent.click(within(form).getByRole("checkbox", { name: "Windows Hello" }));
    expect(session.beginAccountKeyRotation).not.toHaveBeenCalled();
    fireEvent.click(submit);

    // パスキーをすべて削除したので、登録し直しを案内してから進める。
    expect(await screen.findByText("パスキーがありません")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "続ける" }));
    expect(await screen.findByText("アカウントの鍵を再生成しました")).toBeInTheDocument();
    expect(session.beginAccountKeyRotation).toHaveBeenCalledWith("current password!", "secret", [7], expect.any(Function));
    expect(session.continueAccountKeyRotation).toHaveBeenCalled();
  });

  it("パスキーをすべて削除したら、Vault のローテーションの前にパスキーの登録し直しを案内する", async () => {
    const passkeys = vi
      .fn()
      .mockResolvedValueOnce([{ id: 7, name: "Windows Hello", created_at: 0, last_used_at: null }])
      .mockResolvedValue([]);
    const session = stubSession({
      api: { passkeys, recoveryCodesRemaining: vi.fn(async () => 0) },
      email: "user@example.com",
    });
    const changed = vi.fn();
    render(<AccountKeyRow session={session} onPasskeysChanged={changed} />);
    fireEvent.click(screen.getByRole("button", { name: "再生成" }));
    const form = await screen.findByRole("form", { name: "アカウントの鍵を再生成しますか？" });
    await within(form).findByText("Windows Hello");
    fill("マスターパスワード", "current password!");
    fill("Secret Key", "secret");
    fireEvent.click(within(form).getByRole("checkbox", { name: "Windows Hello" }));
    fireEvent.click(within(form).getByRole("button", { name: "再生成" }));

    expect(await screen.findByText("パスキーがありません")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "パスキーを追加" })).toBeInTheDocument();
    expect(session.continueAccountKeyRotation).not.toHaveBeenCalled();
    expect(changed).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "続ける" }));
    expect(await screen.findByText("アカウントの鍵を再生成しました")).toBeInTheDocument();
    expect(session.continueAccountKeyRotation).toHaveBeenCalled();
  });

  it("疑わしいパスキーはないを選んだときは、登録し直しを案内せずに進め、パスキーの節は読み直す", async () => {
    const session = stubSession({ beginAccountKeyRotation: vi.fn(async () => ({ passkeys: 1 })) });
    const changed = vi.fn();
    render(<AccountKeyRow session={session} onPasskeysChanged={changed} />);
    fireEvent.click(screen.getByRole("button", { name: "再生成" }));
    const form = await screen.findByRole("form", { name: "アカウントの鍵を再生成しますか？" });
    await within(form).findByText("Windows Hello");
    fill("マスターパスワード", "current password!");
    fill("Secret Key", "secret");
    fireEvent.click(within(form).getByRole("checkbox", { name: "疑わしいパスキーはない" }));
    fireEvent.click(within(form).getByRole("button", { name: "再生成" }));
    expect(await screen.findByText("アカウントの鍵を再生成しました")).toBeInTheDocument();
    expect(screen.queryByText("パスキーがありません")).toBeNull();
    // パスキーを削除しなくても、PRF のラップは消えるので、ロック解除の設定を取り直す。
    expect(changed).toHaveBeenCalledTimes(1);
  });

  it("パスキーが無ければ、選ばずに始められる", async () => {
    const session = stubSession({ api: { passkeys: vi.fn(async () => []) } });
    render(<AccountKeyRow session={session} />);
    fireEvent.click(screen.getByRole("button", { name: "再生成" }));
    const form = await screen.findByRole("form", { name: "アカウントの鍵を再生成しますか？" });
    await vi.waitFor(() => expect(within(form).getByRole("button", { name: "再生成" })).toBeEnabled());
    expect(within(form).queryByText("削除するパスキー")).toBeNull();
  });

  it("途中で止まっていれば［続ける］を出し、1 つも切り替えていなければ［キャンセル］も出す", async () => {
    const session = stubSession({}, { remaining: 2 });
    render(<AccountKeyRow session={session} />);
    expect(screen.getByText("再生成が完了していません（残り 2 個の Vault）")).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "キャンセル" }));
    await vi.waitFor(() => expect(session.abortAccountKeyRotation).toHaveBeenCalled());
    await vi.waitFor(() => expect(screen.getByRole("button", { name: "続ける" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "続ける" }));
    expect(await screen.findByText("アカウントの鍵を再生成しました")).toBeInTheDocument();
  });

  it("進み具合を Vault の数とアイテムの数で出す", async () => {
    let release = () => {};
    const session = stubSession({
      continueAccountKeyRotation: vi.fn(async (onProgress: (p: AccountKeyRotationProgress) => void) => {
        onProgress({ vaultsDone: 1, vaultsTotal: 2, items: { done: 3, total: 10 } });
        await new Promise<void>((resolve) => {
          release = resolve;
        });
      }),
    }, { remaining: 1 });
    render(<AccountKeyRow session={session} />);
    fireEvent.click(screen.getByRole("button", { name: "続ける" }));
    expect(await screen.findByText("Vault 1 / 2 ・ アイテム 3 / 10")).toBeInTheDocument();
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "1");
    release();
    expect(await screen.findByText("アカウントの鍵を再生成しました")).toBeInTheDocument();
  });

  it("版 1 のアカウントでは出さない", () => {
    const { container } = render(<AccountKeyRow session={stubSession({ keyHierarchy: 1 })} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("一部のパスキーだけを削除したら、一覧を読み直し、登録し直しの段は出さずに進める", async () => {
    const session = stubSession({
      api: {
        passkeys: vi.fn(async () => [
          { id: 7, name: "Windows Hello", created_at: 0, last_used_at: null },
          { id: 8, name: "iPhone", created_at: 0, last_used_at: null },
        ]),
      },
      beginAccountKeyRotation: vi.fn(async () => ({ passkeys: 1 })),
    });
    const changed = vi.fn();
    render(<AccountKeyRow session={session} onPasskeysChanged={changed} />);
    fireEvent.click(screen.getByRole("button", { name: "再生成" }));
    const form = await screen.findByRole("form", { name: "アカウントの鍵を再生成しますか？" });
    await within(form).findByText("iPhone");
    fill("マスターパスワード", "current password!");
    fill("Secret Key", "secret");
    fireEvent.click(within(form).getByRole("checkbox", { name: "iPhone" }));
    fireEvent.click(within(form).getByRole("button", { name: "再生成" }));
    expect(await screen.findByText("アカウントの鍵を再生成しました")).toBeInTheDocument();
    expect(changed).toHaveBeenCalledTimes(1);
    expect(screen.queryByText("パスキーがありません")).toBeNull();
  });

  it("始めるときにパスキーで確かめられなければ、［復旧コードでログイン］を出す", async () => {
    const session = stubSession({
      beginAccountKeyRotation: vi.fn(async () => {
        throw new StepUpUnavailableError();
      }),
    });
    const relogin = vi.fn();
    render(<AccountKeyRow session={session} onRelogin={relogin} />);
    fireEvent.click(screen.getByRole("button", { name: "再生成" }));
    const form = await screen.findByRole("form", { name: "アカウントの鍵を再生成しますか？" });
    await within(form).findByText("Windows Hello");
    fill("マスターパスワード", "current password!");
    fill("Secret Key", "secret");
    fireEvent.click(within(form).getByRole("checkbox", { name: "疑わしいパスキーはない" }));
    fireEvent.click(within(form).getByRole("button", { name: "再生成" }));
    fireEvent.click(await screen.findByRole("button", { name: "復旧コードでログイン" }));
    expect(relogin).toHaveBeenCalled();
  });

  it("続けるときにパスキーで確かめられなければ、［復旧コードでログイン］を出す", async () => {
    const session = stubSession(
      {
        continueAccountKeyRotation: vi.fn(async () => {
          throw new StepUpUnavailableError();
        }),
      },
      { remaining: 2 },
    );
    const relogin = vi.fn();
    render(<AccountKeyRow session={session} onRelogin={relogin} />);
    fireEvent.click(screen.getByRole("button", { name: "続ける" }));
    fireEvent.click(await screen.findByRole("button", { name: "復旧コードでログイン" }));
    expect(relogin).toHaveBeenCalled();
  });
});
