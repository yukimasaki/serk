/**
 * パスキーを登録し直して復旧コードを出しているあいだ、設定の画面の閉じる確認に伝えること
 * （パスキーの節はモックにして、復旧コードを出した状態をまねる）。
 */
import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Snapshot, VaultSession } from "../vault/session";
import { AccountKeyRow } from "./AccountKeyRotation";
import { SettingsPanel } from "./SettingsPanel";

vi.mock("./PasskeySettings", () => ({
  PasskeySettings: ({ onCodesShownChange }: { onCodesShownChange?: (shown: boolean) => void }) => (
    <button type="button" onClick={() => onCodesShownChange?.(true)}>
      復旧コードを出す
    </button>
  ),
}));

afterEach(() => vi.restoreAllMocks());

function stub(): VaultSession {
  const snapshot = { locked: false, accountKeyRotation: null } as Snapshot;
  return {
    email: "user@example.com",
    accountId: "acct-1",
    keyHierarchy: 2,
    locked: false,
    api: { passkeys: vi.fn(async () => [{ id: 7, name: "Windows Hello", created_at: 0, last_used_at: null }]) },
    subscribe: () => () => {},
    getSnapshot: () => snapshot,
    beginAccountKeyRotation: vi.fn(async () => ({ passkeys: 0 })),
    continueAccountKeyRotation: vi.fn(async () => {}),
    accountKeyRotationState: vi.fn(async () => null),
  } as unknown as VaultSession;
}

async function startRemovingAll(): Promise<void> {
  fireEvent.click(screen.getByRole("button", { name: "再生成" }));
  const form = await screen.findByRole("form", { name: "アカウントの鍵を再生成しますか？" });
  await within(form).findByText("Windows Hello");
  fireEvent.change(within(form).getByLabelText("マスターパスワード"), { target: { value: "pw" } });
  fireEvent.change(within(form).getByLabelText("Secret Key"), { target: { value: "sk" } });
  fireEvent.click(within(form).getByRole("checkbox", { name: "Windows Hello" }));
  fireEvent.click(within(form).getByRole("button", { name: "再生成" }));
  const step = await screen.findByRole("region", { name: "パスキーがありません" });
  fireEvent.click(within(step).getByRole("button", { name: "復旧コードを出す" }));
}

describe("再登録の復旧コード", () => {
  it("登録し直しの段のあいだは、設定の画面の下のパスキーの節を隠す", async () => {
    render(<SettingsPanel session={stub()} onClose={vi.fn()} />);
    // 段を出す前は、下のパスキーの節（モック）がある。
    expect(screen.getAllByRole("button", { name: "復旧コードを出す" })).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "再生成" }));
    const form = await screen.findByRole("form", { name: "アカウントの鍵を再生成しますか？" });
    await within(form).findByText("Windows Hello");
    fireEvent.change(within(form).getByLabelText("マスターパスワード"), { target: { value: "pw" } });
    fireEvent.change(within(form).getByLabelText("Secret Key"), { target: { value: "sk" } });
    fireEvent.click(within(form).getByRole("checkbox", { name: "Windows Hello" }));
    fireEvent.click(within(form).getByRole("button", { name: "再生成" }));
    const step = await screen.findByRole("region", { name: "パスキーがありません" });
    // 段の中の 1 つだけになる。
    await vi.waitFor(() => expect(screen.getAllByRole("button", { name: "復旧コードを出す" })).toHaveLength(1));
    const buttons = screen.getAllByRole("button", { name: "復旧コードを出す" });
    expect(step.contains(buttons[0]!)).toBe(true);
    // 続けたら、下の節を戻す。
    fireEvent.click(within(step).getByRole("button", { name: "続ける" }));
    await screen.findByText("アカウントの鍵を再生成しました");
    expect(screen.getAllByRole("button", { name: "復旧コードを出す" })).toHaveLength(1);
    expect(screen.queryByRole("region", { name: "パスキーがありません" })).toBeNull();
  });

  it("設定の画面は、再登録の復旧コードを出しているあいだ、閉じる前に確かめる", async () => {
    const onClose = vi.fn();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    render(<SettingsPanel session={stub()} onClose={onClose} />);
    await startRemovingAll();
    fireEvent.click(screen.getByRole("button", { name: "閉じる" }));
    expect(confirm).toHaveBeenCalledWith("復旧コードを保管せずに閉じますか？");
    expect(onClose).not.toHaveBeenCalled();
  });

  it("登録し直して復旧コードを出したら、設定の画面に伝え、続けたら戻す", async () => {
    const snapshot = { locked: false, accountKeyRotation: null } as Snapshot;
    const session = {
      accountId: "acct-1",
      keyHierarchy: 2,
      locked: false,
      api: { passkeys: vi.fn(async () => [{ id: 7, name: "Windows Hello", created_at: 0, last_used_at: null }]) },
      subscribe: () => () => {},
      getSnapshot: () => snapshot,
      beginAccountKeyRotation: vi.fn(async () => ({ passkeys: 0 })),
      continueAccountKeyRotation: vi.fn(async () => {}),
      accountKeyRotationState: vi.fn(async () => null),
    } as unknown as VaultSession;
    const shown = vi.fn();
    render(<AccountKeyRow session={session} onCodesShownChange={shown} />);
    fireEvent.click(screen.getByRole("button", { name: "再生成" }));
    const form = await screen.findByRole("form", { name: "アカウントの鍵を再生成しますか？" });
    await within(form).findByText("Windows Hello");
    fireEvent.change(screen.getByLabelText("マスターパスワード"), { target: { value: "pw" } });
    fireEvent.change(screen.getByLabelText("Secret Key"), { target: { value: "sk" } });
    fireEvent.click(within(form).getByRole("checkbox", { name: "Windows Hello" }));
    fireEvent.click(within(form).getByRole("button", { name: "再生成" }));
    const step = await screen.findByRole("region", { name: "パスキーがありません" });
    fireEvent.click(within(step).getByRole("button", { name: "復旧コードを出す" }));
    expect(shown).toHaveBeenLastCalledWith(true);
    // 復旧コードを出しているあいだは進めない。
    expect(screen.getByRole("button", { name: "続ける" })).toBeDisabled();
  });
});
