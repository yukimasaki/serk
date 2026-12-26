import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ExtensionApprovalLookup } from "../api/client";
import { formatTime } from "../lib/format";
import type { CredentialBody } from "../lib/webauthn";
import type { VaultSession } from "../vault/session";
import { ExtensionApproval } from "./ExtensionApproval";

type AccountVaults = ReadonlyMap<string, string | null>;

const options = { publicKey: { challenge: "AQID", rpId: "localhost", allowCredentials: [] } };

const lookup: ExtensionApprovalLookup = {
  approval_token: "serk_ap_token",
  kind: "login",
  device_name: "work laptop (extension)",
  extension_id: "abcdefghijklmnopqrstuvwxyzabcdef",
  created_at: Date.UTC(2026, 11, 10, 3, 0),
  expires_at: Date.UTC(2026, 11, 10, 3, 10),
  vault_ids: ["vlt_personal", "vlt_work"],
  options,
};

function fakeApi() {
  return {
    extensionApprovalLookup: vi.fn<(code: string) => Promise<ExtensionApprovalLookup>>(async () => lookup),
    extensionApprovalOptions: vi.fn<(token: string) => Promise<typeof options>>(async () => options),
    extensionApprovalApprove: vi.fn<(token: string, credential: CredentialBody) => Promise<void>>(async () => undefined),
    extensionApprovalDeny: vi.fn<(token: string) => Promise<void>>(async () => undefined),
  };
}

const get = vi.fn();

beforeEach(() => {
  vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
  get.mockReset();
  get.mockResolvedValue({
    id: "AQI",
    rawId: new Uint8Array([1, 2]).buffer,
    type: "public-key",
    response: {
      clientDataJSON: new Uint8Array([3]).buffer,
      authenticatorData: new Uint8Array([4]).buffer,
      signature: new Uint8Array([5]).buffer,
      userHandle: null,
    },
    getClientExtensionResults: () => ({}),
  });
  Object.defineProperty(navigator, "credentials", { value: { get }, configurable: true });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const NAMES = new Map<string, string | null>([["vlt_personal", "個人用"], ["vlt_work", "仕事用"]]);

/** `sync` が `failed` なら、照会のあとの同期に失敗する。 */
function fakeSession(api: ReturnType<typeof fakeApi>, vaults: AccountVaults, sync: "ok" | "failed" = "ok") {
  const snapshot = {
    syncFailed: sync === "failed",
    vaults: [...vaults].map(([id, name]) => ({ id, meta: name === null ? null : { name } })),
  };
  return {
    api,
    sync: vi.fn(async () => undefined),
    subscribe: () => () => undefined,
    getSnapshot: () => snapshot,
  } as unknown as VaultSession;
}

/** コードを入れて照会する。 */
async function open(api: ReturnType<typeof fakeApi>, vaults: AccountVaults = NAMES, sync: "ok" | "failed" = "ok") {
  const onClose = vi.fn();
  render(<ExtensionApproval session={fakeSession(api, vaults, sync)} onClose={onClose} />);
  fireEvent.change(screen.getByLabelText("確認コード"), { target: { value: "abcd-efgh" } });
  fireEvent.click(screen.getByRole("button", { name: "次へ" }));
  await screen.findByRole("button", { name: "拒否" });
  return onClose;
}

const rows = () => within(screen.getByRole("list", { name: "Vault" })).getAllByRole("listitem").map((r) => r.textContent);

describe("ExtensionApproval", () => {
  it("コードは空で始め、自分の拡張機能のコードだけを入力するよう出す", () => {
    render(<ExtensionApproval session={fakeSession(fakeApi(), NAMES)} onClose={vi.fn()} />);
    expect(screen.getByLabelText("確認コード")).toHaveValue("");
    expect(screen.getByText(/自分の拡張機能に表示されたコードだけ/)).toBeInTheDocument();
  });

  it("ログインでは、確認コード・未確認の値・Vault の名前と ID を出す", async () => {
    const api = fakeApi();
    await open(api);
    expect(screen.getByRole("heading", { name: "新しい拡張機能のログイン" })).toBeInTheDocument();
    expect(api.extensionApprovalLookup).toHaveBeenCalledWith("abcd-efgh");
    expect(screen.getByText("ABCD-EFGH")).toBeInTheDocument();
    expect(screen.getByText("一致しない場合は拒否")).toBeInTheDocument();
    expect(screen.getByText(/work laptop \(extension\)/)).toHaveTextContent("未確認");
    expect(screen.getByText("abcdefghijklmnopqrstuvwxyzabcdef").parentElement).toHaveTextContent("未確認");
    expect(rows()).toEqual([
      expect.stringMatching(/^個人用Vault ID vlt_personal/),
      expect.stringMatching(/^仕事用Vault ID vlt_work/),
    ]);
    // 最初のフォーカスは［拒否］
    expect(screen.getByRole("button", { name: "拒否" })).toHaveFocus();
  });

  it("承認でパスキーを確かめ、extensionApprovalApprove を呼ぶ", async () => {
    const api = fakeApi();
    await open(api);
    fireEvent.click(screen.getByRole("button", { name: "承認" }));
    expect(await screen.findByRole("heading", { name: "承認しました" })).toBeInTheDocument();
    expect(get).toHaveBeenCalled();
    const [token, body] = api.extensionApprovalApprove.mock.calls[0]!;
    expect(token).toBe("serk_ap_token");
    expect(body.id).toBe("AQI");
  });

  it("拒否する", async () => {
    const api = fakeApi();
    await open(api);
    fireEvent.click(screen.getByRole("button", { name: "拒否" }));
    expect(await screen.findByRole("heading", { name: "拒否しました" })).toBeInTheDocument();
    expect(api.extensionApprovalDeny).toHaveBeenCalledWith("serk_ap_token");
    expect(api.extensionApprovalApprove).not.toHaveBeenCalled();
  });

  const sessionCreatedAt = Date.UTC(2026, 11, 1, 9, 30);
  const change: ExtensionApprovalLookup = {
    ...lookup,
    kind: "scope_change",
    vault_ids: ["vlt_new", "vlt_kept"],
    current_vault_ids: ["vlt_old", "vlt_kept"],
    session_created_at: sessionCreatedAt,
  };
  const changeNames = new Map<string, string | null>([["vlt_new", "新しい"], ["vlt_kept", "そのまま"], ["vlt_old", "外す"]]);

  it("Vault の変更では、追加・解除・変更なしに分けて全件を出す", async () => {
    const api = fakeApi();
    api.extensionApprovalLookup.mockResolvedValueOnce({ ...change, missing_vault_ids: ["vlt_missing"] });
    await open(api, changeNames);
    expect(screen.getByRole("heading", { name: "拡張機能で使う Vault の変更" })).toBeInTheDocument();
    expect(rows()).toEqual([
      expect.stringMatching(/^新しいVault ID vlt_new.*追加$/),
      expect.stringMatching(/^外すVault ID vlt_old.*解除$/),
      expect.stringMatching(/^そのままVault ID vlt_kept.*変更なし$/),
    ]);
    expect(screen.getByText("アカウントに無い Vault（1 件）")).toBeInTheDocument();
    expect(screen.getByText("Vault ID vlt_missing")).toBeInTheDocument();
    // デバイス名はセッションの記録から来るので「未確認」にせず、ログイン日時も出す
    expect(screen.getByText("work laptop (extension)")).not.toHaveTextContent("未確認");
    expect(screen.getByText(formatTime(sessionCreatedAt))).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "変更" }));
    expect(await screen.findByRole("heading", { name: "変更しました" })).toBeInTheDocument();
  });

  it.each([
    ["追加する Vault", "vlt_new", null],
    ["解除する Vault", "vlt_old", null],
    ["変更なしの Vault", "vlt_kept", null],
    ["アカウントに見つからない、追加する Vault", "vlt_new", undefined],
  ])("%s の名前を復号できなければ、承認できない", async (_label, id, name) => {
    const api = fakeApi();
    api.extensionApprovalLookup.mockResolvedValueOnce(change);
    const vaults = new Map(changeNames);
    if (name === undefined) vaults.delete(id);
    else vaults.set(id, name);
    await open(api, vaults);
    expect(screen.getByText("名前を復号できない Vault があるため、承認できません。")).toBeInTheDocument();
    expect(screen.getByText("（名前を確認できません）")).toBeInTheDocument();
    const button = screen.getByRole("button", { name: "変更" });
    expect(button).toBeDisabled();
    fireEvent.click(button);
    expect(get).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "拒否" })).toBeEnabled();
  });

  it("削除済みの Vault の解除は、名前が無くても承認できる", async () => {
    const api = fakeApi();
    api.extensionApprovalLookup.mockResolvedValueOnce(change);
    const vaults = new Map(changeNames);
    vaults.delete("vlt_old");
    await open(api, vaults);
    expect(screen.getByText("（削除済みの Vault）")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "変更" })).toBeEnabled();
  });

  it("同期に失敗したら削除済みとはみなさず、解除も承認できない", async () => {
    const api = fakeApi();
    api.extensionApprovalLookup.mockResolvedValueOnce(change);
    const vaults = new Map(changeNames);
    vaults.delete("vlt_old");
    await open(api, vaults, "failed");
    expect(screen.queryByText("（削除済みの Vault）")).toBeNull();
    expect(screen.getByText("（名前を確認できません）")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "変更" })).toBeDisabled();
  });

  it("［キャンセル］で閉じられる", async () => {
    const onClose = await open(fakeApi());
    fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
