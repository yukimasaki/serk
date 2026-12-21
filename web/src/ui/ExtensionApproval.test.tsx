import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type ApiClient, type ExtensionApprovalLookup } from "../api/client";
import { formatTime } from "../lib/format";
import type { CredentialBody } from "../lib/webauthn";
import { ExtensionApproval } from "./ExtensionApproval";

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

function open(
  api: ReturnType<typeof fakeApi>,
  code = "ABCD-EFGH",
  vaultNames?: Readonly<Record<string, string>>,
  requireVaultNames = false,
) {
  render(
    <ExtensionApproval
      api={api as unknown as ApiClient}
      initialCode={code}
      vaultNames={vaultNames}
      requireVaultNames={requireVaultNames}
    />,
  );
}

describe("ExtensionApproval", () => {
  it("コードで照会し、端末名（申告）・拡張 ID（申告）・Vault を出す", async () => {
    const api = fakeApi();
    open(api);
    expect(screen.getByLabelText("コード")).toHaveValue("ABCD-EFGH");
    // コードは、自分の手元の拡張から読む
    expect(screen.getByText("自分の手元の拡張に出ているコードだけを入力する。人から送られたコードを入力しない。")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "確認" }));
    expect(await screen.findByRole("heading", { name: "拡張のログインを承認" })).toBeInTheDocument();
    expect(api.extensionApprovalLookup).toHaveBeenCalledWith("ABCD-EFGH");
    expect(screen.getByText("work laptop (extension)")).toBeInTheDocument();
    expect(screen.getByText("abcdefghijklmnopqrstuvwxyzabcdef")).toBeInTheDocument();
    expect(screen.getByText("vlt_personal")).toBeInTheDocument();
    expect(screen.getByText("vlt_work")).toBeInTheDocument();
    // 承認すると、この拡張が上の Vault の暗号文を取得できることを出す
    expect(screen.getByText("この拡張は、上の Vault の暗号文を取得できます。")).toBeInTheDocument();
  });

  it("承認でパスキーを確かめ、extensionApprovalApprove を呼ぶ", async () => {
    const api = fakeApi();
    open(api);
    fireEvent.click(screen.getByRole("button", { name: "確認" }));
    fireEvent.click(await screen.findByRole("button", { name: "承認" }));
    expect(await screen.findByRole("heading", { name: "承認しました" })).toBeInTheDocument();
    expect(get).toHaveBeenCalled();
    const [token, body] = api.extensionApprovalApprove.mock.calls[0]!;
    expect(token).toBe("serk_ap_token");
    expect(body.id).toBe("AQI");
  });

  it("拒否する", async () => {
    const api = fakeApi();
    open(api);
    fireEvent.click(screen.getByRole("button", { name: "確認" }));
    fireEvent.click(await screen.findByRole("button", { name: "拒否" }));
    expect(await screen.findByRole("heading", { name: "拒否しました" })).toBeInTheDocument();
    expect(api.extensionApprovalDeny).toHaveBeenCalledWith("serk_ap_token");
    expect(api.extensionApprovalApprove).not.toHaveBeenCalled();
  });

  it("範囲の変更では、現在の範囲と変更後の範囲の両方を出す", async () => {
    const api = fakeApi();
    const sessionCreatedAt = Date.UTC(2026, 11, 1, 9, 30);
    api.extensionApprovalLookup.mockResolvedValueOnce({
      ...lookup,
      kind: "scope_change",
      vault_ids: ["vlt_new"],
      current_vault_ids: ["vlt_old"],
      missing_vault_ids: ["vlt_missing"],
      session_created_at: sessionCreatedAt,
    });
    open(api);
    fireEvent.click(screen.getByRole("button", { name: "確認" }));
    expect(await screen.findByRole("heading", { name: "拡張の範囲を変更" })).toBeInTheDocument();
    expect(screen.getByText("現在の範囲")).toBeInTheDocument();
    expect(screen.getByText("vlt_old")).toBeInTheDocument();
    expect(screen.getByText("vlt_new")).toBeInTheDocument();
    expect(screen.getByText("アカウントに無い Vault")).toBeInTheDocument();
    expect(screen.getByText("1 件")).toBeInTheDocument();
    expect(screen.getByText("vlt_missing")).toBeInTheDocument();
    // 端末名は既存のセッションから来るので「申告」にせず、ログイン日時も出す
    expect(screen.getByText("端末名")).toBeInTheDocument();
    expect(screen.queryByText("端末名（申告）")).not.toBeInTheDocument();
    expect(screen.getByText("ログイン日時")).toBeInTheDocument();
    expect(screen.getByText(formatTime(sessionCreatedAt))).toBeInTheDocument();
  });

  it("Vault の名前が分かれば「名前（ID）」で出す", async () => {
    const api = fakeApi();
    open(api, "ABCD-EFGH", { vlt_personal: "個人用" });
    fireEvent.click(screen.getByRole("button", { name: "確認" }));
    await screen.findByRole("heading", { name: "拡張のログインを承認" });
    expect(screen.getByText(/個人用/)).toHaveTextContent("個人用（vlt_personal）");
    // 名前の分からない Vault は ID だけを出す
    expect(screen.getByText("vlt_work")).toBeInTheDocument();
  });

  it("ログインの照会でも、アカウントに無い Vault は件数と一覧を出す", async () => {
    const api = fakeApi();
    api.extensionApprovalLookup.mockResolvedValueOnce({
      ...lookup,
      vault_ids: ["vlt_personal"],
      missing_vault_ids: ["vlt_gone", "vlt_also_gone"],
    });
    open(api);
    fireEvent.click(screen.getByRole("button", { name: "確認" }));
    await screen.findByRole("heading", { name: "拡張のログインを承認" });
    expect(screen.getByText("アカウントに無い Vault")).toBeInTheDocument();
    expect(screen.getByText("2 件")).toBeInTheDocument();
    expect(screen.getByText("vlt_gone")).toBeInTheDocument();
    expect(screen.getByText("vlt_also_gone")).toBeInTheDocument();
  });

  it("名前を復号できない Vault があると、承認できない", async () => {
    const api = fakeApi();
    open(api, "ABCD-EFGH", { vlt_personal: "個人用" }, true);
    fireEvent.click(screen.getByRole("button", { name: "確認" }));
    await screen.findByRole("heading", { name: "拡張のログインを承認" });
    expect(screen.getByText("名前を復号できない Vault があるため承認できません。")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "承認" })).toBeDisabled();
  });

  it("すべての Vault の名前が復号できれば、requireVaultNames でも承認できる", async () => {
    const api = fakeApi();
    open(api, "ABCD-EFGH", { vlt_personal: "個人用", vlt_work: "仕事用" }, true);
    fireEvent.click(screen.getByRole("button", { name: "確認" }));
    await screen.findByRole("heading", { name: "拡張のログインを承認" });
    expect(screen.queryByText("名前を復号できない Vault があるため承認できません。")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "承認" })).toBeEnabled();
  });

  it("Vault の ID が constructor でも、prototype の値を名前として出さない", async () => {
    const api = fakeApi();
    api.extensionApprovalLookup.mockResolvedValueOnce({
      ...lookup,
      vault_ids: ["constructor", "vlt_work"],
    });
    open(api, "ABCD-EFGH", { vlt_work: "仕事用" });
    fireEvent.click(screen.getByRole("button", { name: "確認" }));
    await screen.findByRole("heading", { name: "拡張のログインを承認" });
    // Object.prototype の constructor ではなく、Vault の ID を出す
    expect(screen.getByText("constructor")).toBeInTheDocument();
    expect(screen.getByText(/仕事用/)).toHaveTextContent("仕事用（vlt_work）");
  });

  it("onClose を渡すと、戻るで閉じられる", () => {
    const api = fakeApi();
    const onClose = vi.fn();
    render(<ExtensionApproval api={api as unknown as ApiClient} initialCode="ABCD-EFGH" onClose={onClose} />);
    fireEvent.click(screen.getByRole("button", { name: "戻る" }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
