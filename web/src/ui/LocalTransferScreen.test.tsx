import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { VaultSession } from "../vault/session";
import { LocalTransferScreen } from "./LocalTransferScreen";

function open(extension: boolean | null) {
  const offer = { request: { request_id: "AAAAAAAAAAAAAAAAAAAAAA" } };
  const submitLocalVault = vi.fn(async () => {});
  const session = { localVaultOffer: async () => ({ offer, vaultId: "AAAABBBBCCCC", vaultName: "移行先", extension }), submitLocalVault };
  render(<LocalTransferScreen session={session as unknown as VaultSession} requestId="AAAAAAAAAAAAAAAAAAAAAA" onClose={() => {}} />);
  return { offer, submitLocalVault };
}

describe("Vault の鍵を保存する画面", () => {
  it.each([[true, "拡張機能：使用できます"], [false, "拡張機能：使用できません"]])("Vault の名前・ID と、拡張機能で使えるか（%s）を出し、［保存］で送る", async (extension, text) => {
    const { offer, submitLocalVault } = open(extension);
    expect(await screen.findByText("移行先")).toBeInTheDocument();
    expect(screen.getByText("Vault ID AAAABBBBCCCC")).toBeInTheDocument();
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(submitLocalVault).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Windows Hello で承認してください");
    expect(submitLocalVault).toHaveBeenCalledExactlyOnceWith(offer);
  });

  it("対称ラップの Vault では、拡張の行を出さない", async () => {
    open(null);
    expect(await screen.findByText("移行先")).toBeInTheDocument();
    expect(screen.queryByText(/拡張機能/)).toBeNull();
  });
});
