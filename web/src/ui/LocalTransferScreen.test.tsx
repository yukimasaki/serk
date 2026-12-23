import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { VaultSession } from "../vault/session";
import { LocalTransferScreen } from "./LocalTransferScreen";

function open(extension: boolean | null) {
  const offer = { request: { request_id: "AAAAAAAAAAAAAAAAAAAAAA" } };
  const submitLocalVault = vi.fn(async () => {});
  const session = { localVaultOffer: async () => ({ offer, vaultName: "移行先", extension }), submitLocalVault };
  render(<LocalTransferScreen session={session as unknown as VaultSession} requestId="AAAAAAAAAAAAAAAAAAAAAA" onClose={() => {}} />);
  fireEvent.click(screen.getByRole("button", { name: "預託する Vault を確認" }));
  return { offer, submitLocalVault };
}

describe("Vault の鍵を預ける画面", () => {
  it.each([[true, "ブラウザ拡張：使用できます"], [false, "ブラウザ拡張：使用できません"]])("Vault の名前と、拡張に出せるか（%s）を出してから預ける", async (extension, text) => {
    const { offer, submitLocalVault } = open(extension);
    expect(await screen.findByText("移行先")).toBeInTheDocument();
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(submitLocalVault).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "鍵を預ける" }));
    expect(await screen.findByRole("status")).toBeInTheDocument();
    expect(submitLocalVault).toHaveBeenCalledExactlyOnceWith(offer);
  });

  it("対称ラップの Vault では、拡張の行を出さない", async () => {
    open(null);
    expect(await screen.findByText("移行先")).toBeInTheDocument();
    expect(screen.queryByText(/ブラウザ拡張/)).toBeNull();
  });
});
