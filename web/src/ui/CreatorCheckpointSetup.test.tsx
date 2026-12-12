import { StrictMode } from "react";
import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { VaultSession } from "../vault/session";
import { CreatorCheckpointSetup } from "./CreatorCheckpointSetup";

const requestId = "AAAAAAAAAAAAAAAAAAAAAA";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("確認値の登録画面", () => {
  it("Windows サービスの要求があれば、画面を表示した時点でパスキー認証に進む", async () => {
    const offer = { request: {
      request_id: requestId,
      scope: { origin: window.location.origin, subject: { purpose: "creator_checkpoint" } },
    } };
    const sendMessage = vi.fn(async () => ({ ok: true, result: { offer } }));
    vi.stubGlobal("chrome", { runtime: { sendMessage } });
    const sendCreatorCheckpoint = vi.fn(async () => {});
    const logout = vi.fn(async () => {});
    const login = vi.spyOn(VaultSession, "loginWithPasskey")
      .mockResolvedValue({ sendCreatorCheckpoint, logout } as unknown as VaultSession);
    render(<StrictMode><CreatorCheckpointSetup requestId={requestId} /></StrictMode>);

    expect(await screen.findByText("登録しました。")).toBeInTheDocument();
    expect(sendMessage).toHaveBeenCalledTimes(1);
    expect(login).toHaveBeenCalledTimes(1);
    expect(sendCreatorCheckpoint).toHaveBeenCalledExactlyOnceWith(offer);
    expect(logout).toHaveBeenCalledTimes(1);
  });

  it("Windows サービスの要求を確認できなければ、パスキー認証を始めない", async () => {
    vi.stubGlobal("chrome", { runtime: { sendMessage: async () => ({ ok: true, result: {} }) } });
    const login = vi.spyOn(VaultSession, "loginWithPasskey");
    render(<CreatorCheckpointSetup requestId={requestId} />);

    expect(await screen.findByText("Windows サービスの要求を確認できません。")).toBeInTheDocument();
    expect(login).not.toHaveBeenCalled();
  });
});
