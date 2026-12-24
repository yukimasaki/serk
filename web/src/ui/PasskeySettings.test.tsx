import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, type PasskeyInfo } from "../api/client";
import type { VaultSession } from "../vault/session";
import { prf_unlock_input } from "../wasm";
import { PasskeySettings } from "./PasskeySettings";

const creationOptions = {
  publicKey: {
    rp: { id: "localhost", name: "serk" },
    user: { id: "AQID", name: "a@example.com", displayName: "a@example.com" },
    challenge: "BAUG",
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
  },
};
const requestOptions = { publicKey: { challenge: "BAUG", rpId: "localhost", allowCredentials: [] } };

const codes = Array.from({ length: 10 }, (_, i) => `AAAA-BBBB-CCCC-000${i}`);

function fakeSession(passkeys: PasskeyInfo[]) {
  const api = {
    passkeys: vi.fn(async () => passkeys),
    recoveryCodesRemaining: vi.fn(async () => 10),
    passkeyRegistrationOptions: vi.fn<(authKey: string | null) => Promise<{ challenge_id: string; options: typeof creationOptions }>>(
      async () => ({ challenge_id: "c1", options: creationOptions }),
    ),
    registerPasskey: vi.fn(async () => {
      const added = { id: passkeys.length + 1, name: "Mac", created_at: 0, last_used_at: null };
      const first = passkeys.length === 0;
      passkeys.push(added);
      return { passkey: added, recovery_codes: first ? codes : undefined, revoked_sessions: first ? 2 : 0 };
    }),
    renamePasskey: vi.fn(async () => undefined),
    deletePasskey: vi.fn(async () => undefined),
    stepUpOptions: vi.fn(async () => ({ challenge_id: "s1", options: requestOptions })),
    stepUp: vi.fn(async () => undefined),
    regenerateRecoveryCodes: vi.fn(async () => codes),
  };
  const session = { api, reauthenticate: vi.fn(async () => "auth-key") };
  return { api, session: session as unknown as VaultSession & typeof session };
}

const credential = (extra: Record<string, unknown>) => ({
  id: "AQI",
  rawId: new Uint8Array([1, 2]).buffer,
  type: "public-key",
  getClientExtensionResults: () => ({ prf: { enabled: true } }),
  ...extra,
});

beforeEach(() => {
  vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      create: vi.fn(async () =>
        credential({ response: { clientDataJSON: new ArrayBuffer(1), attestationObject: new ArrayBuffer(2) } }),
      ),
      get: vi.fn(async () =>
        credential({
          response: {
            clientDataJSON: new ArrayBuffer(1),
            authenticatorData: new ArrayBuffer(2),
            signature: new ArrayBuffer(3),
            userHandle: null,
          },
        }),
      ),
    },
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("PasskeySettings", () => {
  it("最初のパスキーは、マスターパスワードと Secret Key で照らし直して登録し、復旧コードを一度だけ出す", async () => {
    const { api, session } = fakeSession([]);
    render(<PasskeySettings session={session} />);
    fireEvent.click(await screen.findByRole("button", { name: "パスキーを追加" }));
    fireEvent.change(screen.getByLabelText("マスターパスワード"), { target: { value: "correct horse battery" } });
    fireEvent.change(screen.getByLabelText("Secret Key"), { target: { value: "AAAAA" } });
    fireEvent.click(screen.getByRole("button", { name: "登録" }));
    const confirm = screen.getByRole("alertdialog", { name: "ほかのデバイスをログアウトしますか？" });
    expect(session.reauthenticate).not.toHaveBeenCalled();
    fireEvent.click(within(confirm).getByRole("button", { name: "登録してログアウト" }));

    const section = await screen.findByRole("region", { name: "復旧コード" });
    expect(within(section).getAllByRole("listitem")).toHaveLength(10);
    expect(session.reauthenticate).toHaveBeenCalledWith("correct horse battery", "AAAAA");
    expect(api.passkeyRegistrationOptions).toHaveBeenCalledWith("auth-key");
    // 登録で PRF を求める（serk-wasm の PRF の入力、ADR 0017 の 3・#205）。返った PRF の値は本文に入れない。
    const created = vi.mocked(navigator.credentials.create).mock.calls[0]![0] as CredentialCreationOptions;
    const prf = (created.publicKey!.extensions as { prf: { eval: { first: ArrayBuffer } } }).prf;
    expect(new Uint8Array(prf.eval.first)).toEqual(prf_unlock_input());
    expect(JSON.stringify(api.registerPasskey.mock.calls)).not.toContain("prf");
    const done = within(section).getByRole("button", { name: "完了" });
    expect(done).toBeDisabled();
    fireEvent.click(within(section).getByRole("checkbox", { name: "復旧コードを保管しました" }));
    fireEvent.click(done);
    expect(await screen.findByText("残り 10 個")).toBeInTheDocument();
    expect(screen.queryByText(codes[0]!)).not.toBeInTheDocument();
  });

  it("2 つ目からは step-up してから登録する", async () => {
    const { api, session } = fakeSession([{ id: 1, name: "Windows Hello", created_at: 0, last_used_at: null }]);
    api.passkeyRegistrationOptions.mockRejectedValueOnce(new ApiError(403, { error: "step_up_required" }));
    render(<PasskeySettings session={session} />);
    fireEvent.click(await screen.findByRole("button", { name: "パスキーを追加" }));
    expect(screen.queryByLabelText("マスターパスワード")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "登録" }));
    await screen.findByRole("button", { name: "パスキーを追加" });
    expect(api.stepUp).toHaveBeenCalledTimes(1);
    expect(api.passkeyRegistrationOptions).toHaveBeenLastCalledWith(null);
    expect(api.registerPasskey).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(api.registerPasskey.mock.calls)).not.toContain("prf");
  });

  it("パスキーで確認できなければ、復旧コードでログインし直す操作を出す", async () => {
    const { api, session } = fakeSession([
      { id: 1, name: "Windows Hello", created_at: 0, last_used_at: null },
      { id: 2, name: "iPhone", created_at: 0, last_used_at: null },
    ]);
    api.deletePasskey.mockRejectedValueOnce(new ApiError(403, { error: "step_up_required" }));
    // この端末にパスキーが無い（ブラウザが NotAllowedError を返す）。
    vi.mocked(navigator.credentials.get).mockRejectedValueOnce(new DOMException("no passkey", "NotAllowedError"));
    const onRelogin = vi.fn();
    render(<PasskeySettings session={session} onRelogin={onRelogin} />);
    fireEvent.click((await screen.findAllByRole("button", { name: "削除" }))[0]!);
    fireEvent.click(within(screen.getByRole("alertdialog")).getByRole("button", { name: "パスキーを削除" }));
    expect(await screen.findByText("パスキーで確認できませんでした。")).toBeInTheDocument();
    expect(api.deletePasskey).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "復旧コードでログイン" }));
    expect(onRelogin).toHaveBeenCalledTimes(1);
  });

  it("最後のパスキーの削除では、2 段階認証をオフにするかを確かめる", async () => {
    const { api, session } = fakeSession([{ id: 1, name: "Windows Hello", created_at: 0, last_used_at: null }]);
    render(<PasskeySettings session={session} />);
    fireEvent.click(await screen.findByRole("button", { name: "削除" }));
    const confirm = screen.getByRole("alertdialog", { name: "2 段階認証をオフにしますか？" });
    fireEvent.click(within(confirm).getByRole("button", { name: "パスキーを削除" }));
    await vi.waitFor(() => expect(api.deletePasskey).toHaveBeenCalledWith(1, null));
  });
});
