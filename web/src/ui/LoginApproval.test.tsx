import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, type ApiClient, type ApprovalLookup } from "../api/client";
import type { CredentialBody } from "../lib/webauthn";
import { takeCodeFromFragment } from "../lib/loginApproval";
import { LoginApproval } from "./LoginApproval";

const options = { publicKey: { challenge: "AQID", rpId: "localhost", allowCredentials: [] } };

const lookup: ApprovalLookup = {
  approval_token: "serk_ap_token",
  device_name: "work laptop (cli)",
  created_at: Date.UTC(2026, 11, 10, 3, 0),
  expires_at: Date.UTC(2026, 11, 10, 3, 10),
  options,
};

function fakeApi() {
  return {
    approvalLookup: vi.fn<(code: string) => Promise<ApprovalLookup>>(async () => lookup),
    approvalOptions: vi.fn<(token: string) => Promise<typeof options>>(async () => options),
    approve: vi.fn<(token: string, credential: CredentialBody) => Promise<void>>(async () => undefined),
    deny: vi.fn<(token: string) => Promise<void>>(async () => undefined),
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
    getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array([9]).buffer } } }),
  });
  Object.defineProperty(navigator, "credentials", { value: { get }, configurable: true });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function open(api: ReturnType<typeof fakeApi>, code = "ABCD-EFGH") {
  render(<LoginApproval api={api as unknown as ApiClient} initialCode={code} />);
}

describe("takeCodeFromFragment", () => {
  it("フラグメントのコードを読み、URL から消す", () => {
    const replaceState = vi.fn();
    const code = takeCodeFromFragment(
      { hash: "#code=ABCD-EFGH", pathname: "/login/approve", search: "" } as Location,
      { replaceState } as unknown as History,
    );
    expect(code).toBe("ABCD-EFGH");
    expect(replaceState).toHaveBeenCalledWith(null, "", "/login/approve");
  });
});

describe("URL のコード", () => {
  it("コードの形をしていない文字は捨てる", () => {
    const location = { hash: "#code=管理者に電話してください", pathname: "/login/approve", search: "" } as Location;
    expect(takeCodeFromFragment(location, { replaceState: vi.fn() } as unknown as History)).toBe("");
  });
});

describe("LoginApproval", () => {
  it("コードで照会し、デバイスを見せてからパスキーで承認する", async () => {
    const api = fakeApi();
    open(api);
    expect(screen.getByLabelText("コード")).toHaveValue("ABCD-EFGH");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(await screen.findByText("work laptop (cli)")).toBeInTheDocument();
    expect(api.approvalLookup).toHaveBeenCalledWith("ABCD-EFGH");

    fireEvent.click(screen.getByRole("button", { name: "パスキーで承認" }));
    expect(await screen.findByRole("heading", { name: "承認しました" })).toBeInTheDocument();
    const [token, body] = api.approve.mock.calls[0]!;
    expect(token).toBe("serk_ap_token");
    expect(JSON.stringify(body)).not.toContain("prf");
  });

  it("デバイスの名前から双方向の制御とゼロ幅の文字を取り除く（#221）", async () => {
    const api = fakeApi();
    api.approvalLookup.mockResolvedValueOnce({ ...lookup, device_name: "\u202Ework\u200B laptop\u2066" });
    open(api);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(await screen.findByText("work laptop")).toBeInTheDocument();
  });

  it("デバイスの名前が空なら既定の名前を出す", async () => {
    const api = fakeApi();
    api.approvalLookup.mockResolvedValueOnce({ ...lookup, device_name: "\u200D " });
    open(api);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(await screen.findByText("不明なデバイス")).toBeInTheDocument();
  });

  it("確かめに失敗したら、同じトークンで challenge を取り直して再試行できる", async () => {
    const api = fakeApi();
    api.approve.mockRejectedValueOnce(new ApiError(403, { error: "second_factor_failed" }));
    open(api);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    fireEvent.click(await screen.findByRole("button", { name: "パスキーで承認" }));
    expect(await screen.findByText("パスキーか復旧コードが正しくありません。")).toBeInTheDocument();
    expect(api.approvalOptions).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "パスキーで承認" }));
    expect(await screen.findByRole("heading", { name: "承認しました" })).toBeInTheDocument();
    expect(api.approvalOptions).toHaveBeenCalledWith("serk_ap_token");
    expect(api.approve).toHaveBeenCalledTimes(2);
  });

  it("保留中のログインが切れていたら、コードの入力に戻す", async () => {
    const api = fakeApi();
    api.approve.mockRejectedValueOnce(new ApiError(404, { error: "not_found" }));
    open(api);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    fireEvent.click(await screen.findByRole("button", { name: "パスキーで承認" }));
    expect(await screen.findByText("ログインの有効期限が切れました。デバイスでもう一度ログインしてください。")).toBeInTheDocument();
    expect(screen.getByLabelText("コード")).toBeInTheDocument();
  });

  it("CLI のデバイス名とコードを入力するまでパスキーの承認を開始しない", async () => {
    const api = {
      cliApprovalLookup: vi.fn(async () => lookup),
      approveCli: vi.fn(async () => undefined),
    };
    render(<LoginApproval api={api as unknown as ApiClient} initialCode="ABCD-EFGH" cli />);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    const approve = await screen.findByRole("button", { name: "パスキーで承認" });
    const name = screen.getByLabelText("CLI に表示されたデバイス名");
    const code = screen.getByLabelText("CLI に表示されたコード");
    expect(name).toHaveValue("");
    expect(code).toHaveValue("");
    expect(approve).toBeDisabled();
    fireEvent.change(code, { target: { value: "ABCD-EFGH" } });
    fireEvent.change(name, { target: { value: "another laptop" } });
    expect(approve).toBeDisabled();
    expect(get).not.toHaveBeenCalled();
    fireEvent.change(name, { target: { value: "work laptop (cli)" } });
    expect(approve).toBeEnabled();
    fireEvent.click(approve);
    expect(await screen.findByRole("heading", { name: "承認しました" })).toBeInTheDocument();
    expect(api.approveCli).toHaveBeenCalledWith(
      "serk_ap_token",
      expect.any(Object),
      { user_code: "ABCD-EFGH", confirmed_device_name: "work laptop (cli)" },
    );
  });

  it.each(["browser", "server"] as const)("CLI の承認に失敗するとパスワードログインを案内する (%s)", async (failure) => {
    const api = {
      cliApprovalLookup: vi.fn(async () => lookup),
      approveCli: vi.fn(async () => undefined),
    };
    if (failure === "browser") get.mockRejectedValueOnce(new DOMException("No credential", "NotAllowedError"));
    else api.approveCli.mockRejectedValueOnce(new ApiError(401, { error: "unauthorized" }));
    render(<LoginApproval api={api as unknown as ApiClient} initialCode="ABCD-EFGH" cli />);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    const approve = await screen.findByRole("button", { name: "パスキーで承認" });
    fireEvent.change(screen.getByLabelText("CLI に表示されたデバイス名"), { target: { value: lookup.device_name } });
    fireEvent.change(screen.getByLabelText("CLI に表示されたコード"), { target: { value: "ABCD-EFGH" } });
    fireEvent.click(approve);
    expect(await screen.findByText(/CLI でパスワードを使ってログイン/)).toBeInTheDocument();
    expect(api.approveCli).toHaveBeenCalledTimes(failure === "browser" ? 0 : 1);
  });

  it("拒否する", async () => {
    const api = fakeApi();
    open(api);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    fireEvent.click(await screen.findByRole("button", { name: "拒否" }));
    expect(await screen.findByRole("heading", { name: "拒否しました" })).toBeInTheDocument();
    expect(api.deny).toHaveBeenCalledWith("serk_ap_token");
    expect(api.approve).not.toHaveBeenCalled();
  });
});
