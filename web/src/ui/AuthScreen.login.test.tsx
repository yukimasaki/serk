/**
 * ログインの画面（#227 の案 B）：メールアドレスが先の 2 画面、ロック解除が無効なパスキー（`prf_not_enabled`）、
 * 前と違うアカウント（ADR 0016 の 3-3 の `changed`、#226）。
 */
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { ApiClient } from "../api/client";
import { toBase64Url } from "../lib/encoding";
import { saveDeviceAccount } from "../lib/deviceAccount";
import { resetSettingsForTest } from "../lib/settings";
import { FakeServer } from "../test/fakeServer";
import { ACCOUNT_CHANGED, WEB_MARKERS_KEY } from "../vault/accountRecords";
import { PRF_NOT_ENABLED, VaultSession, newSecretKey, registerAccount } from "../vault/session";
import { loadWasm } from "../wasm";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery";

let server: FakeServer;

beforeEach(() => {
  server = new FakeServer();
  server.install();
  localStorage.clear();
  resetSettingsForTest();
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function type(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

/** PRF の値を返す認証器。 */
function stubAuthenticator() {
  vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
  const id = new Uint8Array(16).fill(7);
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      get: vi.fn(async () => {
        const first = new Uint8Array(32).fill(9).buffer;
        return {
          id: toBase64Url(id),
          rawId: id.slice().buffer,
          type: "public-key",
          response: {
            clientDataJSON: new ArrayBuffer(1),
            authenticatorData: new ArrayBuffer(2),
            signature: new ArrayBuffer(3),
            userHandle: new ArrayBuffer(4),
          },
          getClientExtensionResults: () => ({ prf: { results: { first } } }),
        };
      }),
    },
  });
}

async function register(): Promise<string> {
  await loadWasm();
  const secretKey = newSecretKey();
  await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
  return secretKey;
}

describe("ログインの画面（#227）", () => {
  it("1 画面目はメールアドレスと［次へ］、2 画面目でマスターパスワードと Secret Key を入れる", async () => {
    const secretKey = await register();
    render(<App />);
    expect(screen.getByRole("heading", { name: "ログイン" })).toBeInTheDocument();
    expect(screen.queryByLabelText("マスターパスワード")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "パスキーでログイン" })).toBeInTheDocument();
    // 忘れた場合の案内は、メールアドレスを入れずに開ける（枠の下）。
    expect(screen.getByRole("link", { name: "マスターパスワードを忘れた場合" })).toBeInTheDocument();
    // メールアドレスが空なら進まない。
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(screen.queryByLabelText("マスターパスワード")).not.toBeInTheDocument();

    type("メールアドレス", EMAIL);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(screen.getByText(EMAIL)).toBeInTheDocument();
    expect(screen.getByLabelText("マスターパスワード")).toHaveFocus();
    expect(screen.getByRole("link", { name: "マスターパスワードを忘れた場合" })).toBeInTheDocument();
    // パスキーのボタンは 1 画面目にだけ出す。
    expect(screen.queryByRole("button", { name: "パスキーでログイン" })).not.toBeInTheDocument();
    // まだ保存していないので、「⋮」に削除は無い。
    fireEvent.click(screen.getByRole("button", { name: "アカウントのメニュー" }));
    expect(screen.queryByRole("menuitem", { name: "このデバイスから削除" })).not.toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();

    type("マスターパスワード", PASSWORD);
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });
  });

  it("［別のアカウントでログイン］で、入れたメールアドレスのまま 1 画面目に戻る", async () => {
    render(<App />);
    type("メールアドレス", EMAIL);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    fireEvent.click(screen.getByRole("button", { name: "アカウントのメニュー" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "別のアカウントでログイン" }));
    expect(screen.getByLabelText("メールアドレス")).toHaveValue(EMAIL);
    expect(screen.queryByLabelText("マスターパスワード")).not.toBeInTheDocument();
  });

  it("保存したアカウントがあれば 2 画面目から始め、パスキーのボタンも出す", async () => {
    const secretKey = await register();
    await act(async () => {
      await saveDeviceAccount(EMAIL, secretKey);
    });
    render(<App />);
    expect(screen.getByText(EMAIL)).toBeInTheDocument();
    expect(screen.queryByLabelText("メールアドレス")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Secret Key")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "パスキーでログイン" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "アカウントのメニュー" }));
    const first = await screen.findByRole("menuitem", { name: "別のアカウントでログイン" });
    const second = screen.getByRole("menuitem", { name: "このデバイスから削除" });
    // 矢印キーで項目を移る。
    act(() => first.focus());
    fireEvent.keyDown(first, { key: "ArrowDown" });
    await vi.waitFor(() => expect(second).toHaveFocus());
  });

  it("ロック解除が無効なパスキーなら、［マスターパスワードでログイン］でメールアドレスの欄に移る", async () => {
    stubAuthenticator();
    server.prfNotEnabled = true;
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "パスキーでログイン" }));
    const alert = await screen.findByText(PRF_NOT_ENABLED);
    expect(alert).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "マスターパスワードでログイン" }));
    expect(screen.queryByText(PRF_NOT_ENABLED)).not.toBeInTheDocument();
    expect(screen.getByLabelText("メールアドレス")).toHaveFocus();
  });

  it("2 段階認証の画面は、見出しとアカウントと［パスキーを使用］を出す", async () => {
    const secretKey = await register();
    server.recoveryCodes.set(EMAIL, new Set(["AAAA-BBBB-CCCC-DDDD"]));
    render(<App />);
    type("メールアドレス", EMAIL);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    type("マスターパスワード", PASSWORD);
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    expect(await screen.findByRole("heading", { name: "2 段階認証" })).toBeInTheDocument();
    expect(screen.getByText(EMAIL)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "パスキーを使用" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "復旧コードを使用" })).toBeInTheDocument();
  });
});

describe("前と違うアカウント（ADR 0016 の 3-3、#226）", () => {
  beforeEach(() => {
    server.accountApi = true;
  });

  it("このブラウザで初めてのアカウントは、確かめずにログインする", async () => {
    const secretKey = await register();
    localStorage.setItem(WEB_MARKERS_KEY, JSON.stringify({ v: 1, ids: ["other"], pairs: {} }));
    render(<App />);
    type("メールアドレス", EMAIL);
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    type("マスターパスワード", PASSWORD);
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });
  });

  it("聞かずに止めて文と［このデバイスから削除］を出し、削除のあとはログインし直せる", async () => {
    const secretKey = await register();
    await act(async () => {
      const session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
      await session.logout();
      await saveDeviceAccount(EMAIL, secretKey);
    });
    // アカウントを消して、同じメールアドレスで作り直したことにする（account_id が変わる）。
    server.user(EMAIL).accountId = "acct-recreated";
    render(<App />);
    type("マスターパスワード", PASSWORD);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    const alert = (await screen.findByText(ACCOUNT_CHANGED)).closest('[role="alert"]') as HTMLElement;
    // 削除の対象のメールアドレスを、文と一緒に出す。
    expect(alert).toHaveTextContent(EMAIL);
    expect(screen.queryByRole("button", { name: "新規 Vault" })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "このデバイスから削除" }));
    expect(await screen.findByLabelText("メールアドレス")).toHaveValue(EMAIL);
    expect(screen.queryByText(ACCOUNT_CHANGED, { exact: false })).not.toBeInTheDocument();
    expect(localStorage.getItem("serk.deviceAccount")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    type("マスターパスワード", PASSWORD);
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });
  });

  it("削除が途中で失敗したら、対象と［このデバイスから削除］を残してエラーを出し、押し直せる", async () => {
    const secretKey = await register();
    await act(async () => {
      const session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
      await session.logout();
      await saveDeviceAccount(EMAIL, secretKey);
    });
    server.user(EMAIL).accountId = "acct-recreated";
    render(<App />);
    type("マスターパスワード", PASSWORD);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByText(ACCOUNT_CHANGED);
    // 保存した Secret Key の削除だけが失敗する（組と基準は消えたあと）。
    const real = Storage.prototype.removeItem;
    let failOnce = true;
    vi.spyOn(Storage.prototype, "removeItem").mockImplementation(function (this: Storage, key: string) {
      if (key === "serk.deviceAccount" && failOnce) {
        failOnce = false;
        throw new DOMException("denied", "SecurityError");
      }
      real.call(this, key);
    });
    fireEvent.click(screen.getByRole("button", { name: "このデバイスから削除" }));
    expect(await screen.findByText("このデバイスから削除できませんでした。")).toBeInTheDocument();
    expect(screen.getByText(ACCOUNT_CHANGED)).toBeInTheDocument();
    expect(localStorage.getItem("serk.deviceAccount")).not.toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "このデバイスから削除" }));
    expect(await screen.findByLabelText("メールアドレス")).toHaveValue(EMAIL);
    expect(screen.queryByText("このデバイスから削除できませんでした。")).not.toBeInTheDocument();
    expect(localStorage.getItem("serk.deviceAccount")).toBeNull();
  });
});
