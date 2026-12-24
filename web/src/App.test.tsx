import { StrictMode } from "react";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { ApiClient } from "./api/client";
import { resetSettingsForTest } from "./lib/settings";
import { FakeServer } from "./test/fakeServer";
import { printer } from "./ui/EmergencyKit";
import { VaultSession, newSecretKey, registerAccount } from "./vault/session";
import { emptyPayload } from "./vault/types";

let server: FakeServer;
const writeText = vi.fn<(text: string) => Promise<void>>(async () => undefined);

beforeEach(() => {
  server = new FakeServer();
  server.install();
  Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
  writeText.mockClear();
  localStorage.clear();
  resetSettingsForTest();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function type(label: string | RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

/** ログインの 1 画面目でメールアドレスを入れ、［次へ］で 2 画面目に進む。 */
function enterEmail(email: string) {
  type("メールアドレス", email);
  fireEvent.click(screen.getByRole("button", { name: "次へ" }));
}

/** アカウントの表示の「⋮」を開き、項目を選ぶ。 */
function chooseMenu(name: string) {
  fireEvent.click(screen.getByRole("button", { name: "アカウントのメニュー" }));
  fireEvent.click(screen.getByRole("menuitem", { name }));
}

/** 一覧の見出しの Vault の「⋮」を開き、項目を選ぶ。 */
function chooseVaultMenu(name: string) {
  fireEvent.click(screen.getByRole("button", { name: "Vault のメニュー" }));
  fireEvent.click(screen.getByRole("menuitem", { name }));
}

async function registerAndLogin(beforeLogin?: () => Promise<void> | void): Promise<string> {
  render(<App />);
  fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
  await screen.findByLabelText("メールアドレス");
  type("メールアドレス", "user@example.com");
  type("マスターパスワード", "correct horse battery");
  type("マスターパスワード（確認）", "correct horse battery");
  fireEvent.click(screen.getByRole("button", { name: "次へ" }));
  const secretKey = (await screen.findByTestId("secret-key")).textContent ?? "";
  expect(secretKey).toMatch(/^[A-Z2-7]{5}-/);
  fireEvent.click(screen.getByRole("checkbox", { name: "Secret Key を保管しました" }));
  fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
  await screen.findByRole("heading", { name: "アカウントを作成しました" });
  fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
  await screen.findByRole("heading", { name: "ログイン" });

  // 登録したアカウントのメールアドレスで、2 画面目から始める。
  expect(screen.getByText("user@example.com")).toBeInTheDocument();
  type("マスターパスワード", "correct horse battery");
  type("Secret Key", secretKey);
  fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
  await beforeLogin?.();
  await screen.findByRole("button", { name: "新規 Vault" });
  return secretKey;
}

describe("CLI や拡張機能から開いたログイン", () => {
  afterEach(() => window.history.replaceState(null, "", "/"));

  it("ログインとロック解除の見出しに目的を出し、URL の文字は出さない", async () => {
    window.history.replaceState(null, "", "/?local-transfer=injected-text");
    const { container } = render(<App />);
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Vault の鍵をこの PC に保存");
    expect(screen.getByText("CLI")).toBeInTheDocument();
    expect(container.textContent).not.toContain("injected-text");
  });

  it("拡張機能の承認ページは、ログインするまで確認コードの入力を出さず、URL のコードも使わない", async () => {
    window.history.replaceState(null, "", "/login/approve?flow=extension#code=ABCD-EFGH");
    render(<App extensionApproval />);
    expect(screen.getByRole("heading", { name: "拡張機能の承認" })).toBeInTheDocument();
    expect(screen.getByLabelText("メールアドレス")).toHaveValue("");
    expect(screen.queryByLabelText("確認コード")).toBeNull();
    cleanup();

    // ログインすると承認ページが開く
    const api = new ApiClient();
    const secretKey = newSecretKey();
    await registerAccount(api, "user@example.com", "correct horse battery", secretKey);
    render(<App extensionApproval />);
    enterEmail("user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    expect(await screen.findByLabelText("確認コード")).toHaveValue("");
    fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
    expect(await screen.findByRole("button", { name: "新規 Vault" })).toBeInTheDocument();
    expect(window.location.pathname).toBe("/");
    fireEvent.click(screen.getByRole("button", { name: "ロック" }));
    // 閉じたあとは、目的を出さない
    expect(await screen.findByRole("heading", { name: "ロック中" })).toBeInTheDocument();
  });
});

describe("App", () => {
  it("パスワード変更で失効したら、ログイン画面に変更日時を表示する", async () => {
    await registerAndLogin();
    const at = Date.UTC(2026, 11, 10, 12, 34, 56);
    const fetchBeforeRevocation = globalThis.fetch;
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).startsWith("/api/v1/sync?")) {
        return Promise.resolve(Response.json(
          { error: "session_revoked", reason: "password_changed", at },
          { status: 401 },
        ));
      }
      return fetchBeforeRevocation(input, init);
    }));

    fireEvent.click(screen.getByRole("button", { name: "同期" }));
    await screen.findByRole("heading", { name: "ログイン" });
    expect(screen.getByRole("alert")).toHaveTextContent(
      `${new Date(at).toLocaleString("ja-JP")} に、マスターパスワードが変更されました。`,
    );
  });

  it("トークンを取り替えられなければ、接続できないことを出してログインを残し、次の同期で続ける", async () => {
    await registerAndLogin();
    for (const kind of ["network", "server", "after"] as const) {
      server.expireAccessTokens();
      server.failNext((_m, p) => p === "/api/v1/auth/refresh", kind);
      fireEvent.click(screen.getByRole("button", { name: "同期" }));
      expect(await screen.findByText("サーバに接続できません。"), kind).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "新規 Vault" })).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "同期" }));
      await vi.waitFor(() => expect(screen.queryByText("サーバに接続できません。"), kind).toBeNull());
      expect(screen.getByRole("button", { name: "新規 Vault" })).toBeInTheDocument();
    }
  });

  it("パスキーを登録したアカウントは、復旧コードでログインを終えられる", async () => {
    server.recoveryCodes.set("user@example.com", new Set(["AAAA-BBBB-CCCC-DDDD"]));
    await registerAndLogin(async () => {
      await screen.findByRole("heading", { name: "2 段階認証" });
      expect(screen.getByRole("button", { name: "パスキーを使用" })).toBeInTheDocument();
      expect(screen.getByText("user@example.com")).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "復旧コードを使用" }));
      type("復旧コード", "ZZZZ-ZZZZ-ZZZZ-ZZZZ");
      fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
      expect(await screen.findByText("パスキーか復旧コードが正しくありません。")).toBeInTheDocument();
      type("復旧コード", "AAAA-BBBB-CCCC-DDDD");
      fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    });
    expect(server.recoveryCodes.get("user@example.com")?.size).toBe(0);
    // 復旧コードでログインしたら、設定のパスキーの節を開く（ADR 0015 の 5）。
    expect(await screen.findByRole("heading", { name: "設定" })).toBeInTheDocument();
    expect(await screen.findByText("Windows Hello")).toBeInTheDocument();
    expect(screen.getByText("残り 0 個")).toBeInTheDocument();
  });

  it("2 段階認証をキャンセルすると、ログインの画面に戻る", async () => {
    server.recoveryCodes.set("user@example.com", new Set(["AAAA-BBBB-CCCC-DDDD"]));
    await expect(
      registerAndLogin(async () => {
        await screen.findByRole("heading", { name: "2 段階認証" });
        fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
        await screen.findByText("ログインをキャンセルしました。");
        expect(screen.getByRole("heading", { name: "ログイン" })).toBeInTheDocument();
        throw new Error("stop");
      }),
    ).rejects.toThrow("stop");
  });

  it("登録・ログインして Vault とアイテムを作成し、伏せ字の切り替え・コピー・検索ができる", async () => {
    const secretKey = await registerAndLogin();

    fireEvent.click(screen.getByRole("button", { name: "新規 Vault" }));
    type("Vault 名", "開発");
    fireEvent.click(screen.getByRole("button", { name: "作成" }));
    expect(await screen.findByRole("button", { name: "開発" })).toHaveAttribute("aria-current", "page");

    fireEvent.click(screen.getByRole("button", { name: "アイテムを追加" }));
    type("タイトル", "GitHub トークン");
    type("フィールド 1 の名前", "token");
    type("フィールド 1 の値", "ghp_secret");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));

    const detail = await screen.findByRole("article");
    expect(within(detail).getByRole("heading", { name: "GitHub トークン" })).toBeInTheDocument();
    expect(within(detail).queryByText("ghp_secret")).not.toBeInTheDocument();
    expect(within(detail).getByRole("button", { name: "tokenを表示" })).toBeInTheDocument();

    fireEvent.click(within(detail).getByRole("button", { name: "tokenを表示" }));
    expect(within(detail).getByText("ghp_secret")).toBeInTheDocument();
    fireEvent.click(within(detail).getByRole("button", { name: "tokenを非表示" }));
    expect(within(detail).queryByText("ghp_secret")).not.toBeInTheDocument();

    await act(async () => {
      fireEvent.click(within(detail).getByRole("button", { name: "tokenをコピー" }));
    });
    expect(writeText).toHaveBeenCalledWith("ghp_secret");

    const list = screen.getByRole("region", { name: "アイテム" });
    type("アイテムを検索", "github");
    expect(within(list).getByText("GitHub トークン")).toBeInTheDocument();
    type("アイテムを検索", "ghp_secret");
    expect(within(list).getByText("一致するアイテムがありません")).toBeInTheDocument();
    type("アイテムを検索", "");

    // ロックすると内容が消え、ロック解除で戻る。
    fireEvent.click(screen.getByRole("button", { name: "ロック" }));
    expect(await screen.findByRole("heading", { name: "ロック中" })).toBeInTheDocument();
    expect(screen.queryByText("GitHub トークン")).not.toBeInTheDocument();
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ロックを解除" }));
    expect(await screen.findByText("GitHub トークン")).toBeInTheDocument();
  });

  it("編集・履歴からの復元・ゴミ箱からの復元ができる", async () => {
    await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "新規 Vault" }));
    type("Vault 名", "v");
    fireEvent.click(screen.getByRole("button", { name: "作成" }));
    await screen.findByRole("button", { name: "アイテムを追加" });
    fireEvent.click(screen.getByRole("button", { name: "アイテムを追加" }));
    type("タイトル", "旧タイトル");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: "旧タイトル" });

    fireEvent.click(screen.getByRole("button", { name: "編集" }));
    type("タイトル", "新タイトル");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: "新タイトル" });

    fireEvent.click(screen.getByRole("button", { name: "履歴" }));
    fireEvent.click(await screen.findByRole("button", { name: /旧タイトル/ }));
    fireEvent.click(screen.getByRole("button", { name: "このバージョンに復元" }));
    expect(await screen.findByRole("heading", { name: "旧タイトル" })).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("履歴から復元しました。");

    fireEvent.click(screen.getByRole("button", { name: "削除" }));
    await screen.findByText("ゴミ箱に移動しました。", { exact: false });
    fireEvent.click(screen.getByRole("button", { name: "ゴミ箱" }));
    fireEvent.click(await screen.findByRole("button", { name: /旧タイトル/ }));
    fireEvent.click(screen.getByRole("button", { name: "復元" }));
    await screen.findByText("復元しました。", { exact: false });
    fireEvent.click(screen.getByRole("button", { name: "v" }));
    expect(await screen.findByRole("button", { name: /旧タイトル/ })).toBeInTheDocument();
  });

  it("ログインの「このデバイスに保存」は既定でオフで、選ばなければ Secret Key を保存しない", async () => {
    await registerAndLogin();
    expect(localStorage.getItem("serk.deviceAccount")).toBeNull();
  });

  it("「このデバイスに保存」を選ぶと、次からマスターパスワードだけでログインとロックの解除ができ、設定から削除できる", async () => {
    const secretKey = await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });

    enterEmail("user@example.com");
    const remember = screen.getByRole("checkbox", { name: "このデバイスに保存" });
    expect(remember).not.toBeChecked();
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(remember);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });
    const stored = JSON.parse(localStorage.getItem("serk.deviceAccount")!) as Record<string, unknown>;
    expect(stored).toMatchObject({ v: 1, serverUrl: location.origin, email: "user@example.com" });
    expect(stored.secretKey).toHaveLength(16);
    expect(localStorage.getItem("serk.deviceAccount")).not.toContain("correct horse battery");

    // ページを読み込み直しても、マスターパスワードだけで入れる。
    cleanup();
    render(<App />);
    await screen.findByRole("heading", { name: "ログイン" });
    expect(screen.getByText("user@example.com")).toBeInTheDocument();
    expect(screen.queryByLabelText("Secret Key")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("メールアドレス")).not.toBeInTheDocument();
    type("マスターパスワード", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });

    // ロックの解除でも Secret Key を聞かない。
    fireEvent.click(screen.getByRole("button", { name: "ロック" }));
    await screen.findByRole("heading", { name: "ロック中" });
    expect(screen.queryByLabelText("Secret Key")).not.toBeInTheDocument();
    type("マスターパスワード", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "ロックを解除" }));
    await screen.findByRole("button", { name: "新規 Vault" });

    // ログアウトでは消さない。
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });
    expect(screen.getByText("user@example.com")).toBeInTheDocument();
    type("マスターパスワード", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });

    // 設定の画面から消す。確認で取り消したら消さない。
    fireEvent.click(screen.getByRole("button", { name: "設定" }));
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    fireEvent.click(await screen.findByRole("button", { name: "削除" }));
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining("user@example.com"));
    expect(localStorage.getItem("serk.deviceAccount")).not.toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "削除" }));
    expect(localStorage.getItem("serk.deviceAccount")).toBeNull();
    expect(screen.queryByRole("button", { name: "削除" })).not.toBeInTheDocument();

    // 消したあとのロックの解除では Secret Key を聞く。
    fireEvent.click(screen.getByRole("button", { name: "ロック" }));
    await screen.findByRole("heading", { name: "ロック中" });
    expect(screen.getByLabelText("Secret Key")).toBeInTheDocument();
  });

  it("保存したアカウントがあっても、［別のアカウントでログイン］で 3 つとも入力でき、保存は残す", async () => {
    const secretKey = await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });
    enterEmail("user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("checkbox", { name: "このデバイスに保存" }));
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });
    const saved = localStorage.getItem("serk.deviceAccount");

    chooseMenu("別のアカウントでログイン");
    expect(screen.getByLabelText("メールアドレス")).toBeInTheDocument();
    enterEmail("nobody@example.com");
    expect(screen.getByLabelText("Secret Key")).toBeInTheDocument();
    type("マスターパスワード", "whatever password");
    type("Secret Key", "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A");
    fireEvent.click(screen.getByRole("checkbox", { name: "このデバイスに保存" }));
    vi.spyOn(window, "confirm").mockReturnValue(true);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("いずれかが正しくありません");
    // 失敗したログインでは保存を書き換えない。
    expect(localStorage.getItem("serk.deviceAccount")).toBe(saved);

    // ［戻る］で保存したアカウントのログインに戻る。
    fireEvent.click(screen.getByRole("button", { name: "戻る" }));
    expect(screen.getByText("user@example.com")).toBeInTheDocument();
    expect(screen.queryByLabelText("Secret Key")).not.toBeInTheDocument();
    // もう一度開くと、「この端末に保存」は既定のオフに戻っている。
    chooseMenu("別のアカウントでログイン");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(screen.getByRole("checkbox", { name: "このデバイスに保存" })).not.toBeChecked();
  });

  it("ログインの画面からも、保存したアカウントをこのデバイスから削除できる", async () => {
    const secretKey = await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });
    enterEmail("user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("checkbox", { name: "このデバイスに保存" }));
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });

    vi.spyOn(window, "confirm").mockReturnValue(true);
    chooseMenu("このデバイスから削除");
    expect(await screen.findByLabelText("メールアドレス")).toBeInTheDocument();
    expect(localStorage.getItem("serk.deviceAccount")).toBeNull();
    expect(screen.queryByRole("button", { name: "戻る" })).not.toBeInTheDocument();
    enterEmail("user@example.com");
    expect(screen.getByLabelText("Secret Key")).toBeInTheDocument();
  });

  it("表示中のアカウントの保存がほかのタブで消されたら、同じアカウントのまま Secret Key を入力させる", async () => {
    const secretKey = await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });
    const { saveDeviceAccount } = await import("./lib/deviceAccount");
    await act(async () => {
      await saveDeviceAccount("user@example.com", secretKey);
    });
    cleanup();
    render(<App />);
    await screen.findByRole("heading", { name: "ログイン" });
    expect(screen.queryByLabelText("Secret Key")).not.toBeInTheDocument();
    act(() => {
      localStorage.removeItem("serk.deviceAccount");
      window.dispatchEvent(new StorageEvent("storage", { key: "serk.deviceAccount" }));
    });
    expect(screen.getByText("user@example.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "アカウントのメニュー" }));
    expect(screen.getByRole("menuitem", { name: "別のアカウントでログイン" })).toBeInTheDocument();
    expect(screen.queryByRole("menuitem", { name: "このデバイスから削除" })).not.toBeInTheDocument();
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });
  });

  it("ほかのアカウントの保存を置き換える前に確かめ、取り消したらログインしない", async () => {
    const secretKey = await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });
    const { saveDeviceAccount } = await import("./lib/deviceAccount");
    await act(async () => {
      await saveDeviceAccount("other@example.com", "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-A");
    });
    // 入力中の画面は、ほかのタブの保存では切り替わらない。
    enterEmail("user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("checkbox", { name: "このデバイスに保存" }));
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining("other@example.com"));
    expect(screen.getByRole("button", { name: "ログイン" })).toBeEnabled();
    expect(JSON.parse(localStorage.getItem("serk.deviceAccount")!)).toMatchObject({ email: "other@example.com" });
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });
    expect(JSON.parse(localStorage.getItem("serk.deviceAccount")!)).toMatchObject({ email: "user@example.com" });
  });

  it("ロックの解除では、保存した Secret Key の代わりに手で入力できる（保存は消さない）", async () => {
    const secretKey = await registerAndLogin();
    const { saveDeviceAccount } = await import("./lib/deviceAccount");
    await act(async () => {
      // 作り直す前のアカウントの、古い Secret Key が残っている。
      await saveDeviceAccount("user@example.com", "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-A");
    });
    fireEvent.click(screen.getByRole("button", { name: "ロック" }));
    await screen.findByRole("heading", { name: "ロック中" });
    type("マスターパスワード", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "ロックを解除" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Secret Key を入力" }));
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ロックを解除" }));
    await screen.findByRole("button", { name: "新規 Vault" });
    expect(localStorage.getItem("serk.deviceAccount")).not.toBeNull();
  });

  it("入力中のログインの画面は、ほかのタブで保存しても入力欄を切り替えない", async () => {
    const secretKey = await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });
    type("メールアドレス", "user@example.com");
    // ほかのタブで保存した（同じ origin の localStorage に書いて storage イベントを出す）。
    const { saveDeviceAccount } = await import("./lib/deviceAccount");
    await act(async () => {
      await saveDeviceAccount("user@example.com", secretKey);
      window.dispatchEvent(new StorageEvent("storage", { key: "serk.deviceAccount" }));
    });
    expect(screen.getByLabelText("メールアドレス")).toHaveValue("user@example.com");
    expect(screen.getByRole("button", { name: "戻る" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(screen.getByLabelText("Secret Key")).toBeInTheDocument();
  });

  it("保存したアカウントがあっても、新規登録の直後は登録したアカウントのログインの入力欄を出す", async () => {
    const secretKey = await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });
    enterEmail("user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("checkbox", { name: "このデバイスに保存" }));
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });

    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("メールアドレス");
    type("メールアドレス", "second@example.com");
    type("マスターパスワード", "correct horse battery");
    type("マスターパスワード（確認）", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    await screen.findByTestId("secret-key");
    fireEvent.click(screen.getByRole("checkbox", { name: "Secret Key を保管しました" }));
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByRole("heading", { name: "アカウントを作成しました" });
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("heading", { name: "ログイン" });
    expect(screen.getByText("second@example.com")).toBeInTheDocument();
    expect(screen.getByLabelText("Secret Key")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "戻る" })).toBeInTheDocument();
  });

  it("このデバイスに保存できなかったときは、ログインしたうえで知らせる", async () => {
    const secretKey = await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "ログアウト" }));
    await screen.findByRole("heading", { name: "ログイン" });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("quota", "QuotaExceededError");
    });
    enterEmail("user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("checkbox", { name: "このデバイスに保存" }));
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("button", { name: "新規 Vault" });
    expect(screen.getByText("このデバイスに保存できませんでした。")).toBeInTheDocument();
    expect(localStorage.getItem("serk.deviceAccount")).toBeNull();
    vi.mocked(Storage.prototype.setItem).mockRestore();
    // ロックを解除しても出し直さない。
    fireEvent.click(screen.getByRole("button", { name: "ロック" }));
    await screen.findByRole("heading", { name: "ロック中" });
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ロックを解除" }));
    await screen.findByRole("button", { name: "新規 Vault" });
    expect(screen.queryByText("このデバイスに保存できませんでした。")).not.toBeInTheDocument();
  });

  it("ログインに失敗したらエラーを表示する", async () => {
    render(<App />);
    enterEmail("nobody@example.com");
    type("マスターパスワード", "whatever password");
    type("Secret Key", "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A");
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("いずれかが正しくありません");
  });

  it("登録を閉じたサーバでは、登録の画面を開いた時点で入力欄を出さず、Secret Key を作らない", async () => {
    server.signupsAllowed = false;
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    expect(screen.getByRole("status")).toHaveTextContent("確認中…");
    expect(screen.getByRole("button", { name: "ログイン" })).toBeEnabled();
    expect(await screen.findByText("このサーバはアカウントの登録を受け付けていません。")).toBeInTheDocument();
    expect(screen.queryByLabelText("マスターパスワード")).not.toBeInTheDocument();
    expect(screen.queryByTestId("secret-key")).not.toBeInTheDocument();
    expect(server.requests.some((r) => r.path.endsWith("/auth/register"))).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    expect(await screen.findByRole("heading", { name: "ログイン" })).toBeInTheDocument();
  });

  it("招待制のサーバでは、招待コードを確認してから Secret Key を作り、同じコードで登録する", async () => {
    server.inviteOnly = true;
    server.invites.set("ABCDEFGHJKMNPQRS", { email: null, used: false });
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("招待コード");
    type("メールアドレス", "user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("マスターパスワード（確認）", "correct horse battery");
    type("招待コード", "zzzz-zzzz-zzzz-zzzz");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("招待コードが正しくありません");
    expect(screen.queryByTestId("secret-key")).not.toBeInTheDocument();

    type("招待コード", "abcd-efgh-jkmn-pqrs");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    await screen.findByTestId("secret-key");
    // コードは URL に入れず、本文で送る。
    expect(server.requests.some((r) => r.path.includes("invite"))).toBe(false);
    fireEvent.click(screen.getByRole("checkbox", { name: "Secret Key を保管しました" }));
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByRole("heading", { name: "アカウントを作成しました" });
    const sent = server.requests.find((r) => r.path.endsWith("/auth/register"))!.body as { invite_code: string };
    expect(sent.invite_code).toBe("abcd-efgh-jkmn-pqrs");
    expect(server.invites.get("ABCDEFGHJKMNPQRS")!.used).toBe(true);
  });

  it("画面を開いたあとに登録が閉じられたら、［次へ］で確かめ直して Secret Key を作らない", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("メールアドレス");
    type("メールアドレス", "user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("マスターパスワード（確認）", "correct horse battery");
    server.signupsAllowed = false;
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(await screen.findByText("このサーバはアカウントの登録を受け付けていません。")).toBeInTheDocument();
    expect(screen.queryByTestId("secret-key")).not.toBeInTheDocument();
  });

  it("［次へ］を続けて押しても、確かめと Secret Key の作成は 1 回だけ", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("メールアドレス");
    type("メールアドレス", "user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("マスターパスワード（確認）", "correct horse battery");
    const checks = () => server.requests.filter((r) => r.path.endsWith("/auth/registration-params")).length;
    const before = checks();
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(screen.getByLabelText("マスターパスワード")).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "確認中…" }));
    const shown = (await screen.findByTestId("secret-key")).textContent;
    expect(checks() - before).toBe(1);
    await act(async () => {
      await Promise.resolve();
    });
    expect(screen.getByTestId("secret-key").textContent).toBe(shown);
  });

  it("登録できるかを確かめられなかったときは、Secret Key を作らずにエラーを出す", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("メールアドレス");
    type("メールアドレス", "user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("マスターパスワード（確認）", "correct horse battery");
    server.failNext((_m, p) => p.endsWith("/auth/registration-params"), "network");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("サーバに接続できません");
    expect(screen.queryByTestId("secret-key")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(await screen.findByTestId("secret-key")).toBeInTheDocument();
  });

  it("登録の要求を送る前に失敗したときは、［戻る］で入力に戻れる", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("メールアドレス");
    type("メールアドレス", "user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("マスターパスワード（確認）", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    await screen.findByTestId("secret-key");
    fireEvent.click(screen.getByRole("checkbox", { name: "Secret Key を保管しました" }));
    server.failNext((_m, p) => p.endsWith("/auth/registration-params"), "server");
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByRole("alert");
    expect(server.requests.some((r) => r.path.endsWith("/auth/register"))).toBe(false);
    expect(screen.getByRole("button", { name: "戻る" })).toBeInTheDocument();
  });

  it("登録の完了の画面から、Secret Key の入った緊急キットを印刷できる（#165）", async () => {
    // 開発版と同じく StrictMode で描く（マウントの直後の片付けで、印刷が取り消されないこと）。
    render(
      <StrictMode>
        <App />
      </StrictMode>,
    );
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("メールアドレス");
    type("メールアドレス", "user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("マスターパスワード（確認）", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    const secretKey = (await screen.findByTestId("secret-key")).textContent ?? "";
    fireEvent.click(screen.getByRole("checkbox", { name: "Secret Key を保管しました" }));
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    // 登録の応答を待つあいだは戻れない（戻って別の Secret Key を作ると、控えと登録が食い違う）。
    expect(screen.getByRole("button", { name: "戻る" })).toBeDisabled();
    await screen.findByRole("heading", { name: "アカウントを作成しました" });

    let sheet = "";
    vi.spyOn(printer, "print").mockImplementation((frame) => {
      sheet = frame.document.querySelector(".serk-print-sheet")?.textContent ?? "";
      // 元のページには紙面を入れない。
      expect(document.body.textContent).not.toContain("serk 緊急キット");
      // Chrome と同じく、印刷の画面を閉じたら afterprint が来る。
      frame.dispatchEvent(new Event("afterprint"));
    });
    fireEvent.click(screen.getByRole("button", { name: "緊急キットを印刷" }));
    await vi.waitFor(() => expect(sheet).toContain(secretKey));
    expect(sheet).toContain("user@example.com");
    expect(sheet).toContain(window.location.origin);
    expect(sheet).not.toContain("correct horse battery");
    expect(server.requests.some((r) => JSON.stringify(r.body ?? "").includes(secretKey))).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    expect(await screen.findByRole("heading", { name: "ログイン" })).toBeInTheDocument();
  });

  it("ロックしたら、印刷の画面を閉じるのを待たずに緊急キットを取り除く（#165）", async () => {
    const secretKey = await registerAndLogin();
    vi.spyOn(printer, "print").mockImplementation((frame) => frame.dispatchEvent(new Event("beforeprint")));
    fireEvent.click(screen.getByRole("button", { name: "設定" }));
    fireEvent.click(await screen.findByRole("button", { name: "緊急キットを印刷" }));
    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "印刷" }));
    await vi.waitFor(() => expect(document.querySelector("iframe.serk-print-frame")).not.toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "ロック" }));
    await screen.findByRole("button", { name: "ロックを解除" });
    expect(document.querySelector("iframe.serk-print-frame")).toBeNull();
  });

  it("緊急キットの準備中に登録の完了の画面を離れたら、印刷しない（#165）", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("メールアドレス");
    type("メールアドレス", "user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("マスターパスワード（確認）", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    await screen.findByTestId("secret-key");
    fireEvent.click(screen.getByRole("checkbox", { name: "Secret Key を保管しました" }));
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByRole("heading", { name: "アカウントを作成しました" });
    const print = vi.spyOn(printer, "print").mockImplementation(() => {});
    fireEvent.click(screen.getByRole("button", { name: "緊急キットを印刷" }));
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByRole("heading", { name: "ログイン" });
    await new Promise((r) => setTimeout(r, 0));
    expect(print).not.toHaveBeenCalled();
    expect(document.querySelector("iframe.serk-print-frame")).toBeNull();
  });

  it("登録の前に Secret Key を表示し、応答が失われても同じ Secret Key で登録をやり直せる", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("メールアドレス");
    type("メールアドレス", "user@example.com");
    type("マスターパスワード", "correct horse battery");
    type("マスターパスワード（確認）", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    const secretKey = (await screen.findByTestId("secret-key")).textContent ?? "";
    expect(server.requests.some((r) => r.path.endsWith("/auth/register"))).toBe(false);
    expect(screen.getByRole("button", { name: "アカウントを作成" })).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: "Secret Key を保管しました" }));

    server.failNext((_m, p) => p.endsWith("/auth/register"), "after");
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("サーバに接続できません");
    expect(screen.getByTestId("secret-key")).toHaveTextContent(secretKey);
    expect(screen.queryByRole("button", { name: "戻る" })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("この Secret Key でログインできます");
    expect(screen.getByTestId("secret-key")).toHaveTextContent(secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));

    type("マスターパスワード", "correct horse battery");
    type("Secret Key", secretKey);
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    expect(await screen.findByRole("button", { name: "新規 Vault" })).toBeInTheDocument();
  });

  async function createVault(name: string) {
    fireEvent.click(screen.getByRole("button", { name: "新規 Vault" }));
    type("Vault 名", name);
    fireEvent.click(screen.getByRole("button", { name: "作成" }));
    await screen.findByRole("button", { name: "アイテムを追加" });
  }

  async function createItem(title: string, secret: string) {
    fireEvent.click(screen.getByRole("button", { name: "アイテムを追加" }));
    type("タイトル", title);
    type("フィールド 1 の名前", "password");
    type("フィールド 1 の値", secret);
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: title });
  }

  it("表示したパスワードは、別のアイテムや履歴の版に切り替えると伏せ字に戻る", async () => {
    await registerAndLogin();
    await createVault("v");
    await createItem("A", "secret-a");
    await createItem("B", "secret-b");

    fireEvent.click(screen.getByRole("button", { name: /^A/ }));
    fireEvent.click(await screen.findByRole("button", { name: "passwordを表示" }));
    expect(screen.getByText("secret-a")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /^B/ }));
    await screen.findByRole("heading", { name: "B" });
    expect(screen.queryByText("secret-b")).not.toBeInTheDocument();

    // 履歴の版を切り替えたときも伏せ字に戻る。
    for (const value of ["secret-b2", "secret-b3"]) {
      fireEvent.click(screen.getByRole("button", { name: "編集" }));
      type("フィールド 1 の値", value);
      fireEvent.click(screen.getByRole("button", { name: "保存" }));
      await screen.findByRole("button", { name: "編集" });
    }
    fireEvent.click(screen.getByRole("button", { name: "履歴" }));
    const historyButtons = within(await screen.findByRole("list", { name: "バージョンの一覧" })).getAllByRole("button");
    fireEvent.click(historyButtons[0]!);
    fireEvent.click(await screen.findByRole("button", { name: "passwordを表示" }));
    expect(screen.getByText("secret-b2")).toBeInTheDocument();
    fireEvent.click(historyButtons[1]!);
    await screen.findByRole("button", { name: "passwordを表示" });
    expect(screen.queryByText("secret-b")).not.toBeInTheDocument();
  });

  it("履歴を開いたあとにほかのデバイスで更新されたら、復元せずに知らせる", async () => {
    await registerAndLogin();
    await createVault("v");
    await createItem("A", "s1");
    fireEvent.click(screen.getByRole("button", { name: "編集" }));
    type("タイトル", "A2");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: "A2" });

    fireEvent.click(screen.getByRole("button", { name: "履歴" }));
    const rev = within(await screen.findByRole("list", { name: "バージョンの一覧" })).getAllByRole("button")[0]!;
    fireEvent.click(rev);
    const item = [...server.items.values()][0]!;
    server.bumpItem(item.vault_id, item.id);
    fireEvent.click(screen.getByRole("button", { name: "同期" }));
    await vi.waitFor(() => expect(screen.getByRole("button", { name: "同期" })).toBeEnabled());
    const puts = server.requests.filter((r) => r.method === "PUT").length;
    fireEvent.click(screen.getByRole("button", { name: "このバージョンに復元" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("ほかのデバイスで変更");
    expect(server.requests.filter((r) => r.method === "PUT")).toHaveLength(puts);
  });

  it("保存の完了で、あとから開いた別のアイテムの編集画面を閉じない", async () => {
    await registerAndLogin();
    await createVault("v");
    await createItem("A", "s1");
    await createItem("B", "s2");

    fireEvent.click(screen.getByRole("button", { name: /^A/ }));
    fireEvent.click(await screen.findByRole("button", { name: "編集" }));
    type("タイトル", "A 更新");
    const release = server.hold((m) => m === "PUT");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() => expect(server.requests.some((r) => r.method === "PUT")).toBe(true));

    fireEvent.click(screen.getByRole("button", { name: /^B/ }));
    fireEvent.click(await screen.findByRole("button", { name: "編集" }));
    type("タイトル", "B 編集中");
    await act(async () => {
      release();
    });
    await screen.findByText("保存しました。");
    expect(screen.getByLabelText("タイトル")).toHaveValue("B 編集中");
  });

  it("すべてのアイテムとタグで絞り込み、Esc で詳細を閉じ、一覧の行からパスワードをコピーする", async () => {
    await registerAndLogin();
    await createVault("個人");
    await createItem("A", "secret-a");
    await createVault("仕事");
    fireEvent.click(screen.getByRole("button", { name: "アイテムを追加" }));
    type("タイトル", "W");
    type("タグ", "db");
    fireEvent.keyDown(screen.getByLabelText("タグ"), { key: "Enter" });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: "W" });

    // すべてのアイテム：両方の Vault のアイテムが並ぶ（作成先の Vault はフォームで選べるので、新規アイテムも出す）
    const nav = screen.getByRole("navigation", { name: "Vault" });
    fireEvent.click(within(nav).getByRole("button", { name: "すべてのアイテム" }));
    const list = screen.getByRole("region", { name: "アイテム" });
    expect(within(list).getByRole("button", { name: "A" })).toBeInTheDocument();
    expect(within(list).getByRole("button", { name: "W" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "アイテムを追加" })).toBeInTheDocument();

    // タグで絞り込む
    fireEvent.click(within(nav).getByRole("button", { name: "db" }));
    expect(within(list).queryByRole("button", { name: "A" })).not.toBeInTheDocument();
    expect(within(list).getByRole("button", { name: "W" })).toBeInTheDocument();

    // 開いて、Esc で閉じる
    fireEvent.click(within(nav).getByRole("button", { name: "すべてのアイテム" }));
    fireEvent.click(within(list).getByRole("button", { name: "A" }));
    await screen.findByRole("heading", { name: "A" });
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(screen.queryByRole("article")).not.toBeInTheDocument();

    // 一覧の行からパスワードをコピーする（値は DOM に出さない）
    fireEvent.click(within(list).getByRole("button", { name: "passwordをコピー（A）" }));
    await screen.findByText("passwordをコピーしました");
    expect(writeText).toHaveBeenCalledWith("secret-a");
    expect(document.body.textContent).not.toContain("secret-a");
  });

  it("詳細を閉じる経路（閉じる・設定の閉じる・検索欄の Esc）で、フォーカスを落とさない", async () => {
    await registerAndLogin();
    await createVault("v");
    await createItem("A", "secret-a");
    const list = screen.getByRole("region", { name: "アイテム" });

    // ［閉じる］で閉じると、一覧の行にフォーカスが戻る
    fireEvent.click(screen.getByRole("button", { name: "閉じる" }));
    expect(screen.queryByRole("article")).not.toBeInTheDocument();
    await vi.waitFor(() => expect(document.activeElement).toBe(within(list).getByRole("button", { name: "A" })));

    // 設定を閉じても、一覧の行に戻る
    fireEvent.click(screen.getByRole("button", { name: "設定" }));
    const settings = await screen.findByRole("heading", { name: "設定" });
    fireEvent.click(within(settings.closest("section")!).getByRole("button", { name: "閉じる" }));
    await vi.waitFor(() => expect(document.activeElement).toBe(within(list).getByRole("button", { name: "A" })));

    // 検索欄で Esc（検索語が空のとき）を押すと詳細を閉じ、フォーカスは検索欄に残す
    fireEvent.click(within(list).getByRole("button", { name: "A" }));
    await screen.findByRole("heading", { name: "A" });
    const search = screen.getByRole("searchbox", { name: "アイテムを検索" });
    search.focus();
    // IME の変換の取り消しの Esc では閉じない
    fireEvent.keyDown(search, { key: "Escape", isComposing: true });
    expect(screen.getByRole("article")).toBeInTheDocument();
    fireEvent.keyDown(search, { key: "Escape" });
    expect(screen.queryByRole("article")).not.toBeInTheDocument();
    expect(document.activeElement).toBe(search);
  });

  it("履歴は版を押して開き、もう一度押すと閉じる。［戻る］で詳細に戻る", async () => {
    await registerAndLogin();
    await createVault("v");
    await createItem("A", "s1");
    fireEvent.click(screen.getByRole("button", { name: "編集" }));
    type("タイトル", "A2");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: "A2" });

    fireEvent.click(screen.getByRole("button", { name: "履歴" }));
    const rev = within(await screen.findByRole("list", { name: "バージョンの一覧" })).getAllByRole("button")[0]!;
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "戻る" }));
    expect(rev).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(rev);
    expect(rev).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("button", { name: "このバージョンに復元" })).toBeInTheDocument();
    fireEvent.click(rev);
    expect(screen.queryByRole("button", { name: "このバージョンに復元" })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "戻る" }));
    await screen.findByRole("heading", { name: "A2" });
  });

  it("タグは 1 つずつ扱い、カンマを含むタグも分割しない", async () => {
    await registerAndLogin();
    await createVault("v");
    fireEvent.click(screen.getByRole("button", { name: "アイテムを追加" }));
    type("タイトル", "T");
    type("タグ", "a,b");
    fireEvent.keyDown(screen.getByLabelText("タグ"), { key: "Enter" });
    type("タグ", "c");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: "T" });
    const tags = () => within(screen.getByRole("list", { name: "タグ" })).getAllByRole("listitem").map((li) => li.textContent);
    expect(tags()).toEqual(["a,b", "c"]);

    fireEvent.click(screen.getByRole("button", { name: "編集" }));
    type("タイトル", "T2");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: "T2" });
    expect(tags()).toEqual(["a,b", "c"]);
  });

  it("登録されなかったと確定した失敗（400）では、入力画面に戻ってメールアドレスを直せる", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByLabelText("メールアドレス");
    type("メールアドレス", `${"a".repeat(250)}@example.com`);
    type("マスターパスワード", "correct horse battery");
    type("マスターパスワード（確認）", "correct horse battery");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    await screen.findByTestId("secret-key");
    fireEvent.click(screen.getByRole("checkbox", { name: "Secret Key を保管しました" }));
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_email");

    fireEvent.click(screen.getByRole("button", { name: "戻る" }));
    type("メールアドレス", "user@example.com");
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    await screen.findByTestId("secret-key");
    fireEvent.click(screen.getByRole("checkbox", { name: "Secret Key を保管しました" }));
    fireEvent.click(screen.getByRole("button", { name: "アカウントを作成" }));
    await screen.findByRole("heading", { name: "アカウントを作成しました" });
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    expect(await screen.findByText("登録しました。")).toBeInTheDocument();
  });

  it("復号できないアイテムも、削除・ゴミ箱からの復元・完全削除ができる", async () => {
    await registerAndLogin();
    await createVault("v");
    await createItem("A", "s1");
    await createItem("B", "s2");
    // 別の端末が A の暗号文を壊した（B の暗号文は A の ID では復号できない）。
    const items = [...server.items.values()];
    const a = items[0]!;
    a.encrypted_payload = items[1]!.encrypted_payload;
    server.bumpItem(a.vault_id, a.id);
    fireEvent.click(screen.getByRole("button", { name: "同期" }));
    fireEvent.click(await screen.findByRole("button", { name: /復号できません/ }));
    expect(screen.getByRole("heading", { name: "（復号できません）" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "編集" })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "削除" }));
    await screen.findByText("ゴミ箱に移動しました。", { exact: false });
    fireEvent.click(screen.getByRole("button", { name: "ゴミ箱" }));
    fireEvent.click(await screen.findByRole("button", { name: /復号できません/ }));
    fireEvent.click(screen.getByRole("button", { name: "復元" }));
    await screen.findByText("復元しました。", { exact: false });
    expect(server.items.get(`${a.vault_id}/${a.id}`)!.deleted_at).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "削除" }));
    await screen.findByText("ゴミ箱に移動しました。", { exact: false });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    fireEvent.click(screen.getByRole("button", { name: "完全に削除" }));
    await screen.findByText("完全に削除しました。", { exact: false });
    expect(server.items.has(`${a.vault_id}/${a.id}`)).toBe(false);
  });

  it("保存中は編集の操作を無効にする", async () => {
    await registerAndLogin();
    await createVault("v");
    await createItem("A", "s1");
    fireEvent.click(screen.getByRole("button", { name: "編集" }));
    type("タイトル", "A2");
    const release = server.hold((m) => m === "PUT");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() => expect(screen.getByLabelText("タイトル")).toBeDisabled());
    expect(screen.getByLabelText("フィールド 1 の値")).toBeDisabled();
    expect(screen.getByRole("button", { name: "フィールドを追加" })).toBeDisabled();
    await act(async () => {
      release();
    });
    await screen.findByRole("heading", { name: "A2" });
  });
  it("操作が無いまま設定の時間（既定 15 分）がたつと自動でロックし、操作があれば延びる", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    await registerAndLogin();
    await createVault("v");
    await createItem("A", "s1");

    act(() => vi.advanceTimersByTime(14 * 60_000));
    fireEvent.keyDown(document.body, { key: "a" });
    act(() => vi.advanceTimersByTime(14 * 60_000));
    expect(screen.queryByRole("heading", { name: "ロック中" })).not.toBeInTheDocument();
    act(() => vi.advanceTimersByTime(60_000 + 1_000));
    expect(screen.getByRole("heading", { name: "ロック中" })).toBeInTheDocument();
    expect(screen.queryByText("A")).not.toBeInTheDocument();
  });

  it("自動ロックの時間を設定で変えられ、タブが隠れていたあいだも数える", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
    await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "設定" }));
    fireEvent.change(screen.getByLabelText("自動ロック"), { target: { value: "1" } });
    expect(JSON.parse(localStorage.getItem("serk.settings")!)).toMatchObject({ autoLockMinutes: 1 });

    Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
    // 隠れたタブではタイマーが止められるので、時計だけを進める。
    vi.setSystemTime(Date.now() + 61_000);
    expect(screen.queryByRole("heading", { name: "ロック中" })).not.toBeInTheDocument();
    Object.defineProperty(document, "visibilityState", { value: "visible", configurable: true });
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });
    expect(screen.getByRole("heading", { name: "ロック中" })).toBeInTheDocument();
  });

  it("コピーした値を設定の時間のあとにクリップボードから消し、ロックしたらその場で消す", async () => {
    await registerAndLogin();
    await createVault("v");
    await createItem("A", "secret-a");
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "passwordをコピー" }));
    });
    expect(writeText).toHaveBeenLastCalledWith("secret-a");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(29_000);
    });
    expect(writeText).toHaveBeenLastCalledWith("secret-a");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1_000);
    });
    expect(writeText).toHaveBeenLastCalledWith("");

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "passwordをコピー" }));
    });
    expect(writeText).toHaveBeenLastCalledWith("secret-a");
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "ロック" }));
    });
    expect(writeText).toHaveBeenLastCalledWith("");
  });

  it("Vault の名前を変え、確認のうえで中のアイテムごと削除できる", async () => {
    await registerAndLogin();
    await createVault("開発");
    await createItem("A", "s1");
    await createItem("B", "s2");
    await createVault("残す");

    fireEvent.click(screen.getByRole("button", { name: "開発" }));
    await screen.findByRole("button", { name: "Vault のメニュー" });
    chooseVaultMenu("Vault を編集");
    type("Vault 名", "本番");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    expect(await screen.findByRole("button", { name: "本番" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("status")).toHaveTextContent("Vault を更新しました。");

    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false);
    chooseVaultMenu("Vault を削除");
    await vi.waitFor(() =>
      expect(confirm).toHaveBeenCalledWith(expect.stringContaining("アイテム 2 件も削除され")),
    );
    await vi.waitFor(() => expect(screen.getByRole("button", { name: "Vault のメニュー" })).toBeEnabled());
    expect(server.requests.some((r) => r.method === "DELETE")).toBe(false);

    confirm.mockReturnValueOnce(true);
    chooseVaultMenu("Vault を削除");
    await screen.findByText("Vault を削除しました。", { exact: false });
    expect(screen.queryByRole("button", { name: "本番" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "残す" })).toHaveAttribute("aria-current", "page");
    expect(screen.queryByText("A")).not.toBeInTheDocument();
    expect(server.vaults.size).toBe(1);
  });

  it("高機密の印を作成と編集で付け外しでき、nav・見出し・一覧に印が出る。サーバには平文で渡さない", async () => {
    await registerAndLogin();
    fireEvent.click(screen.getByRole("button", { name: "新規 Vault" }));
    type("Vault 名", "本番");
    fireEvent.click(screen.getByRole("checkbox", { name: "高機密" }));
    fireEvent.click(screen.getByRole("button", { name: "作成" }));
    await screen.findByRole("button", { name: "アイテムを追加" });
    await createItem("DB", "s1");
    await createVault("開発");

    // nav の Vault の名前に「高機密」が入る（印のある Vault だけ）
    expect(screen.getByRole("button", { name: "本番（高機密）" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "開発" })).toBeInTheDocument();
    // すべてのアイテムの一覧で、行の説明に印を添える
    fireEvent.click(screen.getByRole("button", { name: "すべてのアイテム" }));
    expect(await screen.findByRole("button", { name: /DB/, description: /本番（高機密）/ })).toBeInTheDocument();
    // 見出しに印を出す
    fireEvent.click(screen.getByRole("button", { name: "本番（高機密）" }));
    const heading = await screen.findByRole("heading", { name: "本番" });
    expect(heading.parentElement).toHaveTextContent("高機密");

    // 編集で外す
    chooseVaultMenu("Vault を編集");
    const box = screen.getByRole("checkbox", { name: "高機密" });
    expect(box).toBeChecked();
    fireEvent.click(box);
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    expect(await screen.findByRole("button", { name: "本番" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("status")).toHaveTextContent("Vault を更新しました。");
    expect(screen.getByRole("heading", { name: "本番" }).parentElement).not.toHaveTextContent("高機密");

    // 印はメタデータの暗号文の中にだけあり、サーバへの要求には平文で出ない
    expect(server.requests.some((r) => JSON.stringify(r).includes("sensitive"))).toBe(false);
  });

  it("Vault の削除が 409 になったら、同期し直して知らせ、Vault は残す", async () => {
    const secretKey = await registerAndLogin();
    await createVault("v");
    const vaultId = [...server.vaults.keys()][0]!;
    const other = await VaultSession.login(new ApiClient(), "user@example.com", "correct horse battery", secretKey);
    await other.createItem(vaultId, { ...emptyPayload(), title: "ほかのデバイスで足した" });

    vi.spyOn(window, "confirm").mockReturnValue(true);
    chooseVaultMenu("Vault を削除");
    expect(await screen.findByRole("alert")).toHaveTextContent("ほかのデバイスで変更されたため、実行できませんでした。");
    expect(screen.getByRole("button", { name: /ほかのデバイスで足した/ })).toBeInTheDocument();
    expect(server.vaults.has(vaultId)).toBe(true);
  });
  it("選んでいた Vault がほかのデバイスで削除されたら、残っている Vault を表示する", async () => {
    await registerAndLogin();
    await createVault("A");
    await createVault("B");
    // 後から作った Vault が B。
    const b = [...server.vaults.values()].sort((x, y) => y.generation - x.generation)[0]!;
    expect(screen.getByRole("button", { name: "B" })).toHaveAttribute("aria-current", "page");
    server.removeVault(b.id);

    fireEvent.click(screen.getByRole("button", { name: "同期" }));
    expect(await screen.findByRole("button", { name: "A" })).toHaveAttribute("aria-current", "page");
    expect(screen.queryByRole("button", { name: "B" })).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "A" })).toBeInTheDocument();
  });
  it("名前の変更が 409 になったら、再送させずにフォームを閉じ、最新の名前を出す", async () => {
    const secretKey = await registerAndLogin();
    await createVault("開発");
    const vaultId = [...server.vaults.keys()][0]!;
    const other = await VaultSession.login(new ApiClient(), "user@example.com", "correct horse battery", secretKey);
    await other.renameVault(vaultId, "ほかのデバイスの名前");

    chooseVaultMenu("Vault を編集");
    type("Vault 名", "本番");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("ほかのデバイスで変更されたため、実行できませんでした。");
    expect(screen.queryByLabelText("Vault 名")).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "ほかのデバイスの名前" })).toBeInTheDocument();
    expect(server.requests.filter((r) => r.method === "PATCH")).toHaveLength(2);
  });

  it("クリップボードを時間で消せないブラウザでは知らせ、［クリップボードを消去］で消せる", async () => {
    await registerAndLogin();
    await createVault("v");
    await createItem("A", "secret-a");
    // 利用者の操作の外での書き込みを断るブラウザのかわり（空文字の書き込みは、ボタンを押すまで断る）。
    let allowClear = false;
    writeText.mockImplementation(async (text: string) => {
      if (text === "" && !allowClear) throw new DOMException("not allowed", "NotAllowedError");
    });
    vi.spyOn(document, "hasFocus").mockReturnValue(true);
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "passwordをコピー" }));
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    expect(screen.getByRole("alert")).toHaveTextContent("クリップボードを自動で消去できませんでした");
    fireEvent.click(screen.getByRole("button", { name: "設定" }));
    expect(screen.getByText("このブラウザでは自動で消去できません")).toBeInTheDocument();

    allowClear = true;
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "クリップボードを消去" }));
    });
    expect(writeText).toHaveBeenLastCalledWith("");
    expect(screen.queryByRole("button", { name: "クリップボードを消去" })).not.toBeInTheDocument();
    writeText.mockImplementation(async () => undefined);
  });
  it("削除の確認には、同期が追いついたあとの名前を出す", async () => {
    const secretKey = await registerAndLogin();
    await createVault("古い名前");
    const vaultId = [...server.vaults.keys()][0]!;
    const other = await VaultSession.login(new ApiClient(), "user@example.com", "correct horse battery", secretKey);
    await other.createItem(vaultId, { ...emptyPayload(), title: "足したアイテム" });
    // この端末の名前の変更は通るが、その後の同期が失敗する。そのあいだにほかの端末が名前を変える。
    server.failNext((m, p) => m === "GET" && p.endsWith("/sync"), "network");
    chooseVaultMenu("Vault を編集");
    type("Vault 名", "このデバイスの名前");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByRole("heading", { name: "このデバイスの名前" });
    await other.sync();
    await other.renameVault(vaultId, "ほかのデバイスの名前");

    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    chooseVaultMenu("Vault を削除");
    await vi.waitFor(() => expect(confirm).toHaveBeenCalled());
    expect(confirm).toHaveBeenCalledWith(
      "Vault「ほかのデバイスの名前」を削除しますか？アイテム 1 件も削除され、元に戻せません。",
    );
  });
});

describe("アカウントの鍵の再生成（ADR 0019）", () => {
  it("始める要求の結果が分からなければ、ログインの画面に戻して、ログインし直すと続けられると伝える", async () => {
    server.accountApi = true;
    server.keyHierarchyV2 = true;
    server.kdfTarget = { memory_kib: 128, iterations: 1, parallelism: 1 };
    const secretKey = await registerAndLogin();
    expect(server.user("user@example.com").keyHierarchy).toBe(2);
    fireEvent.click(screen.getByRole("button", { name: "設定" }));
    fireEvent.click(await screen.findByRole("button", { name: "再生成" }));
    const form = await screen.findByRole("form", { name: "アカウントの鍵を再生成しますか？" });
    fireEvent.change(within(form).getByLabelText("マスターパスワード"), { target: { value: "correct horse battery" } });
    fireEvent.change(within(form).getByLabelText("Secret Key"), { target: { value: secretKey } });
    server.failNext((m, p) => m === "POST" && p === "/api/v1/account/account-key/rotation", "after");
    const submit = within(form).getByRole("button", { name: "再生成" });
    await vi.waitFor(() => expect(submit).toBeEnabled());
    fireEvent.click(submit);
    expect(await screen.findByRole("heading", { name: "ログイン" })).toBeInTheDocument();
    expect(screen.getByText("再生成の状態を確認できませんでした。もう一度ログインしてください。")).toBeInTheDocument();
  });
});
