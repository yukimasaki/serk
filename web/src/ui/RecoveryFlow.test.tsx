import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ApiClient } from "../api/client";
import { ACCOUNT_CHANGED, WEB_MARKERS_KEY, webAccountKeysKey } from "../vault/accountRecords";
import { KEY_SETTINGS_ROLLED_BACK } from "../vault/kdfState";
import { generate_key_id, KdfFirstStage, parse_recovery_key, parse_secret_key } from "../wasm";
import { RemoteKeyring } from "../wasm/remoteKeyring";
import { RecoveryFlow } from "./RecoveryFlow";

const recoveryKey = "RK-6DQ5F-Q5UUW-LIO6D-JLJFT-YLI6B-4";
const secretKey = "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-4";

function enterKeys() {
  fireEvent.change(screen.getByLabelText("メールアドレス"), { target: { value: "recovery@example.com" } });
  fireEvent.change(screen.getByLabelText("復旧キー"), { target: { value: recoveryKey } });
  fireEvent.change(screen.getByLabelText("Secret Key"), { target: { value: secretKey } });
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  localStorage.removeItem(WEB_MARKERS_KEY);
});

it("ページを離れて戻ったら、入力した復旧キーと Secret Key を表示しない", async () => {
  render(<RecoveryFlow api={new ApiClient()} onBack={vi.fn()} onRecovered={vi.fn()} />);
  enterKeys();
  fireEvent(window, new Event("pagehide"));
  fireEvent(window, new PageTransitionEvent("pageshow", { persisted: true }));
  expect(screen.getByLabelText("復旧キー")).toHaveValue("");
  expect(screen.getByLabelText("Secret Key")).toHaveValue("");
});

it("2 段階認証の応答を失った試行は、キーの入力からやり直せる", async () => {
  vi.stubGlobal("fetch", vi.fn(async (path: string) => {
    if (path.endsWith("/start")) {
      return Response.json({
        recovery_id: "0123456789abcdef0123456789abcdef",
        recovery_secret: "test-session-secret",
        second_factor_required: true,
      }, { status: 202 });
    }
    return Response.json({ error: "second_factor_not_pending" }, { status: 409 });
  }));
  render(<RecoveryFlow api={new ApiClient()} onBack={vi.fn()} onRecovered={vi.fn()} />);
  enterKeys();
  fireEvent.click(screen.getByRole("button", { name: "次へ" }));
  fireEvent.click(await screen.findByRole("button", { name: "復旧コードを使用" }));
  fireEvent.change(screen.getByLabelText("復旧コード"), { target: { value: "1234-5678-90AB-CDEF" } });
  fireEvent.click(screen.getByRole("button", { name: "復旧コードで認証" }));

  expect(await screen.findByRole("alert")).toHaveTextContent("認証結果を確認できませんでした");
  expect(screen.getByLabelText("復旧キー")).toHaveValue("");
  expect(screen.getByLabelText("Secret Key")).toHaveValue("");
});

function recoveryFixture() {
  const key = parse_secret_key(secretKey);
  const recovery = parse_recovery_key(recoveryKey);
  if (!key || !recovery) throw new Error("テスト用のキーが不正です");
  const salt = new Uint8Array(16);
  const stage = KdfFirstStage.derive(new Uint8Array([1]), key, 64, 1, 1, salt);
  const keyring = stage.keyring_v1();
  try {
    const accountId = keyring.create_account_key();
    keyring.commit_account_key(accountId);
    const recoveryId = generate_key_id();
    const cost = { memory_kib: 64, iterations: 1, parallelism: 1 };
    return {
      recovery_id: generate_key_id(),
      recovery_secret: "test-session-secret",
      second_factor_required: false,
      recovery_key_id: recoveryId,
      account_key_id: accountId,
      recovery_wrapped_account_key: keyring.wrap_account_key_with_recovery(recovery, key, recoveryId),
      kdf: { ...cost, salt: "AAAAAAAAAAAAAAAAAAAAAA" },
      master_key_generation: 2,
      master_kdf_target: cost,
      master_kdf_cost: cost,
    };
  } finally {
    key.fill(0);
    recovery.fill(0);
    keyring.free();
    stage.free();
  }
}

function enterPassword() {
  const password = "a new test password";
  fireEvent.change(screen.getByLabelText("新しいマスターパスワード", { exact: true }), { target: { value: password } });
  fireEvent.change(screen.getByLabelText("新しいマスターパスワード（確認）"), { target: { value: password } });
  fireEvent.click(screen.getByRole("button", { name: "再設定" }));
}

function recoveryFetch(fixture: ReturnType<typeof recoveryFixture>) {
  return vi.fn(async (path: string) => {
    if (path.endsWith("/start")) return Response.json(fixture);
    if (path.endsWith("/complete")) {
      return Response.json({ master_key_generation: 3, session: { access_token: "access", refresh_token: "refresh" } });
    }
    if (path.endsWith("/account")) {
      return Response.json({ account_id: "account", email: "recovery@example.com", master_key_generation: 3, passkeys: 0 });
    }
    return new Response(null, { status: 204 });
  });
}

it("再設定のあと、このブラウザで初めてのアカウントは確かめずに続ける", async () => {
  const fixture = recoveryFixture();
  localStorage.setItem(WEB_MARKERS_KEY, JSON.stringify({ v: 1, ids: ["different-account"], pairs: {} }));
  const fetchMock = recoveryFetch(fixture);
  vi.stubGlobal("fetch", fetchMock);
  render(<RecoveryFlow api={new ApiClient()} onBack={vi.fn()} onRecovered={vi.fn()} />);
  enterKeys();
  fireEvent.click(screen.getByRole("button", { name: "次へ" }));
  await screen.findByRole("heading", { name: "マスターパスワードを再設定" });
  enterPassword();
  await screen.findByRole("heading", { name: "マスターパスワードを再設定しました" });
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  // 確かめで止まらず、アカウントの鍵の状態を読みに進んだ。
  expect(fetchMock.mock.calls.some(([path]) => path.includes("/account/master-kdf"))).toBe(true);
});

it("再設定のあと、サーバが鍵の階層を版 1 と返したら、止めた理由を出す", async () => {
  const fixture = recoveryFixture();
  const recordKey = webAccountKeysKey("account");
  localStorage.setItem(WEB_MARKERS_KEY, JSON.stringify({ v: 1, ids: ["account"], pairs: { "recovery@example.com": "account" } }));
  localStorage.setItem(recordKey, JSON.stringify({ v: 1, current: fixture.account_key_id, pending: null, retired: [] }));
  const respond = recoveryFetch(fixture);
  vi.stubGlobal("fetch", vi.fn(async (path: string) => path.endsWith("/account/master-kdf")
    ? Response.json({
        master_key_generation: 3, master_kdf: { ...fixture.master_kdf_cost, salt: fixture.kdf.salt }, master_kdf_target: null,
        key_hierarchy: 1, account_key_id: null, wrapped_account_key: null,
      })
    : respond(path)));
  try {
    render(<RecoveryFlow api={new ApiClient()} onBack={vi.fn()} onRecovered={vi.fn()} />);
    enterKeys();
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    await screen.findByRole("heading", { name: "マスターパスワードを再設定" });
    enterPassword();
    await screen.findByRole("heading", { name: "マスターパスワードを再設定しました" });
    expect(screen.getByRole("alert")).toHaveTextContent(KEY_SETTINGS_ROLLED_BACK);
  } finally {
    localStorage.removeItem(recordKey);
  }
});

it("再設定のあと、前と違うアカウントなら同期せずに止め、［このデバイスから削除］を出す", async () => {
  const fixture = recoveryFixture();
  localStorage.setItem(WEB_MARKERS_KEY, JSON.stringify({ v: 1, ids: ["previous"], pairs: { "recovery@example.com": "previous" } }));
  const fetchMock = recoveryFetch(fixture);
  vi.stubGlobal("fetch", fetchMock);
  const api = new ApiClient();
  render(<RecoveryFlow api={api} onBack={vi.fn()} onRecovered={vi.fn()} />);
  enterKeys();
  fireEvent.click(screen.getByRole("button", { name: "次へ" }));
  await screen.findByRole("heading", { name: "マスターパスワードを再設定" });
  enterPassword();

  await screen.findByRole("heading", { name: "マスターパスワードを再設定しました" });
  const alert = screen.getByText(ACCOUNT_CHANGED).closest('[role="alert"]') as HTMLElement;
  expect(alert).toHaveTextContent("recovery@example.com");
  expect(api.signedIn).toBe(false);
  expect(fetchMock.mock.calls.some(([path]) => path.includes("/sync"))).toBe(false);

  fireEvent.click(screen.getByRole("button", { name: "このデバイスから削除" }));
  await vi.waitFor(() => expect(screen.queryByText(ACCOUNT_CHANGED)).not.toBeInTheDocument());
  expect(localStorage.getItem(WEB_MARKERS_KEY)).not.toContain("previous");
  expect(screen.getByRole("button", { name: "ログインに戻る" })).toBeEnabled();
});

it("前に捨てたアカウントの鍵なら、復旧キーで開く前に断る", async () => {
  const fixture = recoveryFixture();
  const recordKey = webAccountKeysKey("account");
  localStorage.setItem(WEB_MARKERS_KEY, JSON.stringify({ v: 1, ids: ["account"], pairs: { "recovery@example.com": "account" } }));
  localStorage.setItem(recordKey, JSON.stringify({ v: 1, current: null, pending: null, retired: [fixture.account_key_id] }));
  vi.stubGlobal("fetch", recoveryFetch(fixture));
  const open = vi.spyOn(RemoteKeyring.prototype, "unlockAccountKeyWithRecovery");
  try {
    render(<RecoveryFlow api={new ApiClient()} onBack={vi.fn()} onRecovered={vi.fn()} />);
    enterKeys();
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(KEY_SETTINGS_ROLLED_BACK);
    expect(open).not.toHaveBeenCalled();
  } finally {
    open.mockRestore();
    localStorage.removeItem(recordKey);
  }
});

it("確定時に復旧コードが無効になったら、復旧キーの入力からやり直す", async () => {
  const fixture = recoveryFixture();
  vi.stubGlobal("fetch", vi.fn(async (path: string) => {
    if (path.endsWith("/start")) return Response.json({ ...fixture, second_factor_required: true }, { status: 202 });
    if (path.endsWith("/second-factor")) return Response.json(fixture);
    return Response.json({ error: "second_factor_failed" }, { status: 403 });
  }));
  render(<RecoveryFlow api={new ApiClient()} onBack={vi.fn()} onRecovered={vi.fn()} />);
  enterKeys();
  fireEvent.click(screen.getByRole("button", { name: "次へ" }));
  fireEvent.click(await screen.findByRole("button", { name: "復旧コードを使用" }));
  fireEvent.change(screen.getByLabelText("復旧コード"), { target: { value: "1234-5678-90AB-CDEF" } });
  fireEvent.click(screen.getByRole("button", { name: "復旧コードで認証" }));
  await screen.findByRole("heading", { name: "マスターパスワードを再設定" });
  enterPassword();

  expect(await screen.findByRole("alert")).toHaveTextContent("2 段階認証をやり直してください");
  expect(screen.getByLabelText("復旧キー")).toHaveValue("");
});

it("確定の応答が来ないときは、上限で待機を止めてログインを案内する", async () => {
  vi.useFakeTimers();
  const fixture = recoveryFixture();
  let markSent: () => void = () => undefined;
  const sent = new Promise<void>((resolve) => { markSent = resolve; });
  vi.stubGlobal("fetch", vi.fn(async (path: string, request: RequestInit) => {
    if (path.endsWith("/start")) return Response.json(fixture);
    markSent();
    return new Promise<Response>((_, reject) => {
      request.signal?.addEventListener("abort", () => reject(request.signal?.reason), { once: true });
    });
  }));
  render(<RecoveryFlow api={new ApiClient()} onBack={vi.fn()} onRecovered={vi.fn()} />);
  enterKeys();
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "次へ" }));
    await vi.advanceTimersByTimeAsync(0);
  });
  await act(async () => {
    enterPassword();
    await sent;
  });

  await act(async () => vi.advanceTimersByTimeAsync(60_000));
  expect(screen.getByRole("alert")).toHaveTextContent("新しいマスターパスワードでログインしてください");
  expect(screen.getByRole("button", { name: "ログインに戻る" })).toBeEnabled();
});
