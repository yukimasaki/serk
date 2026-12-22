/**
 * PRF と復旧キーのラップの形式（ADR 0017 の 1、ADR 0018 の 2・3）：古い形式（v1）で今までどおり開けること、
 * 設定し直しの案内、v2 のラップが Account Key の ID に結び付いていること。
 *
 * 暗号は本物（serk-wasm）、サーバと認証器はモック。
 */
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { useSyncExternalStore } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiClient } from "../api/client";
import { startRecovery } from "../api/recovery";
import { toBase64Url } from "../lib/encoding";
import { FakeServer } from "../test/fakeServer";
import { LEGACY, installLegacyAccountKey } from "../test/legacyWraps";
import { VaultScreen } from "../ui/VaultScreen";
import { webAccountKeysKey } from "./accountRecords";
import { PRF_UNOPENED, VaultSession, newSecretKey, openRecoveryKey, recoveryAuthKey, registerAccount } from "./session";
import { emptyPayload } from "./types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "a brand new passphrase";
const TARGET = { memory_kib: 128, iterations: 1, parallelism: 1 };
const { secretKey } = LEGACY;

let server: FakeServer;

beforeEach(() => {
  localStorage.clear();
  server = new FakeServer();
  server.accountApi = true;
  server.kdfTarget = TARGET;
  server.keyHierarchyV2 = true;
  server.install();
  vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
  Object.defineProperty(navigator, "credentials", {
    configurable: true,
    value: {
      get: vi.fn(async () => ({
        id: toBase64Url(LEGACY.credentialId),
        rawId: LEGACY.credentialId.slice().buffer,
        type: "public-key",
        response: {
          clientDataJSON: new ArrayBuffer(1),
          authenticatorData: new ArrayBuffer(2),
          signature: new ArrayBuffer(3),
          userHandle: new ArrayBuffer(4),
        },
        getClientExtensionResults: () => ({ prf: { results: { first: LEGACY.prfOutput.slice().buffer } } }),
      })),
    },
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const signal = new AbortController().signal;
const user = () => server.user(EMAIL);
const login = (key: string = secretKey) => VaultSession.login(new ApiClient(), EMAIL, PASSWORD, key);
const passkeyLogin = () => VaultSession.loginWithPasskey(new ApiClient(), async () => secretKey);
const prf = () => server.prfWraps.get(EMAIL)!;

/** サーバに v1 の PRF のラップを置く。`accountKeyId` と `format` はサーバの申告。 */
function putLegacyPrf(accountKeyId: string = LEGACY.accountKeyId, format: number | null = null) {
  server.prfWraps.set(EMAIL, {
    credentialId: toBase64Url(LEGACY.credentialId), wrapped: LEGACY.prfWrap, accountKeyId, format,
  });
  // 登録したパスキーが一覧に出るようにする。
  server.recoveryCodes.set(EMAIL, new Set(["code"]));
}

async function putLegacyRecovery() {
  server.recoveryKeys.set(EMAIL, {
    id: LEGACY.recoveryKeyId,
    wrapped: LEGACY.recoveryWrap,
    accountKeyId: LEGACY.accountKeyId,
    authKey: await recoveryAuthKey({ recoveryKey: LEGACY.recoveryKey, secretKey }),
    format: null,
  });
}

/** v1 のラップを使っていたアカウント（Vault とアイテムが 1 つずつ）。 */
async function legacyAccount() {
  await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
  installLegacyAccountKey(server, EMAIL, PASSWORD);
  const session = await login();
  const vaultId = await session.createVault("開発");
  const itemId = await session.createItem(vaultId, { ...emptyPayload(), title: "GitHub" });
  const title = (s: VaultSession) => s.item(vaultId, itemId)?.payload?.title;
  return { session, title };
}

async function recoverWith(text: string, key: string) {
  const keys = { recoveryKey: text, secretKey: key };
  const api = new ApiClient();
  const started = await startRecovery(api, EMAIL, await recoveryAuthKey(keys), "test", signal);
  if (started.kind !== "verified") throw new Error("2 つ目の要素は無いはず");
  const opened = await openRecoveryKey(keys, started.material, signal, EMAIL);
  return VaultSession.recover(api, {
    email: EMAIL, password: NEW_PASSWORD, secretKey: key, ref: started.ref, material: started.material, opened, signal,
  });
}

describe("v1 のパスキーのラップ", () => {
  it("今までどおり開け、マスターパスワードで設定し直すと v2 になって案内が消える", async () => {
    const { session, title } = await legacyAccount();
    await session.logout();
    // サーバが v2 だと申告しても、開けた形式で案内を出す。
    putLegacyPrf(LEGACY.accountKeyId, 2);
    const opened = await passkeyLogin();
    expect(title(opened)).toBe("GitHub");
    expect(await opened.resetupNeeded()).toEqual({ passkey: true, recoveryKey: false });

    // マスターパスワードで確かめていない鍵からは、v2 のラップを作れない。
    await expect(opened.enablePasskeyUnlock(1, secretKey, null)).rejects.toThrow();
    expect(prf().wrapped).toBe(LEGACY.prfWrap);

    await expect(opened.reauthenticateForWrap("wrong password", secretKey)).rejects.toThrow("正しくありません");
    const authKey = await opened.reauthenticateForWrap(PASSWORD, secretKey);
    await opened.enablePasskeyUnlock(1, secretKey, authKey);
    expect(prf()).toMatchObject({ accountKeyId: LEGACY.accountKeyId, format: 2 });
    expect(prf().wrapped).not.toBe(LEGACY.prfWrap);
    expect(await opened.resetupNeeded()).toEqual({ passkey: false, recoveryKey: false });

    // このセッションのロック解除も、置き換えたラップで開く。
    opened.lock();
    await opened.unlockWithPasskey(secretKey);
    expect(title(opened)).toBe("GitHub");
    expect(await opened.resetupNeeded()).toEqual({ passkey: false, recoveryKey: false });
    const again = await passkeyLogin();
    expect(title(again)).toBe("GitHub");
    expect(await again.resetupNeeded()).toEqual({ passkey: false, recoveryKey: false });
  });

  it("サーバが嘘の ID を付けて返すと開けるが、ID の控えは進めない", async () => {
    const { session, title } = await legacyAccount();
    await session.logout();
    const storageKey = webAccountKeysKey(user().accountId);
    const before = localStorage.getItem(storageKey);
    expect(before).toContain(LEGACY.accountKeyId);
    const fake = "0".repeat(32);
    user().accountKeyId = fake;
    putLegacyPrf(fake);
    const lied = await passkeyLogin();
    lied.lock();
    await lied.unlockWithPasskey(secretKey);
    await lied.logout();
    expect(localStorage.getItem(storageKey)).toBe(before);

    user().accountKeyId = LEGACY.accountKeyId;
    putLegacyPrf();
    expect(title(await passkeyLogin())).toBe("GitHub");
  });

  it("古い Account Key のラップを今の ID で返されても、パスワードの変更で今の鍵として包み直さない", async () => {
    // golden vector の Account Key とは別の、普通のアカウント。
    await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await login();
    const { accountKeyId, wrappedAccountKey } = user();
    expect(accountKeyId).not.toBe(LEGACY.accountKeyId);
    server.accountEncryption.delete(EMAIL);
    putLegacyPrf(accountKeyId!);
    const opened = await passkeyLogin();

    await expect(opened.changePassword(PASSWORD, secretKey, NEW_PASSWORD)).rejects.toThrow("正しくありません");
    expect(server.requests.some((r) => r.path.endsWith("/account/password"))).toBe(false);
    expect(user().wrappedAccountKey).toBe(wrappedAccountKey);
  });
});

describe("v1 の復旧キーのラップ", () => {
  it("今までどおり復旧でき、作り直すと v2 になって案内が消える", async () => {
    const { session, title } = await legacyAccount();
    await putLegacyRecovery();
    expect(await session.resetupNeeded()).toEqual({ passkey: false, recoveryKey: true });
    const recovered = await recoverWith(LEGACY.recoveryKey, secretKey);
    expect(title(recovered)).toBe("GitHub");
    await recovered.prepareRecoveryKey(null, null, signal);
    expect(server.recoveryKeys.get(EMAIL)).toMatchObject({ format: 2, accountKeyId: LEGACY.accountKeyId });
    expect(await recovered.resetupNeeded()).toEqual({ passkey: false, recoveryKey: false });
  });
});

describe("v2 のラップ", () => {
  it("「今の ID ＋ 古いラップ」では開かない", async () => {
    const key = newSecretKey();
    await registerAccount(new ApiClient(), EMAIL, PASSWORD, key);
    const session = await login(key);
    await session.enablePasskeyUnlock(1, key, null);
    const { text } = await session.prepareRecoveryKey(null, { password: PASSWORD, secretKey: key }, signal);
    const oldPrf = prf();
    const oldRecovery = server.recoveryKeys.get(EMAIL)!;
    await session.beginAccountKeyRotation(PASSWORD, key, []);
    await session.continueAccountKeyRotation();

    const accountKeyId = user().accountKeyId!;
    expect(accountKeyId).not.toBe(oldPrf.accountKeyId);
    server.prfWraps.set(EMAIL, { ...oldPrf, accountKeyId });
    server.recoveryKeys.set(EMAIL, { ...oldRecovery, accountKeyId });
    await expect(VaultSession.loginWithPasskey(new ApiClient(), async () => key)).rejects.toThrow(PRF_UNOPENED);
    await expect(recoverWith(text, key)).rejects.toThrow("復旧キーか Secret Key を確認してください。");
  });
});

function Screen({ session }: { session: VaultSession }) {
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);
  return <VaultScreen session={session} snapshot={snapshot} onLogout={vi.fn()} onConfirmRestore={vi.fn()} />;
}

async function closeSettings(session: VaultSession) {
  const check = vi.spyOn(session, "resetupNeeded");
  fireEvent.click(screen.getAllByRole("button", { name: "閉じる" })[0]!);
  expect(check).toHaveBeenCalledTimes(1);
  await act(async () => {
    await check.mock.results[0]!.value;
  });
}

describe("設定し直しの案内", () => {
  it.each([
    [true, false, "パスキーでのロック解除の再設定が必要です"],
    [false, true, "復旧キーの作り直しが必要です"],
    [true, true, "パスキーでのロック解除と復旧キーの再設定が必要です"],
  ])("当たるものだけを書く（パスキー %s、復旧キー %s）", async (passkey, recoveryKey, text) => {
    const { session } = await legacyAccount();
    if (passkey) putLegacyPrf();
    if (recoveryKey) await putLegacyRecovery();
    render(<Screen session={session} />);
    expect(await screen.findByText(text)).toBeInTheDocument();
  });

  it("設定で直して閉じると消える", async () => {
    const { session } = await legacyAccount();
    putLegacyPrf();
    await putLegacyRecovery();
    render(<Screen session={session} />);
    const notice = await screen.findByText("パスキーでのロック解除と復旧キーの再設定が必要です");
    fireEvent.click(within(notice.parentElement!).getByRole("button", { name: "設定を開く" }));
    expect(screen.queryByText("パスキーでのロック解除と復旧キーの再設定が必要です")).not.toBeInTheDocument();
    const recovery = await screen.findByRole("region", { name: "復旧キー" });
    expect(recovery).toHaveTextContent("作り直しが必要");
    expect(await screen.findByText("未使用・ロック解除の再設定が必要")).toBeInTheDocument();

    // Secret Key を保存していない端末なので、マスターパスワードと一緒に入れる。
    fireEvent.click(screen.getByRole("button", { name: "ロック解除を再設定" }));
    const form = await screen.findByRole("form", { name: "ロック解除を再設定しますか？" });
    fireEvent.change(within(form).getByLabelText("マスターパスワード"), { target: { value: PASSWORD } });
    fireEvent.change(within(form).getByLabelText("Secret Key"), { target: { value: secretKey } });
    fireEvent.click(within(form).getByRole("button", { name: "再設定" }));
    expect(await screen.findByText("未使用・ロック解除")).toBeInTheDocument();
    expect(prf().format).toBe(2);

    const { id } = await session.prepareRecoveryKey(LEGACY.recoveryKeyId, { password: PASSWORD, secretKey }, signal);
    expect(server.recoveryKeys.get(EMAIL)).toMatchObject({ id, format: 2 });
    // 閉じたあとの取り直しが終わり、結果が画面に入ってから確かめる（取り直す前は、いつも案内が無い）。
    await closeSettings(session);
    expect(screen.queryByText(/再設定が必要です|作り直しが必要です/)).not.toBeInTheDocument();
  });

  it("閉じると、そのセッションのあいだは出さず、設定の行には出し続ける", async () => {
    const { session } = await legacyAccount();
    await putLegacyRecovery();
    const text = "復旧キーの作り直しが必要です";
    const { unmount } = render(<Screen session={session} />);
    const notice = await screen.findByText(text);
    fireEvent.click(within(notice.parentElement!).getByRole("button", { name: "通知を閉じる" }));
    expect(screen.queryByText(text)).not.toBeInTheDocument();
    unmount();

    // 画面を作り直しても（ロックとその解除）、取り直さない。
    const check = vi.spyOn(session, "resetupNeeded");
    render(<Screen session={session} />);
    expect(check).not.toHaveBeenCalled();
    fireEvent.click(screen.getAllByRole("button", { name: "設定" })[0]!);
    expect(await screen.findByRole("region", { name: "復旧キー" })).toHaveTextContent("作り直しが必要");

    // 次のログインでは、また出す。
    cleanup();
    render(<Screen session={await login()} />);
    expect(await screen.findByText(text)).toBeInTheDocument();
  });

  it("番号を返さない古いサーバでは出さない", async () => {
    const { session } = await legacyAccount();
    vi.spyOn(session.api, "passkeys").mockResolvedValue([
      { id: 1, name: "Windows Hello", created_at: 0, last_used_at: null, prf_enabled: true },
    ]);
    expect(await session.resetupNeeded()).toEqual({ passkey: false, recoveryKey: false });
  });
});
