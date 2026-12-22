/** サーバの復元の確認の画面（ADR 0019 の 7-1、#339）。止まった場所の入口、確認の画面、終わったあとの通知。 */
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { ApiClient } from "../api/client";
import { saveDeviceAccount } from "../lib/deviceAccount";
import { resetSettingsForTest } from "../lib/settings";
import { FakeServer } from "../test/fakeServer";
import { UnlockScreen } from "./AuthScreen";
import { backupServer } from "../test/serverBackup";
import { ACCOUNT_CHANGED } from "../vault/accountRecords";
import { KEY_SETTINGS_ROLLED_BACK } from "../vault/kdfState";
import { RESTORE_SCOPE_WIDER, RESTORE_WRONG_PASSWORD } from "../vault/serverRestore";
import { RESTORED_IN_OTHER_TAB, VaultSession, newSecretKey, registerAccount } from "../vault/session";
import { emptyPayload } from "../vault/types";

const EMAIL = "user@example.com";
const PASSWORD = "correct horse battery";
const ENTRY = "サーバの復元を確認";
const CHECK = "バックアップから復元したことを確認した";
const PASSWORD_NOTICE = "マスターパスワードも、復元した時点のものに戻っています";
const KEY_NOTICE = /アカウントの鍵が、復元した時点のものに戻っています/;

let server: FakeServer;

beforeEach(() => {
  localStorage.clear();
  resetSettingsForTest();
  server = new FakeServer();
  server.accountApi = true;
  server.kdfTarget = { memory_kib: 128, iterations: 1, parallelism: 1 };
  server.keyHierarchyV2 = true;
  server.install();
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const button = (name: string) => screen.getByRole("button", { name });
const click = (name: string) => fireEvent.click(button(name));
const records = () =>
  Object.fromEntries(Object.entries({ ...localStorage }).filter(([k]) => /^serk\.account(Keys|Revisions)\./.test(k)));

async function account() {
  const secretKey = newSecretKey();
  await registerAccount(new ApiClient(), EMAIL, PASSWORD, secretKey);
  const session = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
  const vaultId = await session.createVault("開発");
  const itemId = await session.createItem(vaultId, { ...emptyPayload(), title: "古いタイトル" });
  await saveDeviceAccount(EMAIL, secretKey, null);
  return { secretKey, session, vaultId, itemId };
}

/** アカウントの鍵を作り直す前のバックアップに戻す。 */
async function restoredAfterRotation() {
  const { secretKey, session } = await account();
  const restore = backupServer(server);
  await session.beginAccountKeyRotation(PASSWORD, secretKey, []);
  await session.continueAccountKeyRotation();
  await session.logout();
  restore();
  return secretKey;
}

/** 普通にログインして、アイテムの版だけが戻った状態で Vault の画面を開く。 */
async function openWithOldItem() {
  const { session, vaultId, itemId } = await account();
  const restore = backupServer(server);
  await session.updateItem(vaultId, itemId, { ...emptyPayload(), title: "新しいタイトル" });
  await session.logout();
  restore();
  render(<App />);
  type("マスターパスワード", PASSWORD);
  click("ログイン");
  await screen.findByText("サーバのデータが、前回の確認より古くなっています");
}

async function confirm(password = PASSWORD) {
  fireEvent.click(screen.getByRole("checkbox", { name: CHECK }));
  type("マスターパスワード", password);
  click("復元を確認");
}

describe("ログインの画面", () => {
  it("止まったときだけ入口を出し、主のボタンにはしない。チェックを入れるまで進めず、控えも変えない", async () => {
    await restoredAfterRotation();
    render(<App />);
    expect(screen.queryByRole("button", { name: ENTRY })).toBeNull();
    type("マスターパスワード", PASSWORD);
    click("ログイン");
    expect(await screen.findByRole("alert")).toHaveTextContent(KEY_SETTINGS_ROLLED_BACK);
    expect(button(ENTRY)).toHaveAttribute("type", "button");
    expect(button(ENTRY).className).not.toContain("bg-primary");
    expect(button("ログイン").className).toContain("bg-primary");

    const before = records();
    click(ENTRY);
    expect(screen.getByRole("heading", { name: ENTRY })).toHaveFocus();
    expect(screen.getByRole("listitem")).toHaveTextContent("アカウントの鍵");
    expect(screen.queryByRole("button", { name: /パスキー/ })).toBeNull();
    type("マスターパスワード", PASSWORD);
    expect(button("復元を確認")).toBeDisabled();
    const requests = server.requests.length;
    fireEvent.submit(button("復元を確認").closest("form")!);
    await Promise.resolve();
    expect(server.requests.length).toBe(requests);
    expect(records()).toEqual(before);

    click("キャンセル");
    expect(screen.getByRole("heading", { name: "ログイン" })).toBeInTheDocument();
    expect(records()).toEqual(before);
  });

  // 1 件の中で 4 回ログインを試みるので、既定の 1 秒では足りないことがある。
  const SLOW = { timeout: 5000 };
  it("違うパスワードなら確認の画面に残り、正しければログインして通知を出す", async () => {
    await restoredAfterRotation();
    render(<App />);
    type("マスターパスワード", PASSWORD);
    click("ログイン");
    fireEvent.click(await screen.findByRole("button", { name: ENTRY }, SLOW));
    await confirm("wrong password");
    expect(await screen.findByText(RESTORE_WRONG_PASSWORD, undefined, SLOW)).toBeInTheDocument();
    type("マスターパスワード", PASSWORD);
    click("復元を確認");
    expect(await screen.findByText("古いタイトル", undefined, SLOW)).toBeInTheDocument();

    expect(screen.getByText(PASSWORD_NOTICE)).toBeInTheDocument();
    const notice = screen.getByText(KEY_NOTICE).closest("[data-slot=alert]") as HTMLElement;
    // 鍵の案内は閉じられず、作り直すまで残る。
    expect(within(notice).queryByRole("button", { name: "通知を閉じる" })).toBeNull();
    click("通知を閉じる");
    expect(screen.queryByText(PASSWORD_NOTICE)).toBeNull();
    expect(screen.getByText(KEY_NOTICE)).toBeInTheDocument();

    cleanup();
    render(<App />);
    type("マスターパスワード", PASSWORD);
    click("ログイン");
    expect(await screen.findByText(KEY_NOTICE, undefined, SLOW)).toBeInTheDocument();
    expect(screen.queryByText(PASSWORD_NOTICE)).toBeNull();
    fireEvent.click(button("設定を開く"));
    expect(await screen.findByRole("heading", { name: "設定" }, SLOW)).toBeInTheDocument();
  });

  it("止まる理由が違えば、入口を出さない", async () => {
    await account();
    render(<App />);
    type("マスターパスワード", "wrong password");
    click("ログイン");
    await screen.findByRole("alert");
    expect(screen.queryByRole("button", { name: ENTRY })).toBeNull();
  });

  it("確認の途中で前と違うアカウントが返ったら、確認の画面を閉じて理由を出す", async () => {
    await restoredAfterRotation();
    render(<App />);
    type("マスターパスワード", PASSWORD);
    click("ログイン");
    fireEvent.click(await screen.findByRole("button", { name: ENTRY }));
    server.user(EMAIL).accountId = "another-account";
    await confirm();
    expect(await screen.findByText(ACCOUNT_CHANGED)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "ログイン" })).toBeInTheDocument();
    expect(button("この端末から削除")).toBeInTheDocument();
  });

  it("保存していないアカウントでは、ログインの画面で入れた Secret Key を引き継ぐ", async () => {
    const secretKey = await restoredAfterRotation();
    for (const key of Object.keys({ ...localStorage })) if (/device/i.test(key)) localStorage.removeItem(key);
    render(<App />);
    if (screen.queryByLabelText("メールアドレス")) {
      type("メールアドレス", EMAIL);
      click("次へ");
    }
    type("マスターパスワード", PASSWORD);
    type("Secret Key", secretKey);
    click("ログイン");
    fireEvent.click(await screen.findByRole("button", { name: ENTRY }));
    expect(screen.getByLabelText("Secret Key")).toHaveValue(secretKey);
    await confirm();
    expect(await screen.findByText("古いタイトル")).toBeInTheDocument();
  });
});

describe("開いているとき・ロック中", () => {
  it("開けないアイテムがある画面から確認すると、アイテムを開ける", async () => {
    await openWithOldItem();
    click(ENTRY);
    expect(screen.getByRole("listitem")).toHaveTextContent("アイテム 1 個");
    await confirm();
    expect(await screen.findByText("古いタイトル")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: ENTRY })).toBeNull();
    expect(screen.getByText(PASSWORD_NOTICE)).toBeInTheDocument();
    expect(screen.queryByText(KEY_NOTICE)).toBeNull();
  });

  it("食い違いが無ければ、Vault の画面に入口を出さない", async () => {
    await account();
    render(<App />);
    type("マスターパスワード", PASSWORD);
    click("ログイン");
    await screen.findByText("古いタイトル");
    expect(screen.queryByRole("button", { name: ENTRY })).toBeNull();
  });

  it("ロックの解除で止まったら入口を出し、確認すると開く", async () => {
    const { secretKey, session } = await account();
    await session.logout();
    render(<App />);
    type("マスターパスワード", PASSWORD);
    click("ログイン");
    await screen.findByText("古いタイトル");
    const restore = backupServer(server);
    const other = await VaultSession.login(new ApiClient(), EMAIL, PASSWORD, secretKey);
    await other.beginAccountKeyRotation(PASSWORD, secretKey, []);
    await other.continueAccountKeyRotation();
    restore();
    click("ロック");
    type("マスターパスワード", PASSWORD);
    expect(screen.queryByRole("button", { name: ENTRY })).toBeNull();
    click("ロックを解除");
    fireEvent.click(await screen.findByRole("button", { name: ENTRY }));
    await confirm();
    expect(await screen.findByText("古いタイトル")).toBeInTheDocument();
  });

  it.each([
    ["アカウントの鍵", async (s: VaultSession, key: string) => {
      await s.beginAccountKeyRotation(PASSWORD, key, []);
      await s.continueAccountKeyRotation();
    }],
    ["Vault 1 個", (s: VaultSession, _key: string, vaultId: string) => s.rotateVaultKey(vaultId)],
  ])("確認の途中で%sも古くなったら、一覧に足し、チェックとパスワードから聞き直す", async (label, rekey) => {
    const { secretKey, session, vaultId, itemId } = await account();
    const older = backupServer(server);
    await rekey(session, secretKey, vaultId);
    const restore = backupServer(server);
    await session.updateItem(vaultId, itemId, { ...emptyPayload(), title: "新しいタイトル" });
    await session.logout();
    restore();
    render(<App />);
    type("マスターパスワード", PASSWORD);
    click("ログイン");
    fireEvent.click(await screen.findByRole("button", { name: ENTRY }));
    expect(screen.getAllByRole("listitem").map((li) => li.textContent)).toEqual(["アイテム 1 個"]);
    const before = records();
    older();
    await confirm();
    expect(await screen.findByText(RESTORE_SCOPE_WIDER)).toBeInTheDocument();
    expect(records()).toEqual(before);
    expect(screen.getAllByRole("listitem").map((li) => li.textContent)).toContain(label);
    expect(screen.getByRole("checkbox", { name: CHECK })).not.toBeChecked();
    expect(screen.getByLabelText("マスターパスワード")).toHaveValue("");
    expect(button("復元を確認")).toBeDisabled();
    expect(screen.getByRole("heading", { name: ENTRY })).toHaveFocus();
    await confirm();
    expect(await screen.findByText("古いタイトル")).toBeInTheDocument();
  });

  it("巻き戻しでロックしたあと、違うパスワードを入れても入口が残る", async () => {
    const { session } = await account();
    session.lock(KEY_SETTINGS_ROLLED_BACK);
    const onConfirmRestore = vi.fn();
    render(<UnlockScreen session={session} onLogout={vi.fn()} onConfirmRestore={onConfirmRestore} />);
    type("マスターパスワード", "wrong password");
    click("ロックを解除");
    expect(await screen.findByText("マスターパスワードか Secret Key が正しくありません。")).toBeInTheDocument();
    click(ENTRY);
    expect(onConfirmRestore).toHaveBeenCalled();
  });

  it("ほかのタブが確認したら、操作を待たずにロックする", async () => {
    await openWithOldItem();
    const name = Object.keys(records()).find((k) => k.startsWith("serk.accountRevisions."))!;
    localStorage.setItem(name, JSON.stringify({ ...JSON.parse(localStorage.getItem(name)!), resets: 1 }));
    window.dispatchEvent(new StorageEvent("storage", { key: name }));
    await waitFor(() => expect(screen.getByText(RESTORED_IN_OTHER_TAB)).toBeInTheDocument());
  });
});
