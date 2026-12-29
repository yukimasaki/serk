// @vitest-environment jsdom
/** サーバの復元の確認の入口・画面・案内（ADR 0019 の 7-1、#339）。 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { KEY_SETTINGS_ROLLED_BACK } from "@web/vault/kdfState";
import { ACCOUNT_KEY_SCOPE, RESTORE_SCOPE_WIDER, RESTORE_WRONG_PASSWORD, type RestoreScope } from "@web/vault/serverRestore";
import { ROLLBACK, type Request, type Response, type View } from "../core/messages";
import { App } from "./App";
import type { Bridge } from "./bridge";

const SERVER = "https://serk.example.com";
const EMAIL = "user@example.com";
const ENTRY = { name: "サーバの復元を確認" };
const CHECK = "バックアップから復元したことを確認した";
const ITEMS: RestoreScope = { accountKey: false, vaults: 0, creators: false, items: 2 };

function view(patch: Partial<View> = {}): View {
  return {
    status: "locked", approval: null, accountChanged: null, serverUrl: SERVER, email: EMAIL, secretKeyStored: true, autoLockMinutes: 15, autoLockChoices: [1, 5, 15, 30, 60, 240],
    candidates: [], vaults: [], items: [], notices: [], creatorIssue: null, recoveryNotice: null, syncing: false, matches: [], agent: null, agentFingerprint: null,
    ...patch,
  };
}
const restore = (scope = ACCOUNT_KEY_SCOPE, patch = {}) => ({ serverUrl: SERVER, email: EMAIL, scope, secretKeyStored: true, storeSecretKey: true, ...patch });

function open(first: View, answer: (req: Request) => Response | Promise<Response> = () => ({ ok: true, view: first })) {
  const sent: Request[] = [];
  const bridge: Bridge = {
    send: vi.fn(async (req: Request) => {
      sent.push(req);
      return req.type === "getState" || req.type === "candidates" ? { ok: true as const, view: first } : answer(req);
    }),
    requestHost: async () => true, hasHost: async () => true, activeTab: async () => null, close: () => undefined,
  };
  render(<App bridge={bridge} />);
  return sent;
}

const submit = () => screen.getByRole("button", { name: "復元を確認" });
async function fill(password = "pw") {
  fireEvent.click(await screen.findByLabelText(CHECK));
  fireEvent.change(screen.getByLabelText("マスターパスワード"), { target: { value: password } });
}

describe("入口", () => {
  it("ロックの解除で止まったときだけ、理由と並べて出す。主のボタンにはしない", async () => {
    open(view(), () => ({ ok: false, error: KEY_SETTINGS_ROLLED_BACK, view: view({ restore: restore() }) }));
    fireEvent.change(await screen.findByLabelText("マスターパスワード"), { target: { value: "pw" } });
    expect(screen.queryByRole("button", ENTRY)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "ロックを解除" }));
    const entry = await screen.findByRole("button", ENTRY);
    expect(screen.getByText(KEY_SETTINGS_ROLLED_BACK)).toBeInTheDocument();
    expect(screen.queryByText("サーバのデータが、前回の確認より古くなっています")).not.toBeInTheDocument();
    expect(entry.className).not.toContain("pop-button-primary");
    expect(screen.getByRole("button", { name: "ロックを解除" }).className).toContain("pop-button-primary");
  });

  it("Vault を 1 つも開けずに止まったときは、エラーと並べて、サーバのデータが古いことも出す", async () => {
    const locked = view({ agent: "connected" });
    open(locked, () => ({ ok: false, error: "開ける Vault がありません。", view: view({ agent: "connected", restore: restore() }) }));
    fireEvent.click(await screen.findByRole("button", { name: "Windows Hello でロックを解除" }));
    expect(await screen.findByText("サーバのデータが、前回の確認より古くなっています")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("開ける Vault がありません。");
    expect(screen.getByRole("button", ENTRY)).toBeInTheDocument();
  });

  it.each<[string, Partial<View>]>([
    ["ログイン", { status: "signedOut", serverUrl: null, email: null }],
    ["ログインし直し", { status: "needsLogin" }],
    ["Vault を選ぶ画面", { status: "selecting" }],
    ["Vault とアイテムの画面", { status: "unlocked", notices: [ROLLBACK] }],
  ])("%sにも出し、同じ画面に進む", async (_name, patch) => {
    open(view({ ...patch, restore: restore(ITEMS) }));
    expect(await screen.findByText("サーバのデータが、前回の確認より古くなっています")).toBeInTheDocument();
    expect(screen.queryByText(ROLLBACK)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", ENTRY));
    expect(await screen.findByRole("heading", ENTRY)).toHaveFocus();
    expect(screen.getByText("アイテム 2 個")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
    expect(await screen.findByRole("button", ENTRY)).toBeInTheDocument();
  });

  it("食い違いが無いか、前と違うアカウントで止まったときは出さない", async () => {
    open(view({ notices: [ROLLBACK], accountChanged: { email: EMAIL, previousId: "a" }, restore: restore() }));
    expect(await screen.findByText(ROLLBACK)).toBeInTheDocument();
    expect(screen.queryByRole("button", ENTRY)).not.toBeInTheDocument();
  });
});

describe("確認の画面", () => {
  it("チェックを入れるまで進めず、出した範囲を付けて送る", async () => {
    const scope = { accountKey: true, vaults: 1, creators: true, items: 3 };
    const sent = open(view({ restore: restore(scope) }), () => ({ ok: true, view: view({ status: "unlocked" }) }));
    fireEvent.click(await screen.findByRole("button", ENTRY));
    const list = within((await screen.findByText("前回の確認より古いデータ")).parentElement!);
    expect(list.getAllByRole("listitem").map((li) => li.textContent)).toEqual(["アカウントの鍵", "Vault 1 個", "署名鍵の一覧", "アイテム 3 個"]);
    fireEvent.change(screen.getByLabelText("マスターパスワード"), { target: { value: "pw" } });
    expect(submit()).toBeDisabled();
    fireEvent.submit(screen.getByRole("form", ENTRY));
    expect(sent.some((r) => r.type === "confirmRestore")).toBe(false);
    fireEvent.click(screen.getByLabelText(CHECK));
    fireEvent.click(submit());
    await waitFor(() => expect(screen.queryByRole("form", ENTRY)).not.toBeInTheDocument());
    expect(sent).toContainEqual({
      type: "confirmRestore", serverUrl: SERVER, email: EMAIL, password: "pw", secretKey: null, storeSecretKey: true, shown: scope,
    });
  });

  it("違うパスワードなら画面に残り、範囲が広がったら、一覧を替えてチェックとパスワードを入れ直してもらう", async () => {
    const wider = { ...ITEMS, accountKey: true };
    const answers: Response[] = [
      // 中身が同じ範囲は、別のオブジェクトで届いても入れ直しにしない。
      { ok: false, error: RESTORE_WRONG_PASSWORD, view: view({ restore: restore({ ...ITEMS }) }) },
      { ok: false, error: RESTORE_SCOPE_WIDER, view: view({ restore: restore(wider) }) },
    ];
    open(view({ restore: restore(ITEMS) }), () => answers.shift()!);
    fireEvent.click(await screen.findByRole("button", ENTRY));
    await fill();
    fireEvent.click(submit());
    expect(await screen.findByText(RESTORE_WRONG_PASSWORD)).toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    expect(screen.getByLabelText(CHECK)).toBeChecked();

    fireEvent.click(submit());
    expect(await screen.findByText(RESTORE_SCOPE_WIDER)).toBeInTheDocument();
    expect(await screen.findByText("アカウントの鍵")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText(CHECK)).toBeEnabled());
    expect(screen.getByLabelText(CHECK)).not.toBeChecked();
    expect(screen.getByLabelText("マスターパスワード")).toHaveValue("");
    expect(submit()).toBeDisabled();
    expect(screen.getByRole("heading", ENTRY)).toHaveFocus();
  });

  it("保存していない Secret Key は、ログインで入れたものを引き継ぐ。パスキーで確認するボタンは無い", async () => {
    const stopped = view({ status: "signedOut", secretKeyStored: false, restore: restore(ACCOUNT_KEY_SCOPE, { secretKeyStored: false, storeSecretKey: false }) });
    const sent = open(view({ status: "signedOut", secretKeyStored: false }), (req) =>
      req.type === "login" ? { ok: false, error: KEY_SETTINGS_ROLLED_BACK, view: stopped } : { ok: true, view: view({ status: "unlocked" }) });
    fireEvent.change(await screen.findByLabelText("マスターパスワード"), { target: { value: "pw" } });
    fireEvent.change(screen.getByLabelText("Secret Key"), { target: { value: "AAAAA" } });
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    fireEvent.click(await screen.findByRole("button", ENTRY));
    expect(await screen.findByLabelText("Secret Key")).toHaveValue("AAAAA");
    expect(screen.queryByRole("button", { name: /パスキー/ })).not.toBeInTheDocument();
    await fill();
    fireEvent.click(submit());
    await waitFor(() => expect(sent.at(-1)).toMatchObject({ type: "confirmRestore", secretKey: "AAAAA", storeSecretKey: false }));
    await waitFor(() => expect(screen.queryByRole("form", ENTRY)).not.toBeInTheDocument());
  });

  it("保存した Secret Key が古ければ、入力し直せる", async () => {
    const sent = open(view({ restore: restore() }));
    fireEvent.click(await screen.findByRole("button", ENTRY));
    fireEvent.click(await screen.findByRole("button", { name: "Secret Key を入力" }));
    fireEvent.change(await screen.findByLabelText("Secret Key"), { target: { value: "BBBBB" } });
    await fill();
    fireEvent.click(submit());
    await waitFor(() => expect(sent.at(-1)).toMatchObject({ type: "confirmRestore", secretKey: "BBBBB" }));
  });
});

describe("常駐エージェントにつなぐ形", () => {
  const agentView = (patch: Partial<View> = {}) =>
    view({ agent: "connected", secretKeyStored: false, restore: restore(ITEMS, { secretKeyStored: false, storeSecretKey: false }), ...patch });

  it("Secret Key も入れてもらい、Windows Hello を待つあいだは受取先の指紋を出す。失敗したら画面に残る", async () => {
    let answer: (res: Response) => void = () => undefined;
    let current = agentView();
    const sent: Request[] = [];
    const bridge: Bridge = {
      send: async (req) => {
        sent.push(req);
        if (req.type !== "confirmRestore") return { ok: true, view: current };
        current = agentView({ agentFingerprint: "ABCD-EFGH" });
        return new Promise((resolve) => (answer = resolve));
      },
      requestHost: async () => true, hasHost: async () => true, activeTab: async () => null, close: () => undefined,
    };
    render(<App bridge={bridge} />);
    fireEvent.click(await screen.findByRole("button", ENTRY));
    await fill();
    fireEvent.change(screen.getByLabelText("Secret Key"), { target: { value: "CCCCC" } });
    fireEvent.click(submit());
    expect(await screen.findByText("ABCD-EFGH")).toBeInTheDocument();
    expect(screen.getByRole("form", ENTRY)).toBeInTheDocument();
    expect(sent.find((r) => r.type === "confirmRestore")).toMatchObject({ secretKey: "CCCCC", storeSecretKey: false, shown: ITEMS });
    current = agentView();
    answer({ ok: false, error: "承認されませんでした。", view: current });
    expect(await screen.findByText("承認されませんでした。")).toBeInTheDocument();
    await waitFor(() => expect(submit()).toBeEnabled());
    expect(screen.queryByText("ABCD-EFGH")).not.toBeInTheDocument();
    expect(screen.getByLabelText(CHECK)).toBeChecked();
  });

  it.each(["locked", "unlocked"] as const)("待つあいだに開き直したポップアップ（%s）にも、指紋を 1 つ出す", async (status) => {
    open(agentView({ status, agentFingerprint: "ABCD-EFGH" }));
    expect(await screen.findAllByText("ABCD-EFGH")).toHaveLength(1);
    expect(screen.getByRole("button", ENTRY)).toBeInTheDocument();
  });

  it("解錠し直しの欄が出ているときも、指紋を重ねて出さない", async () => {
    const vaults = [{ id: "v", name: "開発", sensitive: false, itemCount: 0, state: "needsUnlock" as const }];
    open(agentView({ status: "unlocked", vaults, agentFingerprint: "ABCD-EFGH" }));
    expect(await screen.findAllByText("ABCD-EFGH")).toHaveLength(1);
  });
});

describe("確認したあとの案内", () => {
  it("マスターパスワードの案内は閉じられ、鍵の作り直しの案内は WebUI へのリンクと一緒に残る", async () => {
    const restored = { confirmed: true, accountKey: true, vaults: 1 };
    const sent = open(view({ status: "unlocked", restored }), () => ({ ok: true, view: view({ status: "unlocked", restored: { ...restored, confirmed: false } }) }));
    expect(await screen.findByText("マスターパスワードも、復元した時点のものに戻っています")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "閉じる" }));
    await waitFor(() => expect(screen.queryByText(/マスターパスワードも/)).not.toBeInTheDocument());
    expect(sent.at(-1)).toEqual({ type: "dismissRestoreNotice" });
    expect(screen.getByText("アカウントの鍵が、復元した時点のものに戻っています。再生成してください")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "WebUI を開く" })).toHaveAttribute("href", SERVER);
    // アカウントの鍵を作り直せば Vault の鍵も替わるので、重ねて出さない。
    expect(screen.queryByText(/個の Vault の鍵/)).not.toBeInTheDocument();
  });

  it("失効した署名鍵が有効に戻ったときは、数と、戻すコマンドを出す", async () => {
    open(view({ status: "unlocked", restored: { confirmed: true, accountKey: false, vaults: 0, signers: 2 } }));
    expect(await screen.findByText(/^失効した署名鍵 2 個が、有効に戻っています。.*restore-vault-creators/)).toBeInTheDocument();
  });

  it("Vault の鍵だけが戻ったときは、数を出す", async () => {
    open(view({ status: "unlocked", restored: { confirmed: false, accountKey: false, vaults: 2 } }));
    expect(await screen.findByText("2 個の Vault の鍵が、復元した時点のものに戻っています。ローテーションしてください")).toBeInTheDocument();
  });
});
