import { StrictMode } from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { checkpointFragment, clearFragment } from "../lib/creatorCheckpointTransfer";
import { codeOptions } from "../lib/pairingCode";
import { VaultSession } from "../vault/session";
import { WebuiPairingSetup } from "./WebuiPairingSetup";

const requestId = "AAAAAAAAAAAAAAAAAAAAAA";
const servicePublic = "B".repeat(43);
const correct = "482915";
const receipt = "R".repeat(43);

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

/** あとから解決できる Promise。 */
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => { resolve = r; });
  return { promise, resolve };
}

type Responses = { commit?: unknown; reveal?: unknown; cancel?: unknown };

/** 拡張の `chrome.runtime.sendMessage` の代わり。種類ごとの応答を返し、送ったメッセージを記録する。 */
function stubChrome(responses: Responses = {}) {
  const sent: { type?: string }[] = [];
  const sendMessage = vi.fn(async (_extension: string, message: { type?: string }) => {
    sent.push(message);
    if (message.type === "pair_commit") {
      return responses.commit ?? {
        ok: true,
        result: {
          service_public: servicePublic, service_random: "S".repeat(43),
          account_tag: "0123456789ab", replace: false, expires_at_ms: Date.now() + 60_000,
        },
      };
    }
    if (message.type === "pair_reveal") {
      return responses.reveal ?? { ok: true, result: { receipt } };
    }
    return responses.cancel ?? { ok: true, result: { cancelled: true } };
  });
  vi.stubGlobal("chrome", { runtime: { sendMessage } });
  return sent;
}

/** 解錠済みの代わりのセッション。 */
function fakeSession(overrides: Record<string, unknown> = {}) {
  return {
    email: "dev@example.com",
    beginWebuiPairing: vi.fn(async () => "C".repeat(43)),
    respondWebuiPairing: vi.fn(async () => ({
      code: correct, browserPublic: "A".repeat(43), browserRandom: "Q".repeat(43), sealed: "sealed",
    })),
    saveLocalPairing: vi.fn(async () => undefined),
    clearWebuiPairing: vi.fn(),
    subscribe: vi.fn(() => () => undefined),
    getSnapshot: vi.fn(() => ({ locked: false })),
    ...overrides,
  };
}

type FakeSession = ReturnType<typeof fakeSession>;

/** 解錠して［登録を開始］を押す。`waitForCode` なら候補が出るまで待つ。 */
async function open(session: FakeSession, waitForCode = true) {
  vi.spyOn(VaultSession, "loginWithPasskey").mockResolvedValue(session as unknown as VaultSession);
  render(
    <StrictMode>
      <WebuiPairingSetup requestId={requestId} servicePublic={servicePublic} replace={false} />
    </StrictMode>,
  );
  fireEvent.click(await screen.findByRole("button", { name: "登録を開始" }));
  if (!waitForCode) return null;
  return screen.findByRole("group", { name: "確認コードの候補" });
}

/** 解錠して［登録を開始］を押し、Windows の登録（receipt）が届くまで待つ。 */
async function openWithReceipt(session: FakeSession) {
  const group = (await open(session))!;
  expect(await screen.findByText("同じコードを選択してください")).toBeInTheDocument();
  return group;
}

function wrongOption(group: HTMLElement): HTMLElement {
  return within(group)
    .getAllByRole("button")
    .find((button) => button.textContent !== "482 915")!;
}

describe("確認コードの候補", () => {
  it("正しいコードを含む、重ならない 3 つを返す", () => {
    for (let i = 0; i < 20; i++) {
      const options = codeOptions(correct);
      expect(options).toHaveLength(3);
      expect(new Set(options).size).toBe(3);
      expect(options).toContain(correct);
      expect(options.every((o) => /^[0-9]{6}$/.test(o))).toBe(true);
    }
  });
});

describe("ペアリングの画面", () => {
  it("正しいコードを選び、そのあと receipt が届いたら保存する", async () => {
    const reveal = deferred<unknown>();
    stubChrome({ reveal: reveal.promise });
    const session = fakeSession();
    const group = (await open(session))!;
    fireEvent.click(within(group).getByRole("button", { name: "482 915" }));
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
    expect(await screen.findByText("Windows で承認してください")).toBeInTheDocument();
    reveal.resolve({ ok: true, result: { receipt } });
    expect(await screen.findByText("登録しました。")).toBeInTheDocument();
    expect(session.saveLocalPairing).toHaveBeenCalledExactlyOnceWith("sealed", receipt);
  });

  it("receipt が先に届いても、正しいコードを選ぶまで保存しない", async () => {
    stubChrome();
    const session = fakeSession();
    const group = (await open(session))!;
    expect(await screen.findByText("同じコードを選択してください")).toBeInTheDocument();
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
    fireEvent.click(within(group).getByRole("button", { name: "482 915" }));
    await waitFor(() => expect(session.saveLocalPairing).toHaveBeenCalledTimes(1));
  });

  it("違うコードを選んだら保存せず、取り消しを送る", async () => {
    // receipt をまだ届かせず、取りやめの文が［拒否］を案内する側であることを固定する。
    const sent = stubChrome({ reveal: deferred<unknown>().promise });
    const session = fakeSession();
    const group = (await open(session))!;
    fireEvent.click(wrongOption(group));
    expect(await screen.findByText("登録を中止しました。Windows の画面で［拒否］を選択してください。")).toBeInTheDocument();
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
    expect(session.clearWebuiPairing).toHaveBeenCalled();
    expect(sent.filter((m) => m.type === "pair_cancel")).toHaveLength(1);
  });

  it("receipt が届いたあとに違うコードを選んだら、［拒否］ではなく登録の更新を案内する", async () => {
    const sent = stubChrome();
    const session = fakeSession();
    const group = await openWithReceipt(session);
    fireEvent.click(wrongOption(group));
    expect(await screen.findByText("登録を中止しました。AI エージェントに登録の更新を頼んでください。")).toBeInTheDocument();
    expect(screen.queryByText(/［拒否］/)).toBeNull();
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
    expect(session.clearWebuiPairing).toHaveBeenCalled();
    expect(sent.filter((m) => m.type === "pair_cancel")).toHaveLength(1);
  });

  it("receipt が届いたあとに［同じコードがない］を選んだら、［拒否］ではなく登録の更新を案内する", async () => {
    stubChrome();
    const session = fakeSession();
    await openWithReceipt(session);
    fireEvent.click(screen.getByRole("button", { name: "同じコードがない" }));
    expect(await screen.findByText("登録を中止しました。AI エージェントに登録の更新を頼んでください。")).toBeInTheDocument();
    expect(screen.queryByText(/［拒否］/)).toBeNull();
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
  });

  it("receipt が届いたあとに［キャンセル］を選んだら、［拒否］ではなく登録の更新を案内する", async () => {
    stubChrome();
    const session = fakeSession();
    await openWithReceipt(session);
    fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
    expect(await screen.findByText("登録を中止しました。AI エージェントに登録の更新を頼んでください。")).toBeInTheDocument();
    expect(screen.queryByText(/［拒否］/)).toBeNull();
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
  });

  it("receipt がまだ届いていなければ、［キャンセル］の取りやめの文は今までどおり［拒否］を案内する", async () => {
    stubChrome({ reveal: deferred<unknown>().promise });
    const session = fakeSession();
    await open(session);
    fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
    expect(await screen.findByText("登録を中止しました。Windows の画面で［拒否］を選択してください。")).toBeInTheDocument();
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
  });

  it("［同じコードがない］でも保存せず、取り消しを送る", async () => {
    const sent = stubChrome();
    const session = fakeSession();
    await open(session);
    fireEvent.click(screen.getByRole("button", { name: "同じコードがない" }));
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
    expect(sent.filter((m) => m.type === "pair_cancel")).toHaveLength(1);
  });

  it("［キャンセル］でも保存せず、取り消しを送る", async () => {
    const sent = stubChrome();
    const session = fakeSession();
    await open(session);
    fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
    expect(sent.filter((m) => m.type === "pair_cancel")).toHaveLength(1);
  });

  it("拡張にサーバの許可が無いときは、拡張で許可する操作を示し、開始の前に戻す", async () => {
    stubChrome({ commit: { ok: false, error: { message: "このサーバを Chrome 拡張機能に登録してください。" } } });
    const session = fakeSession();
    await open(session, false);
    expect(await screen.findByText("Chrome 拡張機能のアイコンを開き、ログイン画面で［このサーバを許可］を押してください。")).toBeInTheDocument();
    // やり直せるよう、［登録を開始］が残る。
    expect(screen.getByRole("button", { name: "登録を開始" })).toBeInTheDocument();
    expect(session.clearWebuiPairing).toHaveBeenCalled();
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
  });

  it("承認の画面で拒否されたら、保存せずに取り消しを送る", async () => {
    const sent = stubChrome({ reveal: { ok: false, error: { message: "denied" } } });
    const session = fakeSession();
    await open(session, false);
    expect(await screen.findByText(/登録できませんでした。もう一度 AI エージェントに頼んでください。/)).toBeInTheDocument();
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
    expect(sent.filter((m) => m.type === "pair_cancel")).toHaveLength(1);
  });

  it("サービスの公開鍵が URL と違えば（respond が失敗）、保存しない", async () => {
    stubChrome();
    const session = fakeSession({
      respondWebuiPairing: vi.fn(async () => { throw new Error("ペアリングの確認値が合いません"); }),
    });
    await open(session, false);
    expect(await screen.findByText(/登録できませんでした。/)).toBeInTheDocument();
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
  });

  it("receipt が合わなければ保存せず、失敗を出す", async () => {
    stubChrome();
    const session = fakeSession({
      saveLocalPairing: vi.fn(async () => { throw new Error("Windows サービスの登録確認コードが一致しません"); }),
    });
    const group = (await open(session))!;
    fireEvent.click(within(group).getByRole("button", { name: "482 915" }));
    expect(await screen.findByText(/登録できませんでした。/)).toBeInTheDocument();
    expect(screen.queryByText("登録しました。")).toBeNull();
  });

  it("途中でロックされたら、保存せずに終わる", async () => {
    stubChrome();
    let onLock!: () => void;
    const session = fakeSession({
      subscribe: vi.fn((listener: () => void) => {
        onLock = listener;
        return () => undefined;
      }),
      getSnapshot: vi.fn(() => ({ locked: true })),
    });
    await open(session);
    onLock();
    expect(await screen.findByText(/ロックされました/)).toBeInTheDocument();
    expect(session.saveLocalPairing).not.toHaveBeenCalled();
  });

  it("サービスだけが登録済みになったあとは、--replace でやり直せる", async () => {
    stubChrome();
    const first = fakeSession({
      saveLocalPairing: vi.fn(async () => { throw new Error("WebUI のペアリングは登録済みです"); }),
    });
    const group = (await open(first))!;
    fireEvent.click(within(group).getByRole("button", { name: "482 915" }));
    expect(await screen.findByText(/登録できませんでした。/)).toBeInTheDocument();

    // 更新（--replace）でもう一度開くと、置き換えの登録が済む
    const second = fakeSession();
    vi.spyOn(VaultSession, "loginWithPasskey").mockResolvedValue(second as unknown as VaultSession);
    render(<WebuiPairingSetup requestId={requestId} servicePublic={servicePublic} replace />);
    fireEvent.click(await screen.findByRole("button", { name: "更新を開始" }));
    const next = await screen.findByRole("group", { name: "確認コードの候補" });
    fireEvent.click(within(next).getByRole("button", { name: "482 915" }));
    await waitFor(() => expect(second.saveLocalPairing).toHaveBeenCalledTimes(1));
  });
});

describe("ペアリングの URL", () => {
  it("要求の ID と B を読み、形が違えば新しい形を始めない", () => {
    const pair = checkpointFragment(`#pair=${requestId}&service=${servicePublic}&replace=1`);
    expect(pair.pair).toEqual({ requestId, servicePublic, replace: true });
    expect(checkpointFragment(`#pair=${requestId}`).pair).toBeNull();
    expect(checkpointFragment(`#pair=short&service=${servicePublic}`).pair).toBeNull();
    expect(checkpointFragment(`#service=${servicePublic}`).pair).toBeNull();
  });

  it("読んだら # の後ろを消す", () => {
    window.history.replaceState(null, "", `/setup/creator-checkpoint#pair=${requestId}&service=${servicePublic}`);
    expect(window.location.hash).not.toBe("");
    clearFragment();
    expect(window.location.hash).toBe("");
  });
});
