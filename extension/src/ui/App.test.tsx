// @vitest-environment jsdom
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ACCOUNT_CHANGED } from "@web/vault/accountRecords";
import { CREATOR_PIN_REREGISTER, CREATOR_REGISTRY_OLDER, VAULT_KEY_REWRAP, type Request, type Response, type View } from "../core/messages";
import { App } from "./App";
import type { Bridge } from "./bridge";

function view(patch: Partial<View>): View {
  return {
    status: "signedOut",
    approval: null,
    accountChanged: null,
    serverUrl: null,
    email: null,
    secretKeyStored: false,
    autoLockMinutes: 15, autoLockChoices: [1, 5, 15, 30, 60, 240],
    candidates: [],
    vaults: [],
    items: [],
    notices: [],
    creatorIssue: null,
    recoveryNotice: null,
    syncing: false,
    matches: [],
    agent: null,
    agentFingerprint: null,
    ...patch,
  };
}

function bridge(responses: (req: Request) => Response | Promise<Response>): Bridge & { sent: Request[]; hosts: string[] } {
  const sent: Request[] = [];
  const hosts: string[] = [];
  return {
    sent,
    hosts,
    send: vi.fn(async (req: Request) => {
      sent.push(req);
      return responses(req);
    }),
    requestHost: vi.fn(async (origin: string) => {
      hosts.push(origin);
      return true;
    }),
    hasHost: vi.fn(async () => false),
    activeTab: vi.fn(async () => 7),
    close: vi.fn(),
  };
}

describe("App", () => {
  it("前と違うアカウントで止めたら、文と［このデバイスから削除］を出し、押すと消してログインの画面に戻る", async () => {
    let changed = true;
    const b = bridge((req) => {
      if (req.type === "forgetChangedAccount") changed = false;
      return { ok: true, view: view({ accountChanged: changed ? { email: "user@example.com", previousId: "acct-1" } : null }) };
    });
    render(<App bridge={b} />);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(ACCOUNT_CHANGED);
    fireEvent.click(screen.getByRole("button", { name: "このデバイスから削除" }));
    await waitFor(() => expect(screen.queryByRole("alert")).not.toBeInTheDocument());
    expect(b.sent).toContainEqual({ type: "forgetChangedAccount", previousId: "acct-1" });
    expect(screen.getByLabelText("メールアドレス")).toBeInTheDocument();
  });

  it("復旧通知を既読にする操作でだけ、通知の ID を送って表示を消す", async () => {
    const recoveryNotice = { id: "recovery-event", text: "復旧キーでマスターパスワードが再設定されました。" };
    const b = bridge((req) => ({
      ok: true,
      acknowledgedRecoveryNotice: req.type === "acknowledgeRecoveryNotice",
      view: view({ status: "locked", recoveryNotice: req.type === "acknowledgeRecoveryNotice" ? null : recoveryNotice }),
    }));
    render(<App bridge={b} />);
    const ack = await screen.findByRole("button", { name: "既読にする" });
    expect(screen.getByText(recoveryNotice.text)).toBeInTheDocument();
    expect(b.sent).toEqual([{ type: "getState" }]);

    fireEvent.click(ack);
    await waitFor(() => expect(screen.queryByText(recoveryNotice.text)).not.toBeInTheDocument());
    expect(b.sent.at(-1)).toEqual({ type: "acknowledgeRecoveryNotice", id: recoveryNotice.id });
  });

  it("既読を保存しなかった成功応答では未読の通知を消さない", async () => {
    const recoveryNotice = { id: "recovery-event", text: "復旧キーでマスターパスワードが再設定されました。" };
    const b = bridge(() => ({
      ok: true,
      acknowledgedRecoveryNotice: false,
      view: view({ status: "locked", recoveryNotice }),
    }));
    render(<App bridge={b} />);
    const ack = await screen.findByRole("button", { name: "既読にする" });
    fireEvent.click(ack);
    await waitFor(() => expect(ack).toBeEnabled());
    expect(screen.getByText(recoveryNotice.text)).toBeInTheDocument();
  });

  it("ログインの前に、サーバの origin へのアクセスを求める", async () => {
    const b = bridge((req) => ({ ok: true, view: view(req.type === "login" ? { status: "selecting", candidates: [{ id: "v1", name: "ログイン情報", sensitive: false, selected: false }] } : {}) }));
    render(<App bridge={b} />);
    fireEvent.change(await screen.findByLabelText("サーバの URL"), { target: { value: "https://serk.example.com/x" } });
    fireEvent.change(screen.getByLabelText("メールアドレス"), { target: { value: "user@example.com" } });
    fireEvent.change(screen.getByLabelText("マスターパスワード"), { target: { value: "pw" } });
    fireEvent.change(screen.getByLabelText("Secret Key"), { target: { value: "AAAAA" } });
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByText("拡張機能で使う Vault");
    expect(b.hosts).toEqual(["https://serk.example.com"]);
    expect(b.sent.find((r) => r.type === "login")).toMatchObject({ serverUrl: "https://serk.example.com", reselect: true });
  });

  it("サーバを許可する操作は、通信の許可だけを求め、ログインのメッセージを送らない", async () => {
    const b = bridge(() => ({ ok: true, view: view({}) }));
    render(<App bridge={b} />);
    fireEvent.change(await screen.findByLabelText("サーバの URL"), { target: { value: "https://serk.example.com/x" } });
    fireEvent.click(screen.getByRole("button", { name: "このサーバを許可" }));
    await waitFor(() => expect(b.hosts).toEqual(["https://serk.example.com"]));
    // service worker へは、開いたときの状態の要求だけ。ログインはしない。
    expect(b.sent).toEqual([{ type: "getState" }]);
    expect(await screen.findByText("許可済み")).toBeInTheDocument();
  });

  it("すでに許可済みなら、許可済みと示す", async () => {
    const b = bridge(() => ({ ok: true, view: view({}) }));
    b.hasHost = vi.fn(async () => true);
    render(<App bridge={b} />);
    // URL が未入力（https:// だけ）のあいだは押せない。
    expect(await screen.findByRole("button", { name: "このサーバを許可" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("サーバの URL"), { target: { value: "https://serk.example.com" } });
    expect(await screen.findByText("許可済み")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "このサーバを許可" })).toBeDisabled();
    expect(b.hosts).toEqual([]);
  });

  it("許可されなかったら、そのことを示す", async () => {
    const b = bridge(() => ({ ok: true, view: view({}) }));
    b.requestHost = vi.fn(async () => false);
    render(<App bridge={b} />);
    fireEvent.change(await screen.findByLabelText("サーバの URL"), { target: { value: "https://serk.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "このサーバを許可" }));
    expect(await screen.findByText("許可されませんでした")).toBeInTheDocument();
  });

  it("遅れて届いた未許可の応答で、同じ URL の許可済みの表示を消さない", async () => {
    let resolveHost!: (granted: boolean) => void;
    const answer = new Promise<boolean>((r) => (resolveHost = r));
    const b = bridge(() => ({ ok: true, view: view({}) }));
    b.hasHost = vi.fn(() => answer);
    render(<App bridge={b} />);
    fireEvent.change(await screen.findByLabelText("サーバの URL"), { target: { value: "https://serk.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "このサーバを許可" }));
    expect(await screen.findByText("許可済み")).toBeInTheDocument();
    // 許可を求める前の「無い」の応答が、許可のあとに届く。
    resolveHost(false);
    await answer;
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.getByText("許可済み")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "このサーバを許可" })).toBeDisabled();
  });

  it("許可したあとに URL を変えたら、前のサーバの表示を消す", async () => {
    const b = bridge(() => ({ ok: true, view: view({}) }));
    render(<App bridge={b} />);
    fireEvent.change(await screen.findByLabelText("サーバの URL"), { target: { value: "https://serk.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "このサーバを許可" }));
    expect(await screen.findByText("許可済み")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("サーバの URL"), { target: { value: "https://other.example.com" } });
    expect(screen.queryByText("許可済み")).toBeNull();
    expect(screen.getByRole("button", { name: "このサーバを許可" })).toBeEnabled();
  });

  it("2 段階認証の承認を待つあいだ、コードを出し、承認の画面を開き直せ、復旧コードでも通れる", async () => {
    const approving = view({ status: "approving", approval: { userCode: "ABCD-EFGH", canOpen: true, pageUrl: "https://serk.example.com/login/approve" } });
    const b = bridge((req) =>
      req.type === "recoveryLogin"
        ? { ok: true, view: view({ status: "selecting", candidates: [] }) }
        : { ok: true, view: approving },
    );
    render(<App bridge={b} />);
    expect(await screen.findByTestId("approval-code")).toHaveTextContent("ABCD-EFGH");
    expect(screen.getByRole("status")).toHaveTextContent("承認待ち");
    fireEvent.click(screen.getByRole("button", { name: "承認ページを開く" }));
    await waitFor(() => expect(b.sent.some((r) => r.type === "openApproval")).toBe(true));
    fireEvent.change(screen.getByLabelText("復旧コード"), { target: { value: "AAAA-BBBB-CCCC-DDDD" } });
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await waitFor(() =>
      expect(b.sent.find((r) => r.type === "recoveryLogin")).toEqual({ type: "recoveryLogin", code: "AAAA-BBBB-CCCC-DDDD" }),
    );
  });

  it("承認の画面を開けないときは、URL を出して自分で開いてもらう", async () => {
    const pageUrl = "https://serk.example.com/login/approve";
    const b = bridge(() => ({ ok: true, view: view({ status: "approving", approval: { userCode: "ABCD-EFGH", canOpen: false, pageUrl } }) }));
    render(<App bridge={b} />);
    expect(await screen.findByText(pageUrl)).toBeInTheDocument();
    expect(screen.getByTestId("approval-code")).toHaveTextContent("ABCD-EFGH");
    expect(screen.queryByRole("button", { name: "承認ページを開く" })).not.toBeInTheDocument();
  });

  it("サーバにパスキーの設定が無ければ、復旧コードだけを聞く", async () => {
    const b = bridge(() => ({ ok: true, view: view({ status: "approving", approval: { userCode: "ABCD-EFGH", canOpen: false, pageUrl: null } }) }));
    render(<App bridge={b} />);
    expect(await screen.findByLabelText("復旧コード")).toBeInTheDocument();
    expect(screen.queryByTestId("approval-code")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
    await waitFor(() => expect(b.sent.some((r) => r.type === "cancelApproval")).toBe(true));
  });

  describe("パスキー承認ログイン", () => {
    const started = {
      pendingLoginId: "pending-1",
      pollSecret: "poll-secret-1",
      userCode: "ABCD-EFGH",
      verificationUri: "https://serk.example.com/login/approve?flow=extension",
      verificationUriComplete: "https://serk.example.com/login/approve?flow=extension#code=ABCD-EFGH",
      expiresAt: 1_800_000_000_000,
      interval: 1,
    };
    const openPasskey = async (b: Bridge) => {
      render(<App bridge={b} />);
      fireEvent.change(await screen.findByLabelText("サーバの URL"), { target: { value: "https://serk.example.com" } });
      fireEvent.change(screen.getByLabelText("メールアドレス"), { target: { value: "user@example.com" } });
      fireEvent.click(screen.getByRole("button", { name: "パスキーでログイン" }));
      return screen.findByTestId("passkey-code");
    };

    it("パスキーでログインを押すと、承認を始めて確認コードを出す", async () => {
      const b = bridge((req) => (req.type === "agentPasskeyStart" ? { ok: true, view: view({}), agentPasskeyStarted: started } : { ok: true, view: view({}) }));
      expect(await openPasskey(b)).toHaveTextContent("ABCD-EFGH");
      expect(b.sent).toContainEqual({
        type: "agentPasskeyStart",
        serverUrl: "https://serk.example.com",
        email: "user@example.com",
        extensionId: "serk-extension",
      });
      expect(screen.getByRole("link", { name: "承認ページを開く" })).toHaveAttribute("href", started.verificationUri);
    });

    it("キャンセルで承認の待ちを取り消し、ログインの画面に戻る", async () => {
      const b = bridge((req) => (req.type === "agentPasskeyStart" ? { ok: true, view: view({}), agentPasskeyStarted: started } : { ok: true, view: view({}) }));
      await openPasskey(b);
      fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
      await waitFor(() => expect(b.sent).toContainEqual({ type: "agentPasskeyCancel", pendingId: "pending-1", pollSecret: "poll-secret-1" }));
      expect(screen.queryByTestId("passkey-code")).toBeNull();
      expect(screen.getByRole("button", { name: "パスキーでログイン" })).toBeInTheDocument();
    });

    it("承認されたら、待ちの画面を閉じて最新の状態にする", async () => {
      const locked = view({ status: "locked", email: "user@example.com" });
      const b = bridge((req) =>
        req.type === "agentPasskeyStart"
          ? { ok: true, view: view({}), agentPasskeyStarted: started }
          : req.type === "agentPasskeyPoll"
            ? { ok: true, view: locked, agentPasskeyPollStatus: "issued" }
            : { ok: true, view: view({}) },
      );
      await openPasskey(b);
      expect(await screen.findByRole("button", { name: "ロックを解除" }, { timeout: 3000 })).toBeInTheDocument();
      expect(screen.queryByTestId("passkey-code")).toBeNull();
    });

    it("期限が切れたら、待ちをやめてエラーを出す", async () => {
      const b = bridge((req) =>
        req.type === "agentPasskeyStart"
          ? { ok: true, view: view({}), agentPasskeyStarted: started }
          : req.type === "agentPasskeyPoll"
            ? { ok: true, view: view({}), agentPasskeyPollStatus: "expired" }
            : { ok: true, view: view({}) },
      );
      await openPasskey(b);
      expect(await screen.findByText("承認の期限が切れました。もう一度お試しください。", {}, { timeout: 3000 })).toBeInTheDocument();
      expect(screen.queryByTestId("passkey-code")).toBeNull();
      expect(screen.getByRole("button", { name: "パスキーでログイン" })).toBeInTheDocument();
    });

    it("問い合わせが失敗して前のセッションに戻ったら、戻したあとの表示に替える", async () => {
      const locked = view({ status: "locked", email: "user@example.com", agent: "connected" });
      const b = bridge((req) =>
        req.type === "agentPasskeyStart"
          ? { ok: true, view: view({}), agentPasskeyStarted: started }
          : req.type === "agentPasskeyPoll"
            ? { ok: false, error: "セッションの期限が切れました。ログインし直してください。", view: locked }
            : { ok: true, view: view({}) },
      );
      await openPasskey(b);
      // エラーだけを出してログインの画面のままにせず、前のセッション（ロック中）の表示にする。
      expect(await screen.findByRole("button", { name: "Windows Hello でロックを解除" }, { timeout: 3000 })).toBeInTheDocument();
      expect(screen.queryByTestId("passkey-code")).toBeNull();
    });

    it("開き直しても、待っている承認の確認コードを出して問い合わせを再開する", async () => {
      const b = bridge((req) =>
        req.type === "agentPasskeyPoll"
          ? { ok: true, view: view({}), agentPasskeyPollStatus: "pending" }
          : {
              ok: true,
              view: view({
                agentPasskeyPending: {
                  pendingLoginId: "pending-1",
                  pollSecret: "poll-secret-1",
                  userCode: "ABCD-EFGH",
                  verificationUri: "https://serk.example.com/login/approve",
                  expiresAt: Date.now() + 60_000,
                  interval: 1,
                },
              }),
            },
      );
      render(<App bridge={b} />);
      expect(await screen.findByTestId("passkey-code")).toHaveTextContent("ABCD-EFGH");
      expect(screen.getByRole("heading", { name: "パスキーの承認" })).toBeInTheDocument();
      await waitFor(
        () => expect(b.sent).toContainEqual({ type: "agentPasskeyPoll", pendingId: "pending-1", pollSecret: "poll-secret-1" }),
        { timeout: 3000 },
      );
    });

    it("承認の画面の URL が空なら、リンクを出さない", async () => {
      const b = bridge(() => ({
        ok: true,
        view: view({
          agentPasskeyPending: {
            pendingLoginId: "pending-1",
            pollSecret: "poll-secret-1",
            userCode: "ABCD-EFGH",
            verificationUri: "",
            expiresAt: Date.now() + 60_000,
            interval: 25,
          },
        }),
      }));
      render(<App bridge={b} />);
      expect(await screen.findByTestId("passkey-code")).toHaveTextContent("ABCD-EFGH");
      expect(screen.queryByRole("link", { name: "承認ページを開く" })).toBeNull();
    });
  });

  it("つなぐ形の画面にもチェックポイントの再登録の導線を出す", async () => {
    const locked = view({ status: "locked", agent: "connected" });
    const b = bridge(() => ({ ok: true, view: locked }));
    render(<App bridge={b} />);
    fireEvent.click(await screen.findByRole("button", { name: "署名鍵のチェックポイントを登録し直す" }));
    await waitFor(() => expect(b.sent).toContainEqual({ type: "checkpointBegin" }));
  });

  describe("署名鍵の状態で止まった画面（creatorIssue）", () => {
    const reregister = () => view({
      status: "locked", agent: "connected",
      notices: [CREATOR_PIN_REREGISTER],
      creatorIssue: { kind: "checkpointReregister", vaultIds: ["vault-id-1"], remainingUnverified: 1 },
    });
    const older = () => view({
      status: "unlocked", agent: "connected",
      notices: [CREATOR_REGISTRY_OLDER],
      creatorIssue: { kind: "registryOlder", vaultIds: ["vault-id-1"], remainingUnverified: 0 },
    });
    const rewrap = () => view({
      status: "unlocked", agent: "connected",
      notices: [VAULT_KEY_REWRAP],
      creatorIssue: { kind: "vaultKeyRewrap", vaultIds: ["vault-id-2"], remainingUnverified: 0 },
    });

    it("checkpointReregister では主操作を 1 つだけ出し、対象 Vault と未消化の件数を出す", async () => {
      const b = bridge(() => ({ ok: true, view: reregister() }));
      render(<App bridge={b} />);
      const buttons = await screen.findAllByRole("button", { name: "チェックポイントを登録し直す" });
      expect(buttons).toHaveLength(1);
      expect(screen.queryByRole("button", { name: "署名鍵のチェックポイントを登録し直す" })).toBeNull();
      expect(screen.getByText("vault-id-1")).toBeInTheDocument();
      expect(screen.getByText("あと 1 件")).toBeInTheDocument();
      fireEvent.click(buttons[0]!);
      await waitFor(() => expect(b.sent).toContainEqual({ type: "checkpointBegin" }));
    });

    it("registryOlder では再登録ボタンを出さず、管理者への連絡を出す", async () => {
      const b = bridge(() => ({ ok: true, view: older() }));
      render(<App bridge={b} />);
      expect(await screen.findByText("サーバの管理者に連絡してください")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /チェックポイント/ })).toBeNull();
    });

    it("vaultKeyRewrap では対象 Vault と鍵の保存し直しを出し、再登録ボタンを出さない", async () => {
      const b = bridge(() => ({ ok: true, view: rewrap() }));
      render(<App bridge={b} />);
      expect(await screen.findByText(VAULT_KEY_REWRAP)).toBeInTheDocument();
      expect(screen.getByText("vault-id-2")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /チェックポイント/ })).toBeNull();
    });
  });

  describe("拡張に出す Vault の変更（ADR 0014 の 9-4）", () => {
    const pending = {
      pendingLoginId: "pending-1",
      pollSecret: "poll-secret-1",
      userCode: "ABCD-EFGH",
      verificationUri: "https://serk.example.com/login/approve",
      expiresAt: Date.now() + 60_000,
      interval: 1,
      scopeChange: true as const,
    };
    const locked = (patch: Partial<View> = {}) => view({ status: "locked", email: "user@example.com", agent: "connected", ...patch });
    const needed = locked({ scopeChange: { state: "needed", signsOut: false } });
    const waiting = locked({ scopeChange: { state: "pending", signsOut: false }, agentPasskeyPending: pending });

    it("ロックの画面で選ぶまで始めず、始めたら確認コードとリンクを出す。承認の画面は自動で開かない", async () => {
      const open = vi.spyOn(window, "open").mockReturnValue(null);
      const b = bridge((req) => ({ ok: true, view: req.type === "scopeChangeStart" ? waiting : needed }));
      render(<App bridge={b} />);
      expect(await screen.findByRole("heading", { name: "拡張機能で使う Vault の変更" })).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Windows Hello でロックを解除" })).toBeNull();
      expect(b.sent).toEqual([{ type: "getState" }]);
      fireEvent.click(screen.getByRole("button", { name: "WebUI で承認" }));
      expect(await screen.findByTestId("passkey-code")).toHaveTextContent("ABCD-EFGH");
      expect(screen.getByRole("link", { name: "承認ページを開く" })).toHaveAttribute("href", pending.verificationUri);
      expect(open).not.toHaveBeenCalled();
      expect(b.sent.some((r) => r.type === "openApproval")).toBe(false);
      open.mockRestore();
    });

    it("解錠中は、今の画面に並べて案内を出す", async () => {
      const b = bridge(() => ({ ok: true, view: { ...needed, status: "unlocked" } }));
      render(<App bridge={b} />);
      expect(await screen.findByRole("heading", { name: "拡張機能で使う Vault の変更" })).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "ロック" })).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "WebUI で承認" }));
      await waitFor(() => expect(b.sent).toContainEqual({ type: "scopeChangeStart" }));
    });

    it("自動ロックには、選択肢に無い時間も含めて、実際に使う時間を出す", async () => {
      const cases = [
        { minutes: 15, choices: [1, 5, 15], shown: ["1 分", "5 分", "15 分"] },
        { minutes: 10, choices: [1, 5, 10], shown: ["1 分", "5 分", "10 分"] },
        { minutes: 0.5, choices: [0.5], shown: ["30 秒"] },
        { minutes: 90, choices: [60, 90], shown: ["1 時間", "1 時間 30 分"] },
      ];
      for (const { minutes, choices, shown } of cases) {
        const unlocked = locked({ status: "unlocked", autoLockMinutes: minutes, autoLockChoices: choices });
        const { unmount } = render(<App bridge={bridge(() => ({ ok: true, view: unlocked }))} />);
        fireEvent.click(await screen.findByRole("button", { name: "設定" }));
        const select = await screen.findByLabelText<HTMLSelectElement>("自動ロック");
        expect([...select.options].map((o) => o.textContent)).toEqual(shown);
        expect(select.selectedOptions[0]?.textContent).toBe(shown.at(-1));
        unmount();
      }
    });

    it("承認されたら、ロックを解除する画面に替わる。通信の失敗では待ち続ける", async () => {
      let polls = 0;
      const b = bridge((req) => {
        if (req.type !== "agentPasskeyPoll") return { ok: true, view: waiting };
        polls += 1;
        return polls === 1
          ? { ok: false, error: "サーバに接続できません。", view: waiting }
          : { ok: true, view: locked(), agentPasskeyPollStatus: "issued" };
      });
      render(<App bridge={b} />);
      expect(await screen.findByRole("alert", {}, { timeout: 3000 })).toHaveTextContent("サーバに接続できません。");
      expect(screen.getByTestId("passkey-code")).toBeInTheDocument();
      expect(await screen.findByRole("button", { name: "Windows Hello でロックを解除" }, { timeout: 3000 })).toBeInTheDocument();
      expect(screen.queryByRole("alert")).toBeNull();
    });

    it("取りやめたあとは、ロックを解除でき、変更も始め直せる", async () => {
      const declined = locked({ scopeChange: { state: "declined", signsOut: false } });
      const b = bridge((req) => ({ ok: true, view: req.type === "scopeChangeCancel" ? declined : req.type === "scopeChangeStart" ? waiting : needed }));
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: "キャンセル" }));
      expect(await screen.findByRole("button", { name: "Windows Hello でロックを解除" })).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "拡張機能で使う Vault を変更" }));
      expect(await screen.findByTestId("passkey-code")).toBeInTheDocument();
    });

    it("サーバに届かないまま取りやめたら、接続できないことと［再試行］を出し、済んだら解錠の画面に替える", async () => {
      const unsent = locked({ scopeChange: { state: "unsent", signsOut: false } });
      let tries = 0;
      const b = bridge((req) => {
        if (req.type === "getState") return { ok: true, view: needed };
        if (req.type === "scopeShrinkRetry") {
          tries += 1;
          return tries === 1 ? { ok: false, error: "再試行に失敗しました。", view: unsent } : { ok: true, view: locked() };
        }
        return { ok: true, view: unsent };
      });
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: "キャンセル" }));
      const retry = await screen.findByRole("button", { name: "再試行" });
      expect(screen.getByRole("status")).toHaveTextContent("サーバに接続できません");
      for (const name of ["WebUI で承認", "キャンセル", "Windows Hello でロックを解除"]) {
        expect(screen.queryByRole("button", { name })).toBeNull();
      }
      expect(screen.getByRole("button", { name: "ログアウト" })).toBeInTheDocument();
      fireEvent.click(retry);
      expect(await screen.findByRole("alert")).toHaveTextContent("再試行に失敗しました。");
      fireEvent.click(await screen.findByRole("button", { name: "再試行" }));
      expect(await screen.findByRole("button", { name: "Windows Hello でロックを解除" })).toBeInTheDocument();
      expect(screen.queryByRole("alert")).toBeNull();
      expect(screen.queryByText("サーバに接続できません")).toBeNull();
    });

    it("一覧が空なら、追加するコマンドを案内し、［WebUI で承認］を出さない", async () => {
      const b = bridge(() => ({ ok: true, view: locked({ scopeChange: { state: "needed", signsOut: true, empty: true } }) }));
      render(<App bridge={b} />);
      expect(await screen.findByRole("button", { name: "キャンセルしてログアウト" })).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "WebUI で承認" })).toBeNull();
      expect(screen.getByRole("status")).toHaveTextContent("serk agent extension-vaults --add <Vault>");
    });

    it("取りやめるとログアウトするときは、ボタンに示す", async () => {
      const b = bridge(() => ({ ok: true, view: { ...waiting, scopeChange: { state: "pending", signsOut: true } } }));
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: "キャンセルしてログアウト" }));
      await waitFor(() => expect(b.sent).toContainEqual({ type: "scopeChangeCancel" }));
    });
  });

  describe("つなぐ形への切り替え（ADR 0014 の 9-4）", () => {
    const pending = {
      pendingLoginId: "p1",
      pollSecret: "s1",
      userCode: "ABCD-EFGH",
      verificationUri: "https://serk.example.com/login/approve",
      expiresAt: Date.now() + 60_000,
      interval: 1,
    };
    const SWITCH = "Windows Hello でのロック解除に切り替え";
    const base = { email: "user@example.com", serverUrl: "https://serk.example.com", secretKeyStored: true };

    it("ロック中も解錠中も今の形の画面に並べて出し、選ぶまで始めない。待っているあいだも今の形で使える", async () => {
      for (const status of ["locked", "unlocked"] as const) {
        let started = false;
        const b = bridge((req) => {
          if (req.type === "agentSwitchStart") started = true;
          if (req.type === "scopeChangeCancel") started = false;
          return {
            ok: true,
            view: view({
              ...base,
              status,
              ...(started
                ? { agentSwitch: "pending", agentPasskeyPending: { ...pending, scopeChange: true } }
                : { agentSwitch: "available" }),
            }),
          };
        });
        const { unmount } = render(<App bridge={b} />);
        const current = status === "locked" ? "ロックを解除" : "ロック";
        const start = await screen.findByRole("button", { name: SWITCH });
        expect(screen.getByRole("button", { name: current })).toBeInTheDocument();
        expect(b.sent.some((r) => r.type === "agentSwitchStart")).toBe(false);
        // 確認でキャンセルしたら、何も送らずに元の表示へ戻る
        fireEvent.click(start);
        expect(screen.getByText("保存した Secret Key を削除します")).toBeInTheDocument();
        const sent = b.sent.length;
        fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
        expect(screen.queryByText("保存した Secret Key を削除します")).toBeNull();
        expect(b.sent.slice(sent).filter((r) => r.type !== "candidates")).toEqual([]);
        fireEvent.click(screen.getByRole("button", { name: SWITCH }));
        expect(b.sent.some((r) => r.type === "agentSwitchStart")).toBe(false);
        fireEvent.click(screen.getByRole("button", { name: "切り替え" }));
        expect(await screen.findByTestId("passkey-code")).toHaveTextContent("ABCD-EFGH");
        expect(screen.getByRole("heading", { name: "拡張機能で使う Vault の変更" })).toBeInTheDocument();
        expect(screen.getByRole("button", { name: current })).toBeInTheDocument();
        expect(screen.queryByRole("button", { name: SWITCH })).toBeNull();
        // 選び直しのログインの画面では、切り替えの待ちをログインの待ちとして出さない
        if (status === "unlocked") fireEvent.click(screen.getByRole("button", { name: "設定" }));
        fireEvent.click(screen.getByRole("button", { name: "Vault を選び直す" }));
        expect(await screen.findByLabelText("メールアドレス")).toBeInTheDocument();
        expect(screen.queryByTestId("passkey-code")).toBeNull();
        fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
        fireEvent.click(await screen.findByRole("button", { name: "キャンセル" }));
        await waitFor(() => expect(b.sent).toContainEqual({ type: "scopeChangeCancel" }));
        expect(await screen.findByRole("button", { name: SWITCH })).toBeInTheDocument();
        unmount();
      }
    });

    it("設定を開いているあいだも、承認の問い合わせを続ける", async () => {
      const waiting = view({ ...base, status: "unlocked", agentSwitch: "pending", agentPasskeyPending: { ...pending, scopeChange: true } });
      const b = bridge(() => ({ ok: true, view: waiting }));
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: "設定" }));
      const before = b.sent.filter((r) => r.type === "agentPasskeyPoll").length;
      await waitFor(() => expect(b.sent.filter((r) => r.type === "agentPasskeyPoll").length).toBeGreaterThan(before), { timeout: 3000 });
      expect(screen.getByRole("heading", { name: "設定" })).toBeInTheDocument();
    });

    it("Secret Key を保存していなければ、削除の文を出さない", async () => {
      const b = bridge(() => ({ ok: true, view: view({ ...base, secretKeyStored: false, status: "locked", agentSwitch: "available" }) }));
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: SWITCH }));
      expect(screen.getByRole("button", { name: "切り替え" })).toBeInTheDocument();
      expect(screen.queryByText(/Secret Key を削除/)).toBeNull();
    });

    it("試しているあいだは指紋を出し、開けない Vault があれば、名前（読めなければ ID）を出して続けるかを選んでもらう", async () => {
      const available = view({ ...base, status: "locked", agentSwitch: "available" });
      const confirm = view({ ...base, status: "locked", agentSwitch: "confirm", agentSwitchUnopened: [{ id: "v1", name: "本番" }, { id: "v2", name: null }] });
      let finish: (res: Response) => void = () => {};
      let trying = false;
      const b = bridge((req) => {
        if (req.type === "agentSwitchStart") {
          trying = true;
          return new Promise<Response>((r) => (finish = r));
        }
        if (req.type === "agentSwitchContinue") return { ok: true, view: view({ ...base, status: "locked", agent: "connected" }) };
        if (req.type === "scopeChangeCancel") return { ok: true, view: available };
        return { ok: true, view: trying ? { ...available, agentSwitch: "trying", agentFingerprint: "d19b f3f0 8278 2c87" } : available };
      });
      render(<App bridge={b} />);
      const begin = async () => {
        fireEvent.click(await screen.findByRole("button", { name: SWITCH }));
        fireEvent.click(screen.getByRole("button", { name: "切り替え" }));
        expect(await screen.findByText("d19b f3f0 8278 2c87")).toBeInTheDocument();
        expect(screen.queryByRole("button", { name: SWITCH })).toBeNull();
        trying = false;
        finish({ ok: true, view: confirm });
        expect(await screen.findByText("Windows Hello で開けない Vault")).toBeInTheDocument();
      };
      await begin();
      expect(screen.getAllByRole("listitem").map((li) => li.textContent)).toEqual(["本番", "v2"]);
      expect(screen.getByText("保存した Secret Key を削除します")).toBeInTheDocument();
      expect(screen.queryByText("d19b f3f0 8278 2c87")).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
      await waitFor(() => expect(b.sent).toContainEqual({ type: "scopeChangeCancel" }));
      expect(b.sent).not.toContainEqual({ type: "agentSwitchContinue" });
      await begin();
      fireEvent.click(screen.getByRole("button", { name: "切り替え" }));
      expect(await screen.findByRole("button", { name: "Windows Hello でロックを解除" })).toBeInTheDocument();
      expect(b.sent).toContainEqual({ type: "agentSwitchContinue" });
    });

    it("試しているあいだに開き直したポップアップも、結果が出るまで読み直す", async () => {
      let reads = 0;
      const b = bridge(() => {
        reads += 1;
        return { ok: true, view: view({ ...base, status: "locked", ...(reads < 3 ? { agentSwitch: "trying" } : { agentSwitch: "available" }) }) };
      });
      render(<App bridge={b} />);
      expect(await screen.findByLabelText("マスターパスワード")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: SWITCH })).toBeNull();
      expect(await screen.findByRole("button", { name: SWITCH }, { timeout: 3000 })).toBeInTheDocument();
    });

    it("待っているあいだの問い合わせが成功しても、ほかの操作のエラーを消さず、問い合わせのエラーだけを消す", async () => {
      let polls = 0;
      const waiting = view({ ...base, status: "locked", agentSwitch: "pending", agentPasskeyPending: { ...pending, scopeChange: true } });
      const b = bridge((req) => {
        if (req.type === "unlock") return { ok: false, error: "解錠のエラー", view: waiting };
        if (req.type !== "agentPasskeyPoll") return { ok: true, view: waiting };
        polls += 1;
        return polls === 1
          ? { ok: false, error: "問い合わせのエラー", view: waiting }
          : { ok: true, view: waiting, agentPasskeyPollStatus: "pending" };
      });
      render(<App bridge={b} />);
      fireEvent.change(await screen.findByLabelText("マスターパスワード"), { target: { value: "wrong" } });
      fireEvent.click(screen.getByRole("button", { name: "ロックを解除" }));
      expect(await screen.findByText("解錠のエラー")).toBeInTheDocument();
      expect(await screen.findByText("問い合わせのエラー", {}, { timeout: 3000 })).toBeInTheDocument();
      expect(screen.getByText("解錠のエラー")).toBeInTheDocument();
      await waitFor(() => expect(screen.queryByText("問い合わせのエラー")).toBeNull(), { timeout: 3000 });
      expect(screen.getByText("解錠のエラー")).toBeInTheDocument();
    });

    it("常駐エージェントを確かめているあいだは、結果が出るまで読み直す", async () => {
      let reads = 0;
      const b = bridge(() => {
        reads += 1;
        return { ok: true, view: view({ ...base, status: "locked", ...(reads === 1 ? { agentChecking: true } : { agentSwitch: "available" }) }) };
      });
      render(<App bridge={b} />);
      expect(await screen.findByLabelText("マスターパスワード")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: SWITCH })).toBeNull();
      expect(await screen.findByRole("button", { name: SWITCH }, { timeout: 3000 })).toBeInTheDocument();
      expect(b.sent).toEqual([{ type: "getState" }, { type: "getState" }]);
    });

    it("セッションが失効していたら、新しいログインの確認コードを出す", async () => {
      const b = bridge((req) => ({
        ok: true,
        view: view(
          req.type === "agentSwitchStart"
            ? { ...base, status: "needsLogin", agentPasskeyPending: pending }
            : { ...base, status: "locked", agentSwitch: "available" },
        ),
      }));
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: SWITCH }));
      fireEvent.click(screen.getByRole("button", { name: "切り替え" }));
      expect(await screen.findByRole("heading", { name: "パスキーの承認" })).toBeInTheDocument();
      expect(screen.getByTestId("passkey-code")).toHaveTextContent("ABCD-EFGH");
    });
  });

  it("選ぶ画面で、選んだ Vault の ID を送る", async () => {
    let selected = false;
    const b = bridge((req) => {
      // 選んだあとは、候補の要求にも解錠した状態を返す（選ぶ画面に戻さない）
      if (req.type === "select") selected = true;
      return selected
        ? { ok: true, view: view({ status: "unlocked", vaults: [{ id: "v1", name: "ログイン情報", sensitive: false, itemCount: 0, state: "ok" }] }) }
        : { ok: true, view: view({ status: "selecting", candidates: [{ id: "v1", name: "ログイン情報", sensitive: false, selected: false }, { id: "v2", name: "本番", sensitive: true, selected: false }] }) };
    });
    render(<App bridge={b} />);
    fireEvent.click(await screen.findByLabelText("ログイン情報"));
    // 高機密の Vault には印を出す（#125）
    expect(screen.getByLabelText("本番（高機密）")).not.toBeChecked();
    // 印のある Vault を選ぶと注意を出し、読み上げの説明にもつなぐ。選べるまま（#142）
    expect(screen.queryByText(/乗っ取られると/)).toBeNull();
    const prod = screen.getByLabelText("本番（高機密）");
    fireEvent.click(prod);
    expect(prod).toBeChecked();
    expect(prod).toHaveAccessibleDescription("拡張機能が乗っ取られると、この Vault のアイテムも読まれます");
    // 印の無い Vault には出さない。外すと消える
    expect(screen.getByLabelText("ログイン情報")).not.toHaveAttribute("aria-describedby");
    // 入れ物（aria-live）は、文を出し入れしても残す
    const live = screen.getByText(/乗っ取られると/).parentElement!;
    expect(live).toHaveAttribute("aria-live", "polite");
    fireEvent.click(prod);
    expect(screen.queryByText(/乗っ取られると/)).toBeNull();
    expect(live).toBeInTheDocument();
    expect(prod).not.toHaveAttribute("aria-describedby");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await waitFor(() => expect(b.sent).toContainEqual({ type: "select", vaultIds: ["v1"] }));
    fireEvent.click(await screen.findByRole("button", { name: "設定" }));
    expect(await screen.findByRole("list", { name: "Vault" })).not.toHaveTextContent("高機密");
  });

  it("ログインとロックの解除の画面の入力欄は、どれもスペルチェックを無効にする（#221）", async () => {
    for (const v of [view({}), view({ status: "locked", email: "user@example.com" })]) {
      const b = bridge(() => ({ ok: true, view: v }));
      const { container, unmount } = render(<App bridge={b} />);
      await screen.findByLabelText("マスターパスワード");
      const fields = [...container.querySelectorAll<HTMLElement>("input, textarea")].filter(
        (el) => !(el instanceof HTMLInputElement && el.type === "checkbox"),
      );
      expect(fields.length).toBeGreaterThan(0);
      expect(fields.filter((el) => el.getAttribute("spellcheck") !== "false")).toEqual([]);
      unmount();
    }
  });

  it("ロック中は、Secret Key を置いていればマスターパスワードだけを聞く", async () => {
    const b = bridge(() => ({ ok: true, view: view({ status: "locked", email: "user@example.com", secretKeyStored: true }) }));
    render(<App bridge={b} />);
    fireEvent.change(await screen.findByLabelText("マスターパスワード"), { target: { value: "pw" } });
    expect(screen.queryByLabelText("Secret Key")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "ロックを解除" }));
    await waitFor(() => expect(b.sent.at(-1)).toEqual({ type: "unlock", password: "pw", secretKey: null }));
  });

  it("エラーと知らせを出す", async () => {
    const b = bridge(() => ({ ok: false, error: "サーバに接続できません。", view: view({ status: "locked", notices: ["デバイスがロックされたため、ロックしました。"] }) }));
    render(<App bridge={b} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("サーバに接続できません。");
    expect(screen.getByRole("status")).toHaveTextContent("デバイスがロックされたため");
  });
  describe("候補", () => {
    const match = { id: "c1", vaultId: "v1", itemId: "i1", username: "alice", title: "Example", host: "login.example.com", insecure: false, submit: true };
    const item = { vaultId: "v1", id: "i1", title: "Example", kind: "login", fillOnly: false, hostOnly: false };
    const unlocked = (patch: Partial<View> = {}) => view({ status: "unlocked", items: [item], ...patch });

    it("解錠中は、選んでいるタブの候補を求め、選ぶと入れて閉じる", async () => {
      const b = bridge((req) =>
        req.type === "candidates" ? { ok: true, view: unlocked({ matches: [match] }) } : req.type === "fill" ? { ok: true, done: true, view: unlocked() } : { ok: true, view: unlocked() },
      );
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: /^Example .*自動入力して送信$/ }));
      await waitFor(() => expect(b.close).toHaveBeenCalled());
      expect(b.sent.filter((r) => r.type === "candidates")).toEqual([{ type: "candidates", tabId: 7 }]);
      expect(b.sent.at(-1)).toEqual({ type: "fill", candidateId: "c1" });
    });

    it("求めているあいだは「確認中…」を出し、求めたあとに消す", async () => {
      let resolve: ((r: Response) => void) | null = null;
      const b = bridge(() => ({ ok: true, view: unlocked() }));
      b.send = vi.fn(async (req: Request): Promise<Response> => {
        b.sent.push(req);
        if (req.type === "candidates") return new Promise<Response>((r) => (resolve = r));
        return { ok: true, view: unlocked() };
      });
      // 開いているタブを読むのを遅らせ、「確認中…」が出てから候補の要求が送られるまでのあいだを広げる。
      b.activeTab = vi.fn(() => new Promise<number>((r) => setTimeout(() => r(7), 20)));
      render(<App bridge={b} />);
      // 「確認中…」は解錠中の状態を受け取った時点で出て、候補の要求は開いているタブを読んでから送られる。
      // 要求が送られる前に返そうとすると、返し先が無いまま要求が残るので、送られるのを待ってから返す（#208）。
      expect(await screen.findByText("確認中…")).toBeInTheDocument();
      await waitFor(() => expect(resolve).not.toBeNull());
      expect(screen.getByText("確認中…")).toBeInTheDocument();
      resolve!({ ok: true, view: unlocked() });
      await waitFor(() => expect(screen.queryByText("確認中…")).toBeNull());
    });

    it("入れたが送らなかったときは、閉じずに理由を出す。http なら印を出す", async () => {
      const b = bridge((req) =>
        req.type === "candidates"
          ? { ok: true, view: unlocked({ matches: [{ ...match, insecure: true }] }) }
          : req.type === "fill"
            ? { ok: true, done: false, message: "入力しました。送信先が変わったため、送信していません。", view: unlocked() }
            : { ok: true, view: unlocked() },
      );
      render(<App bridge={b} />);
      expect(await screen.findByText("暗号化されていない接続")).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: /^Example .*自動入力して送信$/ }));
      expect(await screen.findByRole("status")).toHaveTextContent("送信していません");
      expect(b.close).not.toHaveBeenCalled();
    });

    it("アイテムの詳細で「自動で送信しない」を変えると保存し、候補を求め直す", async () => {
      const b = bridge(() => ({ ok: true, view: unlocked() }));
      render(<App bridge={b} />);
      // 一覧には設定を出さず、アイテムの詳細に置く。
      const row = await screen.findByRole("button", { name: /^Example/ });
      expect(screen.queryByRole("checkbox")).toBeNull();
      fireEvent.click(row);
      fireEvent.click(screen.getByLabelText("自動で送信しない"));
      await waitFor(() => expect(b.sent.filter((r) => r.type === "candidates")).toHaveLength(2));
      expect(b.sent).toContainEqual({ type: "setItemOptions", vaultId: "v1", itemId: "i1", fillOnly: true, hostOnly: false });
      await waitFor(() => expect(screen.getByRole("radio", { name: "ホスト" })).toBeEnabled());
      expect(screen.getByRole("radio", { name: "ドメイン" })).toBeChecked();
      fireEvent.click(screen.getByRole("radio", { name: "ホスト" }));
      await waitFor(() => expect(b.sent).toContainEqual({ type: "setItemOptions", vaultId: "v1", itemId: "i1", fillOnly: false, hostOnly: true }));
      fireEvent.click(screen.getByRole("button", { name: "戻る" }));
      // 戻ったら、開いていた行にフォーカスを戻す。検索で行が出直しても、検索からフォーカスを奪わない。
      expect(screen.getByRole("button", { name: /^Example/ })).toHaveFocus();
      const search = screen.getByLabelText("すべてのアイテムを検索");
      search.focus();
      fireEvent.change(search, { target: { value: "zzz" } });
      expect(screen.getByText("該当なし")).toBeInTheDocument();
      fireEvent.change(search, { target: { value: "" } });
      expect(screen.getByRole("button", { name: /^Example/ })).toBeInTheDocument();
      expect(search).toHaveFocus();
    });

    const PAGE = { host: "login.example.com", urlMatched: true };

    it("一致が 1 件なら、ページのホストとユーザー名を出し、押したときだけ値を受け取ってコピーする", async () => {
      const writeText = vi.fn(async () => undefined);
      Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
      const v = unlocked({ matches: [match], page: PAGE });
      const b = bridge((req) => ({ ok: true, view: v, ...(req.type === "getLoginField" && { value: `value of ${req.field}` }) }));
      render(<App bridge={b} />);
      expect(await screen.findByRole("heading", { name: "login.example.com" })).toBeInTheDocument();
      expect(screen.getByRole("list", { name: "候補" })).toHaveTextContent("alice");
      expect(b.sent.some((r) => r.type === "getLoginField")).toBe(false);
      for (const [label, field] of [["ユーザー名", "username"], ["パスワード", "password"]] as const) {
        fireEvent.click(screen.getByRole("button", { name: `Exampleの${label}をコピー` }));
        await waitFor(() => expect(writeText).toHaveBeenLastCalledWith(`value of ${field}`));
        // 値を受け取り、消す期限を決めてもらってから書き込む（#430）。
        await waitFor(() =>
          expect(b.sent.slice(-3)).toEqual([
            { type: "getLoginField", vaultId: "v1", itemId: "i1", field },
            // 値ではなく、照合の値だけを渡す。
            { type: "clipboard", step: "begin", digest: { salt: expect.stringMatching(/^[0-9a-f]{32}$/), hash: expect.stringMatching(/^[0-9a-f]{64}$/) } },
            { type: "clipboard", step: "done" },
          ]),
        );
      }
      expect(screen.queryByText(/value of/)).toBeNull();
    });

    it("消す期限を決められなければ書き込まず、書き込めなければ service worker に知らせる（#430）", async () => {
      const writeText = vi.fn(async () => Promise.reject(new Error("denied")));
      Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
      const v = unlocked({ matches: [match], page: PAGE });
      let refuse = true;
      const b = bridge((req) =>
        req.type === "clipboard" && refuse
          ? { ok: false, error: "エラーが発生しました。", view: v }
          : { ok: true, view: v, ...(req.type === "getLoginField" && { value: "x" }) },
      );
      render(<App bridge={b} />);
      const copy = await screen.findByRole("button", { name: "Exampleのパスワードをコピー" });
      fireEvent.click(copy);
      expect(await screen.findByText("コピーできませんでした")).toBeInTheDocument();
      expect(writeText).not.toHaveBeenCalled();
      refuse = false;
      fireEvent.click(copy);
      await waitFor(() => expect(b.sent.at(-1)).toEqual({ type: "clipboard", step: "failed" }));
      expect(await screen.findByText("コピーできませんでした")).toBeInTheDocument();
    });

    it("一致が 2 件以上なら、並べて出し、別のホストのフレームに入れるものにはホストを出す", async () => {
      const matches = [match, { ...match, id: "c2", itemId: "i2", title: "Framed", host: "login.example.com › other.example.com", submit: false }];
      const b = bridge(() => ({ ok: true, view: unlocked({ matches, page: PAGE }) }));
      render(<App bridge={b} />);
      expect(await screen.findByRole("button", { name: /^Example .*自動入力して送信$/ })).toHaveFocus();
      expect(screen.getByRole("button", { name: /^Framed .*自動入力$/ })).toHaveTextContent("login.example.com › other.example.com");
      expect(screen.getByRole("button", { name: "Framedのパスワードをコピー" })).toBeInTheDocument();
    });

    it("一致が無ければ、そのことと、WebUI を開くリンクを出す", async () => {
      const b = bridge(() => ({ ok: true, view: unlocked({ serverUrl: "https://serk.example.com", page: { host: "news.example.com", urlMatched: false } }) }));
      render(<App bridge={b} />);
      expect(await screen.findByText("一致なし")).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "アイテムに URL を追加" })).toHaveAttribute("href", "https://serk.example.com");
    });

    it("URL は一致しても入力するフィールドが無いときは、一致なしと出さない", async () => {
      const b = bridge(() => ({ ok: true, view: unlocked({ serverUrl: "https://serk.example.com", page: PAGE }) }));
      render(<App bridge={b} />);
      expect(await screen.findByText("入力できるフィールドなし")).toBeInTheDocument();
      expect(screen.queryByText("一致なし")).toBeNull();
      expect(screen.queryByRole("link", { name: "アイテムに URL を追加" })).toBeNull();
    });

    it("入力したあとは、使った候補を押せない形で残し、一致なしと出さない", async () => {
      const b = bridge((req) =>
        req.type === "candidates"
          ? { ok: true, view: unlocked({ matches: [match], page: PAGE }) }
          : req.type === "fill"
            ? { ok: true, done: false, message: "入力しました。サイトのボタンで送信してください。", view: unlocked() }
            : { ok: true, view: unlocked() },
      );
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: /^Example .*自動入力して送信$/ }));
      await screen.findByRole("status");
      expect(screen.getByRole("button", { name: /^Example .*入力しました$/ })).toBeDisabled();
      expect(screen.queryByText("一致なし")).toBeNull();
    });

    describe("候補が遅れて届いたとき", () => {
      /** 候補の応答を、`release` を呼ぶまで返さない。 */
      function delayed(patch: Partial<View> = {}) {
        let release!: () => void;
        const gate = new Promise<void>((r) => (release = r));
        const b = bridge(async (req) => {
          if (req.type !== "candidates") return { ok: true, view: unlocked(patch) };
          await gate;
          return { ok: true, view: unlocked({ ...patch, matches: [match], page: PAGE }) };
        });
        return { b, release };
      }
      const CARD = { name: /^Example .*自動入力して送信$/ };

      it("何も操作していなければ、最初の候補にフォーカスを置く", async () => {
        const { b, release } = delayed();
        render(<App bridge={b} />);
        await screen.findByText("確認中…");
        // ショートカットで押したままの修飾キーは、操作に数えない。
        fireEvent.keyDown(document.body, { key: "Alt" });
        release();
        expect(await screen.findByRole("button", CARD)).toHaveFocus();
      });

      it.each([
        ["検索", "すべてのアイテムを検索", {}],
        ["マスターパスワード", "マスターパスワード", { vaults: [{ id: "v1", name: "ログイン情報", sensitive: false, itemCount: 0, state: "needsUnlock" as const }] }],
      ])("%sの入力中なら、フォーカスを移さない", async (_, label, patch) => {
        const { b, release } = delayed(patch);
        render(<App bridge={b} />);
        const field = await screen.findByLabelText(label);
        field.focus();
        fireEvent.change(field, { target: { value: "ma" } });
        release();
        await screen.findByRole("button", CARD);
        expect(field).toHaveFocus();
        expect(field).toHaveValue("ma");
        expect(b.sent.some((r) => r.type === "fill")).toBe(false);
      });

      it("操作したあとにフォーカスが外れていても、移さない", async () => {
        const { b, release } = delayed();
        render(<App bridge={b} />);
        await screen.findByText("確認中…");
        fireEvent.pointerDown(document.body);
        release();
        expect(await screen.findByRole("button", CARD)).not.toHaveFocus();
      });
    });

    it("コピーできなかったら、押したボタンの所に文字で出す", async () => {
      const v = unlocked({ items: [{ ...item, hasPassword: true as const }] });
      const b = bridge((req) => (req.type === "getLoginField" ? { ok: false, error: "アイテムが見つかりません。", view: v } : { ok: true, view: v }));
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: "Exampleのパスワードをコピー" }));
      expect(await screen.findByText("コピーできませんでした")).toHaveClass("pop-copy-failed");
      expect(screen.getByRole("alert")).toHaveTextContent("アイテムが見つかりません。");
    });

    it("アイテムの名前とユーザー名で検索できる", async () => {
      const items = [{ ...item, username: "alice" }, { ...item, id: "i2", title: "Forum", username: "bob" }];
      const b = bridge(() => ({ ok: true, view: unlocked({ items }) }));
      render(<App bridge={b} />);
      const list = await screen.findByRole("list", { name: "アイテム" });
      fireEvent.change(screen.getByLabelText("すべてのアイテムを検索"), { target: { value: "BOB" } });
      expect(list).toHaveTextContent("Forum");
      expect(list).not.toHaveTextContent("Example");
    });

    it("ワンタイムパスワードのアイテムは、コードと残り秒数を出し、区切りなしの値をコピーする", async () => {
      const writeText = vi.fn(async () => undefined);
      Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
      const withTotp = { ...item, hasTotp: true };
      const b = bridge((req) =>
        req.type === "getTotp"
          ? { ok: true, view: unlocked({ items: [withTotp] }), totp: { code: "94287082", remaining: 23, period: 30 } }
          : { ok: true, view: unlocked({ items: [withTotp] }) },
      );
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: /^Example/ }));
      fireEvent.click(await screen.findByRole("button", { name: "ワンタイムパスワードを表示" }));
      expect(await screen.findByText("9428 7082")).toBeInTheDocument();
      expect(screen.getByText(/2[23]秒/)).toBeInTheDocument();
      expect(b.sent).toContainEqual({ type: "getTotp", vaultId: "v1", itemId: "i1" });
      fireEvent.click(screen.getByRole("button", { name: "ワンタイムパスワードをコピー" }));
      await waitFor(() => expect(writeText).toHaveBeenCalledWith("94287082"));
    });

    it("ワンタイムパスワードの無いアイテムの表示は変えない", async () => {
      const b = bridge(() => ({ ok: true, view: unlocked() }));
      render(<App bridge={b} />);
      fireEvent.click(await screen.findByRole("button", { name: /^Example/ }));
      expect(await screen.findByRole("heading", { name: "Example" })).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "ワンタイムパスワードを表示" })).toBeNull();
      expect(b.sent.every((r) => r.type !== "getTotp")).toBe(true);
    });
  });

  it("常駐エージェントの承認を待つあいだ、受取先の指紋を出す（#135）", async () => {
    let release: (r: Response) => void = () => undefined;
    const locked = view({ status: "locked", email: "user@example.com", agent: "connected" });
    const sent: Request[] = [];
    const b: Bridge = {
      send: vi.fn(async (req: Request): Promise<Response> => {
        sent.push(req);
        if (req.type === "unlockAgent") return new Promise<Response>((r) => (release = r));
        if (req.type === "getState" && sent.some((x) => x.type === "unlockAgent")) {
          return { ok: true as const, view: { ...locked, agentFingerprint: "d19b f3f0 8278 2c87" } };
        }
        return { ok: true as const, view: locked };
      }),
      requestHost: vi.fn(async () => true),
      hasHost: vi.fn(async () => false),
      activeTab: vi.fn(async () => 7),
      close: vi.fn(),
    };
    render(<App bridge={b} />);
    fireEvent.click(await screen.findByRole("button", { name: "Windows Hello でロックを解除" }));
    expect(await screen.findByText("d19b f3f0 8278 2c87", {}, { timeout: 3000 })).toBeInTheDocument();
    expect(screen.getByText("確認コード")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("承認待ち");
    release({ ok: true, view: view({ status: "unlocked", agent: "connected" }) });
    await waitFor(() => expect(screen.queryByText("d19b f3f0 8278 2c87")).toBeNull());
  });

  it("解錠の応答のあとに届いた古い読み直しで、ロック中の表示に戻さない（#135）", async () => {
    let release: (r: Response) => void = () => undefined;
    const stale: ((r: Response) => void)[] = [];
    const locked = view({ status: "locked", email: "user@example.com", agent: "connected" });
    let unlocking = false;
    const b: Bridge = {
      send: vi.fn(async (req: Request): Promise<Response> => {
        if (req.type === "unlockAgent") {
          unlocking = true;
          return new Promise<Response>((r) => (release = r));
        }
        if (req.type === "getState" && unlocking) {
          // 承認を待っていた時点の値を、遅れて返す
          return new Promise<Response>((r) => stale.push(r));
        }
        // 解錠のあと（候補を求める要求など）は、解錠した表示を返す
        return { ok: true as const, view: unlocking ? view({ status: "unlocked", agent: "connected" }) : locked };
      }),
      requestHost: vi.fn(async () => true),
      hasHost: vi.fn(async () => false),
      activeTab: vi.fn(async () => 7),
      close: vi.fn(),
    };
    render(<App bridge={b} />);
    fireEvent.click(await screen.findByRole("button", { name: "Windows Hello でロックを解除" }));
    await waitFor(() => expect(stale.length).toBeGreaterThan(0));
    // 解錠の応答と、待っていた時点の読み直しの応答を、続けて返す（描き直しの前に届く）
    release({ ok: true, view: view({ status: "unlocked", agent: "connected" }) });
    for (const r of stale) r({ ok: true, view: { ...locked, agentFingerprint: "d19b f3f0 8278 2c87" } });
    await screen.findByRole("button", { name: "ロック" });
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByRole("button", { name: "Windows Hello でロックを解除" })).toBeNull();
    expect(screen.queryByText("d19b f3f0 8278 2c87")).toBeNull();
  });

  it("承認を待つあいだに開き直したポップアップも、指紋が消えるまで読み直す（#135）", async () => {
    const locked = view({ status: "locked", email: "user@example.com", agent: "connected" });
    let calls = 0;
    const b: Bridge = {
      send: vi.fn(async (): Promise<Response> => {
        calls += 1;
        return calls < 3
          ? { ok: true as const, view: { ...locked, agentFingerprint: "d19b f3f0 8278 2c87" } }
          : { ok: true as const, view: view({ status: "unlocked", agent: "connected" }) };
      }),
      requestHost: vi.fn(async () => true),
      hasHost: vi.fn(async () => false),
      activeTab: vi.fn(async () => 7),
      close: vi.fn(),
    };
    render(<App bridge={b} />);
    expect(await screen.findByText("d19b f3f0 8278 2c87")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText("d19b f3f0 8278 2c87")).toBeNull(), { timeout: 3000 });
  });

  it("前に選んでいた高機密の Vault は、開いた時点で注意を出し、外すと消す（#142）", async () => {
    const b = bridge(() => ({
      ok: true,
      view: view({ status: "selecting", candidates: [{ id: "v2", name: "本番", sensitive: true, selected: true }] }),
    }));
    render(<App bridge={b} />);
    const prod = await screen.findByLabelText("本番（高機密）");
    expect(prod).toBeChecked();
    expect(prod).toHaveAccessibleDescription("拡張機能が乗っ取られると、この Vault のアイテムも読まれます");
    fireEvent.click(prod);
    expect(screen.queryByText(/乗っ取られると/)).toBeNull();
    expect(prod).not.toHaveAttribute("aria-describedby");
  });
});
