import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { VaultMark } from "@web/brand";
import { ACCOUNT_CHANGED } from "@web/vault/accountRecords";
import { KEY_SETTINGS_ROLLED_BACK } from "@web/vault/rollbackText";
import {
  ACCOUNT_MISMATCH, AGENT_UPDATE_REQUIRED, CREATOR_ISSUE_NOTICES, ROLLBACK, VAULT_KEY_REWRAP,
  type AgentPasskeyPending, type CreatorIssue, type LoginRequest, type Request, type Response, type View,
} from "../core/messages";
import { normalizeServerUrl } from "../core/serverUrl";
import { RestoreEntry, RestoreForm, RestoredNotices } from "./ServerRestore";
import type { Bridge } from "./bridge";
import { CodeBand, Cover, CoverCode, Field, Note, SensitiveMark, Shell, Waiting, button, input, link, subtle } from "./parts";
import { Unlocked, type Used } from "./Unlocked";

/** 承認を待つあいだに状態を読み直す間隔。 */
const AGENT_POLL_MS = 500;

export function App({ bridge }: { bridge: Bridge }) {
  const [view, setView] = useState<View | null>(null);
  const [error, setError] = useState<string | null>(null);
  // 承認の問い合わせのエラー。問い合わせは裏で繰り返すので、ほかの操作のエラーと分け、成功したらこれだけを消す。
  const [pollError, setPollError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reselect, setReselect] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  // サーバの復元の確認の画面（ADR 0019 の 7-1）を開いているか。確認するものが無くなったら閉じる。
  const [restoring, setRestoring] = useState(false);
  if (restoring && view && !view.restore) setRestoring(false);
  // 保存していない Secret Key を、確認の画面で入れ直さなくてよいように、このポップアップのあいだだけ持つ。
  const [typedKey, setTypedKey] = useState("");

  // 承認を待つあいだの読み直しを続けてよいか。応答が返ったら、表示を変える前に同じ処理の中で偽にし、
  // あとから届いた読み直しの古い応答（ロック中・指紋あり）で上書きしない（#135）
  const pollingAgent = useRef(false);
  const [acknowledgedRecovery, setAcknowledgedRecovery] = useState<ReadonlySet<string>>(() => new Set());
  const sendFull = useCallback(
    async (req: Request): Promise<Response | null> => {
      setBusy(true);
      setError(null);
      setPollError(null);
      setMessage(null);
      try {
        const res = await bridge.send(req);
        if (req.type === "unlockAgent" || req.type === "agentSwitchStart" || req.type === "confirmRestore") pollingAgent.current = false;
        if (res.ok && res.acknowledgedRecoveryNotice && req.type === "acknowledgeRecoveryNotice") {
          setAcknowledgedRecovery((ids) => new Set(ids).add(req.id));
        }
        setView(res.view);
        if (!res.ok) setError(res.error);
        else if (res.message) setMessage(res.message);
        return res;
      } catch {
        setError("拡張機能と通信できません。");
        return null;
      } finally {
        setBusy(false);
      }
    },
    [bridge],
  );
  const send = useCallback(async (req: Request): Promise<boolean> => (await sendFull(req))?.ok ?? false, [sendFull]);

  // 常駐エージェントに鍵を求めているあいだ（承認ウィンドウを出しているあいだ）は、状態を読み直して確認コードを出す（#135）。
  // ［解錠］を押したポップアップのほか、待つあいだに開き直したポップアップ（指紋が出ている）でも読み直す。
  const [waitingAgent, setWaitingAgent] = useState(false);
  const showsFingerprint = view?.agentFingerprint != null;
  // 2 段階認証の承認を待っているあいだも、承認されたか（Vault を選ぶ画面になったか）を読み直す。
  const approving = view?.status === "approving";
  // つなぐ形への切り替えの前に、鍵を受け取れるかを試しているあいだも同じ（開き直したポップアップにも結果を出す）。
  const trying = view?.agentSwitch === "trying";
  const polling = waitingAgent || showsFingerprint || approving || trying;
  useEffect(() => {
    if (!polling) return;
    let active = true;
    const read = () => {
      void bridge.send({ type: "getState" }).then(
        (res) => {
          // 押したポップアップでは、解錠の応答が返ったあとの読み直しを使わない
          if (active && (pollingAgent.current || !waitingAgent)) setView(res.view);
        },
        () => undefined,
      );
    };
    read();
    const timer = setInterval(read, AGENT_POLL_MS);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [bridge, polling, waitingAgent]);
  const askAgent = useCallback(async (req: Request) => {
    pollingAgent.current = true;
    setWaitingAgent(true);
    try {
      return await send(req);
    } finally {
      pollingAgent.current = false;
      setWaitingAgent(false);
    }
  }, [send]);

  const onScopePolled = useCallback((res: Response | null) => {
    setPollError(!res ? "拡張機能と通信できません。" : res.ok ? null : res.error);
    if (res) setView(res.view);
  }, []);

  // 範囲の変更と切り替えの承認は、どの画面を開いていても問い合わせを続ける。
  const pendingScope = view?.agentPasskeyPending;
  usePasskeyPoll(bridge, pendingScope?.scopeChange ? pendingScope : null, onScopePolled);

  // 利用者が操作したか。操作したあとは、遅れて届いた候補にフォーカスを移さない。ショートカットで開いたときに
  // 押したままの修飾キーは、操作に数えない。
  const touched = useRef(false);
  useEffect(() => {
    const touch = (e: Event) => {
      if (e instanceof KeyboardEvent && ["Alt", "Control", "Meta", "Shift"].includes(e.key)) return;
      touched.current = true;
    };
    const events = ["keydown", "pointerdown", "input"] as const;
    for (const name of events) window.addEventListener(name, touch, true);
    return () => {
      for (const name of events) window.removeEventListener(name, touch, true);
    };
  }, []);

  // 解錠しているあいだ、開いているタブの候補を求める（ポップアップを開いたとき・解錠したとき）。
  const unlocked = view?.status === "unlocked";
  // アイテムの設定を変えると、service worker は候補を捨てるので、出し直す。
  const [refresh, setRefresh] = useState(0);
  // 候補を求め終えた回（求めているあいだは「一致しない」と出さない）。
  const [checkedRun, setCheckedRun] = useState<number | null>(null);
  const checked = checkedRun === refresh;
  // 選んだ候補。service worker は 1 回で候補を捨てるので、求め直すまで、選んだときの表示を残す。
  const [used, setUsed] = useState<Used | null>(null);
  useEffect(() => {
    if (!unlocked) return;
    let active = true;
    bridge
      .activeTab()
      .then((tabId) => (tabId === null || !active ? null : bridge.send({ type: "candidates", tabId })))
      .then(
        (res) => {
          if (!active) return;
          if (res) setView(res.view);
          setUsed(null);
          setCheckedRun(refresh);
        },
        () => {
          if (active) setCheckedRun(refresh);
        },
      );
    return () => {
      active = false;
    };
  }, [bridge, unlocked, refresh]);

  // ポップアップを開いたら、今の状態を読む（開いたことは操作として数える）。
  useEffect(() => {
    let active = true;
    bridge.send({ type: "getState" }).then(
      (res) => {
        if (!active) return;
        setView(res.view);
        if (!res.ok) setError(res.error);
      },
      () => {
        if (active) setError("拡張機能と通信できません。");
      },
    );
    return () => {
      active = false;
    };
  }, [bridge]);

  // 裏で同期しているあいだは、終わるまで読み直す（service worker が起きた直後など）。
  // つなぐ形に切り替えられるかを確かめているあいだも同じ。
  const syncing = (view?.syncing ?? false) || (view?.agentChecking ?? false);
  useEffect(() => {
    if (!syncing || busy) return;
    const timer = setTimeout(() => {
      bridge.send({ type: "getState" }).then(
        (res) => setView(res.view),
        () => undefined,
      );
    }, 500);
    return () => clearTimeout(timer);
  }, [bridge, syncing, busy, view]);

  if (!view) {
    return (
      <Shell>
        {error ? (
          <Note role="alert" warning>
            {error}
          </Note>
        ) : (
          <p className="px-5 text-sm">読み込み中…</p>
        )}
      </Shell>
    );
  }

  const fill = async (candidateId: string) => {
    const chosen = { id: candidateId, matches: view.matches, page: view.page ?? null };
    setUsed({ ...chosen, filled: false });
    const res = await sendFull({ type: "fill", candidateId });
    setUsed(res && { ...chosen, filled: res.ok });
    if (res?.ok && res.done) bridge.close();
  };

  const login = async (req: LoginRequest) => {
    setTypedKey(req.secretKey ?? "");
    if (await send(req)) setReselect(false);
  };
  const unlock = (password: string, secretKey: string | null) => {
    setTypedKey(secretKey ?? "");
    void send({ type: "unlock", password, secretKey });
  };
  const restore = view.accountChanged ? undefined : view.restore;

  // 拡張機能で使う Vault の変更（ADR 0014 の 9-4）。解錠中は、今の画面に並べて出す。
  const scopeChange = view.status === "locked" ? view.scopeChange : undefined;
  const addition = view.status === "unlocked" && !(restoring && restore) && view.scopeChange?.state === "needed" ? view.scopeChange : undefined;
  const startScopeChange = () => void send({ type: "scopeChangeStart" });
  // 拡張だけで解錠する形からの切り替え。今の形の画面に並べて出し、待っているあいだも今の形で使えるようにする。
  const agentSwitch = reselect || (restoring && restore) ? undefined : view.agentSwitch;

  // 解錠中に始めた復元の確認の途中で、ポップアップを開き直した。ロックの画面と、要ロック解除の Vault があるときは、
  // `AgentUnlock` が指紋を出す。
  const confirmingRestore =
    restore !== undefined && !restoring && view.status === "unlocked" && !view.vaults.some((v) => v.state === "needsUnlock");

  const recovery = view.recoveryNotice;
  const notes = (
    <>
      {recovery && !acknowledgedRecovery.has(recovery.id) && (
        <Note>
          <p role="status">{recovery.text}</p>
          <button
            type="button"
            className={`${link} mt-2`}
            disabled={busy}
            onClick={() => void send({ type: "acknowledgeRecoveryNotice", id: recovery.id })}
          >
            既読にする
          </button>
        </Note>
      )}
      <RestoredNotices view={view} busy={busy} onDismiss={() => void send({ type: "dismissRestoreNotice" })} />
      {view.creatorIssue && (
        <CreatorIssueNotice
          issue={view.creatorIssue}
          busy={busy}
          onBegin={() => void send({ type: "checkpointBegin" })}
        />
      )}
      {/* 古いデータの通知は、復元の確認の入口と同じことを言うので、重ねて出さない。 */}
      {view.notices
        .filter((n) => !(restore && n === ROLLBACK) && !(view.creatorIssue && CREATOR_ISSUE_NOTICES.includes(n)))
        .map((n) => (
        <Note key={n} role="status">
          {n}
        </Note>
      ))}
      {[...new Set([error, pollError])].map(
        (text) =>
          text && (
            <Note key={text} role="alert" warning>
              {text}
            </Note>
          ),
      )}
      {message && <Note role="status">{message}</Note>}
      {view.accountChanged && (
        // パスワードでも、パスキーの承認や復旧コードでも、ログインのあとに止めたら出す（ADR 0016 の 3-3）。
        <Note role="alert" warning>
          <p className="font-bold">{view.accountChanged.email}</p>
          <p>{ACCOUNT_CHANGED}</p>
          <button type="button" className={`${link} mt-2`} disabled={busy} onClick={() => void send({ type: "forgetChangedAccount", previousId: view.accountChanged!.previousId })}>
            このデバイスから削除
          </button>
        </Note>
      )}
      {restore && !restoring && (
        <RestoreEntry
          busy={busy}
          reason={error !== KEY_SETTINGS_ROLLED_BACK}
          onOpen={() => {
            setError(null);
            setRestoring(true);
          }}
        />
      )}
    </>
  );

  /** ポップアップに並べて出す、承認ウィンドウと見比べるコード（ロックの解除の画面が出すものを除く）。 */
  const sideCode = (agentSwitch === "trying" || confirmingRestore) && view.agentFingerprint;
  const switching = (
    <>
      {agentSwitch === "available" && (
        <AgentSwitch busy={busy} secretKeyStored={view.secretKeyStored} onStart={() => void askAgent({ type: "agentSwitchStart" })} />
      )}
      {agentSwitch === "confirm" && (
        <AgentSwitchConfirm
          busy={busy}
          secretKeyStored={view.secretKeyStored}
          unopened={view.agentSwitchUnopened ?? []}
          onStart={() => void send({ type: "agentSwitchContinue" })}
          onCancel={() => void send({ type: "scopeChangeCancel" })}
        />
      )}
    </>
  );
  // 止まった画面では主操作を CreatorIssueNotice に一本化し、共通下部のボタンは出さない。
  const checkpoint = !busy && !view.creatorIssue && (
    view.agent === null
      ? <CheckpointImport onError={setError} onImport={(contents) => send({ type: "trustCreatorCheckpoint", contents })} />
      : <button type="button" className={link} onClick={() => void send({ type: "checkpointBegin" })}>
        署名鍵のチェックポイントを登録し直す
      </button>
  );
  const scopeProps = { busy, onCancel: () => void send({ type: "scopeChangeCancel" }) };

  if (restoring && restore) {
    return (
      <Shell>
        {notes}
        <div className="pop-form">
          <RestoreForm
            restore={restore}
            initialSecretKey={typedKey}
            busy={busy}
            code={view.agentFingerprint}
            onSubmit={(req) =>
              void (view.agent !== null ? askAgent(req) : send(req)).then((ok) => {
                if (!ok) return;
                setRestoring(false);
                setReselect(false);
                setTypedKey("");
              })
            }
            onCancel={() => setRestoring(false)}
          />
          {checkpoint}
        </div>
      </Shell>
    );
  }
  if (view.status === "signedOut" || view.status === "needsLogin" || reselect) {
    return (
      <Shell>
        {notes}
        <LoginForm
          view={view}
          busy={busy}
          bridge={bridge}
          reselect={reselect || view.status === "signedOut"}
          extra={checkpoint}
          onCancel={reselect ? () => setReselect(false) : null}
          onView={setView}
          onSubmit={async (req) => {
            if (!(await bridge.requestHost(req.serverUrl))) {
              setError("サーバへのアクセスが許可されていません。");
              return;
            }
            await login(req);
          }}
        />
      </Shell>
    );
  }
  if (view.status === "approving" && view.approval) {
    return (
      <Shell>
        {notes}
        <ApprovalWait
          approval={view.approval}
          busy={busy}
          onOpen={() => void send({ type: "openApproval" })}
          onRecoveryCode={(code) => send({ type: "recoveryLogin", code })}
          onCancel={() => void send({ type: "cancelApproval" })}
        />
      </Shell>
    );
  }
  if (view.status === "selecting") {
    return (
      <Shell>
        {notes}
        <div className="pop-form">
          <SelectForm view={view} busy={busy} onSubmit={(ids) => void send({ type: "select", vaultIds: ids })} onCancel={() => void send({ type: "cancelSelect" })} />
          {checkpoint}
        </div>
      </Shell>
    );
  }
  if (view.status === "locked") {
    const changing = scopeChange && scopeChange.state !== "declined";
    // 承認ウィンドウを待っているあいだは、見比べるコードだけを出す。
    const waiting = !changing && view.agent !== null && view.agentFingerprint !== null;
    return (
      <Shell>
        {notes}
        <Cover>
          {agentSwitch === "pending" && <ScopeChange {...scopeProps} cover pending={view.agentPasskeyPending ?? null} signsOut={false} onStart={null} />}
          {sideCode && (
            <>
              <CoverCode code={sideCode} />
              <Waiting />
            </>
          )}
          {scopeChange?.state === "unsent" ? (
            <ScopeUnsent busy={busy} onRetry={() => void send({ type: "scopeShrinkRetry" })} />
          ) : scopeChange && changing ? (
            <ScopeChange
              {...scopeProps}
              cover
              pending={view.agentPasskeyPending ?? null}
              signsOut={scopeChange.signsOut}
              onStart={scopeChange.empty ? null : startScopeChange}
            />
          ) : view.agent !== null ? (
            <AgentUnlock view={view} busy={busy} cover failed={error !== null} onUnlock={() => void askAgent({ type: "unlockAgent" })} />
          ) : (
            <UnlockForm view={view} busy={busy} onSubmit={unlock} />
          )}
          {switching}
          {!waiting && (
            <div className="mt-auto flex flex-col gap-3 pt-4">
              {scopeChange?.state === "declined" && (
                <button type="button" className={link} disabled={busy} onClick={startScopeChange}>
                  拡張機能で使う Vault を変更
                </button>
              )}
              {view.agent === null && (
                <button type="button" className={link} disabled={busy} onClick={() => setReselect(true)}>
                  Vault を選び直す
                </button>
              )}
              {checkpoint}
              <button type="button" className={link} disabled={busy} onClick={() => void send({ type: "logout" })}>
                ログアウト
              </button>
            </div>
          )}
        </Cover>
      </Shell>
    );
  }

  const needsUnlock = view.vaults.filter((v) => v.state === "needsUnlock");
  const asksUnlock = needsUnlock.length > 0;
  return (
    <Unlocked
      view={view}
      busy={busy}
      checked={checked}
      used={used}
      touched={touched}
      sendFull={sendFull}
      notes={notes}
      prompts={
        (addition || agentSwitch || sideCode || asksUnlock) && (
          <div className="flex flex-col gap-4 px-5 pt-1 pb-4">
            {addition && <ScopeChange {...scopeProps} cover={false} pending={null} signsOut={addition.signsOut} onStart={startScopeChange} />}
            {agentSwitch === "pending" && (
              <ScopeChange {...scopeProps} cover={false} pending={view.agentPasskeyPending ?? null} signsOut={false} onStart={null} />
            )}
            {sideCode && <CodeBand code={sideCode} />}
            {asksUnlock && (
              <section aria-label="ロックされている Vault">
                <ul className="mb-3">
                  {needsUnlock.map((v) => (
                    <li key={v.id} className="flex min-h-10 items-center gap-3 text-sm font-bold">
                      <VaultMark vaultId={v.id} size={24} />
                      <span className="min-w-0 wrap-anywhere">{v.name ?? "（名前を確認できません）"}</span>
                    </li>
                  ))}
                </ul>
                {view.agent !== null ? (
                  <AgentUnlock view={view} busy={busy} onUnlock={() => void askAgent({ type: "unlockAgent" })} />
                ) : (
                  <UnlockForm view={view} busy={busy} onSubmit={unlock} />
                )}
              </section>
            )}
            {switching}
          </div>
        )
      }
      extra={checkpoint}
      onFill={(id) => void fill(id)}
      onReselect={() => setReselect(true)}
      onOptions={(req) => void send(req).then(() => setRefresh((n) => n + 1))}
    />
  );
}

/** 署名鍵の状態で止まった理由と、次に押す操作を 1 つだけ出す（ADR 0014 の 9-2、ADR 0020）。 */
function CreatorIssueNotice(props: { issue: CreatorIssue; busy: boolean; onBegin: () => void }) {
  const { kind, vaultIds, remainingUnverified } = props.issue;
  if (kind === "none") return null;
  const text =
    kind === "registryOlder" ? "サーバの管理者に連絡してください"
    : kind === "vaultKeyRewrap" ? VAULT_KEY_REWRAP
    : kind === "accountMismatch" ? ACCOUNT_MISMATCH
    : kind === "agentUpdateRequired" ? AGENT_UPDATE_REQUIRED
    : null;
  return (
    <Note role="status">
      {text && <p>{text}</p>}
      {vaultIds.length > 0 && (
        <ul className="mt-2 flex flex-col gap-1">
          {vaultIds.map((id) => (
            <li key={id} className="flex min-h-6 items-center gap-2 text-xs">
              <VaultMark vaultId={id} size={18} />
              <span className="min-w-0 wrap-anywhere">{id}</span>
            </li>
          ))}
        </ul>
      )}
      {kind === "checkpointReregister" && (
        <>
          {remainingUnverified > 0 && <p className="mt-2 text-xs">あと {remainingUnverified} 件</p>}
          <button type="button" className={`${link} mt-2`} disabled={props.busy} onClick={props.onBegin}>
            チェックポイントを登録し直す
          </button>
        </>
      )}
    </Note>
  );
}

/** 署名鍵のチェックポイントのファイルを読む。 */
function CheckpointImport(props: { onError: (text: string) => void; onImport: (contents: string) => Promise<boolean> }) {
  return (
    <details className="text-[13px]">
      <summary className={`${link} text-[13px]!`}>署名鍵のチェックポイントをインポート</summary>
      <label className="mt-3 block">
        <span className="mb-2 block">信頼済みのデバイスから受け取ったファイル</span>
        <input
          className="block w-full"
          type="file"
          spellCheck={false}
          accept=".json,application/json"
          onChange={(event) => {
            const file = event.target.files?.[0];
            event.target.value = "";
            if (!file) return;
            if (file.size > 4096) {
              props.onError("チェックポイントのファイルが大きすぎます。");
              return;
            }
            void file
              .text()
              .then(props.onImport)
              .catch(() => props.onError("インポートに失敗しました。"));
          }}
        />
      </label>
    </details>
  );
}

/** 2 段階認証の承認を待つ画面（ADR 0015 の 3-2）。承認の画面はタブで開く。復旧コードでも通れる。 */
function ApprovalWait(props: {
  approval: NonNullable<View["approval"]>;
  busy: boolean;
  onOpen: () => void;
  onRecoveryCode: (code: string) => Promise<boolean>;
  onCancel: () => void;
}) {
  const { approval, busy } = props;
  const [code, setCode] = useState("");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (await props.onRecoveryCode(code)) setCode("");
  };
  return (
    <Cover>
      <h2 className="brand-sr-only">2 段階認証</h2>
      {approval.pageUrl !== null && (
        <>
          <CoverCode code={approval.userCode} testId="approval-code" />
          <Waiting />
          {approval.canOpen ? (
            <button type="button" className={button} disabled={busy} onClick={props.onOpen}>
              承認ページを開く
            </button>
          ) : (
            <p className="text-sm">
              <span className="block font-bold">承認ページ</span>
              <span className="brand-mono break-all select-all">{approval.pageUrl}</span>
            </p>
          )}
        </>
      )}
      <form className="mt-auto" onSubmit={(e) => void submit(e)}>
        <Field label="復旧コード">
          <input
            className={`${input} brand-mono`}
            autoComplete="one-time-code"
            spellCheck={false}
            placeholder="XXXX-XXXX-XXXX-XXXX"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        </Field>
        <button type="submit" className={`${subtle} mb-4 w-full`} disabled={busy || code.trim() === ""}>
          ログイン
        </button>
        <button type="button" className={`${link} block`} disabled={busy} onClick={props.onCancel}>
          キャンセル
        </button>
      </form>
    </Cover>
  );
}

/**
 * パスキーの承認（ログインと、拡張機能で使う Vault の変更）を待っているあいだ、サーバの間隔で問い合わせる。
 * `pending` が替わるか無くなるまで続け、アンマウントしたらタイマーを必ず消す。`onPolled` は変わらない関数を渡す。
 */
function usePasskeyPoll(
  bridge: Bridge,
  pending: AgentPasskeyPending | null,
  onPolled: (res: Response | null, pendingId: string) => void,
): void {
  const pendingId = pending?.pendingLoginId;
  const pollSecret = pending?.pollSecret;
  const interval = pending?.interval ?? 0;
  useEffect(() => {
    if (pendingId === undefined || pollSecret === undefined) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const schedule = () => {
      timer = setTimeout(poll, Math.max(1, interval) * 1000);
    };
    const poll = () => {
      void bridge
        .send({ type: "agentPasskeyPoll", pendingId, pollSecret })
        .catch(() => null)
        .then((res) => {
          if (!active) return;
          // 待ちが終わっていれば、`onPolled` のあとの描き直しでこのタイマーを消す。
          schedule();
          onPolled(res, pendingId);
        });
    };
    schedule();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [bridge, pendingId, pollSecret, interval, onPolled]);
}

/** パスキーの承認を待つあいだの表示：確認コードと、承認ページへのリンク（自動では開かない）。 */
function PasskeyWait(props: { pending: AgentPasskeyPending; cover: boolean; cancelLabel: string; busy?: boolean; onCancel: () => void }) {
  const { pending } = props;
  return (
    <div className="flex flex-col items-start gap-4">
      {props.cover ? (
        <CoverCode code={pending.userCode} testId="passkey-code" />
      ) : (
        <div className="self-stretch" data-testid="passkey-code">
          <CodeBand code={pending.userCode} />
        </div>
      )}
      <Waiting />
      {pending.verificationUri !== "" && (
        <a className={button} href={pending.verificationUri} target="_blank" rel="noreferrer">
          承認ページを開く
        </a>
      )}
      <button type="button" className={link} disabled={props.busy} onClick={props.onCancel}>
        {props.cancelLabel}
      </button>
    </div>
  );
}

/** 拡張機能で使う Vault の変更（ADR 0014 の 9-4）。承認の問い合わせは `App` が続ける。 */
function ScopeChange(props: {
  /** 蓋の中に出す。 */
  cover: boolean;
  busy: boolean;
  pending: AgentPasskeyPending | null;
  /** 取りやめるとログアウトする（ポリシーから外れた Vault がある）。 */
  signsOut: boolean;
  /** 出す Vault が無く、承認を始められなければ `null`。 */
  onStart: (() => void) | null;
  onCancel: () => void;
}) {
  const { pending, busy } = props;
  const cancelLabel = props.signsOut ? "キャンセルしてログアウト" : "キャンセル";
  return (
    <section aria-labelledby="scope-change-title">
      <h2 id="scope-change-title" className="pop-title">
        拡張機能で使う Vault の変更
      </h2>
      {pending ? (
        <PasskeyWait pending={pending} cover={props.cover} cancelLabel={cancelLabel} busy={busy} onCancel={props.onCancel} />
      ) : (
        <div className="flex flex-col items-start gap-4">
          {!props.onStart && (
            <p className="text-sm" role="status">
              拡張機能で使う Vault がありません。<code className="brand-mono">serk agent extension-vaults --add &lt;Vault&gt;</code> で追加してください。
            </p>
          )}
          {props.onStart && (
            <button type="button" className={button} disabled={busy} onClick={props.onStart}>
              WebUI で承認
            </button>
          )}
          <button type="button" className={link} disabled={busy} onClick={props.onCancel}>
            {cancelLabel}
          </button>
        </div>
      )}
    </section>
  );
}

/** 変更を取りやめたが、外れた Vault を範囲から外す要求がサーバに届いていない（ADR 0014 の 9-4「範囲を縮める」）。 */
function ScopeUnsent(props: { busy: boolean; onRetry: () => void }) {
  return (
    <section aria-labelledby="scope-unsent-title">
      <h2 id="scope-unsent-title" className="pop-title">
        拡張機能で使う Vault の変更
      </h2>
      <p className="mb-4 text-sm" role="status">
        サーバに接続できません
      </p>
      <button type="button" className={button} disabled={props.busy} onClick={props.onRetry}>
        再試行
      </button>
    </section>
  );
}

/**
 * 拡張だけで解錠する形から、つなぐ形への切り替え（ADR 0014 の 9-4）。保存した Secret Key が消え、元に戻す操作が
 * 無いので、始める前に確かめる。
 */
function AgentSwitch(props: { busy: boolean; secretKeyStored: boolean; onStart: () => void }) {
  const [confirming, setConfirming] = useState(false);
  if (!confirming) {
    return (
      <button type="button" className={link} disabled={props.busy} onClick={() => setConfirming(true)}>
        Windows Hello でのロック解除に切り替え
      </button>
    );
  }
  return (
    <AgentSwitchConfirm
      busy={props.busy}
      secretKeyStored={props.secretKeyStored}
      unopened={[]}
      onStart={() => {
        setConfirming(false);
        props.onStart();
      }}
      onCancel={() => setConfirming(false)}
    />
  );
}

/** 切り替えの確認。Windows Hello で試したあとは、開けなかった Vault（`unopened`）も出す。 */
function AgentSwitchConfirm(props: {
  busy: boolean;
  secretKeyStored: boolean;
  unopened: NonNullable<View["agentSwitchUnopened"]>;
  onStart: () => void;
  onCancel: () => void;
}) {
  return (
    <section aria-labelledby="agent-switch-title">
      <h2 id="agent-switch-title" className="pop-title">
        Windows Hello でのロック解除に切り替え
      </h2>
      {props.unopened.length > 0 && (
        <div className="mb-2 text-sm">
          <p>Windows Hello で開けない Vault</p>
          <ul>
            {props.unopened.map((v) => (
              <li key={v.id} className="flex min-h-10 items-center gap-3 font-bold break-all">
                <VaultMark vaultId={v.id} size={24} />
                {v.name ?? v.id}
              </li>
            ))}
          </ul>
        </div>
      )}
      {props.secretKeyStored && <p className="mb-2 text-sm">保存した Secret Key を削除します</p>}
      <div className="flex items-center gap-5">
        <button type="button" className={button} disabled={props.busy} onClick={props.onStart}>
          切り替え
        </button>
        <button type="button" className={link} disabled={props.busy} onClick={props.onCancel}>
          キャンセル
        </button>
      </div>
    </section>
  );
}

/** パスキー承認ログインの待ち（`agentPasskeyStart` の応答と、開き直したときの `view.agentPasskeyPending`）。 */
type PasskeyPending = AgentPasskeyPending;

function LoginForm(props: {
  view: View;
  busy: boolean;
  bridge: Bridge;
  reselect: boolean;
  /** フォームの最後に出す操作。 */
  extra: ReactNode;
  onCancel: (() => void) | null;
  /** 承認が済んだときの、最新の状態（App の表示を差し替える）。 */
  onView: (view: View) => void;
  onSubmit: (req: Extract<Request, { type: "login" }>) => Promise<void>;
}) {
  const { view } = props;
  // 待ちのあいだの問い合わせは、props 全体ではなく、この 2 つだけを見張る（どちらも変わらない）。
  const { bridge, onView } = props;
  const [serverUrl, setServerUrl] = useState(view.serverUrl ?? "https://");
  const [email, setEmail] = useState(view.email ?? "");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [storeSecretKey, setStoreSecretKey] = useState(true);
  // パスキー承認ログインの待ちと、始めている最中か。閉じたポップアップを開き直したら、
  // service worker が控え（`view.agentPasskeyPending`）から戻した待ちを続ける。
  const [passkey, setPasskey] = useState<PasskeyPending | null>(() =>
    view.agentPasskeyPending && !view.agentPasskeyPending.scopeChange ? view.agentPasskeyPending : null,
  );
  const [startingPasskey, setStartingPasskey] = useState(false);
  const [passkeyError, setPasskeyError] = useState<string | null>(null);
  // 許可の状態は、それが分かった URL と一緒に持つ（URL を変えたら前の表示を使わない）。
  const [host, setHost] = useState<{ origin: string; state: "granted" | "denied" } | null>(null);
  const origin = normalizeServerUrl(serverUrl);
  const hostState = origin !== null && host?.origin === origin ? host.state : "unknown";
  const sameAccount = view.secretKeyStored && origin === view.serverUrl && email.trim().toLowerCase() === view.email?.toLowerCase();

  // 入力したサーバを、もう許可してあるかを示す（求めはしない）。
  useEffect(() => {
    if (!origin) return;
    let active = true;
    props.bridge.hasHost(origin).then(
      (granted) => {
        if (!active) return;
        // 遅れて届いた「無い」で、同じ URL の「許可済み」（または断られた表示）を消さない。
        setHost((prev) => (granted ? { origin, state: "granted" } : prev?.origin === origin ? prev : null));
      },
      () => {
        if (active) setHost((prev) => (prev?.origin === origin ? prev : null));
      },
    );
    return () => {
      active = false;
    };
  }, [origin, props.bridge]);

  // サーバとの通信の許可だけを求める（ログインもしないし、鍵も読まない）。
  const allowHost = async () => {
    if (!origin) return;
    const granted = await props.bridge.requestHost(origin).catch(() => false);
    setHost({ origin, state: granted ? "granted" : "denied" });
  };

  // マスターパスワードも Secret Key もなしで、WebUI のパスキーの承認によるログインを始める（ADR 0014 の 9-4）。
  const startPasskey = async () => {
    if (!origin || startingPasskey) return;
    setStartingPasskey(true);
    setPasskeyError(null);
    const res = await bridge
      .send({
        type: "agentPasskeyStart",
        serverUrl: origin,
        email,
        extensionId: globalThis.chrome?.runtime?.id || "serk-extension",
      })
      .catch(() => null);
    setStartingPasskey(false);
    if (!res) {
      setPasskeyError("拡張機能と通信できません。");
      return;
    }
    if (!res.ok) {
      setPasskeyError(res.error);
      return;
    }
    const started = res.agentPasskeyStarted;
    if (!started) return;
    setPasskey({
      pendingLoginId: started.pendingLoginId,
      pollSecret: started.pollSecret,
      userCode: started.userCode,
      verificationUri: started.verificationUri,
      expiresAt: started.expiresAt,
      interval: started.interval,
    });
  };

  // 待っているあいだの問い合わせの結果。承認された（issued）・期限が切れた（expired）・待ちが無くなったら、待つのをやめる。
  const onPolled = useCallback(
    (res: Response | null, pendingId: string) => {
      if (!res) {
        setPasskey(null);
        setPasskeyError("拡張機能と通信できません。");
      } else if (!res.ok) {
        setPasskeyError(res.error);
        // 通信の失敗などでは、待ちは続いている。
        if (res.view.agentPasskeyPending?.pendingLoginId === pendingId) return;
        setPasskey(null);
        // 前のセッションに戻したときなど、service worker の状態が変わっている。ポップアップもその表示に替える。
        onView(res.view);
      } else if (res.agentPasskeyPollStatus === "issued") {
        setPasskey(null);
        onView(res.view);
      } else if (res.agentPasskeyPollStatus === "expired") {
        setPasskey(null);
        setPasskeyError("承認の期限が切れました。もう一度お試しください。");
      } else {
        setPasskeyError(null);
      }
    },
    [onView],
  );
  usePasskeyPoll(bridge, passkey, onPolled);

  // 待つのをやめ、サーバの要求も取り消す（送れなくても手元の待ちはやめる）。
  const cancelPasskey = () => {
    const pending = passkey;
    setPasskey(null);
    if (pending) {
      void bridge
        .send({ type: "agentPasskeyCancel", pendingId: pending.pendingLoginId, pollSecret: pending.pollSecret })
        .catch(() => undefined);
    }
  };

  if (passkey) {
    return (
      <>
        {passkeyError && (
          <Note role="alert" warning>
            {passkeyError}
          </Note>
        )}
        <Cover>
          <h2 className="brand-sr-only">パスキーの承認</h2>
          <PasskeyWait pending={passkey} cover cancelLabel="キャンセル" onCancel={cancelPasskey} />
        </Cover>
      </>
    );
  }

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!origin) return;
    const pw = password;
    setPassword("");
    void props.onSubmit({
      type: "login",
      serverUrl: origin,
      email,
      password: pw,
      secretKey: secretKey.trim() === "" ? null : secretKey,
      storeSecretKey,
      reselect: props.reselect,
    });
    setSecretKey("");
  };

  return (
    <form className="pop-form" onSubmit={submit} aria-label="ログイン">
      <h2 className="pop-title">ログイン</h2>
      {passkeyError && (
        <Note role="alert" warning>
          {passkeyError}
        </Note>
      )}
      <Field label="サーバの URL">
        <input className={input} spellCheck={false} value={serverUrl} onChange={(e) => setServerUrl(e.target.value)} autoComplete="url" required />
      </Field>
      {serverUrl !== "" && serverUrl !== "https://" && !origin && <p className="pop-warning mb-2 text-xs font-bold">https の URL を入力してください（http は localhost だけ）。</p>}
      <div className="mb-4 flex items-center gap-4 text-sm">
        <button type="button" className={link} disabled={props.busy || !origin || hostState === "granted"} onClick={() => void allowHost()}>
          このサーバを許可
        </button>
        <span role="status" className={hostState === "denied" ? "pop-warning font-bold" : ""}>
          {hostState === "granted" ? "許可済み" : hostState === "denied" ? "許可されませんでした" : ""}
        </span>
      </div>
      <Field label="メールアドレス">
        <input className={input} spellCheck={false} type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required />
      </Field>
      <Field label="マスターパスワード">
        <input className={input} spellCheck={false} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
      </Field>
      <Field label={sameAccount ? "Secret Key（保存済み）" : "Secret Key"}>
        <input className={input} spellCheck={false} type="password" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} autoComplete="off" required={!sameAccount} />
      </Field>
      <label className="mb-4 flex items-center gap-2 text-sm">
        <input type="checkbox" checked={storeSecretKey} onChange={(e) => setStoreSecretKey(e.target.checked)} />
        このデバイスに Secret Key を保存する
      </label>
      <div className="mb-5 grid gap-3">
        <button className={button} type="submit" disabled={props.busy || !origin}>
          ログイン
        </button>
        <button
          type="button"
          className={subtle}
          disabled={props.busy || startingPasskey || !origin || email.trim() === ""}
          onClick={() => void startPasskey()}
        >
          パスキーでログイン
        </button>
        {props.onCancel && (
          <button type="button" className={`${link} mt-2`} onClick={props.onCancel}>
            キャンセル
          </button>
        )}
      </div>
      {props.extra}
    </form>
  );
}

function SelectForm(props: { view: View; busy: boolean; onSubmit: (ids: string[]) => void; onCancel: () => void }) {
  const [selected, setSelected] = useState(() => new Set(props.view.candidates.filter((c) => c.selected).map((c) => c.id)));
  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  return (
    <form
      aria-label="拡張機能で使う Vault"
      onSubmit={(e) => {
        e.preventDefault();
        props.onSubmit([...selected]);
      }}
    >
      <h2 className="pop-title">拡張機能で使う Vault</h2>
      {props.view.candidates.length === 0 && <p className="mb-2 text-sm">Vault がありません。</p>}
      <ul className="mb-3">
        {props.view.candidates.map((c) => {
          // 高機密の印のある Vault を選んだら、その行の下に注意を出す（選べるままにする。ADR 0014 の 2、#142）
          const warn = c.sensitive && selected.has(c.id);
          const warnId = `sensitive-warning-${c.id}`;
          return (
            <li key={c.id}>
              <label className="flex min-h-12 items-center gap-3 text-sm font-bold">
                <input
                  type="checkbox"
                  checked={selected.has(c.id)}
                  onChange={() => toggle(c.id)}
                  aria-describedby={warn ? warnId : undefined}
                />
                <VaultMark vaultId={c.id} size={24} />
                <span className="min-w-0 wrap-anywhere">{c.name ?? "（名前を復号できません）"}</span>
                {c.sensitive && <SensitiveMark />}
              </label>
              {c.sensitive && (
                // 入れ物は常に置き、文だけを出し入れする（チェックを入れたときに読み上げられるように）
                <div aria-live="polite">
                  {warn && (
                    <p
                      id={warnId}
                      className="pop-warning mb-2 ml-[30px] text-xs font-bold"
                    >
                      {SENSITIVE_WARNING}
                    </p>
                  )}
                </div>
              )}
            </li>
          );
        })}
      </ul>
      <div className="mb-5 flex items-center gap-5">
        <button className={button} type="submit" disabled={props.busy || selected.size === 0}>
          保存
        </button>
        <button type="button" className={link} disabled={props.busy} onClick={props.onCancel}>
          キャンセル
        </button>
      </div>
    </form>
  );
}

/** Windows サービス（Windows Hello）でのロックの解除（ADR 0014 の 6）。`cover` なら、コードを蓋に彫って出す。 */
function AgentUnlock(props: { view: View; busy: boolean; cover?: boolean; failed?: boolean; onUnlock: () => void }) {
  const code = props.view.agentFingerprint;
  if (code) {
    return props.cover ? (
      <>
        <CoverCode code={code} />
        <div className="mt-auto pb-2">
          <Waiting />
        </div>
      </>
    ) : (
      <>
        <CodeBand code={code} />
        <Waiting />
      </>
    );
  }
  return (
    <div role="group" aria-label="ロックを解除" className={props.cover ? "pt-16" : undefined}>
      {props.cover && <p className="mb-4 text-sm wrap-anywhere">{props.view.email}</p>}
      {/* 解除に失敗したときは、エラーが同じことを言う。 */}
      {props.view.agent === "disconnected" && !props.failed && <p className="mb-4 text-sm font-bold">Windows サービスに接続できません</p>}
      <button className={`${button} w-full px-2!`} type="button" disabled={props.busy} onClick={props.onUnlock}>
        Windows Hello でロックを解除
      </button>
    </div>
  );
}

function UnlockForm(props: { view: View; busy: boolean; onSubmit: (password: string, secretKey: string | null) => void }) {
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  return (
    <form
      aria-label="ロックを解除"
      onSubmit={(e) => {
        e.preventDefault();
        const pw = password;
        setPassword("");
        setSecretKey("");
        props.onSubmit(pw, secretKey.trim() === "" ? null : secretKey);
      }}
    >
      <p className="mb-4 text-sm wrap-anywhere">{props.view.email}</p>
      <Field label="マスターパスワード">
        <input className={input} spellCheck={false} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
      </Field>
      {!props.view.secretKeyStored && (
        <Field label="Secret Key">
          <input className={input} spellCheck={false} type="password" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} autoComplete="off" required />
        </Field>
      )}
      <button className={`${button} mt-1 w-full`} type="submit" disabled={props.busy}>
        ロックを解除
      </button>
    </form>
  );
}

/** 高機密の Vault を拡張機能で使うと選んだときの注意（#142。ADR 0014 の 2（選べるまま）・5（拡張の中の鍵））。 */
const SENSITIVE_WARNING = "拡張機能が乗っ取られると、この Vault のアイテムも読まれます";
