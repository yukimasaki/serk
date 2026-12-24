import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ACCOUNT_CHANGED } from "@web/vault/accountRecords";
import { KEY_SETTINGS_ROLLED_BACK } from "@web/vault/rollbackText";
import { ROLLBACK, type AgentPasskeyPending, type ItemView, type LoginRequest, type MatchView, type Request, type Response, type View } from "../core/messages";
import { normalizeServerUrl } from "../core/serverUrl";
import { RestoreEntry, RestoreForm, RestoredNotices } from "./ServerRestore";
import type { Bridge } from "./bridge";
import { Field, Fingerprint, button, input, subtle } from "./parts";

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
        setError("拡張と通信できません。");
        return null;
      } finally {
        setBusy(false);
      }
    },
    [bridge],
  );
  const send = useCallback(async (req: Request): Promise<boolean> => (await sendFull(req))?.ok ?? false, [sendFull]);

  // 常駐エージェントに鍵を求めているあいだ（承認の画面を出しているあいだ）は、状態を読み直して受取先の指紋を出す（#135）。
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
    setPollError(!res ? "拡張と通信できません。" : res.ok ? null : res.error);
    if (res) setView(res.view);
  }, []);

  // 解錠しているあいだ、開いているタブの候補を求める（ポップアップを開いたとき・解錠したとき）。
  const unlocked = view?.status === "unlocked";
  // アイテムの設定を変えると、service worker は候補を捨てるので、出し直す。
  const [refresh, setRefresh] = useState(0);
  // 候補を求め終えた回（求めているあいだは「一致しない」と出さない）。
  const [checkedRun, setCheckedRun] = useState<number | null>(null);
  const checked = checkedRun === refresh;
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

  const fill = useCallback(
    async (candidateId: string) => {
      const res = await sendFull({ type: "fill", candidateId });
      if (res?.ok && res.done) bridge.close();
    },
    [bridge, sendFull],
  );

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
        if (active) setError("拡張と通信できません。");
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

  if (!view) return <Shell>{error ? <p role="alert">{error}</p> : <p>読み込み中…</p>}</Shell>;

  const login = async (req: LoginRequest) => {
    setTypedKey(req.secretKey ?? "");
    if (await send(req)) setReselect(false);
  };
  const unlock = (password: string, secretKey: string | null) => {
    setTypedKey(secretKey ?? "");
    void send({ type: "unlock", password, secretKey });
  };
  const restore = view.accountChanged ? undefined : view.restore;

  // 拡張に出す Vault の変更（ADR 0014 の 9-4）。解錠中は、今の画面に並べて出す。
  const scopeChange = view.status === "locked" ? view.scopeChange : undefined;
  const addition = view.status === "unlocked" && !(restoring && restore) && view.scopeChange?.state === "needed" ? view.scopeChange : undefined;
  const startScopeChange = () => void send({ type: "scopeChangeStart" });
  // 拡張だけで解錠する形からの切り替え。今の形の画面に並べて出し、待っているあいだも今の形で使えるようにする。
  const agentSwitch = reselect || (restoring && restore) ? undefined : view.agentSwitch;

  // 解錠中に始めた復元の確認の途中で、ポップアップを開き直した。ロックの画面と、要ロック解除の Vault があるときは、
  // `AgentUnlock` が指紋を出す。
  const confirmingRestore =
    restore !== undefined && !restoring && view.status === "unlocked" && !view.vaults.some((v) => v.state === "needsUnlock");

  let body: ReactNode;
  if (restoring && restore) {
    body = (
      <RestoreForm
        restore={restore}
        initialSecretKey={typedKey}
        busy={busy}
        fingerprint={view.agentFingerprint}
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
    );
  } else if (view.status === "signedOut" || view.status === "needsLogin" || reselect) {
    body = (
      <LoginForm
        view={view}
        busy={busy}
        bridge={bridge}
        reselect={reselect || view.status === "signedOut"}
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
    );
  } else if (view.status === "approving" && view.approval) {
    body = (
      <ApprovalWait
        approval={view.approval}
        busy={busy}
        onOpen={() => void send({ type: "openApproval" })}
        onRecoveryCode={(code) => send({ type: "recoveryLogin", code })}
        onCancel={() => void send({ type: "cancelApproval" })}
      />
    );
  } else if (view.status === "selecting") {
    body = <SelectForm view={view} busy={busy} onSubmit={(ids) => void send({ type: "select", vaultIds: ids })} onCancel={() => void send({ type: "cancelSelect" })} />;
  } else if (view.status === "locked") {
    body = (
      <>
        {scopeChange?.state === "unsent" ? (
          <ScopeUnsent busy={busy} onRetry={() => void send({ type: "scopeShrinkRetry" })} />
        ) : scopeChange && scopeChange.state !== "declined" ? (
          <ScopeChange
            bridge={bridge}
            busy={busy}
            pending={view.agentPasskeyPending ?? null}
            signsOut={scopeChange.signsOut}
            onStart={scopeChange.empty ? null : startScopeChange}
            onCancel={() => void send({ type: "scopeChangeCancel" })}
            onPolled={onScopePolled}
          />
        ) : view.agent !== null ? (
          <AgentUnlock view={view} busy={busy} onUnlock={() => void askAgent({ type: "unlockAgent" })} />
        ) : (
          <UnlockForm view={view} busy={busy} onSubmit={unlock} />
        )}
        <div className="mt-3 flex gap-2">
          {scopeChange?.state === "declined" && (
            <button type="button" className={subtle} disabled={busy} onClick={startScopeChange}>
              拡張に出す Vault を変更
            </button>
          )}
          {view.agent === null && (
            <button type="button" className={subtle} disabled={busy} onClick={() => setReselect(true)}>
              Vault を選び直す
            </button>
          )}
          <button type="button" className={subtle} disabled={busy} onClick={() => void send({ type: "logout" })}>
            ログアウト
          </button>
        </div>
      </>
    );
  } else {
    body = (
      <>
        <Matches matches={view.matches} checked={checked} busy={busy} onFill={(id) => void fill(id)} />
        <Unlocked
          view={view}
          busy={busy}
          send={send}
          sendFull={sendFull}
          onReselect={() => setReselect(true)}
          onUnlock={unlock}
          onUnlockAgent={() => void askAgent({ type: "unlockAgent" })}
          onOptions={(req) => void send(req).then(() => setRefresh((n) => n + 1))}
        />
      </>
    );
  }

  const recovery = view.recoveryNotice;
  return (
    <Shell>
      {recovery && !acknowledgedRecovery.has(recovery.id) && (
        <div className="mb-2 rounded bg-amber-50 p-2 text-sm text-amber-900">
          <p role="status">{recovery.text}</p>
          <button
            type="button"
            className={`${subtle} mt-2`}
            disabled={busy}
            onClick={() => void send({ type: "acknowledgeRecoveryNotice", id: recovery.id })}
          >
            既読にする
          </button>
        </div>
      )}
      <RestoredNotices view={view} busy={busy} onDismiss={() => void send({ type: "dismissRestoreNotice" })} />
      {/* 古いデータの通知は、復元の確認の入口と同じことを言うので、重ねて出さない。 */}
      {view.notices.filter((n) => !(restore && n === ROLLBACK)).map((n) => (
        <p key={n} className="mb-2 rounded bg-amber-50 p-2 text-sm text-amber-900" role="status">
          {n}
        </p>
      ))}
      {[...new Set([error, pollError])].map(
        (text) =>
          text && (
            <p key={text} className="mb-2 rounded bg-red-50 p-2 text-sm text-red-800" role="alert">
              {text}
            </p>
          ),
      )}
      {message && (
        <p className="mb-2 rounded bg-amber-50 p-2 text-sm text-amber-900" role="status">
          {message}
        </p>
      )}
      {view.accountChanged && (
        // パスワードでも、パスキーの承認や復旧コードでも、ログインのあとに止めたら出す（ADR 0016 の 3-3）。
        <div className="mb-2 rounded bg-red-50 p-2 text-sm text-red-800" role="alert">
          <p className="mb-1 font-semibold">{view.accountChanged.email}</p>
          <p className="mb-2">{ACCOUNT_CHANGED}</p>
          <button type="button" className={subtle} disabled={busy} onClick={() => void send({ type: "forgetChangedAccount", previousId: view.accountChanged!.previousId })}>
            この端末から削除
          </button>
        </div>
      )}
      {addition && (
        <div className="mb-3">
          <ScopeChange
            bridge={bridge}
            busy={busy}
            pending={null}
            signsOut={addition.signsOut}
            onStart={startScopeChange}
            onCancel={() => void send({ type: "scopeChangeCancel" })}
            onPolled={onScopePolled}
          />
        </div>
      )}
      {agentSwitch === "pending" && (
        <div className="mb-3">
          <ScopeChange
            bridge={bridge}
            busy={busy}
            pending={view.agentPasskeyPending ?? null}
            signsOut={false}
            onStart={null}
            onCancel={() => void send({ type: "scopeChangeCancel" })}
            onPolled={onScopePolled}
          />
        </div>
      )}
      {restore && !restoring && <RestoreEntry busy={busy} reason={error !== KEY_SETTINGS_ROLLED_BACK} onOpen={() => { setError(null); setRestoring(true); }} />}
      {body}
      {(agentSwitch === "trying" || confirmingRestore) && view.agentFingerprint && (
        <div className="mt-3">
          <Fingerprint value={view.agentFingerprint} />
        </div>
      )}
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
      {view.agent === null && !busy && (
        <details className="mt-3 text-sm">
          <summary>署名鍵の確認値をインポート</summary>
          <label className="block">
            信頼済みの端末から受け取ったファイル
            <input
              className="block"
              type="file"
              spellCheck={false}
              accept=".json,application/json"
              onChange={(event) => {
                const file = event.target.files?.[0];
                event.target.value = "";
                if (!file) return;
                if (file.size > 4096) {
                  setError("確認値のファイルが大きすぎます。");
                  return;
                }
                void file.text()
                  .then((contents) => send({ type: "trustCreatorCheckpoint", contents }))
                  .catch(() => setError("インポートに失敗しました。"));
              }}
            />
          </label>
        </details>
      )}
    </Shell>
  );
}

function Shell({ children }: { children: ReactNode }) {
  return (
    <main className="p-3 text-gray-900">
      <h1 className="mb-3 text-base font-semibold">serk</h1>
      {children}
    </main>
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
    <section aria-labelledby="approval-title">
      <h2 id="approval-title" className="mb-2 text-sm font-semibold">
        2 段階認証
      </h2>
      {approval.pageUrl !== null && (
        <div className="mb-3">
          <p className="text-xs text-gray-600">承認の画面のコード</p>
          <p className="mb-2 font-mono text-lg" data-testid="approval-code">
            {approval.userCode}
          </p>
          <p className="mb-2 text-sm" role="status">
            承認を待っています…
          </p>
          {approval.canOpen ? (
            <button type="button" className={subtle} disabled={busy} onClick={props.onOpen}>
              承認の画面を開く
            </button>
          ) : (
            <p className="text-sm">
              <span className="block text-xs text-gray-600">承認の画面</span>
              <span className="break-all font-mono select-all">{approval.pageUrl}</span>
            </p>
          )}
        </div>
      )}
      <form onSubmit={(e) => void submit(e)}>
        <Field label="復旧コード">
          <input
            className={`${input} font-mono`}
            autoComplete="one-time-code"
            spellCheck={false}
            placeholder="XXXX-XXXX-XXXX-XXXX"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        </Field>
        <div className="flex gap-2">
          <button type="submit" className={button} disabled={busy || code.trim() === ""}>
            ログイン
          </button>
          <button type="button" className={subtle} disabled={busy} onClick={props.onCancel}>
            キャンセル
          </button>
        </div>
      </form>
    </section>
  );
}

/**
 * パスキーの承認（ログインと、拡張に出す Vault の変更）を待っているあいだ、サーバの間隔で問い合わせる。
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

/** パスキーの承認を待つあいだの表示：確認コードと、承認の画面へのリンク（自動では開かない）。 */
function PasskeyWait(props: { pending: AgentPasskeyPending; cancelLabel: string; busy?: boolean; onCancel: () => void }) {
  const { pending } = props;
  return (
    <>
      <p className="text-xs text-gray-600">承認の画面のコード</p>
      <p className="mb-2 font-mono text-lg" data-testid="passkey-code">
        {pending.userCode}
      </p>
      <p className="mb-2 text-sm" role="status">
        承認を待っています…
      </p>
      <div className="flex gap-2">
        {pending.verificationUri !== "" && (
          <a className={`${subtle} inline-block`} href={pending.verificationUri} target="_blank" rel="noreferrer">
            承認の画面を開く
          </a>
        )}
        <button type="button" className={subtle} disabled={props.busy} onClick={props.onCancel}>
          {props.cancelLabel}
        </button>
      </div>
    </>
  );
}

/** 拡張に出す Vault の変更（ADR 0014 の 9-4）。見出しは、承認の画面とそろえる。 */
function ScopeChange(props: {
  bridge: Bridge;
  busy: boolean;
  pending: AgentPasskeyPending | null;
  /** 取りやめるとログアウトする（ポリシーから外れた Vault がある）。 */
  signsOut: boolean;
  /** 出す Vault が無く、承認を始められなければ `null`。 */
  onStart: (() => void) | null;
  onCancel: () => void;
  onPolled: (res: Response | null) => void;
}) {
  const { pending, busy } = props;
  usePasskeyPoll(props.bridge, pending, props.onPolled);
  const cancelLabel = props.signsOut ? "キャンセルしてログアウト" : "キャンセル";
  return (
    <section aria-labelledby="scope-change-title">
      <h2 id="scope-change-title" className="mb-2 text-sm font-semibold">
        拡張に出す Vault の変更
      </h2>
      {pending ? (
        <PasskeyWait pending={pending} cancelLabel={cancelLabel} busy={busy} onCancel={props.onCancel} />
      ) : (
        <>
          {!props.onStart && (
            <p className="mb-2 text-sm" role="status">
              拡張に出す Vault がありません。<code>serk agent extension-vaults --add &lt;Vault&gt;</code> で追加してください。
            </p>
          )}
          <div className="flex gap-2">
            {props.onStart && (
              <button type="button" className={button} disabled={busy} onClick={props.onStart}>
                承認を開始
              </button>
            )}
            <button type="button" className={subtle} disabled={busy} onClick={props.onCancel}>
              {cancelLabel}
            </button>
          </div>
        </>
      )}
    </section>
  );
}

/** 変更を取りやめたが、外れた Vault を範囲から外す要求がサーバに届いていない（ADR 0014 の 9-4「範囲を縮める」）。 */
function ScopeUnsent(props: { busy: boolean; onRetry: () => void }) {
  return (
    <section aria-labelledby="scope-unsent-title">
      <h2 id="scope-unsent-title" className="mb-2 text-sm font-semibold">
        拡張に出す Vault の変更
      </h2>
      <p className="mb-2 text-sm" role="status">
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
      <button type="button" className={`${subtle} mt-3`} disabled={props.busy} onClick={() => setConfirming(true)}>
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
    <section className="mt-3" aria-labelledby="agent-switch-title">
      <h2 id="agent-switch-title" className="mb-2 text-sm font-semibold">
        Windows Hello でのロック解除に切り替え
      </h2>
      {props.unopened.length > 0 && (
        <div className="mb-2 text-sm">
          <p>Windows Hello で開けない Vault</p>
          <ul className="list-disc pl-5">
            {props.unopened.map((v) => (
              <li key={v.id} className="break-all">
                {v.name ?? v.id}
              </li>
            ))}
          </ul>
        </div>
      )}
      {props.secretKeyStored && <p className="mb-2 text-sm">保存した Secret Key を削除します</p>}
      <div className="flex gap-2">
        <button type="button" className={button} disabled={props.busy} onClick={props.onStart}>
          切り替え
        </button>
        <button type="button" className={subtle} disabled={props.busy} onClick={props.onCancel}>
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
      setPasskeyError("拡張と通信できません。");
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
        setPasskeyError("拡張と通信できません。");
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
      <section aria-labelledby="passkey-title">
        <h2 id="passkey-title" className="mb-2 text-sm font-semibold">
          パスキーの承認
        </h2>
        {passkeyError && (
          <p className="mb-2 rounded bg-red-50 p-2 text-sm text-red-800" role="alert">
            {passkeyError}
          </p>
        )}
        <PasskeyWait pending={passkey} cancelLabel="キャンセル" onCancel={cancelPasskey} />
      </section>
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
    <form onSubmit={submit} aria-label="ログイン">
      {passkeyError && (
        <p className="mb-2 rounded bg-red-50 p-2 text-sm text-red-800" role="alert">
          {passkeyError}
        </p>
      )}
      <Field label="サーバの URL">
        <input className={input} spellCheck={false} value={serverUrl} onChange={(e) => setServerUrl(e.target.value)} autoComplete="url" required />
      </Field>
      {serverUrl !== "" && !origin && <p className="mb-2 text-xs text-red-800">https の URL を入力してください（http は localhost だけ）。</p>}
      <div className="mb-3 flex items-center gap-2 text-sm">
        <button type="button" className={subtle} disabled={props.busy || !origin || hostState === "granted"} onClick={() => void allowHost()}>
          このサーバを許可
        </button>
        <span role="status" className={hostState === "denied" ? "text-red-800" : "text-gray-600"}>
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
      <label className="mb-3 flex items-center gap-2 text-sm">
        <input type="checkbox" checked={storeSecretKey} onChange={(e) => setStoreSecretKey(e.target.checked)} />
        この端末に Secret Key を保存する
      </label>
      <div className="flex gap-2">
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
          <button type="button" className={subtle} onClick={props.onCancel}>
            キャンセル
          </button>
        )}
      </div>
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
      aria-label="拡張で使う Vault"
      onSubmit={(e) => {
        e.preventDefault();
        props.onSubmit([...selected]);
      }}
    >
      <h2 className="mb-1 text-sm font-semibold">拡張で使う Vault</h2>
      <p className="mb-2 rounded bg-amber-50 p-2 text-xs text-amber-900">サイトのログイン情報の Vault だけを選択してください</p>
      {props.view.candidates.length === 0 && <p className="mb-2 text-sm">Vault がありません。</p>}
      <ul className="mb-3">
        {props.view.candidates.map((c) => {
          // 高機密の印のある Vault を選んだら、その行の下に注意を出す（選べるままにする。ADR 0014 の 2、#142）
          const warn = c.sensitive && selected.has(c.id);
          const warnId = `sensitive-warning-${c.id}`;
          return (
            <li key={c.id}>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={selected.has(c.id)}
                  onChange={() => toggle(c.id)}
                  aria-describedby={warn ? warnId : undefined}
                />
                {c.name ?? "（名前を復号できません）"}
                {c.sensitive && <SensitiveMark />}
              </label>
              {c.sensitive && (
                // 入れ物は常に置き、文だけを出し入れする（チェックを入れたときに読み上げられるように）
                <div aria-live="polite">
                  {warn && (
                    <p
                      id={warnId}
                      className="mt-1 mb-2 ml-6 rounded-sm bg-sensitive-container px-2 py-1 text-xs text-on-sensitive-container"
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
      <div className="flex gap-2">
        <button className={button} type="submit" disabled={props.busy || selected.size === 0}>
          保存
        </button>
        <button type="button" className={subtle} disabled={props.busy} onClick={props.onCancel}>
          キャンセル
        </button>
      </div>
    </form>
  );
}

/** 常駐エージェント（Windows Hello）でのロックの解除（ADR 0014 の 6）。 */
function AgentUnlock(props: { view: View; busy: boolean; onUnlock: () => void }) {
  const connected = props.view.agent === "connected";
  const fingerprint = props.view.agentFingerprint;
  return (
    <div aria-label="ロックを解除">
      <p className="mb-2 text-sm">{props.view.email}</p>
      <p className="mb-2 text-sm">{connected ? "常駐エージェントに接続中" : "常駐エージェントに未接続"}</p>
      {fingerprint && <Fingerprint value={fingerprint} />}
      <button className={button} type="button" disabled={props.busy} onClick={props.onUnlock}>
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
      <p className="mb-2 text-sm">{props.view.email}</p>
      <Field label="マスターパスワード">
        <input className={input} spellCheck={false} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
      </Field>
      {!props.view.secretKeyStored && (
        <Field label="Secret Key">
          <input className={input} spellCheck={false} type="password" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} autoComplete="off" required />
        </Field>
      )}
      <button className={button} type="submit" disabled={props.busy}>
        ロックを解除
      </button>
    </form>
  );
}

function Matches(props: { matches: MatchView[]; checked: boolean; busy: boolean; onFill: (id: string) => void }) {
  if (props.checked && props.matches.length === 0) return null;
  return (
    <section className="mb-3" aria-label="このページのログイン情報">
      <h2 className="mb-1 text-sm font-semibold">このページのログイン情報</h2>
      {!props.checked ? (
        <p className="text-sm text-gray-600">確認中…</p>
      ) : (
        <ul aria-label="候補">
          {props.matches.map((m, i) => (
            <li key={m.id} className="mb-1 flex items-center justify-between gap-2 text-sm">
              <span className="min-w-0">
                <span className="block truncate">{m.title}</span>
                <span className="block truncate font-mono text-xs text-gray-600">{m.host}</span>
                {m.insecure && <span className="block text-xs text-red-800">暗号化されていない接続</span>}
              </span>
              <button
                type="button"
                className={button}
                disabled={props.busy}
                // 最初の候補にフォーカスを置き、ショートカットで開いたあと Enter で入れられるようにする。
                autoFocus={i === 0}
                aria-label={`${m.title} を${m.submit ? "入力して送信" : "入力"}`}
                onClick={() => props.onFill(m.id)}
              >
                {m.submit ? "入力して送信" : "入力"}
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Unlocked(props: {
  view: View;
  busy: boolean;
  send: (req: Request) => Promise<boolean>;
  sendFull: (req: Request) => Promise<Response | null>;
  onUnlock: (password: string, secretKey: string | null) => void;
  onUnlockAgent: () => void;
  onReselect: () => void;
  onOptions: (req: Extract<Request, { type: "setItemOptions" }>) => void;
}) {
  const { view, busy, send } = props;
  const needsUnlock = view.vaults.some((v) => v.state === "needsUnlock");
  const stateLabel: Record<string, string> = { needsUnlock: "要ロック解除", rollback: "古いデータ", missing: "見つかりません" };
  return (
    <>
      <ul className="mb-2" aria-label="Vault">
        {view.vaults.map((v) => (
          <li key={v.id} className="text-sm">
            {v.name ?? "（名前なし）"}
            {v.sensitive && <SensitiveMark className="ml-1" />}
            <span className="ml-2 text-gray-600">{v.itemCount} 件</span>{v.state !== "ok" && <span className="ml-1 text-amber-800">（{stateLabel[v.state]}）</span>}
          </li>
        ))}
      </ul>
      {needsUnlock && (
        <div className="mb-3">
          {view.agent !== null ? (
            <AgentUnlock view={view} busy={busy} onUnlock={props.onUnlockAgent} />
          ) : (
            <UnlockForm view={view} busy={busy} onSubmit={props.onUnlock} />
          )}
        </div>
      )}
      <ul className="mb-3 max-h-60 overflow-auto border-t border-gray-200" aria-label="アイテム">
        {view.items.map((i) => (
          <li key={`${i.vaultId}/${i.id}`} className="border-b border-gray-100 py-1 text-sm">
            {i.title}
            {i.kind === "login" && (
              <span className="mt-0.5 flex gap-3 text-xs text-gray-700">
                <label className="flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={i.fillOnly}
                    disabled={busy}
                    aria-label={`入力のみ（${i.title}）`}
                    onChange={(e) => props.onOptions({ type: "setItemOptions", vaultId: i.vaultId, itemId: i.id, fillOnly: e.target.checked, hostOnly: i.hostOnly })}
                  />
                  入力のみ
                </label>
                <label className="flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={i.hostOnly}
                    disabled={busy}
                    aria-label={`ホストの完全一致のみ（${i.title}）`}
                    onChange={(e) => props.onOptions({ type: "setItemOptions", vaultId: i.vaultId, itemId: i.id, fillOnly: i.fillOnly, hostOnly: e.target.checked })}
                  />
                  ホストの完全一致のみ
                </label>
              </span>
            )}
            {i.hasTotp && <TotpRow item={i} send={props.sendFull} />}
          </li>
        ))}
      </ul>
      <div className="mb-3 flex flex-wrap gap-2">
        <button type="button" className={button} disabled={busy} onClick={() => void send({ type: "lock" })}>
          ロック
        </button>
        <button type="button" className={subtle} disabled={busy || view.syncing} onClick={() => void send({ type: "sync" })}>
          同期
        </button>
        {view.agent === null && (
          <button type="button" className={subtle} disabled={busy} onClick={props.onReselect}>
            Vault を選び直す
          </button>
        )}
        <button type="button" className={subtle} disabled={busy} onClick={() => void send({ type: "logout" })}>
          ログアウト
        </button>
      </div>
      <label className="flex items-center gap-2 text-sm">
        自動ロック
        <select
          className="rounded border border-gray-300 px-1 py-0.5"
          value={view.autoLockMinutes}
          disabled={busy}
          onChange={(e) => void send({ type: "setAutoLock", minutes: Number(e.target.value) })}
        >
          {view.autoLockChoices.map((m) => (
            <option key={m} value={m}>
              {duration(m)}
            </option>
          ))}
        </select>
      </label>
    </>
  );
}

/** 分で表した時間を、「1 時間 30 分」「30 秒」の形にする。 */
function duration(minutes: number): string {
  const secs = Math.round(minutes * 60);
  const parts: [number, string][] = [[Math.floor(secs / 3600), "時間"], [Math.floor(secs / 60) % 60, "分"], [secs % 60, "秒"]];
  return parts.filter(([n]) => n > 0).map(([n, unit]) => `${n} ${unit}`).join(" ");
}

/** 高機密の Vault を拡張で使うと選んだときの注意（#142。ADR 0014 の 2（選べるまま）・5（拡張の中の鍵））。 */
const SENSITIVE_WARNING = "拡張が乗っ取られると、この Vault のアイテムも読まれます";

/** コードの区切り（6 桁は 3・3、8 桁は 4・4）。コピーする値には区切りを入れない（`@web/lib/totp` の groupCode と同じ）。 */
function groupCode(code: string): string {
  const half = Math.floor(code.length / 2);
  return `${code.slice(0, half)} ${code.slice(half)}`;
}

/**
 * アイテム行のワンタイムパスワード：［表示］で今のコードと残り秒数を出し、［コピー］で区切りなしのコードを
 * クリップボードに入れる。コードは service worker（`getTotp`）が作り、セットアップキーはポップアップに
 * 渡らない。表示しているあいだは 1 秒ごとに数え、0 秒になったら次のコードを取る（消えたらタイマーを消す）。
 */
function TotpRow(props: { item: ItemView; send: (req: Request) => Promise<Response | null> }) {
  const { item, send } = props;
  const [totp, setTotp] = useState<{ code: string; remaining: number; period: number } | null>(null);
  const [left, setLeft] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  // 取得が重ならないようにする（0 秒のあと、応答が返る前に次の取得を始めない）。
  const loading = useRef(false);

  const load = useCallback(async () => {
    if (loading.current) return;
    loading.current = true;
    try {
      const res = await send({ type: "getTotp", vaultId: item.vaultId, itemId: item.id });
      if (res?.ok && res.totp) {
        setTotp(res.totp);
        setLeft(res.totp.remaining);
        setError(null);
        setCopied(false);
      } else {
        setTotp(null);
        setError(res && !res.ok ? res.error : "ワンタイムパスワードを取得できませんでした。");
      }
    } finally {
      loading.current = false;
    }
  }, [send, item.vaultId, item.id]);

  useEffect(() => {
    if (!totp) return;
    if (left <= 0) {
      void load();
      return;
    }
    const timer = setTimeout(() => setLeft((n) => n - 1), 1000);
    return () => clearTimeout(timer);
  }, [totp, left, load]);

  const copy = async () => {
    if (!totp) return;
    try {
      await navigator.clipboard.writeText(totp.code);
      setCopied(true);
    } catch {
      setError("コピーできませんでした。");
    }
  };

  return (
    <div className="mt-0.5 flex flex-wrap items-center gap-2 text-xs text-gray-700">
      <button
        type="button"
        className={subtle}
        aria-expanded={totp !== null}
        onClick={() => (totp ? setTotp(null) : void load())}
      >
        {totp ? "ワンタイムパスワードを隠す" : "ワンタイムパスワードを表示"}
      </button>
      {totp && (
        <>
          <span className="font-mono text-sm tabular-nums">{groupCode(totp.code)}</span>
          <span className="text-gray-600" aria-hidden="true">
            {left}秒
          </span>
          <button type="button" className={subtle} aria-label="ワンタイムパスワードをコピー" onClick={() => void copy()}>
            {copied ? "コピーしました" : "コピー"}
          </button>
        </>
      )}
      {error && (
        <span className="text-red-800" role="alert">
          {error}
        </span>
      )}
    </div>
  );
}

/**
 * 高機密の Vault の印（#125）。WebUI と承認の画面（#133）と同じ琥珀の色（`sensitive` のトークン、#93）。
 */
function SensitiveMark({ className = "" }: { className?: string }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-sm bg-sensitive-container py-0.5 pr-2 pl-1.5 text-xs font-medium text-on-sensitive-container ${className}`}
    >
      <svg
        viewBox="0 0 24 24"
        aria-hidden="true"
        className="size-3.5 shrink-0 fill-none stroke-current stroke-2 [stroke-linecap:round] [stroke-linejoin:round]"
      >
        <path d="M12 3 5 6v5.5c0 4.2 2.9 7.9 7 9.5 4.1-1.6 7-5.3 7-9.5V6l-7-3zM12 8.5v4M12 15.8v.1" />
      </svg>
      <span className="sr-only">（</span>高機密<span className="sr-only">）</span>
    </span>
  );
}
