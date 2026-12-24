import { useEffect, useEffectEvent, useId, useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/m3e/button";
import { Checkbox } from "@/components/m3e/checkbox";
import { Alert } from "@/components/m3e/alert";
import { ApiError, WRAP_FORMAT } from "../api/client";
import {
  confirmRecoveryKey, deleteRecoveryKey, recoveryKeyNeedsResetup, recoveryKeyStatus, type RecoveryKeyStatus,
} from "../api/recovery";
import { StepUpUnavailableError, withStepUp } from "../api/stepUp";
import { describeAccountError, type RecoveryKeyDraft, type VaultSession } from "../vault/session";
import { ErrorMessage, PasswordInput, SecretKeyInput } from "./AuthScreen";
import { PrintCancelledError, printRecoveryKit } from "./EmergencyKit";

type DialogState = { kind: "create" } | { kind: "delete" } | { kind: "draft"; draft: RecoveryKeyDraft };

export function RecoveryKeySettings({ session, refresh, focus, onFocused, onRelogin }: {
  session: VaultSession; refresh: number; focus: boolean; onFocused?: () => void; onRelogin?: () => void;
}) {
  const title = useId();
  const dialogTitle = useId();
  const storedId = useId();
  const root = useRef<HTMLElement>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const op = useRef<AbortController | null>(null);
  const previousId = useRef<string | null>(null);
  const [status, setStatus] = useState<RecoveryKeyStatus | null>(null);
  const [modal, setModal] = useState<DialogState | null>(null);
  const [password, setPassword] = useState("");
  const [secret, setSecret] = useState("");
  const [stored, setStored] = useState(false);
  const [busy, setBusy] = useState(false);
  const [printing, setPrinting] = useState(false);
  const [reload, setReload] = useState(0);
  const [loadError, setLoadError] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [relogin, setRelogin] = useState(false);
  const available = session.recoveryKeyAvailable;

  useEffect(() => {
    const controller = new AbortController();
    if (session.accountId === null) return;
    void recoveryKeyStatus(session.api, controller.signal).then((next) => {
      if (!controller.signal.aborted) {
        if (refresh > 0 && previousId.current !== null && next?.recovery_key_id === null) {
          setInfo("復旧キーが無効になりました。再生成してください。");
        }
        previousId.current = next?.recovery_key_id ?? null;
        setStatus(next);
        setLoadError(false);
      }
    }, () => {
      if (!controller.signal.aborted) setLoadError(true);
    });
    return () => controller.abort();
  }, [session, available, refresh, reload]);

  useEffect(() => () => op.current?.abort(), []);
  useEffect(() => {
    if (modal && !dialog.current?.open) dialog.current?.showModal();
  }, [modal]);
  useEffect(() => {
    if (focus && status && root.current) {
      root.current.scrollIntoView({ block: "nearest" });
      onFocused?.();
    }
  }, [focus, status, onFocused]);

  useEffect(() => {
    if (modal?.kind !== "draft" || stored) return;
    const confirmExit = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", confirmExit);
    return () => window.removeEventListener("beforeunload", confirmExit);
  }, [modal, stored]);

  const wipeForm = () => {
    setPassword("");
    setSecret("");
    setError(null);
    setRelogin(false);
  };

  const leavePage = useEffectEvent(() => {
    if (!modal && !session.hasRecoverySetup) return;
    op.current?.abort();
    op.current = null;
    dialog.current?.close();
    session.discardRecoverySetup();
    wipeForm();
    setStored(false);
    setBusy(false);
    setPrinting(false);
    setModal(null);
    setReload((n) => n + 1);
  });
  useEffect(() => {
    const onPageHide = () => leavePage();
    const onPageShow = (event: PageTransitionEvent) => {
      if (event.persisted) leavePage();
    };
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("pageshow", onPageShow);
    return () => {
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
    };
  }, []);

  const close = () => {
    if (busy || printing || modal?.kind === "draft") return;
    dialog.current?.close();
    wipeForm();
    session.discardRecoverySetup();
    setModal(null);
  };

  const transact = async (run: (signal: AbortSignal) => Promise<void>) => {
    if (op.current) return;
    const controller = new AbortController();
    op.current = controller;
    setBusy(true);
    setError(null);
    setRelogin(false);
    try {
      await run(controller.signal);
    } catch (err) {
      if (controller.signal.aborted) return;
      if (err instanceof ApiError && err.code === "recovery_key_changed") {
        setError("別のデバイスで復旧キーが更新されました。");
        if (modal?.kind === "draft") {
          dialog.current?.close();
          setModal(null);
          setInfo("保留中の復旧キーは無効になりました。");
        }
        setReload((n) => n + 1);
      } else {
        setError(describeAccountError(err));
        setRelogin(err instanceof StepUpUnavailableError);
      }
    } finally {
      if (op.current === controller) {
        op.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  };

  const begin = () => {
    if (!status) return;
    setInfo(null);
    setStored(false);
    if (session.hasRecoverySetup) {
      setModal({ kind: "create" });
      void transact(async (signal) => {
        const draft = await session.prepareRecoveryKey(status.recovery_key_id, null, signal);
        if (!signal.aborted) setModal({ kind: "draft", draft });
      });
    } else setModal({ kind: "create" });
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!status || !modal) return;
    const current = modal;
    void transact(async (signal) => {
      if (current.kind === "create") {
        const draft = await session.prepareRecoveryKey(status.recovery_key_id, { password, secretKey: secret }, signal);
        if (signal.aborted) return;
        wipeForm();
        setModal({ kind: "draft", draft });
        return;
      }
      if (current.kind === "delete") {
        const authKey = await session.reauthenticate(password, secret);
        await withStepUp(session.api, () => {
          signal.throwIfAborted();
          return deleteRecoveryKey(session.api, authKey, signal);
        });
        setInfo("復旧キーを無効にしました。");
      } else {
        if (!stored) return;
        try {
          await confirmRecoveryKey(session.api, current.draft.id, signal);
        } catch (err) {
          if (signal.aborted) return;
          // 応答を失った場合も、同じ ID が有効なら確定済み。
          const actual = await recoveryKeyStatus(session.api, signal).catch(() => null);
          if (actual?.recovery_key_id !== current.draft.id) throw err;
        }
        if (signal.aborted) return;
        setInfo("復旧キーを有効にしました。");
      }
      if (signal.aborted) return;
      previousId.current = current.kind === "draft" ? current.draft.id : null;
      setStatus({
        ...status,
        recovery_key_id: current.kind === "draft" ? current.draft.id : null,
        recovery_created_at: current.kind === "draft" ? current.draft.createdAt.getTime() : null,
        recovery_wrap_format: current.kind === "draft" ? WRAP_FORMAT : null,
      });
      wipeForm();
      dialog.current?.close();
      setModal(null);
      setReload((n) => n + 1);
    });
  };

  const print = async (draft: RecoveryKeyDraft) => {
    if (op.current) return;
    const controller = new AbortController();
    op.current = controller;
    setError(null);
    setPrinting(true);
    try {
      await printRecoveryKit({
        serverUrl: window.location.origin,
        email: session.email,
        recoveryKey: draft.text,
        createdAt: draft.createdAt,
      }, { signal: controller.signal, cancelled: () => session.locked });
    } catch (err) {
      if (!controller.signal.aborted && !(err instanceof PrintCancelledError)) setError(describeAccountError(err));
    } finally {
      if (op.current === controller) {
        op.current = null;
        if (!controller.signal.aborted) setPrinting(false);
      }
    }
  };

  if ((!available || !status) && !modal && !info && !(available && loadError)) return null;
  const active = Boolean(status?.recovery_key_id);
  const disabled = busy || printing;
  return (
    <section ref={root} aria-labelledby={title} className="flex max-w-176 flex-col gap-3 px-4 py-3 @min-[480px]:px-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 id={title} className="text-title-medium">復旧キー</h3>
          {status?.recovery_created_at != null && (
            <p className="text-body-small text-on-surface-variant">
              作成日 {new Date(status.recovery_created_at).toLocaleDateString("ja-JP")}
              {recoveryKeyNeedsResetup(status) && "・再生成が必要"}
            </p>
          )}
        </div>
        {available && status && (
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="tonal" onClick={begin} disabled={disabled}>
              {active ? "再生成" : "復旧キーを作成"}
            </Button>
            {active && <Button type="button" variant="text" onClick={() => {
              setInfo(null);
              setModal({ kind: "delete" });
            }}>無効にする</Button>}
          </div>
        )}
      </div>
      {info && <Alert variant="info" role="status">{info}</Alert>}
      {loadError && <div className="flex flex-wrap items-center gap-2">
        <ErrorMessage>復旧キーの状態を取得できませんでした。</ErrorMessage>
        <Button type="button" variant="text" onClick={() => setReload((n) => n + 1)}>再試行</Button>
      </div>}
      {modal && (
        <dialog ref={dialog} aria-labelledby={dialogTitle}
          className="brand-lift m-auto w-[calc(100%-2rem)] max-w-md rounded-[18px] bg-surface-container p-8 text-on-surface [--brand-h:26] backdrop:bg-black/45 print:hidden"
          onCancel={(e) => { e.preventDefault(); close(); }}>
          <form className="flex flex-col gap-4" onSubmit={submit}>
            <h2 id={dialogTitle} className="text-[20px] font-bold">
              {modal.kind === "draft" ? "復旧キーを保管" : modal.kind === "delete" ? "復旧キーを無効にする" : active ? "復旧キーを再生成" : "復旧キーを作成"}
            </h2>
            {modal.kind === "draft" ? (
              <>
                <p className="break-all rounded-xl bg-surface-container-lowest p-4 font-mono text-body-large select-all">{modal.draft.text}</p>
                <Button type="button" variant="tonal" disabled={disabled} onClick={() => void print(modal.draft)}>復旧キットを印刷</Button>
                <label htmlFor={storedId} className="flex items-center gap-3 py-2 text-body-medium">
                  <Checkbox id={storedId} checked={stored} onCheckedChange={setStored} disabled={disabled} />
                  復旧キーを保管しました
                </label>
              </>
            ) : (
              <>
                {modal.kind === "delete" && <p className="text-body-medium">この復旧キーは使えなくなります。</p>}
                <fieldset disabled={disabled} className="contents">
                  <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
                  <SecretKeyInput value={secret} onChange={setSecret} />
                </fieldset>
              </>
            )}
            {error && <ErrorMessage>{error}</ErrorMessage>}
            {relogin && onRelogin && <Button type="button" variant="text" onClick={onRelogin}>復旧コードでログインし直す</Button>}
            <div className="flex flex-wrap justify-end gap-2">
              {modal.kind !== "draft" && <Button type="button" variant="text" disabled={disabled} onClick={close}>キャンセル</Button>}
              <Button type="submit" disabled={disabled || (modal.kind === "draft" && !stored)}>
                {busy ? "処理中…" : modal.kind === "draft" ? "復旧キーを有効にする" : modal.kind === "delete" ? "無効にする" : "復旧キーを作成"}
              </Button>
            </div>
          </form>
        </dialog>
      )}
    </section>
  );
}
