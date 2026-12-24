import { useEffect, useEffectEvent, useId, useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/m3e/button";
import { TextField } from "@/components/m3e/text-field";
import { ApiError, type ApiClient } from "../api/client";
import {
  recoveryOptions, startRecovery, verifyRecovery,
  type RecoveryAttempt, type RecoveryMaterial,
} from "../api/recovery";
import { getPasskey, PasskeyCancelledError } from "../lib/webauthn";
import { FORGET_FAILED } from "../lib/deviceAccount";
import { ACCOUNT_CHANGED } from "../vault/accountRecords";
import {
  AccountChangedError, describeAuthError, forgetChangedAccount, openRecoveryKey, recoveryAuthKey, RECOVERY_OUTCOME_UNKNOWN,
  RecoverySignInError, VaultSession,
} from "../vault/session";
import {
  AccountBadge, AuthLayout, EmailInput, ErrorMessage, ErrorWithAction, FormTitle, MIN_PASSWORD_LENGTH, PasswordInput,
  SecretKeyInput,
} from "./AuthScreen";

type OpenedRecovery = Awaited<ReturnType<typeof openRecoveryKey>>;
type Step =
  | { kind: "keys" }
  | { kind: "secondFactor"; ref: RecoveryAttempt }
  | { kind: "password"; ref: RecoveryAttempt; material: RecoveryMaterial; opened: OpenedRecovery }
  /**
   * 再設定のあと、ログインの画面に戻す。`changed` は、前と違うアカウントなので同期せずに止めた（ADR 0016 の 3-3）。
   * そのメールアドレスと前の `account_id`（［この端末から削除］で消すのは、この ID の記録だけ）。
   */
  | { kind: "relogin"; completed: boolean; changed?: { email: string; previousId: string } };

const ATTEMPT_MS = 10 * 60_000;
const formClass = "flex flex-col gap-4";

export function RecoveryFlow({ api, onBack, onRecovered }: {
  api: ApiClient;
  onBack: () => void;
  onRecovered: (session: VaultSession) => void;
}) {
  const [step, setStep] = useState<Step>({ kind: "keys" });
  const [email, setEmail] = useState("");
  const [recoveryKey, setRecoveryKey] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [factor, setFactor] = useState<"passkey" | "code">("passkey");
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const opened = useRef<OpenedRecovery | null>(null);
  const run = useRef<AbortController | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const deadline = useRef(0);
  const title = useId();

  const discard = () => {
    run.current?.abort();
    run.current = null;
    opened.current?.keyring.free();
    opened.current = null;
    if (timer.current !== null) clearTimeout(timer.current);
    timer.current = null;
  };

  const clearFields = () => {
    setRecoveryKey("");
    setSecretKey("");
    setPassword("");
    setRepeat("");
    setCode("");
  };

  const restart = (message: string | null = null) => {
    discard();
    clearFields();
    setBusy(false);
    setFactor("passkey");
    setStep({ kind: "keys" });
    setError(message);
  };

  const leavePage = useEffectEvent(() => restart());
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
      discard();
    };
  }, []);

  const open = async (ref: RecoveryAttempt, material: RecoveryMaterial, signal: AbortSignal) => {
    const keyring = await openRecoveryKey({ recoveryKey, secretKey }, material, signal, email.trim());
    opened.current = keyring;
    setRecoveryKey("");
    setCode("");
    setStep({ kind: "password", ref, material, opened: keyring });
  };

  const start = async (event: FormEvent) => {
    event.preventDefault();
    if (run.current !== null) return;
    const controller = new AbortController();
    run.current = controller;
    setBusy(true);
    setError(null);
    try {
      const proof = await recoveryAuthKey({ recoveryKey, secretKey });
      const result = await startRecovery(api, email.trim(), proof, "WebUI", controller.signal);
      controller.signal.throwIfAborted();
      deadline.current = Date.now() + ATTEMPT_MS;
      timer.current = setTimeout(() => restart("復旧セッションの有効期限が切れました。"), ATTEMPT_MS);
      if (result.kind === "secondFactor") setStep(result);
      else await open(result.ref, result.material, controller.signal);
    } catch (err) {
      if (controller.signal.aborted) return;
      discard();
      setBusy(false);
      setError(err instanceof ApiError && err.status === 401
        ? "メールアドレス、復旧キー、Secret Key を確認してください。"
        : describeAuthError(err));
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  };

  const verify = async (ref: RecoveryAttempt) => {
    const signal = run.current?.signal;
    if (!signal || busy) return;
    setBusy(true);
    setError(null);
    try {
      const proof = factor === "passkey"
        ? { credential: await getPasskey(await recoveryOptions(api, ref, signal), signal) }
        : { recovery_code: code.trim() };
      const material = await verifyRecovery(api, ref, proof, signal);
      signal.throwIfAborted();
      try {
        await open(ref, material, signal);
      } catch (err) {
        if (!signal.aborted) restart(describeAuthError(err));
      }
    } catch (err) {
      if (signal.aborted || err instanceof PasskeyCancelledError) return;
      if (err instanceof ApiError && err.code === "second_factor_not_pending") {
        restart("認証結果を確認できませんでした。復旧キーを入力してやり直してください。");
      } else if (err instanceof ApiError && err.status === 401) {
        restart("復旧セッションの有効期限が切れました。");
      } else setError(describeAuthError(err));
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  };

  const submitPassword = async (event: FormEvent, pending: Extract<Step, { kind: "password" }>) => {
    event.preventDefault();
    const signal = run.current?.signal;
    if (!signal || busy) return;
    if ([...password].length < MIN_PASSWORD_LENGTH) {
      setError(`マスターパスワードは ${MIN_PASSWORD_LENGTH} 文字以上で入力してください。`);
      return;
    }
    if (password !== repeat) {
      setError("マスターパスワードが一致しません。");
      return;
    }
    setBusy(true);
    setError(null);
    // 完了の送信中は期限切れの表示に戻さない。サーバの結果で次の画面を決める。
    if (timer.current !== null) clearTimeout(timer.current);
    timer.current = null;
    try {
      const session = await VaultSession.recover(api, {
        ...pending,
        email: email.trim(),
        password,
        secretKey,
        signal,
      });
      if (signal.aborted) {
        await session.logout();
        return;
      }
      discard();
      clearFields();
      onRecovered(session);
    } catch (err) {
      if (signal.aborted) return;
      if (err instanceof AccountChangedError) {
        discard();
        clearFields();
        setStep({ kind: "relogin", completed: true, changed: { email: err.email, previousId: err.previousId } });
        setError(null);
        setBusy(false);
      } else if (err instanceof RecoverySignInError || (err instanceof Error && err.message === RECOVERY_OUTCOME_UNKNOWN)) {
        const completed = err instanceof RecoverySignInError;
        discard();
        clearFields();
        setStep({ kind: "relogin", completed });
        setError(completed ? err.reason : RECOVERY_OUTCOME_UNKNOWN);
        setBusy(false);
      } else if (err instanceof ApiError && err.code === "second_factor_failed") {
        restart("2 段階認証をやり直してください。");
      } else if (err instanceof ApiError && err.status === 401) {
        restart("復旧セッションの有効期限が切れました。");
      } else {
        setError(describeAuthError(err));
        setBusy(false);
        timer.current = setTimeout(() => restart("復旧セッションの有効期限が切れました。"),
          Math.max(0, deadline.current - Date.now()));
      }
    }
  };

  /** ［この端末から削除］：前と違うアカウントの、このブラウザの記録を消す。失敗したら、押し直せるように残す。 */
  const forgetChanged = async (changed: { email: string; previousId: string }) => {
    setBusy(true);
    setError(null);
    if ((await forgetChangedAccount(changed.email, changed.previousId)) === "failed") setError(FORGET_FAILED);
    else setStep({ kind: "relogin", completed: true });
    setBusy(false);
  };

  const back = <Button type="button" variant="text" disabled={busy} onClick={
    step.kind === "keys" ? onBack : () => restart()
  }>戻る</Button>;

  return (
    <AuthLayout>
      {step.kind === "keys" ? (
        <form className={formClass} onSubmit={start} aria-labelledby={title}>
          <FormTitle id={title}>復旧キーを使用</FormTitle>
          <fieldset className="contents" disabled={busy}>
            <EmailInput value={email} onChange={setEmail} />
            <TextField label="復旧キー" type="password" value={recoveryKey} onChange={(e) => setRecoveryKey(e.target.value)}
              required autoComplete="off" spellCheck={false} placeholder="RK-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X" className="font-mono" />
            <SecretKeyInput value={secretKey} onChange={setSecretKey} />
          </fieldset>
          {error && <ErrorMessage>{error}</ErrorMessage>}
          <Button type="submit" disabled={busy}>{busy ? "確認中…" : "次へ"}</Button>
          {back}
        </form>
      ) : step.kind === "secondFactor" ? (
        <form className={formClass} onSubmit={(e) => { e.preventDefault(); void verify(step.ref); }} aria-labelledby={title}>
          <FormTitle id={title}>2 段階認証</FormTitle>
          <AccountBadge email={email.trim()} />
          {factor === "code" && (
            <TextField label="復旧コード" value={code} onChange={(e) => setCode(e.target.value)} required
              disabled={busy} spellCheck={false} autoComplete="one-time-code" className="font-mono" />
          )}
          {error && <ErrorMessage>{error}</ErrorMessage>}
          <Button type="submit" disabled={busy}>{busy ? "認証中…" : factor === "passkey" ? "パスキーを使用" : "復旧コードで認証"}</Button>
          <Button type="button" variant="text" disabled={busy} onClick={() => {
            setError(null);
            setCode("");
            setFactor(factor === "passkey" ? "code" : "passkey");
          }}>{factor === "passkey" ? "復旧コードを使用" : "パスキーを使用"}</Button>
          {back}
        </form>
      ) : step.kind === "password" ? (
        <form className={formClass} onSubmit={(e) => void submitPassword(e, step)} aria-labelledby={title}>
          <FormTitle id={title}>マスターパスワードを再設定</FormTitle>
          <fieldset disabled={busy} className="contents">
            <PasswordInput label="新しいマスターパスワード" value={password} onChange={setPassword} autoComplete="new-password" />
            <PasswordInput label="新しいマスターパスワード（確認）" value={repeat} onChange={setRepeat} autoComplete="new-password" />
          </fieldset>
          {error && <ErrorMessage>{error}</ErrorMessage>}
          <Button type="submit" disabled={busy}>{busy ? "再設定中…" : "再設定"}</Button>
          {back}
        </form>
      ) : (
        <section className={formClass} aria-labelledby={title}>
          <FormTitle id={title}>
            {step.completed ? "マスターパスワードを再設定しました" : "マスターパスワードを再設定"}
          </FormTitle>
          {step.changed && (
            <ErrorWithAction action="このデバイスから削除" onAction={() => void forgetChanged(step.changed!)}>
              <span className="block font-medium">{step.changed.email}</span>
              {ACCOUNT_CHANGED}
            </ErrorWithAction>
          )}
          {error && <ErrorMessage>{error}</ErrorMessage>}
          <Button type="button" disabled={busy} onClick={() => window.location.assign("/")}>ログインに戻る</Button>
        </section>
      )}
    </AuthLayout>
  );
}
