/**
 * 設定の画面のアカウントの節（ADR 0016 の 2・3・4-1・5）。
 *
 * - メールアドレスとマスターパスワードの変更、アカウントの削除。どれもマスターパスワードと Secret Key を
 *   入力させる（この端末に Secret Key を保存していても入力させる。ADR 0003 の 2-2）。パスキーのある
 *   アカウントは、サーバが求めたら step-up する（`withStepUp`）
 * - 変えたあとは、前の緊急キットが使えないことと［緊急キットを印刷］を出す（#165）
 * - `GET /account` の無い古いサーバ（`session.accountId === null`）では出さない（ADR 0016 の 3-3）
 */
import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Button } from "@/components/m3e/button";
import { TextField } from "@/components/m3e/text-field";
import { withStepUp } from "../api/stepUp";
import { PasskeyCancelledError, PasskeyConfigError, PasskeyUnsupportedError } from "../lib/webauthn";
import {
  DELETE_NEEDS_RECOVERY,
  OutcomeUnknownError,
  UserError,
  describeAccountError,
  normalizeSecretKey,
  type StepUp,
  type VaultSession,
} from "../vault/session";
import { ApiError } from "../api/client";
import { ErrorMessage, MIN_PASSWORD_LENGTH, PasswordInput, SecretKeyInput } from "./AuthScreen";
import { CopyButton } from "./CopyButton";
import { KIT_OUTDATED, printAccountKit } from "./accountKit";
import { PrintCancelledError } from "./EmergencyKit";
import { ExtensionApproval } from "./ExtensionApproval";
import { SettingsRow } from "./SettingsPanel";

/**
 * 印刷を取り消す合図を持つ。［キャンセル］・画面を離れた・ロック・ページを離れたときに取り消す。
 */
function usePrintRequest(session: VaultSession) {
  const request = useRef<AbortController | null>(null);
  const cancel = () => {
    request.current?.abort();
    request.current = null;
  };
  useEffect(() => cancel, []);
  useEffect(
    () =>
      session.subscribe(() => {
        if (session.locked) cancel();
      }),
    [session],
  );
  const start = () => {
    cancel();
    const controller = new AbortController();
    request.current = controller;
    return {
      controller,
      current: () => request.current === controller,
      stale: () => controller.signal.aborted || session.locked,
      /** 印刷を始めたあとは取り消さない（印刷の画面を出したまま戻るブラウザで、紙面を消さない）。 */
      done: () => {
        if (request.current === controller) request.current = null;
      },
    };
  };
  return { start, cancel };
}

function Section({ children }: { children: ReactNode }) {
  return <div className="flex max-w-176 flex-col gap-4 px-4 py-2 @min-[480px]:px-6">{children}</div>;
}

/** step-up を、この画面の API で行う関数にする。 */
function stepUpWith(session: VaultSession): StepUp {
  return (run) => withStepUp(session.api, run);
}

/**
 * 変えたあとの完了の表示。前の緊急キットが使えないことを出し、入力された Secret Key で
 * ［緊急キットを印刷］できるようにする。閉じたら Secret Key を捨てる。
 */
function ChangedNotice({
  session,
  title,
  secretKey,
  onDone,
}: {
  session: VaultSession;
  title: string;
  secretKey: string;
  onDone: () => void;
}) {
  const titleId = useId();
  const print = usePrintRequest(session);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async () => {
    if (busy) return;
    const req = print.start();
    setBusy(true);
    setError(null);
    const onPageHide = () => req.controller.abort();
    window.addEventListener("pagehide", onPageHide);
    try {
      await printAccountKit(session, secretKey, { cancelled: req.stale, signal: req.controller.signal });
      req.done();
    } catch (err) {
      if (err instanceof PrintCancelledError) return;
      if (req.current()) setError(describeAccountError(err));
    } finally {
      window.removeEventListener("pagehide", onPageHide);
      if (req.current()) req.done();
      setBusy(false);
    }
  };
  return (
    <section role="status" aria-labelledby={titleId} className="contents">
      <Section>
        <span id={titleId} className="text-body-large">
          {title}
        </span>
        <span className="text-body-medium text-on-surface-variant">{KIT_OUTDATED}</span>
        {error && <ErrorMessage>{error}</ErrorMessage>}
        <div className="flex flex-wrap justify-end gap-2">
          <Button
            type="button"
            variant="text"
            onClick={() => {
              print.cancel();
              onDone();
            }}
          >
            完了
          </Button>
          <Button type="button" disabled={busy} onClick={() => void run()}>
            {busy ? "準備中…" : "緊急キットを印刷"}
          </Button>
        </div>
      </Section>
    </section>
  );
}

type Changed = { title: string; secretKey: string };

/** 設定の画面の、メールアドレスとマスターパスワードの行。 */
export function AccountRows({ session }: { session: VaultSession }) {
  const [form, setForm] = useState<"email" | "password" | null>(null);
  const [changed, setChanged] = useState<Changed | null>(null);
  /**
   * 開いている拡張の承認の画面に渡す、復号済みの Vault の名前（閉じているときは `null`）。
   * 開くときに今の同期の内容から組み立てる。
   */
  const [extensionVaultNames, setExtensionVaultNames] = useState<Record<string, string> | null>(null);
  const emailLabelId = useId();
  const passwordLabelId = useId();
  const extensionLabelId = useId();
  // ロックしたら、入力中の値と、完了の表示に持った Secret Key を捨てる。
  useEffect(
    () =>
      session.subscribe(() => {
        if (session.locked) {
          setForm(null);
          setChanged(null);
          setExtensionVaultNames(null);
        }
      }),
    [session],
  );
  if (session.accountId === null) return null;
  if (changed) {
    return <ChangedNotice session={session} {...changed} onDone={() => setChanged(null)} />;
  }
  // 承認の画面に渡すのは復号済みの Vault の名前だけ。復号できない Vault は入れず、承認の側で止める。
  const openExtensionApproval = () => {
    const names: Record<string, string> = {};
    for (const vault of session.getSnapshot().vaults) {
      if (vault.meta) names[vault.id] = vault.meta.name;
    }
    setExtensionVaultNames(names);
  };
  return (
    <>
      {extensionVaultNames && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="拡張を承認"
          className="fixed inset-0 z-50 overflow-y-auto bg-surface-container"
        >
          <ExtensionApproval
            api={session.api}
            vaultNames={extensionVaultNames}
            requireVaultNames
            onClose={() => setExtensionVaultNames(null)}
          />
        </div>
      )}
      {form === "email" ? (
        <EmailForm
          session={session}
          onCancel={() => setForm(null)}
          onChanged={(secretKey) => {
            setForm(null);
            setChanged({ title: "メールアドレスを変更しました", secretKey });
          }}
        />
      ) : (
        <SettingsRow label="メールアドレス" labelId={emailLabelId} note={session.email}>
          <Button size="sm" variant="outlined" aria-describedby={emailLabelId} onClick={() => setForm("email")}>
            変更
          </Button>
        </SettingsRow>
      )}
      <SettingsRow label="アカウント ID" note={session.accountId}>
        <CopyButton value={session.accountId} label="アカウント ID をコピー" keep />
      </SettingsRow>
      {session.acceptsCreatorCheckpoint && <CreatorCheckpointRow session={session} />}
      {form === "password" ? (
        <PasswordForm
          session={session}
          onCancel={() => setForm(null)}
          onChanged={(secretKey) => {
            setForm(null);
            setChanged({ title: "マスターパスワードを変更しました", secretKey });
          }}
        />
      ) : (
        <SettingsRow label="マスターパスワード" labelId={passwordLabelId}>
          <Button size="sm" variant="outlined" aria-describedby={passwordLabelId} onClick={() => setForm("password")}>
            変更
          </Button>
        </SettingsRow>
      )}
      <SettingsRow label="ブラウザの拡張" labelId={extensionLabelId}>
        <Button size="sm" variant="outlined" aria-describedby={extensionLabelId} onClick={openExtensionApproval}>
          拡張を承認
        </Button>
      </SettingsRow>
    </>
  );
}

function CreatorCheckpointRow({ session }: { session: VaultSession }) {
  const label = useId();
  const [status, setStatus] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const load = async (file: File) => {
    setBusy(true);
    try {
      if (file.size > 4096) throw new Error("確認値のファイルが大きすぎます。");
      await session.importCreatorCheckpoint(await file.text());
      setStatus("インポートしました。");
    } catch (err) {
      setStatus(err instanceof Error ? err.message : "インポートに失敗しました。");
    } finally {
      setBusy(false);
    }
  };
  const download = async () => {
    setBusy(true);
    setStatus(null);
    try {
      const pin = await session.verifiedCreatorCheckpoint();
      const url = URL.createObjectURL(new Blob([JSON.stringify(pin)], { type: "application/json" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = "serk-creator-checkpoint.json";
      try {
        link.click();
      } finally {
        URL.revokeObjectURL(url);
      }
    } catch (err) {
      setStatus(err instanceof UserError ? err.message : "署名鍵の確認値をエクスポートできませんでした。");
    } finally {
      setBusy(false);
    }
  };
  return (
    <SettingsRow label="署名鍵の確認値" labelId={label} note="信頼済みの端末から受け取ったファイルを指定してください。">
      <input
        type="file"
        spellCheck={false}
        accept=".json,application/json"
        aria-labelledby={label}
        disabled={busy}
        onChange={(event) => {
          const file = event.target.files?.[0];
          event.target.value = "";
          if (file) void load(file);
        }}
      />
      <Button variant="outlined" disabled={busy} onClick={() => void download()}>
        エクスポート
      </Button>
      {status && <span role="status">{status}</span>}
    </SettingsRow>
  );
}

/** 入力をまとめたフォームの枠。 */
function AccountForm({
  title,
  busy,
  error,
  submitLabel,
  busyLabel,
  destructive = false,
  onSubmit,
  onCancel,
  extra,
  children,
}: {
  title: string;
  busy: boolean;
  error: string | null;
  submitLabel: string;
  busyLabel: string;
  destructive?: boolean;
  onSubmit: () => Promise<void>;
  onCancel: () => void;
  extra?: ReactNode;
  children: ReactNode;
}) {
  const titleId = useId();
  return (
    <form
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        if (!busy) void onSubmit();
      }}
      aria-labelledby={titleId}
      className="flex max-w-176 flex-col gap-4 px-4 py-2 @min-[480px]:px-6"
    >
      <span id={titleId} className="text-body-large">
        {title}
      </span>
      <fieldset disabled={busy} className="contents">
        {children}
      </fieldset>
      {error && <ErrorMessage>{error}</ErrorMessage>}
      <div className="flex flex-wrap justify-end gap-2">
        {extra}
        <Button type="button" variant="text" disabled={busy} onClick={onCancel}>
          キャンセル
        </Button>
        <Button type="submit" variant={destructive ? "destructive" : "default"} disabled={busy}>
          {busy ? busyLabel : submitLabel}
        </Button>
      </div>
    </form>
  );
}

function EmailForm({
  session,
  onCancel,
  onChanged,
}: {
  session: VaultSession;
  onCancel: () => void;
  onChanged: (secretKey: string) => void;
}) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const alive = useAlive();

  const submit = async () => {
    setError(null);
    if (email.trim().toLowerCase() === session.email.toLowerCase()) {
      setError("今のメールアドレスと同じです。");
      return;
    }
    const formatted = normalizeSecretKey(secretKey);
    if (!formatted) {
      setError("Secret Key の形式が正しくありません。");
      return;
    }
    setBusy(true);
    try {
      await session.changeEmail(password, secretKey, email.trim(), stepUpWith(session));
      if (alive.current) onChanged(formatted);
    } catch (err) {
      if (alive.current && !(err instanceof PasskeyCancelledError)) setError(describeAccountError(err));
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  return (
    <AccountForm
      title="メールアドレスを変更"
      busy={busy}
      error={error}
      submitLabel="変更"
      busyLabel="変更中…"
      onSubmit={submit}
      onCancel={onCancel}
    >
      <TextField
        label="新しいメールアドレス"
        type="email"
        required
        autoComplete="email"
        value={email}
        onChange={(e) => setEmail(e.target.value)}
      />
      <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
      <SecretKeyInput value={secretKey} onChange={setSecretKey} />
    </AccountForm>
  );
}

function PasswordForm({
  session,
  onCancel,
  onChanged,
}: {
  session: VaultSession;
  onCancel: () => void;
  onChanged: (secretKey: string) => void;
}) {
  const [current, setCurrent] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const alive = useAlive();

  const submit = async () => {
    setError(null);
    if (next.length < MIN_PASSWORD_LENGTH) {
      setError(`マスターパスワードは ${MIN_PASSWORD_LENGTH} 文字以上にしてください。`);
      return;
    }
    if (next !== confirm) {
      setError("新しいマスターパスワードが一致しません。");
      return;
    }
    if (next === current) {
      setError("今のマスターパスワードと同じです。");
      return;
    }
    const formatted = normalizeSecretKey(secretKey);
    if (!formatted) {
      setError("Secret Key の形式が正しくありません。");
      return;
    }
    setBusy(true);
    try {
      await session.changePassword(current, secretKey, next, stepUpWith(session));
      if (alive.current) onChanged(formatted);
    } catch (err) {
      // 結果が分からないときは、セッションがログアウトしてログインの画面に戻る（`SignedIn` が知らせを出す）。
      if (alive.current && !(err instanceof PasskeyCancelledError) && !(err instanceof OutcomeUnknownError)) {
        setError(describeAccountError(err));
      }
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  return (
    <AccountForm
      title="マスターパスワードを変更"
      busy={busy}
      error={error}
      submitLabel="変更"
      busyLabel="変更中…"
      onSubmit={submit}
      onCancel={onCancel}
    >
      <PasswordInput label="今のマスターパスワード" value={current} onChange={setCurrent} autoComplete="current-password" />
      <SecretKeyInput value={secretKey} onChange={setSecretKey} />
      <PasswordInput label="新しいマスターパスワード" value={next} onChange={setNext} autoComplete="new-password" />
      <PasswordInput label="新しいマスターパスワード（確認）" value={confirm} onChange={setConfirm} autoComplete="new-password" />
    </AccountForm>
  );
}

/** パスキーで step-up できなかった（キャンセル・使えない・サーバが断った）。 */
function passkeyFailed(err: unknown): boolean {
  return (
    err instanceof PasskeyCancelledError ||
    err instanceof PasskeyUnsupportedError ||
    err instanceof PasskeyConfigError ||
    (err instanceof ApiError && ["step_up_required", "second_factor_failed", "no_passkeys", "invalid_challenge"].includes(err.code))
  );
}

/**
 * 設定の画面のいちばん下の［アカウントを削除］（ADR 0016 の 5-3）。確認ではメールアドレスを打たせ、
 * マスターパスワードと Secret Key を入力させる。
 */
export function DeleteAccountRow({
  session,
  onDeleted,
  onRecoveryLogin,
  onForget,
  focus = false,
}: {
  session: VaultSession;
  /** 削除した。ログインの画面に戻す。 */
  onDeleted: () => void;
  /** パスキーで確かめられないので、復旧コードでログインし直す（ログインのあとこの行に戻す）。 */
  onRecoveryLogin: () => void;
  /** 削除が済んだか分からないので、この端末の鍵だけを捨ててログインの画面に戻す。 */
  onForget: () => void;
  /** 開いて、この行まで送る（復旧コードでログインし直したあと）。 */
  focus?: boolean;
}) {
  const [open, setOpen] = useState(focus);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [needsRecovery, setNeedsRecovery] = useState(false);
  const [unknown, setUnknown] = useState(false);
  const labelId = useId();
  const top = useRef<HTMLDivElement>(null);
  const alive = useAlive();
  useEffect(() => {
    if (focus) top.current?.scrollIntoView?.({ block: "start" });
  }, [focus]);
  useEffect(
    () =>
      session.subscribe(() => {
        if (session.locked) close();
      }),
    [session],
  );
  if (session.accountId === null) return null;

  function close() {
    setOpen(false);
    setEmail("");
    setPassword("");
    setSecretKey("");
    setError(null);
    setNeedsRecovery(false);
    setUnknown(false);
  }

  const submit = async () => {
    setError(null);
    setNeedsRecovery(false);
    if (email.trim().toLowerCase() !== session.email.toLowerCase()) {
      setError("メールアドレスが一致しません。");
      return;
    }
    setBusy(true);
    try {
      await session.deleteAccount(password, secretKey, stepUpWith(session));
      onDeleted();
    } catch (err) {
      if (!alive.current) return;
      if (err instanceof OutcomeUnknownError) {
        setUnknown(true);
        setError(err.message);
      } else if (passkeyFailed(err)) {
        setNeedsRecovery(true);
        setError(DELETE_NEEDS_RECOVERY);
      } else {
        setError(describeAccountError(err));
      }
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  if (!open) {
    return (
      <SettingsRow label="アカウントを削除" labelId={labelId}>
        <Button size="sm" variant="destructive" aria-describedby={labelId} onClick={() => setOpen(true)}>
          削除
        </Button>
      </SettingsRow>
    );
  }

  return (
    <div ref={top} className="contents">
      <AccountForm
        title="アカウントと、すべての Vault・アイテム・履歴を削除しますか？"
        busy={busy}
        error={error}
        submitLabel={unknown ? "再試行" : "アカウントを削除"}
        busyLabel="削除中…"
        destructive
        onSubmit={submit}
        onCancel={close}
        extra={
          needsRecovery ? (
            <Button type="button" variant="outlined" disabled={busy} onClick={onRecoveryLogin}>
              復旧コードでログイン
            </Button>
          ) : unknown ? (
            <Button type="button" variant="outlined" disabled={busy} onClick={onForget}>
              ログアウト
            </Button>
          ) : undefined
        }
      >
        <TextField
          label="メールアドレス"
          type="email"
          required
          autoComplete="off"
          placeholder={session.email}
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
        <SecretKeyInput value={secretKey} onChange={setSecretKey} />
      </AccountForm>
    </div>
  );
}

function useAlive() {
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  return alive;
}
