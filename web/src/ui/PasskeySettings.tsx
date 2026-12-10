import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/m3e/button";
import { Checkbox } from "@/components/m3e/checkbox";
import { TextField } from "@/components/m3e/text-field";
import type { ApiClient, PasskeyInfo } from "../api/client";
import { StepUpUnavailableError, withStepUp } from "../api/stepUp";
import { formatTime } from "../lib/format";
import { PasskeyCancelledError, createPasskey, defaultPasskeyName } from "../lib/webauthn";
import { loadWasm, prf_unlock_input } from "../wasm";
import { describeAuthError, type VaultSession } from "../vault/session";
import { ErrorMessage, PasswordInput, SecretKeyInput } from "./AuthScreen";
import { CopyButton } from "./CopyButton";
import { SettingsRow } from "./SettingsPanel";

type Loaded = { passkeys: PasskeyInfo[]; remaining: number | null };

async function loadPasskeys(api: ApiClient): Promise<Loaded> {
  const passkeys = await api.passkeys();
  const remaining = passkeys.length > 0 ? await api.recoveryCodesRemaining() : null;
  return { passkeys, remaining };
}

/** 設定の画面のパスキーと復旧コード（ADR 0015 の 5・6）。 */
export function PasskeySettings({
  session,
  onCodesShownChange,
  onRelogin,
  focus = false,
}: {
  session: VaultSession;
  /** ログアウトしてから、復旧コードでログインし直す（step-up のパスキーで確かめられなかったとき）。 */
  onRelogin?: () => void;
  /** 復旧コードを出しているあいだ `true`（設定の画面を閉じる前に確かめる）。 */
  onCodesShownChange?: (shown: boolean) => void;
  /** 読み込んだら、パスキーの節まで送る（復旧コードでログインした直後）。 */
  focus?: boolean;
}) {
  const api = session.api;
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [error, setError] = useState<string | null>(null);
  /** エラーに、復旧コードでログインし直す操作を添える。 */
  const [relogin, setRelogin] = useState(false);
  /** 一度だけ見せる復旧コード（最初の登録と作り直しのあと）。 */
  const [codes, setCodes] = useState<string[] | null>(null);
  const [adding, setAdding] = useState(false);
  const [confirmRegenerate, setConfirmRegenerate] = useState(false);
  const top = useRef<HTMLDivElement>(null);
  const ready = loaded !== null;
  useEffect(() => {
    if (focus && ready) top.current?.scrollIntoView?.({ block: "start" });
  }, [focus, ready]);
  useEffect(() => {
    onCodesShownChange?.(codes !== null);
  }, [codes, onCodesShownChange]);

  /** 読み直しの合図（進めると、一覧と残りの数を取り直す）。 */
  const [version, setVersion] = useState(0);
  const reload = () => setVersion((v) => v + 1);

  useEffect(() => {
    let alive = true;
    loadPasskeys(api).then(
      (result) => {
        if (alive) setLoaded(result);
      },
      (err: unknown) => {
        if (alive) setError(describeAuthError(err));
      },
    );
    return () => {
      alive = false;
    };
  }, [api, version]);

  const run = async (action: () => Promise<void>) => {
    setError(null);
    setRelogin(false);
    try {
      await action();
    } catch (err) {
      if (!(err instanceof PasskeyCancelledError)) setError(describeAuthError(err));
      setRelogin(err instanceof StepUpUnavailableError);
    }
    reload();
  };

  if (codes) {
    return <RecoveryCodes codes={codes} onDone={() => setCodes(null)} />;
  }
  if (!loaded) {
    return error ? (
      <div className="max-w-176 px-4 py-2 @min-[480px]:px-6">
        <ErrorMessage>{error}</ErrorMessage>
      </div>
    ) : null;
  }

  const first = loaded.passkeys.length === 0;
  return (
    <div ref={top} className="contents">
      {adding ? (
        <AddPasskeyForm
          session={session}
          first={first}
          onRelogin={onRelogin}
          onCancel={() => setAdding(false)}
          onAdded={(recoveryCodes) => {
            setAdding(false);
            if (recoveryCodes) setCodes(recoveryCodes);
            reload();
          }}
        />
      ) : (
        <SettingsRow label="パスキー">
          <Button size="sm" variant="outlined" onClick={() => setAdding(true)}>
            パスキーを追加
          </Button>
        </SettingsRow>
      )}
      {loaded.passkeys.map((p) => (
        <PasskeyRow
          key={p.id}
          passkey={p}
          last={loaded.passkeys.length === 1}
          onRename={(name) => run(() => api.renamePasskey(p.id, name))}
          onDelete={() => run(() => withStepUp(api, () => api.deletePasskey(p.id)))}
        />
      ))}
      {loaded.remaining !== null &&
        (confirmRegenerate ? (
          <ConfirmBox
            title="復旧コードを再生成しますか？"
            confirmLabel="再生成"
            onCancel={() => setConfirmRegenerate(false)}
            onConfirm={async () => {
              setConfirmRegenerate(false);
              await run(async () => {
                setCodes(await withStepUp(api, () => api.regenerateRecoveryCodes()));
              });
            }}
          />
        ) : (
          <SettingsRow label="復旧コード" note={`残り ${loaded.remaining} 個`}>
            <Button size="sm" variant="outlined" onClick={() => setConfirmRegenerate(true)}>
              復旧コードを再生成
            </Button>
          </SettingsRow>
        ))}
      {error && (
        <div className="flex max-w-176 flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2 @min-[480px]:px-6">
          <ErrorMessage>{error}</ErrorMessage>
          {relogin && onRelogin && (
            <Button size="sm" variant="outlined" onClick={onRelogin}>
              復旧コードでログイン
            </Button>
          )}
        </div>
      )}
    </div>
  );
}

/** 取り消せない操作の前の確認。題は問いの形、ボタンは操作の名前にする。 */
function ConfirmBox({
  title,
  confirmLabel,
  destructive = false,
  onConfirm,
  onCancel,
}: {
  title: string;
  confirmLabel: string;
  destructive?: boolean;
  onConfirm: () => Promise<void> | void;
  onCancel: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const titleId = useId();
  return (
    <div
      role="alertdialog"
      aria-labelledby={titleId}
      className="flex max-w-176 flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-2 @min-[480px]:px-6"
    >
      <span id={titleId} className="text-body-large">
        {title}
      </span>
      <span className="flex gap-2">
        <Button size="sm" variant="text" disabled={busy} onClick={onCancel}>
          キャンセル
        </Button>
        <Button
          size="sm"
          variant={destructive ? "destructive" : "filled"}
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              await onConfirm();
            } finally {
              setBusy(false);
            }
          }}
        >
          {confirmLabel}
        </Button>
      </span>
    </div>
  );
}

function PasskeyRow({
  passkey,
  last,
  onRename,
  onDelete,
}: {
  passkey: PasskeyInfo;
  last: boolean;
  onRename: (name: string) => Promise<void>;
  onDelete: () => Promise<void>;
}) {
  const [mode, setMode] = useState<"view" | "rename" | "delete">("view");
  const [name, setName] = useState(passkey.name);
  const [busy, setBusy] = useState(false);
  const labelId = useId();

  const act = async (action: () => Promise<void>) => {
    setBusy(true);
    try {
      await action();
    } finally {
      setBusy(false);
      setMode("view");
    }
  };

  const used = passkey.last_used_at === null ? "未使用" : `最終使用 ${formatTime(passkey.last_used_at)}`;

  if (mode === "rename") {
    return (
      <form
        className="flex max-w-176 flex-wrap items-end gap-2 px-4 py-2 @min-[480px]:px-6"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          void act(() => onRename(name.trim()));
        }}
      >
        <TextField
          label="名前"
          required
          maxLength={64}
          className="min-w-0 flex-1"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Button type="button" variant="text" disabled={busy} onClick={() => setMode("view")}>
          キャンセル
        </Button>
        <Button type="submit" disabled={busy}>
          保存
        </Button>
      </form>
    );
  }

  if (mode === "delete") {
    return (
      <ConfirmBox
        title={last ? "2 段階認証をオフにしますか？" : `${passkey.name} を削除しますか？`}
        confirmLabel="パスキーを削除"
        destructive
        onCancel={() => setMode("view")}
        onConfirm={() => act(onDelete)}
      />
    );
  }

  return (
    <SettingsRow label={<span className="pl-4">{passkey.name}</span>} labelId={labelId} note={<span className="pl-4">{used}</span>}>
      <span className="flex gap-2">
        <Button
          size="sm"
          variant="text"
          aria-describedby={labelId}
          onClick={() => {
            setName(passkey.name);
            setMode("rename");
          }}
        >
          名前を変更
        </Button>
        <Button size="sm" variant="text" aria-describedby={labelId} onClick={() => setMode("delete")}>
          削除
        </Button>
      </span>
    </SettingsRow>
  );
}

/**
 * パスキーを登録する。最初の 1 つはマスターパスワードと Secret Key を入れてもらい、サーバで
 * Auth Key を照らし直す（ADR 0015 の 4）。2 つ目からは step-up する。
 */
function AddPasskeyForm({
  session,
  first,
  onCancel,
  onAdded,
  onRelogin,
}: {
  session: VaultSession;
  first: boolean;
  onCancel: () => void;
  onAdded: (recoveryCodes: string[] | null) => void;
  onRelogin?: () => void;
}) {
  const api = session.api;
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [name, setName] = useState(defaultPasskeyName);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [relogin, setRelogin] = useState(false);
  /** 最初の登録で、ほかの端末をログアウトしてよいかを聞いているあいだ。 */
  const [confirming, setConfirming] = useState(false);
  const titleId = useId();
  const confirmId = useId();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    // 最初のパスキーを登録すると、ほかの端末のセッションが失効する（ADR 0015 の 4）。先に確かめる。
    if (first && !confirming) {
      setConfirming(true);
      return;
    }
    setConfirming(false);
    setBusy(true);
    setError(null);
    setRelogin(false);
    try {
      const authKey = first ? await session.reauthenticate(password, secretKey) : null;
      const { challenge_id, options } = await withStepUp(api, () => api.passkeyRegistrationOptions(authKey));
      // 登録で PRF を求めておく（あとでパスキーだけで開くのに使う。ADR 0017 の 3・#205）。
      await loadWasm();
      const credential = await createPasskey(options, prf_unlock_input());
      const result = await api.registerPasskey(challenge_id, credential, name.trim());
      setPassword("");
      setSecretKey("");
      onAdded(result.recovery_codes ?? null);
    } catch (err) {
      if (!(err instanceof PasskeyCancelledError)) setError(describeAuthError(err));
      setRelogin(err instanceof StepUpUnavailableError);
      setBusy(false);
    }
  };

  return (
    <form
      onSubmit={submit}
      aria-labelledby={titleId}
      className="flex max-w-176 flex-col gap-4 px-4 py-2 @min-[480px]:px-6"
    >
      <span id={titleId} className="text-body-large">
        パスキーを追加
      </span>
      <fieldset disabled={busy} className="contents">
        <TextField label="名前" required maxLength={64} value={name} onChange={(e) => setName(e.target.value)} />
        {first && (
          <>
            <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
            <SecretKeyInput value={secretKey} onChange={setSecretKey} />
          </>
        )}
      </fieldset>
      {error && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <ErrorMessage>{error}</ErrorMessage>
          {relogin && onRelogin && (
            <Button type="button" size="sm" variant="outlined" onClick={onRelogin}>
              復旧コードでログイン
            </Button>
          )}
        </div>
      )}
      {confirming ? (
        <div role="alertdialog" aria-labelledby={confirmId} className="flex flex-wrap items-center justify-between gap-2">
          <span id={confirmId} className="text-body-large">
            ほかの端末をログアウトしますか？
          </span>
          <span className="flex gap-2">
            <Button type="button" variant="text" onClick={() => setConfirming(false)}>
              キャンセル
            </Button>
            <Button type="submit">登録してログアウト</Button>
          </span>
        </div>
      ) : (
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="text" disabled={busy} onClick={onCancel}>
            キャンセル
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? "登録中…" : "登録"}
          </Button>
        </div>
      )}
    </form>
  );
}

/** 復旧コードを一度だけ見せる。保管したことを確かめるまで閉じさせない（ADR 0015 の 5）。 */
export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const [stored, setStored] = useState(false);
  // 保管したと確かめるまでは、ページを閉じる・再読み込みする前にブラウザに確かめさせる。
  useEffect(() => {
    if (stored) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [stored]);
  const titleId = useId();
  const checkId = useId();
  return (
    <section aria-labelledby={titleId} className="flex max-w-176 flex-col gap-4 px-4 py-2 @min-[480px]:px-6">
      <span id={titleId} className="text-body-large">
        復旧コード
      </span>
      <ol className="grid grid-cols-2 gap-x-6 gap-y-1 font-mono text-body-large max-[400px]:grid-cols-1">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ol>
      <div>
        <CopyButton value={codes.join("\n")} label="復旧コードをコピー" />
      </div>
      <label htmlFor={checkId} className="flex items-center gap-3 text-body-medium">
        <Checkbox id={checkId} checked={stored} onCheckedChange={(checked) => setStored(checked)} />
        復旧コードを保管しました
      </label>
      <div className="flex justify-end">
        <Button disabled={!stored} onClick={onDone}>
          完了
        </Button>
      </div>
    </section>
  );
}
