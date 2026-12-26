/**
 * 設定の画面の［アカウントの鍵］の行と、Account Key の再生成（ADR 0019 の 2・8）。
 *
 * - 始める前に、取り消せないこと（ほかの端末のログアウト、パスキーでのロック解除と復旧キーが使えなく
 *   なること）を示し、パスキーがあれば、削除するもの（盗まれた・無くした疑いのあるもの）か「疑わしい
 *   パスキーはない」を選ばせる。マスターパスワードと Secret Key で本人を確かめ、パスキーがあれば step-up
 * - 始めたら、Vault ごとのローテーションの進み具合を Vault の数とアイテムの数で出し、最後に確定する
 * - 途中で止まったら（画面を閉じた・ロックした）、この行に［続ける］を出す。1 つも Vault を切り替えて
 *   いなければ［キャンセル］も出す
 * - 版 2 のアカウントで、`GET /account` のあるサーバでだけ出す
 */
import { useEffect, useId, useState, useSyncExternalStore, type FormEvent } from "react";
import { Button } from "@/components/m3e/button";
import { Checkbox } from "@/components/m3e/checkbox";
import type { PasskeyInfo } from "../api/client";
import { StepUpUnavailableError, withStepUp } from "../api/stepUp";
import { PasskeyCancelledError } from "../lib/webauthn";
import {
  OutcomeUnknownError,
  describeAccountError,
  type AccountKeyRotationProgress,
  type AccountKeyRotationState,
  type VaultSession,
} from "../vault/session";
import { ErrorMessage, PasswordInput, SecretKeyInput } from "./AuthScreen";
import { PasskeySettings } from "./PasskeySettings";
import { SettingsRow } from "./SettingsPanel";

/** 利用者向けの再生成の手順（リポジトリの docs/help/account-key-rotation.md）。 */
export const ACCOUNT_KEY_HELP_URL = "https://github.com/yukimasaki/serk/blob/main/docs/help/account-key-rotation.md";

type View =
  | { kind: "row" }
  | { kind: "confirm" }
  | { kind: "passkeys" }
  | { kind: "running"; progress: AccountKeyRotationProgress | null }
  | { kind: "done" };

type RowProps = {
  session: VaultSession;
  /** 再生成を始めてパスキーを削除したとき・パスキーを登録し直したときに呼ぶ（設定の画面の一覧を読み直す）。 */
  onPasskeysChanged?: () => void;
  /** パスキーを登録し直して復旧コードを出しているあいだ `true`（設定の画面を閉じる前に確かめる）。 */
  onCodesShownChange?: (shown: boolean) => void;
  /** ログアウトしてから、復旧コードでログインし直す（パスキーで step-up できなかったとき。ADR 0015 の 4）。 */
  onRelogin?: () => void;
  /**
   * パスキーの登録し直しの段を出しているあいだ `true`（設定の画面は、下のパスキーの節を隠し、［パスキーを追加］を
   * 1 つにする）。
   */
  onPasskeyStepChange?: (active: boolean) => void;
};

/** 設定の画面の［アカウントの鍵］の行。 */
export function AccountKeyRow(props: RowProps) {
  if (props.session.accountId === null || props.session.keyHierarchy !== 2) return null;
  return <AccountKeyRowBody {...props} />;
}

/** step-up のパスキーで確かめられなかったときの文と［復旧コードでログイン］。 */
function StepUpError({ message, onRelogin }: { message: string; onRelogin?: () => void }) {
  return (
    <div className="flex flex-col gap-2">
      <ErrorMessage>{message}</ErrorMessage>
      {onRelogin && (
        <div className="flex justify-end">
          <Button type="button" size="sm" variant="outlined" onClick={onRelogin}>
            復旧コードでログイン
          </Button>
        </div>
      )}
    </div>
  );
}

function AccountKeyRowBody({ session, onPasskeysChanged, onCodesShownChange, onRelogin, onPasskeyStepChange }: RowProps) {
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const [view, setView] = useState<View>({ kind: "row" });
  const [state, setState] = useState<AccountKeyRotationState | null>(null);
  const [error, setError] = useState<string | null>(null);
  /** エラーに［復旧コードでログイン］を添える（パスキーで step-up できなかった）。 */
  const [relogin, setRelogin] = useState(false);
  const [busy, setBusy] = useState(false);
  const labelId = useId();
  const pending = snapshot.accountKeyRotation !== null;

  // 再生成の途中なら、サーバの今の状態（切り替えた Vault の数）を取り直す。
  useEffect(() => {
    if (!pending || snapshot.locked) return;
    let alive = true;
    session.accountKeyRotationState().then(
      (s) => alive && setState(s),
      () => undefined,
    );
    return () => {
      alive = false;
    };
  }, [session, pending, snapshot.locked]);

  // ロックしたら、入力中の値と進み具合の表示を捨てる。
  useEffect(
    () =>
      session.subscribe(() => {
        if (session.locked) setView({ kind: "row" });
      }),
    [session],
  );

  const run = async () => {
    setError(null);
    setRelogin(false);
    setView({ kind: "running", progress: null });
    try {
      await session.continueAccountKeyRotation((progress) => setView({ kind: "running", progress }));
      setView({ kind: "done" });
    } catch (err) {
      if (session.locked) return;
      setView({ kind: "row" });
      setRelogin(err instanceof StepUpUnavailableError);
      setError(describeAccountError(err));
    }
  };

  const cancelRotation = async () => {
    setError(null);
    setBusy(true);
    try {
      await session.abortAccountKeyRotation();
    } catch (err) {
      setError(describeAccountError(err));
    } finally {
      setBusy(false);
    }
  };

  if (view.kind === "confirm") {
    return (
      <BeginForm
        session={session}
        onCancel={() => setView({ kind: "row" })}
        onRelogin={onRelogin}
        onStarted={(removed, passkeys) => {
          // 始めたら、削除の有無にかかわらず、設定の画面のパスキーの節を読み直す（サーバはすべてのパスキーの
          // PRF のラップを消すので、ロック解除の設定も変わる。ADR 0019 の 2 の 4）。
          onPasskeysChanged?.();
          // すべて削除したら、Vault のローテーションに入る前に登録し直しを案内する（ADR 0019 の 2 の 4）。
          if (removed > 0 && passkeys === 0) setView({ kind: "passkeys" });
          else void run();
        }}
      />
    );
  }
  if (view.kind === "passkeys") {
    return (
      <PasskeysGone
        session={session}
        onCodesShownChange={onCodesShownChange}
        onActiveChange={onPasskeyStepChange}
        onContinue={() => {
          onPasskeysChanged?.();
          void run();
        }}
      />
    );
  }
  if (view.kind === "running") return <Running progress={view.progress} />;
  if (view.kind === "done") {
    return (
      <section role="status" aria-labelledby={labelId} className="flex max-w-176 flex-col gap-4 px-4 py-2 @min-[480px]:px-6">
        <span id={labelId} className="text-body-large">
          アカウントの鍵を再生成しました
        </span>
        <div className="flex justify-end">
          <Button type="button" onClick={() => setView({ kind: "row" })}>
            完了
          </Button>
        </div>
      </section>
    );
  }

  const remaining = snapshot.accountKeyRotation?.remaining ?? 0;
  return (
    <>
      <SettingsRow
        label="アカウントの鍵"
        labelId={labelId}
        note={
          pending ? <span>再生成が完了していません（残り {remaining} 個の Vault）</span> : undefined
        }
      >
        <span className="flex flex-wrap items-center justify-end gap-2">
          <a className="text-label-large text-primary underline underline-offset-4" href={ACCOUNT_KEY_HELP_URL} target="_blank" rel="noreferrer">
            ヘルプ
          </a>
        {pending ? (
          <span className="flex flex-wrap justify-end gap-2">
            {pending && !snapshot.locked && state !== null && !state.started && (
              <Button size="sm" variant="text" disabled={busy} onClick={() => void cancelRotation()}>
                キャンセル
              </Button>
            )}
            <Button size="sm" variant="outlined" aria-describedby={labelId} disabled={busy} onClick={() => void run()}>
              続ける
            </Button>
          </span>
        ) : (
          <Button
            size="sm"
            variant="outlined"
            aria-describedby={labelId}
            onClick={() => {
              setError(null);
              setView({ kind: "confirm" });
            }}
          >
            再生成
          </Button>
        )}
        </span>
      </SettingsRow>
      {error && (
        <div className="max-w-176 px-4 @min-[480px]:px-6">
          <StepUpError message={error} onRelogin={relogin ? onRelogin : undefined} />
        </div>
      )}
    </>
  );
}

/** 「疑わしいパスキーはない」を選んだ印（パスキーの ID と重ならない値）。 */
const NONE = "none";

/** 始める前の確認。起きることを示し、パスキーを選ばせ、本人を確かめてから始める。 */
function BeginForm({
  session,
  onCancel,
  onStarted,
  onRelogin,
}: {
  session: VaultSession;
  onCancel: () => void;
  /** 始めた。`removed` は削除したパスキーの数、`passkeys` は残ったパスキーの数。 */
  onStarted: (removed: number, passkeys: number) => void;
  onRelogin?: () => void;
}) {
  const titleId = useId();
  const legendId = useId();
  const [passkeys, setPasskeys] = useState<PasskeyInfo[] | null>(null);
  const [chosen, setChosen] = useState<Set<number | typeof NONE>>(new Set());
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [relogin, setRelogin] = useState(false);

  useEffect(() => {
    let alive = true;
    session.api.passkeys().then(
      (list) => alive && setPasskeys(list),
      (err: unknown) => alive && setError(describeAccountError(err)),
    );
    return () => {
      alive = false;
    };
  }, [session]);

  const toggle = (key: number | typeof NONE, checked: boolean) => {
    setChosen((prev) => {
      const next = new Set<number | typeof NONE>(key === NONE ? [] : [...prev].filter((k) => k !== NONE));
      if (checked) next.add(key);
      else next.delete(key);
      return next;
    });
  };
  // パスキーがあれば、削除するものか「疑わしいパスキーはない」を選ぶまで進めない（ADR 0019 の 2 の 4）。
  const chose = passkeys !== null && (passkeys.length === 0 || chosen.size > 0);

  const submit = async () => {
    if (!chose || busy) return;
    setError(null);
    setRelogin(false);
    setBusy(true);
    try {
      const remove = [...chosen].filter((k): k is number => k !== NONE);
      const started = await session.beginAccountKeyRotation(password, secretKey, remove, (run) =>
        withStepUp(session.api, run),
      );
      onStarted(remove.length, started.passkeys);
    } catch (err) {
      // 結果が分からないときは、セッションがログアウトしてログインの画面に戻る（`SignedIn` が知らせを出す）。
      if (!(err instanceof PasskeyCancelledError) && !(err instanceof OutcomeUnknownError)) {
        setRelogin(err instanceof StepUpUnavailableError);
        setError(describeAccountError(err));
      }
      setBusy(false);
    }
  };

  return (
    <form
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        void submit();
      }}
      aria-labelledby={titleId}
      className="flex max-w-176 flex-col gap-4 px-4 py-2 @min-[480px]:px-6"
    >
      <span id={titleId} className="text-body-large">
        アカウントの鍵を再生成しますか？
      </span>
      <ul className="list-disc space-y-1 pl-5 text-body-medium text-on-surface-variant">
        <li>ほかのデバイスはログアウトします</li>
        <li>パスキーでのロック解除と復旧キーは使えなくなります</li>
      </ul>
      <fieldset disabled={busy} className="contents">
        {passkeys !== null && passkeys.length > 0 && (
          <div role="group" aria-labelledby={legendId} className="flex flex-col gap-1">
            <span id={legendId} className="text-body-medium">
              削除するパスキー
            </span>
            {passkeys.map((p) => (
              <PasskeyChoice
                key={p.id}
                label={p.name}
                checked={chosen.has(p.id)}
                onChange={(checked) => toggle(p.id, checked)}
              />
            ))}
            <PasskeyChoice label="疑わしいパスキーはない" checked={chosen.has(NONE)} onChange={(checked) => toggle(NONE, checked)} />
          </div>
        )}
        <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
        <SecretKeyInput value={secretKey} onChange={setSecretKey} />
      </fieldset>
      {error && <StepUpError message={error} onRelogin={relogin ? onRelogin : undefined} />}
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="text" disabled={busy} onClick={onCancel}>
          キャンセル
        </Button>
        <Button type="submit" variant="destructive" disabled={busy || !chose}>
          {busy ? "開始中…" : "再生成"}
        </Button>
      </div>
    </form>
  );
}

function PasskeyChoice({ label, checked, onChange }: { label: string; checked: boolean; onChange: (checked: boolean) => void }) {
  const id = useId();
  return (
    <label htmlFor={id} className="flex cursor-pointer items-center gap-3 py-1 pl-[11px] text-body-large">
      <Checkbox id={id} checked={checked} onCheckedChange={(c) => onChange(c)} />
      {label}
    </label>
  );
}

/**
 * パスキーをすべて削除したあと、Vault のローテーションに入る前に、パスキーの登録し直しを案内する
 * （ADR 0019 の 2 の 4）。登録はパスキーの節（`PasskeySettings`）で行い、復旧コードを出しているあいだは進めない。
 */
function PasskeysGone({
  session,
  onContinue,
  onCodesShownChange,
  onActiveChange,
}: {
  session: VaultSession;
  onContinue: () => void;
  onCodesShownChange?: (shown: boolean) => void;
  onActiveChange?: (active: boolean) => void;
}) {
  const titleId = useId();
  const [codesShown, setCodesShown] = useState(false);
  // 復旧コードを出しているあいだは、設定の画面の［戻る］［閉じる］でも確かめる（ADR 0015 の 5）。
  useEffect(() => {
    onCodesShownChange?.(codesShown);
  }, [codesShown, onCodesShownChange]);
  useEffect(() => () => onCodesShownChange?.(false), [onCodesShownChange]);
  useEffect(() => {
    onActiveChange?.(true);
    return () => onActiveChange?.(false);
  }, [onActiveChange]);
  return (
    <section aria-labelledby={titleId} className="flex flex-col gap-2 py-2">
      <span id={titleId} className="max-w-176 px-4 text-body-large @min-[480px]:px-6">
        パスキーがありません
      </span>
      <PasskeySettings session={session} onCodesShownChange={setCodesShown} />
      <div className="flex max-w-176 justify-end px-4 @min-[480px]:px-6">
        <Button type="button" disabled={codesShown} onClick={onContinue}>
          続ける
        </Button>
      </div>
    </section>
  );
}

/** 進み具合（Vault の数と、今の Vault のアイテムの数）。 */
function Running({ progress }: { progress: AccountKeyRotationProgress | null }) {
  const titleId = useId();
  const done = progress?.vaultsDone ?? 0;
  const total = progress?.vaultsTotal ?? 0;
  return (
    <section
      role="status"
      aria-labelledby={titleId}
      className="flex max-w-176 flex-col gap-3 px-4 py-2 @min-[480px]:px-6"
    >
      <span id={titleId} className="text-body-large">
        アカウントの鍵を再生成しています
      </span>
      <div
        role="progressbar"
        aria-labelledby={titleId}
        aria-valuemin={0}
        aria-valuemax={total}
        aria-valuenow={done}
        className="h-1 w-full overflow-hidden rounded-full bg-surface-container-highest"
      >
        <div
          className="h-full rounded-full bg-primary transition-[width]"
          style={{ width: total > 0 ? `${(done / total) * 100}%` : "0%" }}
        />
      </div>
      <span className="text-body-medium text-on-surface-variant tabular-nums">
        Vault {done} / {total}
        {progress?.items && progress.items.total > 0 && ` ・ アイテム ${progress.items.done} / ${progress.items.total}`}
      </span>
    </section>
  );
}
