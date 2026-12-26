import { useEffect, useId, useRef, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import { Button } from "@/components/m3e/button";
import { NativeSelect, NativeSelectOption } from "@/components/m3e/native-select";
import { clipboardGuard, clipboardReadPermission } from "../lib/clipboard";
import { FORGET_FAILED, forgetDeviceAccount, forgetPrompt, useDeviceAccount } from "../lib/deviceAccount";
import { AUTO_LOCK_CHOICES, CLIPBOARD_CLEAR_CHOICES, updateSettings, useSettings } from "../lib/settings";
import { describeAccountError, normalizeSecretKey, type VaultSession } from "../vault/session";
import { ErrorMessage, PasswordInput, SecretKeyInput } from "./AuthScreen";
import { AccountKeyRow } from "./AccountKeyRotation";
import { AccountRows, DeleteAccountRow } from "./AccountSettings";
import { printAccountKit } from "./accountKit";
import { RecoveryKeySettings } from "./RecoveryKeySettings";
import { PrintCancelledError } from "./EmergencyKit";
import { PaneTopBar } from "./ItemDetail";
import { PasskeySettings } from "./PasskeySettings";
import { SessionSettings } from "./SessionSettings";

function minutesLabel(m: number): string {
  return m % 60 === 0 ? `${m / 60} 時間` : `${m} 分`;
}

function secondsLabel(s: number): string {
  return s % 60 === 0 ? `${s / 60} 分` : `${s} 秒`;
}

/**
 * 設定の 1 行。狭い幅では折り返し、注記は操作の下の行に置く。操作は行の幅を超えない（幅 320px でもはみ出さない）。
 */
export function SettingsRow({
  label,
  labelId,
  note,
  children,
}: {
  label: ReactNode;
  labelId?: string;
  note?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div
      data-slot="settings-row"
      className="flex min-h-14 max-w-176 flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-2 @min-[480px]:px-6"
    >
      <span id={labelId} className="min-w-0 text-body-large">
        {label}
      </span>
      <span className="max-w-full">{children}</span>
      {note && <span className="basis-full text-body-small text-on-surface-variant">{note}</span>}
    </div>
  );
}

/** アカウントを削除したあとの扱い（`DeleteAccountRow`）。 */
export type AccountExit = {
  /** 削除した。 */
  onDeleted: () => void;
  /** 復旧コードでログインし直して、削除の行に戻る。 */
  onRecoveryLogin: () => void;
  /** 削除が済んだか分からない。この端末の鍵だけを捨ててログインの画面に戻す。 */
  onForget: () => void;
};

export function SettingsPanel({
  session,
  onClose,
  onRelogin,
  focusPasskeys = false,
  focusDelete = false,
  focusRecovery = false,
  onRecoveryFocused,
  accountExit,
}: {
  session: VaultSession;
  onClose: () => void;
  /** ログアウトしてから、復旧コードでログインし直す（ADR 0015 の 4）。 */
  onRelogin?: () => void;
  /** パスキーの節まで送る（復旧コードでログインした直後）。 */
  focusPasskeys?: boolean;
  /** アカウントの削除を開いて送る（削除のために復旧コードでログインし直した直後）。 */
  focusDelete?: boolean;
  focusRecovery?: boolean;
  onRecoveryFocused?: () => void;
  accountExit?: AccountExit;
}) {
  const settings = useSettings();
  const titleId = useId();
  const lockId = useId();
  const clipId = useId();
  const clipNoteId = useId();
  const autoClearBlocked = useSyncExternalStore(clipboardGuard.subscribe, clipboardGuard.getAutoClearBlocked);
  const [codesShown, setCodesShown] = useState(false);
  /** アカウントの鍵の再生成で、パスキーの登録し直しの段を出している（下のパスキーの節は隠す）。 */
  const [passkeyStep, setPasskeyStep] = useState(false);
  /** アカウントの鍵の再生成でパスキーを登録し直し、復旧コードを出している。 */
  const [rotationCodesShown, setRotationCodesShown] = useState(false);
  /** パスキーの節を読み直す合図（アカウントの鍵の再生成でパスキーを削除した・登録し直した）。 */
  const [passkeysVersion, setPasskeysVersion] = useState(0);
  // 一度しか出ない復旧コードを、保管したと確かめる前に閉じさせない（ADR 0015 の 5）。
  const close = () => {
    if ((codesShown || rotationCodesShown) && !window.confirm("復旧コードを保管せずに閉じますか？")) return;
    onClose();
  };

  return (
    <section className="@container flex min-h-full flex-col" aria-labelledby={titleId}>
      <PaneTopBar onBack={close} onClose={close} />
      <h2 id={titleId} className="px-4 pt-1 pb-4 text-[28px] leading-tight font-bold @min-[480px]:px-6">
        設定
      </h2>
      <div className="flex flex-col pb-6">
        <SettingsRow label={<label htmlFor={lockId}>自動ロック</label>}>
          <NativeSelect
            id={lockId}
            size="sm"
            className="w-32 max-w-full"
            value={settings.autoLockMinutes}
            onChange={(e) => updateSettings({ autoLockMinutes: Number(e.target.value) })}
          >
            {AUTO_LOCK_CHOICES.map((m) => (
              <NativeSelectOption key={m} value={m}>
                {minutesLabel(m)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </SettingsRow>
        <SettingsRow
          label={<label htmlFor={clipId}>クリップボードの消去</label>}
          note={autoClearBlocked && <span id={clipNoteId}>このブラウザでは自動で消去できません</span>}
        >
          <NativeSelect
            id={clipId}
            size="sm"
            className="w-32 max-w-full"
            aria-describedby={autoClearBlocked ? clipNoteId : undefined}
            value={settings.clipboardClearSeconds}
            onChange={(e) => updateSettings({ clipboardClearSeconds: Number(e.target.value) })}
          >
            {CLIPBOARD_CLEAR_CHOICES.map((s) => (
              <NativeSelectOption key={s} value={s}>
                {secondsLabel(s)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </SettingsRow>
        <ClipboardReadRow />
        <AccountRows session={session} />
        <AccountKeyRow
          session={session}
          onPasskeysChanged={() => setPasskeysVersion((v) => v + 1)}
          onCodesShownChange={setRotationCodesShown}
          onRelogin={onRelogin}
          onPasskeyStepChange={setPasskeyStep}
        />
        <EmergencyKitRow session={session} />
        <RecoveryKeySettings
          session={session}
          refresh={passkeysVersion}
          focus={focusRecovery}
          onFocused={onRecoveryFocused}
          onRelogin={onRelogin}
        />
        <DeviceAccountRow />
        {!passkeyStep && (
          <PasskeySettings
            key={passkeysVersion}
            session={session}
            onCodesShownChange={setCodesShown}
            onRelogin={onRelogin}
            focus={focusPasskeys}
          />
        )}
        <SessionSettings api={session.api} />
        <SettingsRow label="ライセンス">
          {/* ビルドのときに third-party/generate.mjs が public/ に作る（無いビルドでは開けない） */}
          <a
            href="/THIRD-PARTY-NOTICES.txt"
            target="_blank"
            rel="noopener noreferrer"
            className="text-body-medium text-primary underline"
          >
            第三者ライセンス
          </a>
        </SettingsRow>
        {accountExit && <DeleteAccountRow session={session} focus={focusDelete} {...accountExit} />}
      </div>
    </section>
  );
}

/**
 * この端末に保存したアカウント（メールアドレスと Secret Key）。保存していなければ出さない。
 * 消すのはこの操作だけで、ログアウトでは消さない。
 */
function DeviceAccountRow() {
  const saved = useDeviceAccount();
  const labelId = useId();
  /** 削除できなかったアカウント。保存を読めなくなっても、行を残して知らせる。 */
  const [failedEmail, setFailedEmail] = useState<string | null>(null);
  const email = saved?.email ?? failedEmail;
  if (email === null) return null;
  const failed = failedEmail !== null;

  const forget = async () => {
    if (!window.confirm(forgetPrompt(email))) return;
    // 確認のあいだにほかのタブで別のアカウントを保存していたら、消さない（行の表示が新しいアカウントに変わる）。
    setFailedEmail((await forgetDeviceAccount(email)) === "failed" ? email : null);
  };

  return (
    <SettingsRow
      label="このデバイスに保存"
      labelId={labelId}
      note={
        <>
          {email}
          {failed && (
            <span role="alert" className="block text-error">
              {FORGET_FAILED}
            </span>
          )}
        </>
      }
    >
      <Button variant="tonal" size="sm" aria-describedby={labelId} onClick={() => void forget()}>
        削除
      </Button>
    </SettingsRow>
  );
}

/**
 * クリップボードの読み取りの権限。許可すると、消す前に中身を確かめ、利用者が別のものを
 * コピーしていたら消さない。権限を問い合わせられないブラウザでは出さない。
 */
function ClipboardReadRow() {
  const labelId = useId();
  const [state, setState] = useState<PermissionState | "unsupported" | null>(null);
  useEffect(() => {
    let alive = true;
    void clipboardReadPermission().then((s) => {
      if (alive) setState(s);
    });
    return () => {
      alive = false;
    };
  }, []);
  if (state === null || state === "unsupported") return null;

  const request = async () => {
    try {
      // 読み取りを試すと、ブラウザが許可を求める。中身は使わない。
      await navigator.clipboard.readText();
    } catch {
      // 拒否された。
    }
    setState(await clipboardReadPermission());
  };

  return (
    <SettingsRow label="クリップボードの読み取り" labelId={labelId}>
      {state === "granted" && <span className="text-body-medium text-on-surface-variant">許可済み</span>}
      {state === "denied" && <span className="text-body-medium text-on-surface-variant">ブロック中</span>}
      {state === "prompt" && (
        <Button variant="tonal" size="sm" aria-describedby={labelId} onClick={request}>
          許可
        </Button>
      )}
    </SettingsRow>
  );
}

/**
 * 緊急キットの印刷。マスターパスワードと Secret Key を入力させ、このアカウントのものだと手元で
 * 確かめてから印刷する（ADR 0016 の 4-1）。この端末に Secret Key を保存していても、保存した値は使わない
 * （取り違えた値を紙に写さないため）。
 */
function EmergencyKitRow({ session }: { session: VaultSession }) {
  const labelId = useId();
  /**
   * 今の照合と印刷の取り消しの合図。［キャンセル］・画面を離れた・ロック・ページを離れたときに
   * 送り、照合の結果では印刷せず、準備中の紙面もその場で取り除く。
   */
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
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const close = () => {
    cancel();
    setOpen(false);
    setBusy(false);
    setPassword("");
    setSecretKey("");
    setError(null);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    cancel();
    const controller = new AbortController();
    request.current = controller;
    const current = () => request.current === controller;
    setBusy(true);
    setError(null);
    // 照合を始めたときからページを離れたかを見る（履歴のキャッシュから戻ったときに、離れる前の
    // 操作で印刷しない）。
    const onPageHide = () => controller.abort();
    window.addEventListener("pagehide", onPageHide);
    const stale = () => controller.signal.aborted || session.locked;
    try {
      const ok = await session.verifyCredentials(password, secretKey);
      if (stale()) return;
      if (!ok) {
        setError("マスターパスワードか Secret Key が正しくありません。");
        return;
      }
      const formatted = normalizeSecretKey(secretKey);
      if (!formatted) {
        setError("Secret Key の形式が正しくありません。");
        return;
      }
      // メールアドレスは、印刷の直前に `GET /account` で取った今の値にする（ADR 0016 の 4-1）。失敗したら、
      // 入力は閉じずに残し、そのままやり直せるようにする。
      await printAccountKit(session, formatted, { cancelled: stale, signal: controller.signal });
      // 印刷を始めたあとは取り消さない（印刷の画面を出したまま戻るブラウザで、紙面を消さない）。
      request.current = null;
      close();
    } catch (err) {
      if (err instanceof PrintCancelledError) return;
      if (current()) setError(describeAccountError(err));
    } finally {
      window.removeEventListener("pagehide", onPageHide);
      if (current()) {
        request.current = null;
        setBusy(false);
      }
    }
  };

  if (!open) {
    return (
      <SettingsRow label="緊急キット" labelId={labelId}>
        <Button size="sm" variant="outlined" aria-describedby={labelId} onClick={() => setOpen(true)}>
          緊急キットを印刷
        </Button>
      </SettingsRow>
    );
  }

  return (
    <form
      onSubmit={submit}
      aria-labelledby={labelId}
      className="flex max-w-176 flex-col gap-4 px-4 py-2 @min-[480px]:px-6"
    >
      <span id={labelId} className="text-body-large">
        緊急キット
      </span>
      <fieldset disabled={busy} className="contents">
        <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
        <SecretKeyInput value={secretKey} onChange={setSecretKey} />
      </fieldset>
      {error && <ErrorMessage>{error}</ErrorMessage>}
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="text" onClick={close}>
          キャンセル
        </Button>
        <Button type="submit" disabled={busy}>
          {busy ? "確認中…" : "印刷"}
        </Button>
      </div>
    </form>
  );
}
