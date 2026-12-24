import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { ApiClient } from "./api/client";
import { clipboardGuard } from "./lib/clipboard";
import { watchIdle } from "./lib/idle";
import { LOGIN_APPROVAL_PATH } from "./lib/loginApproval";
import { useSettings } from "./lib/settings";
import { AuthPurposeProvider, AuthScreen, UnlockScreen, type AuthPurpose } from "./ui/AuthScreen";
import { ClipboardNotice } from "./ui/ClipboardNotice";
import { discardEmergencyKits } from "./ui/EmergencyKit";
import { ExtensionApproval, accountVaults } from "./ui/ExtensionApproval";
import { ForgotPassword } from "./ui/ForgotPassword";
import { LocalPairingScreen } from "./ui/LocalPairingScreen";
import { LocalTransferScreen } from "./ui/LocalTransferScreen";
import { DEPOSIT_TITLE } from "./ui/depositTitle";
import { RecoveryFlow } from "./ui/RecoveryFlow";
import { ServerRestoreForm } from "./ui/ServerRestore";
import { VaultScreen } from "./ui/VaultScreen";
import {
  ACCOUNT_KEY_ROTATION_OUTCOME_UNKNOWN, PASSWORD_OUTCOME_UNKNOWN, describeAuthError, type VaultSession,
} from "./vault/session";
import { ACCOUNT_KEY_SCOPE, RestoreScopeError, type RestoreScope } from "./vault/serverRestore";

/**
 * 復旧コードでログインし直す理由。ページの中だけで持ち、保存しない。
 * - `delete`：アカウントの削除（ADR 0016 の 5-1）。ログインのあとに削除の行を開く
 * - `relogin`：step-up のパスキーで確かめられなかった（ADR 0015 の 4）。ログインのあとは Vault の画面に戻る
 */
type Resume = "delete" | "relogin" | null;

/** 拡張機能のログインと、拡張機能で使う Vault の変更の承認ページ（ADR 0014 の 9-4）を開いている。 */
function isExtensionApprovalPage(): boolean {
  return (
    window.location.pathname === LOGIN_APPROVAL_PATH &&
    new URLSearchParams(window.location.search).get("flow") === "extension"
  );
}

/** CLI や拡張機能から開いた画面の、ログインの目的。URL の文字は出さず、パラメータの有無だけで決まった文を選ぶ。 */
function loginPurpose(): AuthPurpose | null {
  const params = new URLSearchParams(window.location.search);
  if (params.has("pair-local")) return { source: "CLI", title: "Windows サービスの登録" };
  if (params.has("local-transfer")) return { source: "CLI", title: DEPOSIT_TITLE };
  if (isExtensionApprovalPage()) return { title: "拡張機能の承認" };
  return null;
}

export function App({
  forgot = false,
  extensionApproval = false,
}: {
  forgot?: boolean;
  /** ログインしたら、Vault の画面の代わりに拡張機能の承認ページを開く。 */
  extensionApproval?: boolean;
} = {}) {
  const api = useMemo(() => new ApiClient(), []);
  const [route, setRoute] = useState<"app" | "help" | "recovery">(forgot ? "help" : "app");
  const [openRecovery, setOpenRecovery] = useState(false);
  const [securityNotice, setSecurityNotice] = useState<string | null>(null);
  const [session, setSession] = useState<VaultSession | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loginNotice, setLoginNotice] = useState<string | null>(null);
  /** 復旧コードでログインした（ログインの直後に設定のパスキーの節を開く、ADR 0015 の 5）。 */
  const [openPasskeys, setOpenPasskeys] = useState(false);
  /** ログインのあとに戻す操作（削除のために復旧コードでログインし直すとき）。 */
  const [resume, setResume] = useState<Resume>(null);
  const [openDelete, setOpenDelete] = useState(false);
  /** 復旧コードでログインし直すアカウントのメールアドレス（ログインの画面に入れておく）。 */
  const [resumeEmail, setResumeEmail] = useState<string | null>(null);
  const clearLoginNotice = useCallback(() => {
    setLoginNotice(null);
    setOpenPasskeys(false);
    setOpenDelete(false);
    setSecurityNotice(null);
  }, []);
  const clearRecoveryFocus = useCallback(() => setOpenRecovery(false), []);
  /** ログインの画面に戻した理由のうち、エラーではない知らせ（アカウントを削除した）。 */
  const [info, setInfo] = useState<string | null>(null);
  /** ログインの画面に戻す（`message` はログインの画面に出す）。 */
  const signOut = useCallback(
    (message: string | null, next: Resume = null, tone: "error" | "info" = "error", email: string | null = null) => {
    void clipboardGuard.expire();
    setResume(next);
    setResumeEmail(next === null ? null : email);
    setNotice(tone === "error" ? message : null);
    setInfo(tone === "info" ? message : null);
    setOpenRecovery(false);
    setSession(null);
    },
    [],
  );

  useEffect(
    () =>
      api.setExpiredHandler((revocation) => {
        session?.lock();
        void clipboardGuard.expire();
        setSession(null);
        setOpenRecovery(false);
        setNotice(revocation?.reason === "recovery"
          ? `${new Date(revocation.at).toLocaleString("ja-JP")} に、復旧キーでマスターパスワードが再設定されました。心当たりがない場合はサーバの管理者に連絡してください。`
          : revocation?.reason === "password_changed"
            ? `${new Date(revocation.at).toLocaleString("ja-JP")} に、マスターパスワードが変更されました。`
            : "セッションの有効期限が切れました。");
      }),
    [api, session],
  );

  if (route === "help") return <ForgotPassword api={api} onRecover={() => setRoute("recovery")} />;
  if (route === "recovery") return <RecoveryFlow api={api} onBack={() => setRoute("help")} onRecovered={(recovered) => {
    window.history.replaceState(null, "", "/");
    setRoute("app");
    setOpenRecovery(true);
    setSecurityNotice(recovered.takeRecoveryNotice() ?? "マスターパスワードを再設定しました。");
    setSession(recovered);
  }} />;

  return (
    <AuthPurposeProvider value={loginPurpose()}>
      {session ? (
        <SignedIn
          session={session}
          extensionApproval={extensionApproval}
          loginNotice={loginNotice}
          openPasskeys={openPasskeys}
          openDelete={openDelete}
          openRecovery={openRecovery}
          onRecoveryFocused={clearRecoveryFocus}
          securityNotice={securityNotice}
          onLoginNoticeShown={clearLoginNotice}
          onLogout={() => {
            setOpenRecovery(false);
            setSession(null);
          }}
          onSignedOut={signOut}
        />
      ) : (
        <AuthScreen
          api={api}
          notice={notice}
          info={info}
          preferRecovery={resume !== null}
          resumeEmail={resumeEmail}
          onLogin={(s, afterLogin, passkeys) => {
            setOpenRecovery(false);
            setResumeEmail(null);
            setOpenPasskeys(passkeys === true && resume === null);
            setOpenDelete(resume === "delete");
            setResume(null);
            setNotice(null);
            setInfo(null);
            setLoginNotice(afterLogin ?? null);
            setSecurityNotice(s.takeRecoveryNotice?.() ?? null);
            setSession(s);
          }}
        />
      )}
      <ClipboardNotice />
    </AuthPurposeProvider>
  );
}

function SignedIn({
  session,
  extensionApproval,
  loginNotice,
  openPasskeys,
  openDelete,
  openRecovery,
  onRecoveryFocused,
  securityNotice,
  onLoginNoticeShown,
  onLogout,
  onSignedOut,
}: {
  session: VaultSession;
  extensionApproval: boolean;
  loginNotice: string | null;
  openPasskeys: boolean;
  openDelete: boolean;
  openRecovery: boolean;
  onRecoveryFocused: () => void;
  securityNotice: string | null;
  /** アカウントの削除・結果の分からない変更のあと、ログインの画面に戻す。 */
  onSignedOut: (message: string | null, resume?: Resume, tone?: "error" | "info", email?: string | null) => void;
  /** Vault の画面を閉じた（ロックした）ら呼ぶ。ログインの直後の知らせを、ロックの解除で出し直さない。 */
  onLoginNoticeShown: () => void;
  onLogout: () => void;
}) {
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const { autoLockMinutes } = useSettings();
  /** サーバの復元の確認の画面に出す、古いもの。開いていなければ `null`。確かめるあいだにロックしても閉じない。 */
  const [restoring, setRestoring] = useState<RestoreScope | null>(null);
  const [pairing, setPairing] = useState(() => new URLSearchParams(window.location.search).has("pair-local"));
  const [vaultDeposit, setVaultDeposit] = useState(() => new URLSearchParams(window.location.search).get("local-transfer"));
  const closeVaultDeposit = () => {
    const url = new URL(window.location.href);
    url.searchParams.delete("local-transfer");
    window.history.replaceState(window.history.state, "", url);
    setVaultDeposit(null);
  };
  // ログアウトしてもページの指定は残るので、URL から読む（閉じたら URL を戻す）
  const [approving, setApproving] = useState(() => extensionApproval && isExtensionApprovalPage());
  const closeApproval = () => {
    window.history.replaceState(null, "", "/");
    setApproving(false);
  };
  const closePairing = () => {
    const url = new URL(window.location.href);
    url.searchParams.delete("pair-local");
    window.history.replaceState(window.history.state, "", url);
    setPairing(false);
  };


  // 操作が無いまま設定の時間がたったらロックする。
  useEffect(() => {
    if (snapshot.locked) return;
    return watchIdle({ timeoutMs: autoLockMinutes * 60_000, onIdle: () => session.lock() });
  }, [session, snapshot.locked, autoLockMinutes]);

  useEffect(() => {
    if (snapshot.locked) return;
    return onLoginNoticeShown;
  }, [snapshot.locked, onLoginNoticeShown]);

  // ロックしたら、コピーした値をその場でクリップボードから消し、印刷中の緊急キット（Secret Key）も
  // 印刷の画面を閉じるのを待たずに取り除く。ログアウト（この画面を離れる）でも取り除く。
  useEffect(() => {
    if (snapshot.locked) {
      void clipboardGuard.expire();
      discardEmergencyKits();
    }
  }, [snapshot.locked]);
  useEffect(() => discardEmergencyKits, []);

  const logout = async () => {
    await session.logout();
    void clipboardGuard.expire();
    onLogout();
  };
  // パスワードの変更（ADR 0016 の 2-6）か、アカウントの鍵の再生成の開始（ADR 0019 の 2）の結果が分からず、
  // セッションが鍵を捨ててログアウトした。ログインの画面に戻して理由を出す。
  useEffect(
    () =>
      session.subscribe(() => {
        const reason = session.abandonedReason;
        if (reason === PASSWORD_OUTCOME_UNKNOWN || reason === ACCOUNT_KEY_ROTATION_OUTCOME_UNKNOWN) onSignedOut(reason);
      }),
    [session, onSignedOut],
  );
  // ほかのタブがサーバの復元を確認したら、このタブの古い鍵を捨てる（ADR 0019 の 7-1）。
  useEffect(() => {
    const onStorage = () => session.lockIfRestoredElsewhere();
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, [session]);
  if (restoring) {
    return (
      <SessionRestore
        session={session}
        initialScope={restoring}
        onClose={() => setRestoring(null)}
      />
    );
  }
  if (snapshot.locked) {
    // 画面を閉じて URL から指定を消したあとは、目的を出さない
    return (
      <AuthPurposeProvider value={loginPurpose()}>
        <UnlockScreen session={session} onLogout={logout} onConfirmRestore={() => setRestoring(ACCOUNT_KEY_SCOPE)} />
      </AuthPurposeProvider>
    );
  }
  if (pairing) {
    return <LocalPairingScreen session={session} onClose={closePairing} replace={new URLSearchParams(window.location.search).get("pair-local") === "replace"} />;
  }
  if (vaultDeposit !== null) {
    return <LocalTransferScreen session={session} requestId={vaultDeposit} onClose={closeVaultDeposit} />;
  }
  if (approving) {
    return <ExtensionApproval api={session.api} vaults={accountVaults(snapshot.vaults)} onClose={closeApproval} />;
  }
  return (
    <VaultScreen
      session={session}
      snapshot={snapshot}
      onLogout={logout}
      onConfirmRestore={() => {
        const { vaults = 0, items = 0, lostRevocations = false } = snapshot.rolledBack ?? {};
        setRestoring({ accountKey: false, vaults, creators: lostRevocations, items });
      }}
      onRelogin={() => {
        void session.logout().finally(() => onSignedOut(null, "relogin", "error", session.email));
      }}
      initialNotice={loginNotice}
      securityNotice={securityNotice}
      onRecoveryFocused={onRecoveryFocused}
      initialPanel={openRecovery ? "recovery" : openDelete ? "delete" : openPasskeys ? "passkeys" : null}
      accountExit={{
        onDeleted: () => onSignedOut("アカウントを削除しました。", null, "info"),
        onRecoveryLogin: () => {
          void session.logout().finally(() => onSignedOut(null, "delete", "error", session.email));
        },
        onForget: () => {
          session.forgetKeys();
          onSignedOut(null);
        },
      }}
    />
  );
}

/** ログインしたセッション（ロック中を含む）の、サーバの復元の確認。 */
function SessionRestore({
  session,
  initialScope,
  onClose,
}: {
  session: VaultSession;
  initialScope: RestoreScope;
  onClose: () => void;
}) {
  const [scope, setScope] = useState(initialScope);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (password: string, secretKey: string) => {
    setBusy(true);
    setError(null);
    try {
      await session.confirmServerRestore(password, secretKey, scope);
      onClose();
    } catch (err) {
      // 出した範囲より重い巻き戻しが見つかった。広い範囲を出して、もう一度確認してもらう。
      if (err instanceof RestoreScopeError) setScope(err.scope);
      setError(describeAuthError(err));
      setBusy(false);
    }
  };
  return (
    <ServerRestoreForm
      email={session.email}
      scope={scope}
      busy={busy}
      error={error}
      onSubmit={(password, secretKey) => void submit(password, secretKey)}
      onCancel={onClose}
    />
  );
}
