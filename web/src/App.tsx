import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { ApiClient } from "./api/client";
import { clipboardGuard } from "./lib/clipboard";
import { watchIdle } from "./lib/idle";
import { useSettings } from "./lib/settings";
import { AuthScreen, UnlockScreen } from "./ui/AuthScreen";
import { ClipboardNotice } from "./ui/ClipboardNotice";
import { discardEmergencyKits } from "./ui/EmergencyKit";
import { VaultScreen } from "./ui/VaultScreen";
import { PASSWORD_OUTCOME_UNKNOWN, type VaultSession } from "./vault/session";

/**
 * アカウントの削除のために復旧コードでログインし直す（ADR 0016 の 5-1）。ログインのあとに削除の行を開く。
 * ページの中だけで持ち、保存しない。
 */
type Resume = "delete" | null;

export function App() {
  const api = useMemo(() => new ApiClient(), []);
  const [session, setSession] = useState<VaultSession | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loginNotice, setLoginNotice] = useState<string | null>(null);
  /** 復旧コードでログインした（ログインの直後に設定のパスキーの節を開く、ADR 0015 の 5）。 */
  const [openPasskeys, setOpenPasskeys] = useState(false);
  /** ログインのあとに戻す操作（削除のために復旧コードでログインし直すとき）。 */
  const [resume, setResume] = useState<Resume>(null);
  const [openDelete, setOpenDelete] = useState(false);
  const clearLoginNotice = useCallback(() => {
    setLoginNotice(null);
    setOpenPasskeys(false);
    setOpenDelete(false);
  }, []);
  /** ログインの画面に戻した理由のうち、エラーではない知らせ（アカウントを削除した）。 */
  const [info, setInfo] = useState<string | null>(null);
  /** ログインの画面に戻す（`message` はログインの画面に出す）。 */
  const signOut = useCallback((message: string | null, next: Resume = null, tone: "error" | "info" = "error") => {
    void clipboardGuard.expire();
    setResume(next);
    setNotice(tone === "error" ? message : null);
    setInfo(tone === "info" ? message : null);
    setSession(null);
  }, []);

  useEffect(
    () =>
      api.setExpiredHandler(() => {
        session?.lock();
        void clipboardGuard.expire();
        setSession(null);
        setNotice("セッションの有効期限が切れました。");
      }),
    [api, session],
  );

  return (
    <>
      {session ? (
        <SignedIn
          session={session}
          loginNotice={loginNotice}
          openPasskeys={openPasskeys}
          openDelete={openDelete}
          onLoginNoticeShown={clearLoginNotice}
          onLogout={() => setSession(null)}
          onSignedOut={signOut}
        />
      ) : (
        <AuthScreen
          api={api}
          notice={notice}
          info={info}
          preferRecovery={resume === "delete"}
          onLogin={(s, afterLogin, passkeys) => {
            setOpenPasskeys(passkeys === true && resume === null);
            setOpenDelete(resume === "delete");
            setResume(null);
            setNotice(null);
            setInfo(null);
            setLoginNotice(afterLogin ?? null);
            setSession(s);
          }}
        />
      )}
      <ClipboardNotice />
    </>
  );
}

function SignedIn({
  session,
  loginNotice,
  openPasskeys,
  openDelete,
  onLoginNoticeShown,
  onLogout,
  onSignedOut,
}: {
  session: VaultSession;
  loginNotice: string | null;
  openPasskeys: boolean;
  openDelete: boolean;
  /** アカウントの削除・結果の分からない変更のあと、ログインの画面に戻す。 */
  onSignedOut: (message: string | null, resume?: Resume, tone?: "error" | "info") => void;
  /** Vault の画面を閉じた（ロックした）ら呼ぶ。ログインの直後の知らせを、ロックの解除で出し直さない。 */
  onLoginNoticeShown: () => void;
  onLogout: () => void;
}) {
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const { autoLockMinutes } = useSettings();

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
  // パスワードの変更の結果が分からず、セッションが鍵を捨ててログアウトした（ADR 0016 の 2-6）。
  useEffect(
    () =>
      session.subscribe(() => {
        if (session.abandonedReason === PASSWORD_OUTCOME_UNKNOWN) onSignedOut(PASSWORD_OUTCOME_UNKNOWN);
      }),
    [session, onSignedOut],
  );
  if (snapshot.locked) {
    return <UnlockScreen session={session} onLogout={logout} />;
  }
  return (
    <VaultScreen
      session={session}
      snapshot={snapshot}
      onLogout={logout}
      initialNotice={loginNotice}
      initialPanel={openDelete ? "delete" : openPasskeys ? "passkeys" : null}
      accountExit={{
        onDeleted: () => onSignedOut("アカウントを削除しました。", null, "info"),
        onRecoveryLogin: () => {
          void session.logout().finally(() => onSignedOut(null, "delete"));
        },
        onForget: () => {
          session.forgetKeys();
          onSignedOut(null);
        },
      }}
    />
  );
}
