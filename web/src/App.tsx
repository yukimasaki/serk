import { useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { ApiClient } from "./api/client";
import { clipboardGuard } from "./lib/clipboard";
import { watchIdle } from "./lib/idle";
import { useSettings } from "./lib/settings";
import { AuthScreen, UnlockScreen } from "./ui/AuthScreen";
import { ClipboardNotice } from "./ui/ClipboardNotice";
import { discardEmergencyKits } from "./ui/EmergencyKit";
import { VaultScreen } from "./ui/VaultScreen";
import type { VaultSession } from "./vault/session";

export function App() {
  const api = useMemo(() => new ApiClient(), []);
  const [session, setSession] = useState<VaultSession | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loginNotice, setLoginNotice] = useState<string | null>(null);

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
        <SignedIn session={session} loginNotice={loginNotice} onLogout={() => setSession(null)} />
      ) : (
        <AuthScreen
          api={api}
          notice={notice}
          onLogin={(s, afterLogin) => {
            setNotice(null);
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
  onLogout,
}: {
  session: VaultSession;
  loginNotice: string | null;
  onLogout: () => void;
}) {
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const { autoLockMinutes } = useSettings();

  // 操作が無いまま設定の時間がたったらロックする。
  useEffect(() => {
    if (snapshot.locked) return;
    return watchIdle({ timeoutMs: autoLockMinutes * 60_000, onIdle: () => session.lock() });
  }, [session, snapshot.locked, autoLockMinutes]);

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
  if (snapshot.locked) {
    return <UnlockScreen session={session} onLogout={logout} />;
  }
  return <VaultScreen session={session} snapshot={snapshot} onLogout={logout} initialNotice={loginNotice} />;
}
