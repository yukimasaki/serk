import { useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { ApiClient } from "./api/client";
import { clipboardGuard } from "./lib/clipboard";
import { watchIdle } from "./lib/idle";
import { useSettings } from "./lib/settings";
import { AuthScreen, UnlockScreen } from "./ui/AuthScreen";
import { ClipboardNotice } from "./ui/ClipboardNotice";
import { VaultScreen } from "./ui/VaultScreen";
import type { VaultSession } from "./vault/session";

export function App() {
  const api = useMemo(() => new ApiClient(), []);
  const [session, setSession] = useState<VaultSession | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(
    () =>
      api.setExpiredHandler(() => {
        session?.lock();
        void clipboardGuard.expire();
        setSession(null);
        setNotice("セッションの有効期限が切れました。もう一度ログインしてください。");
      }),
    [api, session],
  );

  return (
    <>
      {session ? (
        <SignedIn session={session} onLogout={() => setSession(null)} />
      ) : (
        <AuthScreen
          api={api}
          notice={notice}
          onLogin={(s) => {
            setNotice(null);
            setSession(s);
          }}
        />
      )}
      <ClipboardNotice />
    </>
  );
}

function SignedIn({ session, onLogout }: { session: VaultSession; onLogout: () => void }) {
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const { autoLockMinutes } = useSettings();

  // 操作が無いまま設定の時間がたったらロックする。
  useEffect(() => {
    if (snapshot.locked) return;
    return watchIdle({ timeoutMs: autoLockMinutes * 60_000, onIdle: () => session.lock() });
  }, [session, snapshot.locked, autoLockMinutes]);

  // ロックしたら、コピーした値をその場でクリップボードから消す。
  useEffect(() => {
    if (snapshot.locked) void clipboardGuard.expire();
  }, [snapshot.locked]);

  const logout = async () => {
    await session.logout();
    void clipboardGuard.expire();
    onLogout();
  };
  if (snapshot.locked) {
    return <UnlockScreen session={session} onLogout={logout} />;
  }
  return <VaultScreen session={session} snapshot={snapshot} onLogout={logout} />;
}
