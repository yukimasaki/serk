import { useEffect, useMemo, useState, useSyncExternalStore } from "react";
import { ApiClient } from "./api/client";
import { AuthScreen, UnlockScreen } from "./ui/AuthScreen";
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
        setSession(null);
        setNotice("セッションの有効期限が切れました。もう一度ログインしてください。");
      }),
    [api, session],
  );

  if (!session) {
    return (
      <AuthScreen
        api={api}
        notice={notice}
        onLogin={(s) => {
          setNotice(null);
          setSession(s);
        }}
      />
    );
  }
  return <SignedIn session={session} onLogout={() => setSession(null)} />;
}

function SignedIn({ session, onLogout }: { session: VaultSession; onLogout: () => void }) {
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const logout = async () => {
    await session.logout();
    onLogout();
  };
  if (snapshot.locked) {
    return <UnlockScreen session={session} onLogout={logout} />;
  }
  return <VaultScreen session={session} snapshot={snapshot} onLogout={logout} />;
}
