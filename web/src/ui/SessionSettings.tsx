import { useId, useState } from "react";
import { Button } from "@/components/m3e/button";
import { type ApiClient, type SessionInfo } from "../api/client";
import { normalizeDeviceName } from "../lib/deviceName";
import { formatTime } from "../lib/format";
import { ErrorMessage } from "./AuthScreen";

export function SessionSettings({ api }: { api: Pick<ApiClient, "sessions" | "revokeSession"> }) {
  const headingId = useId();
  const [sessions, setSessions] = useState<SessionInfo[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    if (sessions !== null) {
      setSessions(null);
      setError(null);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      setSessions(await api.sessions());
    } catch {
      setError("セッションを読み込めませんでした。");
    } finally {
      setBusy(false);
    }
  }

  async function revoke(session: SessionInfo) {
    if (!window.confirm(`「${normalizeDeviceName(session.device_name)}」のセッションを失効しますか？`)) return;
    setBusy(true);
    setError(null);
    try {
      await api.revokeSession(session.id);
      setSessions((rows) => rows?.filter((row) => row.id !== session.id) ?? null);
    } catch {
      setError("セッションを失効できませんでした。");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby={headingId} className="flex max-w-176 flex-col gap-2 px-4 py-2 @min-[480px]:px-6">
      <div className="flex min-h-10 flex-wrap items-center justify-between gap-2">
        <h3 id={headingId} className="text-body-large">セッション</h3>
        <Button variant="outlined" disabled={busy} onClick={load}>
          {sessions === null ? "セッションを表示" : "閉じる"}
        </Button>
      </div>
      {error && <ErrorMessage>{error}</ErrorMessage>}
      {sessions?.length === 0 && <p className="text-body-medium text-on-surface-variant">有効なセッションはありません。</p>}
      {sessions && sessions.length > 0 && (
        <ul className="flex flex-col gap-2">
          {sessions.map((session) => {
            const name = normalizeDeviceName(session.device_name);
            return (
              <li key={session.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                <div className="min-w-0 break-words">
                  <p className="text-body-medium">{name}{session.current && "（現在）"}</p>
                  {session.login_method === "cli_approval" && <p className="text-body-small">CLI の承認でログイン</p>}
                  <p className="text-body-small text-on-surface-variant">最終使用 {formatTime(session.last_used_at)}</p>
                </div>
                {!session.current && <Button variant="text" disabled={busy} aria-label={`${name} を失効`} onClick={() => revoke(session)}>失効</Button>}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
