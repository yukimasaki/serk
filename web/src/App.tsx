import { useEffect, useState } from "react";
import { fetchHealth, type Health } from "./api";

type State =
  | { kind: "loading" }
  | { kind: "ready"; health: Health }
  | { kind: "error"; message: string };

export function App() {
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    const controller = new AbortController();
    fetchHealth(controller.signal)
      .then((health) => setState({ kind: "ready", health }))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setState({ kind: "error", message: err instanceof Error ? err.message : String(err) });
      });
    return () => controller.abort();
  }, []);

  return (
    <main className="app">
      <h1>serk</h1>
      <section aria-labelledby="server-status">
        <h2 id="server-status">サーバの状態</h2>
        <StatusView state={state} />
      </section>
    </main>
  );
}

function StatusView({ state }: { state: State }) {
  switch (state.kind) {
    case "loading":
      return <p role="status">確認中…</p>;
    case "error":
      return (
        <p role="alert" className="status status-error">
          接続できません：{state.message}
        </p>
      );
    case "ready": {
      const { health } = state;
      const ok = health.status === "ok";
      return (
        <dl className={`status ${ok ? "status-ok" : "status-error"}`}>
          <dt>状態</dt>
          <dd>{ok ? "正常" : "一部停止"}</dd>
          <dt>データベース</dt>
          <dd>{health.database === "ok" ? "正常" : "接続できません"}</dd>
          <dt>バージョン</dt>
          <dd>{health.version}</dd>
        </dl>
      );
    }
  }
}
