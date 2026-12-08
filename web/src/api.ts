/** `GET /api/v1/health` の応答。 */
export type Health = {
  status: "ok" | "degraded";
  version: string;
  database: "ok" | "unavailable";
};

function isHealth(value: unknown): value is Health {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    (v.status === "ok" || v.status === "degraded") &&
    typeof v.version === "string" &&
    (v.database === "ok" || v.database === "unavailable")
  );
}

/** サーバの疎通を確かめる。503（degraded）も応答として返す。 */
export async function fetchHealth(signal?: AbortSignal): Promise<Health> {
  const res = await fetch("/api/v1/health", { signal, headers: { Accept: "application/json" } });
  const body: unknown = await res.json();
  if (!isHealth(body)) {
    throw new Error(`想定外の応答です（HTTP ${res.status}）`);
  }
  return body;
}
