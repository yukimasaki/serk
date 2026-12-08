import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClient } from "./client";

afterEach(() => {
  vi.unstubAllGlobals();
});

type Pending = { auth: string | undefined; path: string; resolve: (r: Response) => void };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

describe("ApiClient", () => {
  it("取り替え済みのトークンへの遅い 401 では、もう一度リフレッシュせずに新しいトークンで送り直す", async () => {
    const pending: Pending[] = [];
    const fetchMock = vi.fn((path: string, init: RequestInit) => {
      const auth = (init.headers as Record<string, string>).Authorization;
      return new Promise<Response>((resolve) => pending.push({ auth, path, resolve }));
    });
    vi.stubGlobal("fetch", fetchMock);
    const api = new ApiClient();
    api.setTokens({
      session_id: "s",
      token_type: "Bearer",
      access_token: "a1",
      access_expires_at: 0,
      refresh_token: "r1",
      refresh_expires_at: 0,
    });
    const first = api.request("GET", "/one");
    const second = api.request("GET", "/two");
    await vi.waitFor(() => expect(pending).toHaveLength(2));

    // 1 本目が 401 → リフレッシュ → 新しいトークンで送り直して成功する。
    pending.shift()!.resolve(json(401, { error: "unauthorized" }));
    await vi.waitFor(() => expect(pending.some((p) => p.path.endsWith("/auth/refresh"))).toBe(true));
    const refresh = pending.splice(pending.findIndex((p) => p.path.endsWith("/auth/refresh")), 1)[0]!;
    refresh.resolve(
      json(200, {
        session_id: "s",
        token_type: "Bearer",
        access_token: "a2",
        access_expires_at: 0,
        refresh_token: "r2",
        refresh_expires_at: 0,
      }),
    );
    await vi.waitFor(() => expect(pending.some((p) => p.auth === "Bearer a2")).toBe(true));
    pending.splice(pending.findIndex((p) => p.auth === "Bearer a2"), 1)[0]!.resolve(json(200, { ok: 1 }));
    await expect(first).resolves.toEqual({ ok: 1 });

    // 2 本目（古いトークンで送った）の 401 が遅れて届く。
    pending.find((p) => p.path.endsWith("/two") && p.auth === "Bearer a1")!.resolve(json(401, { error: "unauthorized" }));
    await vi.waitFor(() => expect(pending.some((p) => p.path.endsWith("/two") && p.auth === "Bearer a2")).toBe(true));
    pending.find((p) => p.auth === "Bearer a2")!.resolve(json(200, { ok: 2 }));
    await expect(second).resolves.toEqual({ ok: 2 });
    const refreshCalls = fetchMock.mock.calls.filter(([p]) => String(p).endsWith("/auth/refresh"));
    expect(refreshCalls).toHaveLength(1);
    expect(api.signedIn).toBe(true);
  });
});
