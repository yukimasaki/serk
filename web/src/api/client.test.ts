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

  it.each(["access", "refresh"])("復旧による失効理由を %s の 401 から通知する", async (source) => {
    const revoked = { error: "session_revoked", reason: "recovery", at: 1_800_000_000_000 };
    const fetchMock = vi.fn(async (url: string) => {
      return json(401, source === "access" || url.endsWith("/auth/refresh") ? revoked : { error: "unauthorized" });
    });
    vi.stubGlobal("fetch", fetchMock);
    const api = new ApiClient();
    api.restoreTokens({ accessToken: "old-access", refreshToken: "old-refresh" });
    const expired = vi.fn();
    api.setExpiredHandler(expired);

    await expect(api.request("GET", "/account")).rejects.toMatchObject({ status: 401 });
    expect(expired).toHaveBeenCalledExactlyOnceWith({ reason: "recovery", at: revoked.at });
    expect(api.signedIn).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(source === "access" ? 1 : 2);
  });

  it("ログアウトして別のアカウントでログインしたあとに届いた古い 401 では、送り直し・更新・通知をしない", async () => {
    const pending: Pending[] = [];
    const fetchMock = vi.fn((path: string, init: RequestInit) => {
      const auth = (init.headers as Record<string, string>).Authorization;
      return new Promise<Response>((resolve) => pending.push({ auth, path, resolve }));
    });
    vi.stubGlobal("fetch", fetchMock);
    const api = new ApiClient();
    const expired = vi.fn();
    api.setExpiredHandler(expired);
    const tokens = (name: string) => ({
      session_id: name,
      token_type: "Bearer",
      access_token: `access-${name}`,
      access_expires_at: 0,
      refresh_token: `refresh-${name}`,
      refresh_expires_at: 0,
    });
    api.setTokens(tokens("a"));
    const old = api.request("DELETE", "/vaults/v/items/i");
    await vi.waitFor(() => expect(pending).toHaveLength(1));

    // アカウント A からログアウトし、アカウント B でログインした。
    api.clearTokens();
    api.setTokens(tokens("b"));
    pending.shift()!.resolve(json(401, { error: "unauthorized" }));

    await expect(old).rejects.toMatchObject({ status: 401 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(expired).not.toHaveBeenCalled();
    expect(api.signedIn).toBe(true);
  });
});

describe("ApiClient（ブラウザ拡張の形）", () => {
  const tokens = (n: number) => ({
    session_id: "s",
    token_type: "Bearer",
    access_token: `a${n}`,
    access_expires_at: 0,
    refresh_token: `r${n}`,
    refresh_expires_at: 0,
  });

  it("サーバの URL と credentials を使い、トークンが変わるたびに onTokens に渡す", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit) => {
        calls.push({ url, init });
        if (url.endsWith("/auth/refresh")) return json(200, tokens(2));
        const auth = (init.headers as Record<string, string>).Authorization;
        return auth === "Bearer a2" ? json(200, { cursor: 0, has_more: false, vaults: [], items: [], deleted: [] }) : json(401, {});
      }),
    );
    const seen: unknown[] = [];
    const api = new ApiClient({ baseUrl: "https://serk.example.com", credentials: "omit", onTokens: (t) => seen.push(t) });
    api.restoreTokens({ accessToken: "a1", refreshToken: "r1" });
    await api.sync(0, null, ["v1", "v2"]);

    expect(calls[0]!.url).toBe("https://serk.example.com/api/v1/sync?since=0&vault_ids=v1%2Cv2");
    expect(calls.every((c) => c.init.credentials === "omit")).toBe(true);
    expect(seen).toEqual([
      { accessToken: "a1", refreshToken: "r1" },
      { accessToken: "a2", refreshToken: "r2" },
    ]);
    await api.logout();
    expect(seen.at(-1)).toBeNull();
  });

  it("絞らない同期と既定の形（WebUI）は、今までどおり同じ origin に送る", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit) => {
        calls.push({ url, init });
        return json(200, { cursor: 0, has_more: false, vaults: [], items: [], deleted: [] });
      }),
    );
    const api = new ApiClient();
    api.setTokens(tokens(1));
    await api.sync(5);
    expect(calls[0]!.url).toBe("/api/v1/sync?since=5");
    expect(calls[0]!.init.credentials).toBe("same-origin");
  });

  it("拡張用のセッションの発行は、受け取ったトークンをこのクライアントに入れない", async () => {
    const bodies: unknown[] = [];
    const auths: (string | undefined)[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init: RequestInit) => {
        auths.push((init.headers as Record<string, string>).Authorization);
        if (init.body === undefined) return json(200, {});
        bodies.push(JSON.parse(init.body as string));
        return json(201, tokens(9));
      }),
    );
    const api = new ApiClient();
    api.setTokens(tokens(1));
    const issued = await api.issueExtensionSession(["v1"], "Chrome", "old");
    expect(issued.access_token).toBe("a9");
    expect(bodies[0]).toEqual({ vault_ids: ["v1"], device_name: "Chrome", replaces: "old" });
    await api.issueExtensionSession(["v1"], "Chrome", null);
    expect(bodies[1]).toEqual({ vault_ids: ["v1"], device_name: "Chrome" });
    // 普通のセッションのトークンのまま。
    await api.vault("v1");
    expect(auths.at(-1)).toBe("Bearer a1");
  });
});
