import { afterEach, describe, expect, it, vi } from "vitest";
import { FakeServer } from "../test/fakeServer";
import { ApiClient, RefreshUnavailableError } from "./client";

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

describe("ApiClient（トークンの取り替えの結果。ADR 0007 の 2-1）", () => {
  const issued = (n: number) => ({ access_token: `a${n}`, refresh_token: `r${n}` });
  const html = (status: number) =>
    new Response("<html>gateway</html>", { status, headers: { "Content-Type": "text/html" } });

  /**
   * `a1` は期限切れで、新しいトークンだけが通るサーバ。リフレッシュには `refresh` の先頭から順に答え、
   * 尽きたら成功を返す。
   */
  function serve(refresh: (() => Response | Promise<Response>)[], after: () => Response = () => json(200, { ok: 1 })) {
    const sent: string[] = [];
    const fetchMock = vi.fn(async (url: string, init: RequestInit) => {
      if (url.endsWith("/auth/refresh")) {
        sent.push(`refresh:${(JSON.parse(init.body as string) as { refresh_token: string }).refresh_token}`);
        return (refresh.shift() ?? (() => json(200, issued(2))))();
      }
      const auth = (init.headers as Record<string, string>).Authorization ?? "";
      sent.push(auth.replace("Bearer ", ""));
      return auth === "Bearer a2" ? after() : json(401, { error: "unauthorized" });
    });
    vi.stubGlobal("fetch", fetchMock);
    const onTokens = vi.fn();
    const api = new ApiClient({ onTokens });
    api.restoreTokens({ accessToken: "a1", refreshToken: "r1" });
    onTokens.mockClear();
    const expired = vi.fn();
    api.setExpiredHandler(expired);
    return { api, expired, onTokens, sent };
  }

  it.each<[string, () => Response | Promise<Response>]>([
    ["通信の失敗", () => Promise.reject(new TypeError("network"))],
    ["時間切れ", () => Promise.reject(new DOMException("timeout", "TimeoutError"))],
    ["500", () => json(500, { error: "internal" })],
    ["429", () => json(429, { error: "rate_limited" })],
    ["HTML の 502", () => html(502)],
    ["HTML の 200", () => html(200)],
    ["トークンの無い 200", () => json(200, {})],
    ["403", () => html(403)],
  ])("%s では、トークンを残し、期限切れを知らせず、次の要求で取り替え直す", async (_, failure) => {
    const { api, expired, onTokens, sent } = serve([failure]);
    const err: unknown = await api.request("GET", "/one").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(RefreshUnavailableError);
    // 通信の失敗と同じ扱いにする（画面の文も同じになる）
    expect(err).toBeInstanceOf(TypeError);
    expect(String(err)).not.toMatch(/r1|a1/);
    // 同じ要求の中では送り直さない
    expect(sent).toEqual(["a1", "refresh:r1"]);
    expect(api.signedIn).toBe(true);
    expect(expired).not.toHaveBeenCalled();
    expect(onTokens).not.toHaveBeenCalled();

    await expect(api.request("GET", "/one")).resolves.toEqual({ ok: 1 });
    expect(sent.slice(2)).toEqual(["a1", "refresh:r1", "a2"]);
    expect(expired).not.toHaveBeenCalled();
  });

  it("リフレッシュの応答を待つ時間に上限を付ける", async () => {
    const timeout = new AbortController();
    const spy = vi.spyOn(AbortSignal, "timeout").mockReturnValue(timeout.signal);
    try {
      let waiting = false;
      vi.stubGlobal("fetch", (url: string, init: RequestInit) => {
        if (!url.endsWith("/auth/refresh")) return Promise.resolve(json(401, { error: "unauthorized" }));
        return new Promise<Response>((_, reject) => {
          init.signal!.addEventListener("abort", () => reject(init.signal!.reason as Error));
          waiting = true;
        });
      });
      const api = new ApiClient();
      api.restoreTokens({ accessToken: "a1", refreshToken: "r1" });
      const sending = api.request("GET", "/one").catch((e: unknown) => e);
      await vi.waitFor(() => expect(waiting).toBe(true));
      timeout.abort(new DOMException("timeout", "TimeoutError"));
      expect(await sending).toBeInstanceOf(RefreshUnavailableError);
      expect(api.signedIn).toBe(true);
    } finally {
      spy.mockRestore();
    }
  });

  it.each([
    ["unauthorized", { error: "unauthorized" }, undefined],
    ["session_revoked", { error: "session_revoked", reason: "password_changed", at: 1 }, { reason: "password_changed", at: 1 }],
  ])("401（%s）では、ログアウトにして知らせる", async (_, body, revocation) => {
    const { api, expired, onTokens } = serve([() => json(401, body)]);
    await expect(api.request("GET", "/one")).rejects.toMatchObject({ status: 401, afterRefresh: false });
    expect(api.signedIn).toBe(false);
    expect(expired).toHaveBeenCalledExactlyOnceWith(revocation);
    expect(onTokens).toHaveBeenCalledExactlyOnceWith(null);
  });

  it("並んだ要求では、失敗しても成功しても、リフレッシュを 1 本だけ送る", async () => {
    for (const fails of [true, false]) {
      let release = () => {};
      const gate = new Promise<void>((resolve) => (release = resolve));
      const { api, expired, sent } = serve([
        async () => {
          await gate;
          return fails ? json(500, {}) : json(200, issued(2));
        },
      ]);
      const all = Promise.allSettled(["/one", "/two", "/three"].map((path) => api.request("GET", path)));
      await vi.waitFor(() => expect(sent).toContain("refresh:r1"));
      release();
      expect((await all).map((r) => r.status)).toEqual(Array(3).fill(fails ? "rejected" : "fulfilled"));
      expect(sent.filter((s) => s.startsWith("refresh:"))).toEqual(["refresh:r1"]);
      expect(expired).not.toHaveBeenCalled();
      expect(api.signedIn).toBe(true);
    }
  });

  it("取り替えの直後の要求が 500 や通信の失敗でも、新しいトークンを残す", async () => {
    const replies = [
      () => json(500, { error: "internal" }),
      (): Response => {
        throw new TypeError("network");
      },
      () => json(200, { ok: 1 }),
    ];
    const { api, expired, sent } = serve([], () => replies.shift()!());
    await expect(api.request("GET", "/one")).rejects.toMatchObject({ status: 500 });
    await expect(api.request("GET", "/one")).rejects.toBeInstanceOf(TypeError);
    await expect(api.request("GET", "/one")).resolves.toEqual({ ok: 1 });
    expect(sent).toEqual(["a1", "refresh:r1", "a2", "a2", "a2"]);
    expect(expired).not.toHaveBeenCalled();
  });

  it("取り替えて送り直しても 401 なら、今までどおりログアウトにし、リフレッシュで断られたのとは区別する", async () => {
    const { api, expired } = serve([], () => json(401, { error: "unauthorized" }));
    await expect(api.request("GET", "/one")).rejects.toMatchObject({ status: 401, afterRefresh: true });
    expect(api.signedIn).toBe(false);
    expect(expired).toHaveBeenCalledOnce();
  });

  it("保存が済むまで、どの要求にも新しいトークンを使わない", async () => {
    const { api, onTokens, sent } = serve([]);
    let saved = () => {};
    onTokens.mockReturnValueOnce(new Promise<void>((resolve) => (saved = resolve)));
    const first = api.request("GET", "/one");
    await vi.waitFor(() => expect(onTokens).toHaveBeenCalledExactlyOnceWith({ accessToken: "a2", refreshToken: "r2" }));
    const second = api.request("GET", "/two");
    await new Promise((resolve) => setTimeout(resolve));
    expect(sent).toEqual(["a1", "refresh:r1", "a1"]);
    saved();
    await expect(Promise.all([first, second])).resolves.toEqual([{ ok: 1 }, { ok: 1 }]);
    expect(sent).toEqual(["a1", "refresh:r1", "a1", "a2", "a2"]);
  });

  it("保存に失敗したら、受け取ったトークンを使わずに前のトークンを残す", async () => {
    const { api, expired, onTokens, sent } = serve([]);
    onTokens.mockRejectedValueOnce(new Error("quota"));
    await expect(api.request("GET", "/one")).rejects.toThrow("quota");
    expect(api.signedIn).toBe(true);
    expect(expired).not.toHaveBeenCalled();
    await expect(api.request("GET", "/one")).resolves.toEqual({ ok: 1 });
    expect(sent).toEqual(["a1", "refresh:r1", "a1", "refresh:r1", "a2"]);
  });

  it("保存のあいだのログアウトと別のログインで、受け取ったトークンを使い始めない", async () => {
    for (const relogin of [false, true]) {
      const { api, expired, onTokens, sent } = serve([]);
      let saved = () => {};
      onTokens.mockReturnValueOnce(new Promise<void>((resolve) => (saved = resolve)));
      const sending = api.request("GET", "/one");
      await vi.waitFor(() => expect(onTokens).toHaveBeenCalledOnce());
      if (relogin) api.restoreTokens({ accessToken: "b1", refreshToken: "s1" });
      else api.clearTokens();
      saved();
      await expect(sending).rejects.toMatchObject({ status: 401 });
      expect(api.signedIn).toBe(relogin);
      expect(expired).not.toHaveBeenCalled();
      expect(sent).not.toContain("a2");
      expect(onTokens).toHaveBeenLastCalledWith(relogin ? { accessToken: "b1", refreshToken: "s1" } : null);
    }
  });

  it("応答が失われても、次の要求で 1 つ前のトークンから取り直し、使ったあとの古いトークンでは失効する", async () => {
    const server = new FakeServer();
    server.install();
    const login = server["issueTokens"]("user@example.com");
    server.users.set("user@example.com", { email: "user@example.com" } as never);
    const api = new ApiClient();
    const expired = vi.fn();
    api.setExpiredHandler(expired);
    api.setTokens(login);
    const get = () => api.request("GET", "/account/recovery-codes");
    server.expireAccessTokens();
    // 続けて 2 回、サーバが取り替えたあとの応答だけが失われる
    for (let i = 0; i < 2; i += 1) {
      server.failNext((_, path) => path === "/api/v1/auth/refresh", "after");
      await expect(get()).rejects.toBeInstanceOf(RefreshUnavailableError);
    }
    await expect(get()).resolves.toEqual({ remaining: 0 });
    expect(expired).not.toHaveBeenCalled();
    // 新しい組を使ったので、古いリフレッシュトークンは盗用とみなされる
    const thief = new ApiClient();
    thief.setTokens({ ...login, access_token: "expired" });
    await expect(thief.request("GET", "/account/recovery-codes")).rejects.toMatchObject({ status: 401 });
    expect(server.sessions.get(login.session_id)!.revoked).toBe(true);
  });
});
