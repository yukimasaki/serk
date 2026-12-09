// @vitest-environment jsdom
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { Request, Response, View } from "../core/messages";
import { App } from "./App";
import type { Bridge } from "./bridge";

function view(patch: Partial<View>): View {
  return {
    status: "signedOut",
    serverUrl: null,
    email: null,
    secretKeyStored: false,
    autoLockMinutes: 15,
    candidates: [],
    vaults: [],
    items: [],
    notices: [],
    syncing: false,
    ...patch,
  };
}

function bridge(responses: (req: Request) => Response): Bridge & { sent: Request[]; hosts: string[] } {
  const sent: Request[] = [];
  const hosts: string[] = [];
  return {
    sent,
    hosts,
    send: vi.fn(async (req: Request) => {
      sent.push(req);
      return responses(req);
    }),
    requestHost: vi.fn(async (origin: string) => {
      hosts.push(origin);
      return true;
    }),
  };
}

describe("App", () => {
  it("ログインの前に、サーバの origin へのアクセスを求める", async () => {
    const b = bridge((req) => ({ ok: true, view: view(req.type === "login" ? { status: "selecting", candidates: [{ id: "v1", name: "ログイン情報", selected: false }] } : {}) }));
    render(<App bridge={b} />);
    fireEvent.change(await screen.findByLabelText("サーバの URL"), { target: { value: "https://serk.example.com/x" } });
    fireEvent.change(screen.getByLabelText("メールアドレス"), { target: { value: "user@example.com" } });
    fireEvent.change(screen.getByLabelText("マスターパスワード"), { target: { value: "pw" } });
    fireEvent.change(screen.getByLabelText("Secret Key"), { target: { value: "AAAAA" } });
    fireEvent.click(screen.getByRole("button", { name: "ログイン" }));
    await screen.findByText("拡張で使う Vault");
    expect(b.hosts).toEqual(["https://serk.example.com"]);
    expect(b.sent.find((r) => r.type === "login")).toMatchObject({ serverUrl: "https://serk.example.com", reselect: true });
    // 高機密の Vault を選ばないよう示す。
    expect(screen.getByText(/高機密のアイテム/)).toBeInTheDocument();
  });

  it("選ぶ画面で、選んだ Vault の ID を送る", async () => {
    const b = bridge((req) =>
      req.type === "select"
        ? { ok: true, view: view({ status: "unlocked", vaults: [{ id: "v1", name: "ログイン情報", itemCount: 0, state: "ok" }] }) }
        : { ok: true, view: view({ status: "selecting", candidates: [{ id: "v1", name: "ログイン情報", selected: false }, { id: "v2", name: "本番", selected: false }] }) },
    );
    render(<App bridge={b} />);
    fireEvent.click(await screen.findByLabelText("ログイン情報"));
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await waitFor(() => expect(b.sent.at(-1)).toEqual({ type: "select", vaultIds: ["v1"] }));
  });

  it("ロック中は、Secret Key を置いていればマスターパスワードだけを聞く", async () => {
    const b = bridge(() => ({ ok: true, view: view({ status: "locked", email: "user@example.com", secretKeyStored: true }) }));
    render(<App bridge={b} />);
    fireEvent.change(await screen.findByLabelText("マスターパスワード"), { target: { value: "pw" } });
    expect(screen.queryByLabelText("Secret Key")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "ロックを解除" }));
    await waitFor(() => expect(b.sent.at(-1)).toEqual({ type: "unlock", password: "pw", secretKey: null }));
  });

  it("エラーと知らせを出す", async () => {
    const b = bridge(() => ({ ok: false, error: "サーバに接続できません。", view: view({ status: "locked", notices: ["端末がロックされたため、ロックしました。"] }) }));
    render(<App bridge={b} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("サーバに接続できません。");
    expect(screen.getByRole("status")).toHaveTextContent("端末がロックされたため");
  });
});
