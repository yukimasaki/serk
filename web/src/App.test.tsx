import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

function mockFetch(status: number, body: unknown) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify(body), { status })),
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("App", () => {
  it("サーバが正常ならバージョンを表示する", async () => {
    mockFetch(200, { status: "ok", version: "0.1.0", database: "ok" });
    render(<App />);
    expect(screen.getByRole("status")).toHaveTextContent("確認中");
    expect(await screen.findByText("0.1.0")).toBeInTheDocument();
    expect(screen.getAllByText("正常")).toHaveLength(2);
  });

  it("DB に届かなければ一部停止と表示する", async () => {
    mockFetch(503, { status: "degraded", version: "0.1.0", database: "unavailable" });
    render(<App />);
    expect(await screen.findByText("一部停止")).toBeInTheDocument();
    expect(screen.getByText("接続できません")).toBeInTheDocument();
  });

  it("想定外の応答ならエラーを表示する", async () => {
    mockFetch(500, { message: "boom" });
    render(<App />);
    expect(await screen.findByRole("alert")).toHaveTextContent("想定外の応答です（HTTP 500）");
  });
});
