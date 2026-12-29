/**
 * 本物の常駐サービスのコード（`serk-win-agent` の `examples/agent-harness.rs`）を動かし、CLI と拡張のふりをして
 * つなぐ。Windows Hello の承認は自動で通る。鍵と記録は、常駐サービスのコードだけが作る。
 */
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import type { NativePort } from "../src/core/agentLink";

const BIN = process.env.SERK_AGENT_HARNESS_BIN ?? resolve(__dirname, "../../target/debug/examples/agent-harness");

type Reply = { replies: Record<string, unknown>[]; approvals: Approval[] };
/** 自動で通した承認の画面。 */
export type Approval = { heading: string; body: string };

export class AgentError extends Error {
  constructor(readonly code: string, message: string) {
    super(`${code}: ${message}`);
  }
}

export class AgentHarness {
  readonly approvals: Approval[] = [];
  /** 拡張からホストに届いたメッセージ。 */
  readonly received: Record<string, unknown>[] = [];
  /** ホストから拡張へ送るメッセージを、途中で見るか書き換える（ホストになりすました中継の代わり）。 */
  relay: (m: Record<string, unknown>) => Record<string, unknown> = (m) => m;
  /** 拡張からホストへ送るメッセージを、途中で書き換える（`relay` の逆向き）。 */
  relayRequest: (m: Record<string, unknown>) => Record<string, unknown> = (m) => m;
  private readonly child;
  private readonly waiting: { resolve: (r: Reply) => void; reject: (e: Error) => void }[] = [];
  private listeners: ((m: unknown) => void)[] = [];

  constructor() {
    if (!existsSync(BIN)) throw new Error(`${BIN} がありません。先にビルドしてください。`);
    this.child = spawn(BIN, [], { stdio: ["pipe", "pipe", "ignore"] });
    createInterface({ input: this.child.stdout }).on("line", (line) => {
      const reply = JSON.parse(line) as Reply;
      this.approvals.push(...reply.approvals);
      this.waiting.shift()?.resolve(reply);
    });
    this.child.once("exit", () => {
      for (const w of this.waiting.splice(0)) w.reject(new Error("常駐サービスが終了しました"));
    });
  }

  stop(): void {
    this.child.kill();
  }

  private send(to: string, body?: unknown): Promise<Reply> {
    return new Promise((resolve, reject) => {
      this.waiting.push({ resolve, reject });
      this.child.stdin.write(`${JSON.stringify({ to, body })}\n`);
    });
  }

  /** CLI からの 1 つの要求。断られたら `AgentError` にする。 */
  async cli<T = Record<string, unknown>>(cmd: string, fields: Record<string, unknown> = {}): Promise<T> {
    const { replies } = await this.send("cli", { v: 2, cmd, ...fields });
    const reply = replies[0] as { ok: boolean; result: T; error?: { code: string; message: string } };
    await this.poll();
    if (!reply.ok) throw new AgentError(reply.error!.code, reply.error!.message);
    return reply.result;
  }

  /** 記録のファイルを消す（記録を作る前の版で預けた鍵と同じ状態にする）。 */
  async removeKeyRecords(): Promise<void> {
    await this.send("remove_key_records");
  }

  /** ホストの定期の照会。状態が変わっていれば、つないでいる拡張に知らせる。 */
  private async poll(): Promise<void> {
    if (this.listeners.length === 0) return;
    this.deliver(await this.send("poll"));
  }

  private deliver(reply: Reply): void {
    for (const m of reply.replies) {
      const relayed = this.relay(m);
      this.listeners.forEach((l) => l(relayed));
    }
  }

  /** ホストに 1 つのメッセージを送り、応答を返す（WebUI の専用ページからの要求の中継）。 */
  async forward(message: object): Promise<unknown> {
    const reply = await this.send("host", message);
    // 本物のホストと同じく、状態の知らせはつないでいる拡張にも届ける
    for (const m of reply.replies) {
      if (m.type === "status") {
        const relayed = this.relay(m);
        this.listeners.forEach((l) => l(relayed));
      }
    }
    return reply.replies.find((m) => m.type === "result");
  }

  /** 拡張の `chrome.runtime.connectNative`。 */
  connect = (): NativePort => {
    const mine: ((m: unknown) => void)[] = [];
    this.listeners = mine;
    void this.send("connect").then((r) => {
      if (this.listeners === mine) this.deliver(r);
    });
    return {
      postMessage: (m) => {
        this.received.push(m as Record<string, unknown>);
        void this.send("host", this.relayRequest(m as Record<string, unknown>)).then((r) => {
          if (this.listeners === mine) this.deliver(r);
        });
      },
      onMessage: (l) => void mine.push(l),
      onDisconnect: () => undefined,
      disconnect: () => {
        if (this.listeners === mine) this.listeners = [];
      },
    };
  };
}
