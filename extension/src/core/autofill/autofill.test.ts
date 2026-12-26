import { match_item } from "@web/wasm/pkg/serk_wasm.js";
import { describe, expect, it } from "vitest";
import {
  Autofill,
  CANDIDATE_EXPIRED,
  DESTINATION_MISMATCH,
  FIELD_MISSING,
  ITEM_MISSING,
  NOT_SUBMITTED,
  PAGE_CHANGED,
  PAGE_MISMATCH,
  BINDING_TTL_MS,
  type FillableItem,
  type ItemSource,
  type Pages,
} from "./autofill";
import type { FrameInfo } from "./match";
import type { ContentMessage, FillMessage, FillResult } from "./protocol";

const TOP = "https://login.example.com/signin";

type Doc = {
  origin?: string;
  field?: { token: string; destination: string | null; explicit?: boolean } | null;
  destination?: { found: boolean; destination: string | null; explicit?: boolean };
  fill?: FillResult;
};

class FakePages implements Pages {
  frames: FrameInfo[] = [{ frameId: 0, parentFrameId: -1, url: TOP, documentId: "doc-0", documentLifecycle: "active" }];
  /** documentId → content script の答え。 */
  docs = new Map<string, Doc>([["doc-0", { field: { token: "t0", destination: "https://login.example.com/session" } }]]);
  sent: { frameId: number; documentId: string; message: ContentMessage }[] = [];
  onSend: ((message: ContentMessage) => void) | null = null;

  async getAllFrames(): Promise<FrameInfo[] | null> {
    return this.frames.map((f) => ({ ...f }));
  }

  async send(_tabId: number, frameId: number, documentId: string, message: ContentMessage): Promise<unknown> {
    this.sent.push({ frameId, documentId, message: { ...message } });
    // ドキュメントがあれば届く（`getAllFrames` から外れた・bfcache のドキュメントにも届くとみなす。
    // 拡張の側の確かめだけで止まることを確かめるため）。
    const doc = this.docs.get(documentId);
    if (!doc) throw new Error("Could not establish connection");
    this.onSend?.(message);
    switch (message.serk) {
      case "scan": {
        const frame = this.frames.find((f) => f.documentId === documentId);
        if (!frame) throw new Error("Could not establish connection");
        return { origin: doc.origin ?? new URL(frame.url).origin, field: doc.field ? { explicit: true, ...doc.field } : null };
      }
      case "destination":
        return { explicit: doc.field?.explicit ?? true, ...(doc.destination ?? { found: true, destination: doc.field?.destination ?? null }) };
      case "fill":
        return doc.fill ?? { result: message.submit ? "submitted" : "filled" };
    }
  }

  fills(): FillMessage[] {
    return this.sent.filter((s) => s.message.serk === "fill").map((s) => s.message as FillMessage);
  }
}

function item(patch: Partial<FillableItem> = {}, urls = ["https://example.com/"]): FillableItem {
  return {
    vaultId: "v1",
    id: "i1",
    title: "Example",
    login: { urls, username: "alice", password: "pw-1" },
    hostOnly: false,
    fillOnly: false,
    ...patch,
  };
}

function source(items: FillableItem[] | null, epoch = { n: 1 }): ItemSource & { epochRef: { n: number } } {
  return { fillable: () => items, epoch: () => epoch.n, epochRef: epoch };
}

function setup() {
  const pages = new FakePages();
  const clock = { now: 1000 };
  let n = 0;
  const autofill = new Autofill(pages, (u, h, f) => match_item(u, h, f), () => `c${++n}`, () => clock.now);
  return { pages, clock, autofill };
}

describe("Autofill.candidates", () => {
  it("ページの URL に合うログイン情報だけを候補にする。ホストが一致するものを上に出す", async () => {
    const { autofill } = setup();
    const items = [
      item({ id: "domain", title: "A domain" }, ["https://www.example.com/"]),
      item({ id: "host", title: "Z host" }, ["https://login.example.com/"]),
      item({ id: "other", title: "Other" }, ["https://example.org/"]),
      item({ id: "lookalike", title: "Lookalike" }, ["https://examp1e.com/"]),
    ];
    const got = await autofill.candidates(7, source(items));
    expect(got.map((m) => m.title)).toEqual(["Z host", "A domain"]);
    expect(got[0]).toMatchObject({ host: "login.example.com", insecure: false, submit: true });
  });

  it("「ホストの完全一致のみ」のアイテムは、サブドメインが違えば出さない", async () => {
    const { autofill } = setup();
    expect(await autofill.candidates(7, source([item({ hostOnly: true }, ["https://www.example.com/"])]))).toEqual([]);
  });

  it("https:// を省いた URL は、https のページにだけ候補を出し、送り先もそのドメインで照合する（#419）", async () => {
    const { autofill, pages } = setup();
    const omitted = item({}, [" example.com/login"]);
    const [m] = await autofill.candidates(7, source([omitted]));
    expect(m).toMatchObject({ title: "Example", host: "login.example.com", insecure: false });
    pages.docs.set("doc-0", { field: { token: "t0", destination: "http://login.example.com/session" } });
    await expect(autofill.fill(m!.id, source([omitted]))).rejects.toThrow(DESTINATION_MISMATCH);
    expect(pages.fills()).toEqual([]);

    expect(await autofill.candidates(7, source([item({}, ["user@example.com"])]))).toEqual([]);
    pages.frames[0]!.url = "http://login.example.com/signin";
    expect(await autofill.candidates(7, source([omitted]))).toEqual([]);
  });

  it("入力欄の無いページ・ロック中は候補を出さない", async () => {
    const { autofill, pages } = setup();
    expect(await autofill.candidates(7, source(null))).toEqual([]);
    expect(autofill.page()).toBeNull();
    pages.docs.set("doc-0", { field: null });
    expect(await autofill.candidates(7, source([item()]))).toEqual([]);
    // 候補が無い理由（URL が一致しないのか、フィールドが無いのか）は分ける。
    expect(autofill.page()).toEqual({ host: "login.example.com", urlMatched: true });
    await autofill.candidates(7, source([item({}, ["https://example.org/"])]));
    expect(autofill.page()).toEqual({ host: "login.example.com", urlMatched: false });
    autofill.clear();
    expect(autofill.page()).toBeNull();
  });

  it("トップと別 origin のフレームを挟むと、すべてのフレームのホストがアイテムに無ければ出さない", async () => {
    const { autofill, pages } = setup();
    pages.frames.push(
      { frameId: 1, parentFrameId: 0, url: "https://evil.example.net/mid", documentId: "doc-1", documentLifecycle: "active" },
      { frameId: 2, parentFrameId: 1, url: "https://login.example.com/frame", documentId: "doc-2", documentLifecycle: "active" },
    );
    pages.docs.set("doc-0", { field: null });
    pages.docs.set("doc-1", { field: null });
    pages.docs.set("doc-2", { field: { token: "t2", destination: "https://login.example.com/session" } });
    expect(await autofill.candidates(7, source([item({}, ["https://login.example.com/"])]))).toEqual([]);
    const all = item({}, ["https://login.example.com/", "https://evil.example.net/"]);
    expect((await autofill.candidates(7, source([all]))).map((m) => m.host)).toEqual(["login.example.com"]);
  });

  it("別 origin のフレームを挟むときは、送り先もホストの完全一致で照合する", async () => {
    const { autofill, pages } = setup();
    pages.frames.push({ frameId: 1, parentFrameId: 0, url: "https://auth.example.net/frame", documentId: "doc-1", documentLifecycle: "active" });
    pages.docs.set("doc-0", { field: null });
    pages.docs.set("doc-1", { field: { token: "t1", destination: "https://other.example.net/session" } });
    const it1 = item({}, ["https://login.example.com/", "https://auth.example.net/"]);
    const [m] = await autofill.candidates(7, source([it1]));
    expect(m?.host).toBe("login.example.com › auth.example.net");
    await expect(autofill.fill(m!.id, source([it1]))).rejects.toThrow(DESTINATION_MISMATCH);
    expect(pages.fills()).toEqual([]);
  });

  it("origin が URL と食い違うフレーム（sandbox の iframe）を含むなら出さない", async () => {
    const { autofill, pages } = setup();
    pages.frames.push({ frameId: 1, parentFrameId: 0, url: "https://login.example.com/frame", documentId: "doc-1", documentLifecycle: "active" });
    pages.docs.set("doc-0", { field: null });
    pages.docs.set("doc-1", { origin: "null", field: { token: "t1", destination: "https://login.example.com/session" } });
    expect(await autofill.candidates(7, source([item()]))).toEqual([]);
    // 祖先のフレームが opaque でも出さない。
    pages.docs.set("doc-0", { origin: "null", field: null });
    pages.docs.set("doc-1", { field: { token: "t1", destination: "https://login.example.com/session" } });
    expect(await autofill.candidates(7, source([item()]))).toEqual([]);
    // 祖先のフレームが答えない（content script がいない）ときも出さない。
    pages.docs.delete("doc-0");
    expect(await autofill.candidates(7, source([item()]))).toEqual([]);
  });

  it("使われていないドキュメント（bfcache・prerender）のフレームは候補にしない", async () => {
    const { autofill, pages } = setup();
    pages.frames[0]!.documentLifecycle = "prerender";
    expect(await autofill.candidates(7, source([item()]))).toEqual([]);
  });

  it("http のフレームや送り先には「暗号化されていない接続」の印を付ける", async () => {
    const { autofill, pages } = setup();
    pages.frames[0]!.url = "http://login.example.com/signin";
    pages.docs.set("doc-0", { field: { token: "t0", destination: "http://login.example.com/session" } });
    const got = await autofill.candidates(7, source([item({}, ["http://example.com/"])]));
    expect(got[0]?.insecure).toBe(true);
    // https のアイテムは http のページに出さない（照合の規則）。
    expect(await autofill.candidates(7, source([item()]))).toEqual([]);
  });
});

describe("Autofill.fill", () => {
  it("控えたドキュメントにだけ、照合した送り先と値を送る", async () => {
    const { autofill, pages } = setup();
    const [m] = await autofill.candidates(7, source([item()]));
    const out = await autofill.fill(m!.id, source([item()]));
    expect(out).toEqual({ done: true, message: null });
    const fills = pages.sent.filter((s) => s.message.serk === "fill");
    expect(fills).toHaveLength(1);
    expect(fills[0]).toMatchObject({
      frameId: 0,
      documentId: "doc-0",
      message: { token: "t0", destination: "https://login.example.com/session", username: "alice", password: "pw-1", submit: true },
    });
  });

  it("候補のあとにドキュメントが替わったら、値を送らない", async () => {
    const { autofill, pages } = setup();
    const [m] = await autofill.candidates(7, source([item()]));
    pages.frames[0]!.documentId = "doc-new";
    pages.docs.set("doc-new", pages.docs.get("doc-0")!);
    await expect(autofill.fill(m!.id, source([item()]))).rejects.toThrow(PAGE_CHANGED);
    expect(pages.fills()).toEqual([]);
  });

  it("候補のあとにドキュメントが使われなくなったら（bfcache など）、値を送らない", async () => {
    const { autofill, pages } = setup();
    const [m] = await autofill.candidates(7, source([item()]));
    pages.frames[0]!.documentLifecycle = "cached";
    await expect(autofill.fill(m!.id, source([item()]))).rejects.toThrow(PAGE_CHANGED);
    expect(pages.fills()).toEqual([]);
  });

  it("送り先を確かめているあいだにロックされたら、値を送らない", async () => {
    const { autofill, pages } = setup();
    const src = source([item()]);
    const [m] = await autofill.candidates(7, src);
    pages.onSend = (msg) => {
      if (msg.serk === "destination") src.epochRef.n += 1;
    };
    await expect(autofill.fill(m!.id, src)).rejects.toThrow(CANDIDATE_EXPIRED);
    expect(pages.fills()).toEqual([]);
  });

  it("祖先のフレームが移ったら、値を送らない", async () => {
    const { autofill, pages } = setup();
    pages.frames.push({ frameId: 1, parentFrameId: 0, url: "https://login.example.com/frame", documentId: "doc-1", documentLifecycle: "active" });
    pages.docs.set("doc-0", { field: null });
    pages.docs.set("doc-1", { field: { token: "t1", destination: "https://login.example.com/session" } });
    const [m] = await autofill.candidates(7, source([item()]));
    pages.frames[0] = { ...pages.frames[0]!, url: "https://evil.example.net/", documentId: "doc-x" };
    await expect(autofill.fill(m!.id, source([item()]))).rejects.toThrow(PAGE_CHANGED);
    expect(pages.fills()).toEqual([]);
  });

  it("送り先がアイテムの URL に合わなければ、値を送らない", async () => {
    const { autofill, pages } = setup();
    const [m] = await autofill.candidates(7, source([item()]));
    pages.docs.get("doc-0")!.destination = { found: true, destination: "https://collector.example.net/collect" };
    await expect(autofill.fill(m!.id, source([item()]))).rejects.toThrow(DESTINATION_MISMATCH);
    expect(pages.fills()).toEqual([]);
  });

  it("入力欄が無くなったら、値を送らない", async () => {
    const { autofill, pages } = setup();
    const [m] = await autofill.candidates(7, source([item()]));
    pages.docs.get("doc-0")!.destination = { found: false, destination: null };
    await expect(autofill.fill(m!.id, source([item()]))).rejects.toThrow(FIELD_MISSING);
    expect(pages.fills()).toEqual([]);
  });

  it("入れる直前に、今のアイテムの設定で照合し直す", async () => {
    const { autofill, pages } = setup();
    const [m] = await autofill.candidates(7, source([item({}, ["https://www.example.com/"])]));
    await expect(autofill.fill(m!.id, source([item({ hostOnly: true }, ["https://www.example.com/"])]))).rejects.toThrow(PAGE_MISMATCH);
    expect(pages.fills()).toEqual([]);
  });

  it("「入力のみ」のアイテムは送らない指定で送り、入れたら閉じてよい", async () => {
    const { autofill, pages } = setup();
    const it1 = item({ fillOnly: true });
    const [m] = await autofill.candidates(7, source([it1]));
    expect(m?.submit).toBe(false);
    expect(await autofill.fill(m!.id, source([it1]))).toEqual({ done: true, message: null });
    expect(pages.fills()[0]?.submit).toBe(false);
  });

  it("フォームに属さない入力欄は、ページの URL で照合し、入れるだけにする", async () => {
    const { autofill, pages } = setup();
    pages.docs.set("doc-0", { field: { token: "t0", destination: null } });
    const [m] = await autofill.candidates(7, source([item()]));
    expect(await autofill.fill(m!.id, source([item()]))).toEqual({ done: false, message: NOT_SUBMITTED.noForm });
    expect(pages.fills()[0]).toMatchObject({ destination: null, submit: false });
  });

  it("送り先を属性で書いていないフォームは、入れるだけにして、サイトのボタンで送るよう知らせる", async () => {
    const { autofill, pages } = setup();
    pages.docs.set("doc-0", { field: { token: "t0", destination: "https://login.example.com/signin", explicit: false } });
    const [m] = await autofill.candidates(7, source([item()]));
    expect(m?.submit).toBe(false);
    expect(await autofill.fill(m!.id, source([item()]))).toEqual({ done: false, message: NOT_SUBMITTED.noAction });
    expect(pages.fills()[0]?.submit).toBe(false);
  });

  it("javascript: の送り先のフォームは、ページの URL で照合して入れるだけにする", async () => {
    const { autofill, pages } = setup();
    pages.docs.set("doc-0", { field: { token: "t0", destination: "javascript:void(0)", explicit: false } });
    const [m] = await autofill.candidates(7, source([item()]));
    expect(m?.submit).toBe(false);
    expect(await autofill.fill(m!.id, source([item()]))).toEqual({ done: false, message: NOT_SUBMITTED.noAction });
    expect(pages.fills()[0]).toMatchObject({ destination: "javascript:void(0)", submit: false });
  });

  it("候補のあとに送り先が http に変わったら、送らない", async () => {
    const { autofill, pages } = setup();
    pages.frames[0]!.url = "http://login.example.com/signin";
    pages.docs.set("doc-0", { field: { token: "t0", destination: "https://login.example.com/session" } });
    const it1 = item({}, ["http://example.com/"]);
    const [m] = await autofill.candidates(7, source([it1]));
    expect(m?.submit).toBe(true);
    pages.docs.get("doc-0")!.destination = { found: true, destination: "http://login.example.com/session" };
    expect(await autofill.fill(m!.id, source([it1]))).toEqual({ done: false, message: NOT_SUBMITTED.insecureChanged });
    expect(pages.fills()[0]?.submit).toBe(false);
  });

  it("https のページから http の送り先には送らない。http のページで候補のときから http なら送る", async () => {
    const { autofill, pages } = setup();
    pages.docs.set("doc-0", { field: { token: "t0", destination: "http://login.example.com/session" } });
    const it1 = item({}, ["http://example.com/"]);
    let [m] = await autofill.candidates(7, source([it1]));
    expect(m?.submit).toBe(false);
    expect(await autofill.fill(m!.id, source([it1]))).toEqual({ done: false, message: NOT_SUBMITTED.insecure });
    pages.frames[0]!.url = "http://login.example.com/signin";
    [m] = await autofill.candidates(7, source([it1]));
    expect(m?.submit).toBe(true);
    expect(await autofill.fill(m!.id, source([it1]))).toEqual({ done: true, message: null });
    expect(pages.fills().map((f) => f.submit)).toEqual([false, true]);
  });

  it("iframe の中の http の送り先は、トップのページが http かで決める", async () => {
    const { autofill, pages } = setup();
    pages.frames[0]!.url = "https://login.example.com/top";
    pages.frames.push({ frameId: 1, parentFrameId: 0, url: "http://login.example.com/frame", documentId: "doc-1", documentLifecycle: "active" });
    pages.docs.set("doc-0", { field: null });
    pages.docs.set("doc-1", { field: { token: "t1", destination: "http://login.example.com/session" } });
    // トップ（https）とフレーム（http）は別 origin なので、ホストが完全に一致する URL を入れる。
    const it1 = item({}, ["http://login.example.com/"]);
    const [m] = await autofill.candidates(7, source([it1]));
    expect(m?.submit).toBe(false);
    expect(await autofill.fill(m!.id, source([it1]))).toEqual({ done: false, message: NOT_SUBMITTED.insecure });
  });

  it("content script が入れたが送らなかったときは、その理由を返す", async () => {
    const { autofill, pages } = setup();
    pages.docs.get("doc-0")!.fill = { result: "filledNotSubmitted", reason: "destinationChanged" };
    const [m] = await autofill.candidates(7, source([item()]));
    expect(await autofill.fill(m!.id, source([item()]))).toEqual({ done: false, message: NOT_SUBMITTED.destinationChanged });
  });

  it("ロック（番号が変わる）・期限切れ・使い終わった候補では送らない", async () => {
    const { autofill, pages, clock } = setup();
    const src = source([item()]);
    let [m] = await autofill.candidates(7, src);
    src.epochRef.n += 1;
    await expect(autofill.fill(m!.id, src)).rejects.toThrow(CANDIDATE_EXPIRED);
    src.epochRef.n += 1;
    [m] = await autofill.candidates(7, src);
    clock.now += BINDING_TTL_MS + 1;
    await expect(autofill.fill(m!.id, src)).rejects.toThrow(CANDIDATE_EXPIRED);
    [m] = await autofill.candidates(7, src);
    await autofill.fill(m!.id, src);
    await expect(autofill.fill(m!.id, src)).rejects.toThrow(CANDIDATE_EXPIRED);
    expect(pages.fills()).toHaveLength(1);
  });

  it("候補のアイテムが無くなったら送らない", async () => {
    const { autofill, pages } = setup();
    const [m] = await autofill.candidates(7, source([item()]));
    await expect(autofill.fill(m!.id, source([]))).rejects.toThrow(ITEM_MISSING);
    expect(pages.fills()).toEqual([]);
  });
});
