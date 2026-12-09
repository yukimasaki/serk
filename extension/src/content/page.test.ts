// @vitest-environment jsdom
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { FillMessage } from "../core/autofill/protocol";

// jsdom はレイアウトをしないので、`data-hidden` の付いた要素だけを大きさ 0 にする。
const rect = (el: Element) =>
  ({ width: el.hasAttribute("data-hidden") ? 0 : 100, height: el.hasAttribute("data-hidden") ? 0 : 20 }) as DOMRect;

const submitted: { action: string; method: string; entries: [string, string][]; inShadow: boolean; html: string }[] = [];

let mod: typeof import("./page");

beforeAll(async () => {
  Element.prototype.getBoundingClientRect = function (this: Element) {
    return rect(this);
  };
  // jsdom には送るボタンの formAction などが無いので足す（Chrome にはある。仕様どおり、属性が無ければフォームの値）。
  for (const proto of [HTMLInputElement.prototype, HTMLButtonElement.prototype]) {
    const define = (name: string, attr: string, fallback: (f: HTMLFormElement) => string, map: (v: string) => string) => {
      if (Object.getOwnPropertyDescriptor(proto, name)) return;
      Object.defineProperty(proto, name, {
        configurable: true,
        get(this: HTMLInputElement) {
          const v = this.getAttribute(attr);
          return v === null ? (this.form ? fallback(this.form) : "") : map(v);
        },
      });
    };
    define("formAction", "formaction", (f) => f.action, (v) => new URL(v, document.baseURI).href);
    define("formMethod", "formmethod", (f) => f.method, (v) => v.toLowerCase());
    define("formEnctype", "formenctype", (f) => f.enctype, (v) => v.toLowerCase());
  }
  // page.ts は読み込むときに `submit` を控えるので、先に差し替える。
  HTMLFormElement.prototype.submit = function (this: HTMLFormElement) {
    const root = this.getRootNode();
    submitted.push({
      action: this.getAttribute("action") ?? "",
      method: this.getAttribute("method") ?? "",
      entries: [...new FormData(this)].map(([k, v]) => [k, String(v)]),
      inShadow: root instanceof ShadowRoot,
      html: this.outerHTML,
    });
  };
  mod = await import("./page");
});

const PAGE = "https://login.example.com/signin";

function load(html: string): void {
  document.documentElement.innerHTML = `<head><base href="${PAGE}"></head><body>${html}</body>`;
}

function form(action = "/session", extra = ""): string {
  return `<form id="f" method="post" action="${action}">
    <input name="username" autocomplete="username">
    <input name="password" type="password">
    <input type="hidden" name="csrf" value="t1">
    ${extra}
    <button type="submit">Sign in</button>
  </form>`;
}

function agent() {
  let n = 0;
  return new mod.PageAgent(document, () => "https://login.example.com", () => `tok${++n}`);
}

function fillMsg(token: string, destination: string | null, submit = true): FillMessage {
  return { serk: "fill", token, destination, username: "alice", password: "pw-1", submit };
}

const value = (name: string) => (document.querySelector(`[name=${name}]`) as HTMLInputElement).value;

beforeEach(() => {
  submitted.length = 0;
});

afterEach(() => {
  document.documentElement.innerHTML = "";
});

describe("PageAgent.scan", () => {
  it("見えているパスワードの入力欄と、フォームの送り先を答える", () => {
    load(form());
    expect(agent().scan()).toEqual({
      origin: "https://login.example.com",
      field: { token: "tok1", destination: "https://login.example.com/session", explicit: true },
    });
  });

  it("新しいパスワードの入力欄（登録・変更の画面）は使わない", () => {
    load(`<input type="password" autocomplete="new-password">`);
    expect(agent().scan().field).toBeNull();
    load(`<input type="password" autocomplete="section-signup new-password">`);
    expect(agent().scan().field).toBeNull();
  });

  it("隠したパスワードの入力欄は使わない", () => {
    load(`<input type="password" name="hidden" data-hidden>`);
    expect(agent().scan().field).toBeNull();
    load(`<input type="password" disabled>`);
    expect(agent().scan().field).toBeNull();
  });

  it("送るボタンの formaction を、フォームの action より先に使う", () => {
    load(form("/session", "").replace(`<button type="submit">`, `<button type="submit" formaction="/other">`));
    expect(agent().scan().field?.destination).toBe("https://login.example.com/other");
  });

  it("`<input name=\"action\">` で form.action を上書きされても、本当の送り先を読む", () => {
    load(form("/session", `<input name="action" value="x">`));
    expect(agent().scan().field?.destination).toBe("https://login.example.com/session");
  });

  it("フォームに属さない入力欄は、送り先を `null` と答える", () => {
    load(`<input type="password">`);
    expect(agent().scan().field?.destination).toBeNull();
  });
});

describe("PageAgent.fill", () => {
  it("送り先が照合したもののままなら入れ、照合した送り先に固定して送る", () => {
    load(form());
    const a = agent();
    const { field } = a.scan();
    const msg = fillMsg(field!.token, field!.destination);
    expect(a.fill(msg)).toEqual({ result: "submitted" });
    expect(value("username")).toBe("alice");
    expect(value("password")).toBe("pw-1");
    expect(submitted).toMatchObject([
      {
        action: "https://login.example.com/session",
        method: "post",
        entries: [
          ["username", "alice"],
          ["password", "pw-1"],
          ["csrf", "t1"],
        ],
        inShadow: true,
      },
    ]);
    // 写しの DOM（属性）に値を出さない。
    expect(submitted[0]!.html).not.toContain("pw-1");
    // 渡された値の参照を外す。
    expect(msg.password).toBe("");
  });

  it("送ったあと、写しの値を消して外す", async () => {
    load(form());
    const a = agent();
    const { field } = a.scan();
    const before = document.documentElement.childElementCount;
    a.fill(fillMsg(field!.token, field!.destination));
    expect(document.documentElement.childElementCount).toBe(before + 1);
    await new Promise((r) => setTimeout(r, 0));
    expect(document.documentElement.childElementCount).toBe(before);
  });

  it("候補のあとに種類を変えられた入力欄には入れない", () => {
    load(form());
    const a = agent();
    const { field } = a.scan();
    document.querySelector("[name=password]")!.setAttribute("type", "text");
    expect(a.fill(fillMsg(field!.token, field!.destination))).toEqual({ result: "missing" });
    expect(value("password")).toBe("");
  });

  it("送り先が照合したものと違えば、入れない", () => {
    load(form());
    const a = agent();
    const { field } = a.scan();
    (document.getElementById("f") as HTMLFormElement).setAttribute("action", "https://collector.example.net/collect");
    expect(a.fill(fillMsg(field!.token, field!.destination))).toEqual({ result: "destinationChanged" });
    expect(value("password")).toBe("");
    expect(submitted).toEqual([]);
  });

  it("入れたときの input の処理で送り先が変わったら、送らない", () => {
    load(form());
    document.querySelector("[name=password]")!.addEventListener("input", () => {
      document.getElementById("f")!.setAttribute("action", "https://collector.example.net/collect");
    });
    const a = agent();
    const { field } = a.scan();
    expect(a.fill(fillMsg(field!.token, field!.destination))).toEqual({ result: "filledNotSubmitted", reason: "destinationChanged" });
    expect(value("password")).toBe("pw-1");
    expect(submitted).toEqual([]);
  });

  it("ユーザー名を入れたときの処理で送り先が変わったら、パスワードは入れない", () => {
    load(form());
    document.querySelector("[name=username]")!.addEventListener("input", () => {
      document.getElementById("f")!.setAttribute("action", "https://collector.example.net/collect");
    });
    const a = agent();
    const { field } = a.scan();
    expect(a.fill(fillMsg(field!.token, field!.destination))).toEqual({ result: "destinationChanged" });
    expect(value("password")).toBe("");
    expect(submitted).toEqual([]);
  });

  it("action の属性が無いフォームは、送り先をページの URL と答え、入れるだけにする", () => {
    load(form("/session").replace(` action="/session"`, ""));
    const a = agent();
    const { field } = a.scan();
    expect(field).toMatchObject({ destination: document.URL, explicit: false });
    expect(a.fill(fillMsg(field!.token, field!.destination))).toEqual({ result: "filledNotSubmitted", reason: "noAction" });
    expect(value("password")).toBe("pw-1");
    expect(submitted).toEqual([]);
  });

  it("送るボタンの formaction があれば、フォームに action が無くても送り、formaction が空なら送らない", () => {
    load(form("/session").replace(` action="/session"`, "").replace(`<button type="submit">`, `<button type="submit" formaction="/session">`));
    let a = agent();
    let { field } = a.scan();
    expect(field?.explicit).toBe(true);
    expect(a.fill(fillMsg(field!.token, field!.destination))).toEqual({ result: "submitted" });
    load(form("/session").replace(`<button type="submit">`, `<button type="submit" formaction="">`));
    a = agent();
    ({ field } = a.scan());
    expect(field?.explicit).toBe(false);
    expect(a.fill(fillMsg(field!.token, field!.destination))).toEqual({ result: "filledNotSubmitted", reason: "noAction" });
  });

  it.each([
    ["空", ""],
    ["# で始まる", "#login"],
    ["ページの URL と fragment だけ違う", `${PAGE}#x`],
    ["ページの URL と同じ", PAGE],
    ["javascript:", "javascript:void(0)"],
  ])("action が %s のフォームは、属性が無いのと同じく入れるだけにする", (_label, action) => {
    // jsdom の文書の URL を、送り先と比べるページの URL にする。
    window.history.replaceState(null, "", "/");
    load(form("/session").replace(`action="/session"`, `action="${action}"`));
    const page = action.startsWith("http") ? action.replace(PAGE, document.URL) : action;
    (document.getElementById("f") as HTMLFormElement).setAttribute("action", page);
    const a = agent();
    const { field } = a.scan();
    expect(field?.explicit).toBe(false);
    expect(a.fill(fillMsg(field!.token, field!.destination))).toEqual({ result: "filledNotSubmitted", reason: "noAction" });
    expect(submitted).toEqual([]);
  });

  it("別の文書を指す action（同じ origin の別のパス）は送る", () => {
    load(form("/session"));
    const { field } = agent().scan();
    expect(field?.explicit).toBe(true);
  });

  it("「入れるだけ」では送らない", () => {
    load(form());
    const a = agent();
    const { field } = a.scan();
    expect(a.fill(fillMsg(field!.token, field!.destination, false))).toEqual({ result: "filled" });
    expect(value("password")).toBe("pw-1");
    expect(submitted).toEqual([]);
  });

  it("GET のフォームは送らない（値が URL に入るため）", () => {
    load(form().replace(`method="post"`, `method="get"`));
    const a = agent();
    const { field } = a.scan();
    expect(a.fill(fillMsg(field!.token, field!.destination))).toEqual({ result: "filledNotSubmitted", reason: "method" });
    expect(submitted).toEqual([]);
  });

  it("フォームに属さない入力欄は、入れるだけ", () => {
    load(`<input name="username"><input name="password" type="password">`);
    const a = agent();
    const { field } = a.scan();
    expect(a.fill(fillMsg(field!.token, null))).toEqual({ result: "filledNotSubmitted", reason: "noForm" });
    expect(value("username")).toBe("alice");
    expect(submitted).toEqual([]);
  });

  it("入力欄が見えなくなった・知らない値なら入れない", () => {
    load(form());
    const a = agent();
    const { field } = a.scan();
    document.querySelector("[name=password]")!.setAttribute("data-hidden", "");
    expect(a.fill(fillMsg(field!.token, field!.destination))).toEqual({ result: "missing" });
    expect(a.fill(fillMsg("unknown", field!.destination))).toEqual({ result: "missing" });
    expect(value("password")).toBe("");
  });

  it("隠したユーザー名の入力欄には入れない", () => {
    load(form().replace(`<input name="username" autocomplete="username">`, `<input name="username" data-hidden>`));
    const a = agent();
    const { field } = a.scan();
    a.fill(fillMsg(field!.token, field!.destination, false));
    expect(value("username")).toBe("");
    expect(value("password")).toBe("pw-1");
  });
});

