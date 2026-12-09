import { act, fireEvent, render, screen } from "@testing-library/react";
import { ApprovalApp, VERIFYING_HEADING } from "./ApprovalApp";
import type { Bridge, Outgoing } from "./protocol";

/** 偽のつなぎ。送ったものを記録し、Rust からの知らせを流せる。 */
function fakeBridge() {
  const sent: Outgoing[] = [];
  let handler: ((data: unknown) => void) | null = null;
  const bridge: Bridge = {
    post: (m) => sent.push(m),
    subscribe: (h) => {
      handler = h;
      return () => {
        handler = null;
      };
    },
  };
  const send = (data: unknown) => act(() => handler?.(data));
  return { bridge, sent, send };
}

const SHOW = {
  type: "show",
  heading: "Vault「prod」の読み取りを承認しますか",
  lines: ["操作: 読み取り", "呼び出し元: serk get", "", "［15 分間承認］を選ぶと: 15 分間"],
  approve: "今回のみ承認",
  timed: "15 分間承認",
};

/** `event.key` から物理キー（`event.code`）。 */
const codeOf = (key: string) => (key === " " ? "Space" : key);

function press(key: string) {
  fireEvent.keyDown(window, { key, code: codeOf(key) });
  fireEvent.keyUp(window, { key, code: codeOf(key) });
}

const chosen = (sent: Outgoing[]) => sent.filter((m) => m.type === "choose");

describe("ApprovalApp", () => {
  it("つないだら ready を送り、show の文面とボタンを出し、［拒否］にフォーカスを置く", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    expect(sent).toEqual([{ type: "ready" }]);
    send(SHOW);
    expect(screen.getByRole("heading")).toHaveTextContent(SHOW.heading);
    // 「名前: 値」の行は、表の名前（dt）と値（dd）に分けて出す
    const caller = screen.getByText("呼び出し元");
    expect(caller.tagName).toBe("DT");
    expect(caller.nextElementSibling).toHaveTextContent("serk get");
    expect(screen.getByRole("button", { name: "今回のみ承認" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "15 分間承認" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "拒否" })).toHaveFocus();
  });

  it("空の行で表を分け、「: 」の無い行は文のまま出す", () => {
    const { bridge, send } = fakeBridge();
    const { container } = render(<ApprovalApp bridge={bridge} />);
    send({ ...SHOW, lines: ["Windows Hello で本人確認します", "", "操作: 読み取り", "", "理由（申告）: a: b"] });
    expect(screen.getByText("Windows Hello で本人確認します").tagName).toBe("P");
    expect(container.querySelectorAll("dl")).toHaveLength(2);
    // 値に「: 」が入っていても、最初の「: 」で分ける
    expect(screen.getByText("理由（申告）").nextElementSibling).toHaveTextContent(/^a: b$/);
  });

  it("高機密の Vault の承認には、琥珀の印を出し、Vault の値に印を付ける", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ ...SHOW, heading: "高機密 Vault の読み取りを承認しますか", lines: ["Vault: 本番（prod）", "操作: 読み取り"] });
    expect(screen.getByText("高機密")).toHaveClass("bg-sensitive-container");
    expect(screen.getByText("本番（prod）").tagName).toBe("MARK");
  });

  it("高機密でない承認には、琥珀の印を出さない", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ ...SHOW, lines: ["Vault: 開発（dev）"] });
    expect(screen.queryByText("高機密")).not.toBeInTheDocument();
    expect(screen.getByText("開発（dev）").tagName).toBe("DD");
  });

  it("本人確認のあとに次の show を受けたら、ボタンを押せる状態に戻し、［拒否］にフォーカスを戻す", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "verifying" });
    expect(screen.getByRole("button", { name: "拒否" })).toBeDisabled();
    send(SHOW);
    expect(screen.getByRole("heading")).toHaveTextContent(SHOW.heading);
    expect(screen.getByRole("button", { name: "今回のみ承認" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "拒否" })).toHaveFocus();
  });

  it("画面は見出しと本文を名前と説明に持つ", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    const dialog = screen.getByRole("alertdialog", { name: SHOW.heading });
    // 説明の要素には aria-label を付けない（付けると、ブラウザは本文ではなく aria-label を説明にする）
    const id = dialog.getAttribute("aria-describedby") ?? "";
    const description = document.getElementById(id);
    expect(description).not.toHaveAttribute("aria-label");
    expect(description).toHaveTextContent("読み取り");
  });

  it("時間付きを出さないときは、そのボタンを出さない", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ ...SHOW, timed: null });
    expect(screen.queryByRole("button", { name: "15 分間承認" })).not.toBeInTheDocument();
  });

  it("ガードのあいだのキーでは何も送らない", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "guard", gen: 1 });
    press("Enter");
    press("Escape");
    expect(chosen(sent)).toEqual([]);
  });

  it("ガードが明けたら、Enter はフォーカスのあるボタン（既定は［拒否］）を世代つきで送る", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "guard", gen: 4 });
    send({ type: "armed", gen: 4 });
    press("Enter");
    expect(chosen(sent)).toEqual([{ type: "choose", button: "deny", gen: 4 }]);
  });

  it("［承認］にフォーカスがあっても、Esc は拒否を送る", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 2 });
    screen.getByRole("button", { name: "今回のみ承認" }).focus();
    press("Escape");
    expect(chosen(sent)).toEqual([{ type: "choose", button: "deny", gen: 2 }]);
  });

  it("［承認］にフォーカスを移してスペースを押すと、承認を送る", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    screen.getByRole("button", { name: "15 分間承認" }).focus();
    press(" ");
    expect(chosen(sent)).toEqual([{ type: "choose", button: "timed", gen: 1 }]);
  });

  it("押し続けていたキー（リピートだけが届く）では送らない", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    fireEvent.keyDown(window, { key: "Enter", code: "Enter", repeat: true });
    fireEvent.keyUp(window, { key: "Enter", code: "Enter" });
    expect(chosen(sent)).toEqual([]);
  });

  it("本人確認のあいだは、見出しを変えてボタンを押せなくし、キーでも送らない", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    send({ type: "verifying" });
    expect(screen.getByRole("heading")).toHaveTextContent(VERIFYING_HEADING);
    for (const b of screen.getAllByRole("button")) {
      expect(b).toBeDisabled();
    }
    press("Escape");
    expect(chosen(sent)).toEqual([]);
  });

  it("押しているあいだにフォーカスを移したら送らない", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    fireEvent.keyDown(window, { key: " ", code: "Space" });
    screen.getByRole("button", { name: "15 分間承認" }).focus();
    fireEvent.keyUp(window, { key: " ", code: "Space" });
    expect(chosen(sent)).toEqual([]);
  });

  it("押しているあいだにフォーカスを外して元のボタンに戻しても送らない", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    const deny = screen.getByRole("button", { name: "拒否" });
    deny.focus();
    fireEvent.keyDown(window, { key: " ", code: "Space" });
    screen.getByRole("button", { name: "15 分間承認" }).focus();
    deny.focus();
    fireEvent.keyUp(window, { key: " ", code: "Space" });
    expect(chosen(sent)).toEqual([]);
  });

  it("スクリプトが起こしたクリック（isTrusted が false）は捨てる", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    fireEvent.click(screen.getByRole("button", { name: "今回のみ承認" }), { detail: 1 });
    screen.getByRole("button", { name: "今回のみ承認" }).click();
    expect(chosen(sent)).toEqual([]);
  });

  it("形の違う知らせは捨てる", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ type: "show", heading: "x" });
    expect(screen.queryByRole("heading")).not.toBeInTheDocument();
  });
});
