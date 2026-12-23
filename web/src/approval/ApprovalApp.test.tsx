import { act, fireEvent, render, screen } from "@testing-library/react";
import { ApprovalApp, VERIFYING_HEADING } from "./ApprovalApp";
import type { Bridge, Outgoing } from "./protocol";
import fixture from "./screens.fixture.json";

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
    send({ ...SHOW, heading: "高機密 Vault の読み取りを承認しますか", lines: ["Vault: prod（本番）", "操作: 読み取り"] });
    expect(screen.getByText("高機密")).toHaveClass("bg-sensitive-container");
    expect(screen.getByText("prod").closest("mark")).toHaveTextContent(/^prod（本番）$/);
  });

  it("高機密でない承認には、琥珀の印を出さない", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ ...SHOW, lines: ["Vault: dev（開発）"] });
    expect(screen.queryByText("高機密")).not.toBeInTheDocument();
    expect(screen.getByText("dev").parentElement).toHaveTextContent(/^dev（開発）$/);
    expect(screen.getByText("dev").parentElement?.tagName).toBe("DD");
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

  it("Vault の承認は、短い見出し・1 文・畳んだ［詳細］で出し、最初のフォーカスは［拒否］", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ type: "show", ...fixture.sensitive });
    expect(screen.getByRole("heading")).toHaveTextContent(/^読み取りの承認$/);
    expect(screen.getByText("高機密")).toHaveClass("bg-sensitive-container");
    expect(screen.getByText("prod").closest("mark")).toHaveTextContent(/^prod（本番）$/);
    // 高機密の印もダイアログの名前に入れる
    const dialog = screen.getByRole("alertdialog", { name: "高機密 読み取りの承認" });
    // 時間付きの承認の範囲も説明に入れる（ボタンへ直に移っても読み上げる）
    expect(dialog).toHaveAccessibleDescription(
      "プログラムが prod（本番） のアイテム 0f8c2d1e の読み取りを要求しています ［5 分間承認］を選ぶと: この Vault の読み取り（ほかの接続からの要求にも適用）",
    );
    // 申告は畳んだ［詳細］の中だけ
    expect(screen.queryByText("serk read prod/db")).not.toBeInTheDocument();
    expect(screen.getByText(/^［5 分間承認］を選ぶと/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "詳細" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("button", { name: "拒否" })).toHaveFocus();
    // 長い 1 文をキーボードでスクロールできるよう、1 文はフォーカスを取れる
    expect(document.getElementById("approval-sentence")).toHaveAttribute("tabindex", "0");
  });

  it("拡張の解錠の相手が長くても、省略せずに全部出し、組み方だけを詰める", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    const long = `https://${"a".repeat(60)}.${"b".repeat(60)}.example.com`;
    for (const origin of ["https://serk.example.com", long]) {
      const lines = fixture.extension.lines.map((l) => (l.startsWith("要求されたサーバ") ? `要求されたサーバ: ${origin}` : l));
      send({ type: "show", ...fixture.extension, lines });
      expect(screen.getByText(origin)).toBeInTheDocument();
      expect(screen.getByRole("alertdialog").hasAttribute("data-long-peer")).toBe(origin === long);
      expect(document.getElementById("approval-peer")!.classList.contains("approval-dense")).toBe(origin === long);
    }
  });

  it("Vault の ID と名前を、文字の並びが混ざらないように分ける（#397）", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    const lines = fixture.extension.lines.map((l) => (l.startsWith("渡す Vault") ? "渡す Vault（2 件）: 1a（\u05d0\u05d1\u05d2）、\u200B2b（個人）" : l));
    send({ type: "show", ...fixture.extension, lines });
    const parts = [...document.querySelectorAll("#approval-sentence bdi")];
    expect(parts.map((e) => e.textContent)).toEqual(["1a", "（\u05d0\u05d1\u05d2）", "2b", "（個人）"]);
    expect(parts.every((e) => e.getAttribute("dir") === "ltr")).toBe(true);
  });

  it("Vault の ID だけに枠を付け、名前に書いた別の ID は地の文で出す（#397）", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    const other = "PVUtj5kGX1a5Wh4v5hy300";
    const label = `dev（開発用（${other}）、${other}）`;
    const table = { heading: "拡張に出す Vault を変更しますか", approve: "承認", timed: null };
    const extension = fixture.extension.lines.map((l) => (l.startsWith("渡す Vault") ? `渡す Vault（1 件）: ${label}` : l));
    const forget = fixture.forget.lines.map((l) => (l.startsWith("承認が要る Vault") ? `承認が要る Vault: ${label}` : l));
    for (const show of [
      { ...table, lines: ["増える Vault（1 件）:", `- ${label}`] },
      { ...table, lines: [`Vault（1 件）: ${label}`] },
      { ...fixture.sensitive, lines: [`Vault: ${label}`, "操作: 読み取り"] },
      { ...fixture.extension, lines: extension },
      { ...fixture.forget, lines: forget },
    ]) {
      send({ type: "show", ...show });
      const ids = [...document.querySelectorAll(".approval-vault-id")].map((e) => e.textContent);
      expect(ids, show.lines[0]).toEqual(["dev"]);
      expect(document.body).toHaveTextContent(label);
    }
  });

  it("［詳細］はクリックで開き、申告と Windows で確認した値に印を付ける", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ type: "show", ...fixture.normal });
    send({ type: "armed", gen: 1 });
    fireEvent.click(screen.getByRole("button", { name: "詳細" }));
    expect(screen.getByRole("button", { name: "詳細" })).toHaveAttribute("aria-expanded", "true");
    // 出どころの印は項目名（dt）に付ける
    expect(screen.getByText("pid 31337 / serk read dev/github-token").closest("dd")?.previousElementSibling).toHaveTextContent(
      /^呼び出し元申告$/,
    );
    expect(screen.getByText("pid 4242").closest("dd")?.previousElementSibling).toHaveTextContent(/^接続元Windows で確認$/);
    // 開閉は承認にも拒否にもならない
    expect(chosen(sent)).toEqual([]);
  });

  it("［詳細］は Enter とスペースで開け閉めでき、承認も拒否も送らない", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ type: "show", ...fixture.normal });
    send({ type: "armed", gen: 1 });
    const toggle = screen.getByRole("button", { name: "詳細" });
    toggle.focus();
    press("Enter");
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    press(" ");
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(chosen(sent)).toEqual([]);
    // ほかのボタンで押し始めたキーを［詳細］で離しても、開閉しない
    screen.getByRole("button", { name: "拒否" }).focus();
    fireEvent.keyDown(window, { key: " ", code: "Space" });
    toggle.focus();
    fireEvent.keyUp(window, { key: " ", code: "Space" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(chosen(sent)).toEqual([]);
    // ［詳細］で押し始め、ほかのボタンへ移して戻してから離しても、開閉しない
    toggle.focus();
    fireEvent.keyDown(window, { key: "Enter", code: "Enter" });
    screen.getByRole("button", { name: "拒否" }).focus();
    toggle.focus();
    fireEvent.keyUp(window, { key: "Enter", code: "Enter" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(chosen(sent)).toEqual([]);
    // 次の show で閉じる
    press("Enter");
    send({ type: "show", ...fixture.normal });
    expect(screen.getByRole("button", { name: "詳細" })).toHaveAttribute("aria-expanded", "false");
  });

  it("長い 1 文にフォーカスがあるときは、スペースを止めず、承認も拒否も送らない", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ type: "show", ...fixture.normal });
    send({ type: "armed", gen: 1 });
    const say = document.getElementById("approval-sentence");
    say?.focus();
    expect(fireEvent.keyDown(window, { key: " ", code: "Space" })).toBe(true);
    fireEvent.keyUp(window, { key: " ", code: "Space" });
    press("Escape");
    expect(chosen(sent)).toEqual([{ type: "choose", button: "deny", gen: 1 }]);
  });

  it("拡張の解錠は、相手のサーバとアカウント ID、受取先の指紋を畳まずに出す", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ type: "show", ...fixture.extension });
    expect(screen.getByRole("heading")).toHaveTextContent(/^ブラウザ拡張の解錠$/);
    expect(screen.getByRole("button", { name: "詳細" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByText("https://serk.example.com")).toBeVisible();
    expect(screen.getByText("AQEBAQEBAQEBAQEBAQEBAQ")).toBeVisible();
    expect(screen.getByText("d19b f3f0 8278 2c87")).toBeVisible();
    expect(screen.getByText("拡張のポップアップの指紋と照合")).toBeInTheDocument();
    expect(screen.getByRole("alertdialog")).toHaveAccessibleDescription(
      "プログラムが Vault 2 件（dev（開発用）、personal） の鍵を要求しています 常駐エージェントも解錠します 要求されたサーバ https://serk.example.com 要求されたアカウント ID AQEBAQEBAQEBAQEBAQEBAQ 拡張のポップアップの指紋と照合 d19b f3f0 8278 2c87",
    );
    expect(screen.getByRole("button", { name: "解錠" })).toBeInTheDocument();
  });

  it("本人確認のあいだは見出しだけを変え、［詳細］は開け閉めできる", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ type: "show", ...fixture.normal });
    send({ type: "verifying" });
    expect(screen.getByRole("heading")).toHaveTextContent(VERIFYING_HEADING);
    expect(screen.getByRole("button", { name: "詳細" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "承認" })).toBeDisabled();
  });

  it("形の違う知らせは捨てる", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ type: "show", heading: "x" });
    expect(screen.queryByRole("heading")).not.toBeInTheDocument();
  });
});
