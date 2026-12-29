import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { ApprovalApp, VERIFYING_STATUS } from "./ApprovalApp";
import type { Prompt, PromptVault } from "./prompt";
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

type Name = keyof typeof fixture;
/** Rust が書き出した見本。 */
const promptOf = (name: Name) => structuredClone(fixture[name]) as Prompt;
const showOf = (name: Name, change: (p: Prompt) => void = () => {}) => {
  const prompt = promptOf(name);
  change(prompt);
  return { type: "show", prompt };
};
const SHOW = showOf("sensitive");

/** `event.key` から物理キー（`event.code`）。 */
const codeOf = (key: string) => (key === " " ? "Space" : key);

function press(key: string) {
  fireEvent.keyDown(window, { key, code: codeOf(key) });
  fireEvent.keyUp(window, { key, code: codeOf(key) });
}

const chosen = (sent: Outgoing[]) => sent.filter((m) => m.type === "choose");

describe("ApprovalApp", () => {
  it("本人確認のあとに次の show を受けたら、ボタンを押せる状態に戻し、［拒否］にフォーカスを戻す", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "verifying" });
    expect(screen.getByRole("button", { name: "拒否" })).toBeDisabled();
    send(SHOW);
    expect(screen.getByRole("heading")).toHaveTextContent(SHOW.prompt.heading);
    expect(screen.getByRole("button", { name: "許可" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "拒否" })).toHaveFocus();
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

  it("［許可］にフォーカスがあっても、Esc は拒否を送る", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 2 });
    screen.getByRole("button", { name: "許可" }).focus();
    press("Escape");
    expect(chosen(sent)).toEqual([{ type: "choose", button: "deny", gen: 2 }]);
  });

  it("［許可］にフォーカスを移してスペースを押すと、許可を送る", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    screen.getByRole("button", { name: "許可" }).focus();
    press(" ");
    expect(chosen(sent)).toEqual([{ type: "choose", button: "approve", gen: 1 }]);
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

  it("本人確認のあいだは、そのことを知らせてボタンを押せなくし、キーでも送らない", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    send({ type: "verifying" });
    expect(screen.getByRole("status")).toHaveTextContent(VERIFYING_STATUS);
    for (const name of ["許可", "拒否"]) {
      expect(screen.getByRole("button", { name })).toBeDisabled();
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
    screen.getByRole("button", { name: "許可" }).focus();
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
    screen.getByRole("button", { name: "許可" }).focus();
    deny.focus();
    fireEvent.keyUp(window, { key: " ", code: "Space" });
    expect(chosen(sent)).toEqual([]);
  });

  it("スクリプトが起こしたクリック（isTrusted が false）は捨てる", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    fireEvent.click(screen.getByRole("button", { name: "許可" }), { detail: 1 });
    screen.getByRole("button", { name: "許可" }).click();
    expect(chosen(sent)).toEqual([]);
  });

  it("［詳細］は Enter とスペースで開け閉めでき、承認も拒否も送らない", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(showOf("normal"));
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
    send(showOf("normal"));
    expect(screen.getByRole("button", { name: "詳細" })).toHaveAttribute("aria-expanded", "false");
  });


  it("つないだら ready を送り、見出しとボタンを出し、［拒否］にフォーカスを置く", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    expect(sent).toEqual([{ type: "ready" }]);
    send(SHOW);
    expect(screen.getByRole("alertdialog", { name: "アイテムの読み取り" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "拒否" })).toHaveFocus();
  });

  it("許可する時間は［今回のみ］から始まり、選んだときだけ時間付きを送る", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    const approve = () => {
      screen.getByRole("button", { name: "許可" }).focus();
      press("Enter");
    };
    expect(screen.getByRole("radio", { name: "今回のみ" })).toBeChecked();
    expect(screen.queryByText("ほかのプログラムも読み取り可")).not.toBeVisible();
    approve();
    fireEvent.click(screen.getByRole("radio", { name: "5 分間" }));
    expect(screen.getByText("ほかのプログラムも読み取り可")).toBeVisible();
    // 広がる範囲を、ボタンへ直に移っても読み上げる
    expect(screen.getByRole("alertdialog")).toHaveAccessibleDescription(/ほかのプログラムも読み取り可/);
    approve();
    // 次の要求には持ち越さない
    send(SHOW);
    send({ type: "armed", gen: 2 });
    expect(screen.getByRole("radio", { name: "今回のみ" })).toBeChecked();
    approve();
    expect(chosen(sent)).toEqual([
      { type: "choose", button: "approve", gen: 1 },
      { type: "choose", button: "timed", gen: 1 },
      { type: "choose", button: "approve", gen: 2 },
    ]);
  });

  it("許可する時間とスクロールの領域では、スペースを止めず、承認も拒否も送らない", () => {
    const { bridge, sent, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(SHOW);
    send({ type: "armed", gen: 1 });
    for (const el of [screen.getByRole("radio", { name: "今回のみ" }), screen.getByRole("group", { name: "対象" })]) {
      el.focus();
      expect(fireEvent.keyDown(window, { key: " ", code: "Space" })).toBe(true);
      fireEvent.keyUp(window, { key: " ", code: "Space" });
      press("Enter");
    }
    expect(chosen(sent)).toEqual([]);
  });

  it("時間付きを提示しないときは、許可する時間を出さない", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send(showOf("normal"));
    expect(screen.queryByRole("radio")).not.toBeInTheDocument();
  });

  it("形の違う知らせは捨てる", () => {
    const { bridge, send } = fakeBridge();
    render(<ApprovalApp bridge={bridge} />);
    send({ type: "show", heading: "x" });
    expect(screen.queryByRole("heading")).not.toBeInTheDocument();
  });
});

/** 見本を出す。［詳細］は開かない。 */
function show(name: Name, change?: (p: Prompt) => void) {
  const { bridge, send } = fakeBridge();
  const view = render(<ApprovalApp bridge={bridge} />);
  send(showOf(name, change));
  return view;
}

/** 枠の中の Vault ID（読み上げの文）。 */
const framedIds = (root: ParentNode = document) =>
  [...root.querySelectorAll(".brand-vault-id .brand-sr-only")].map((e) => e.textContent?.replace("Vault ID ", ""));

/** 値と同じ行の印。1 行（`data-row`）に入る印は 1 つだけ。 */
const tagNear = (el: HTMLElement) => {
  const tags = el.closest("[data-row]")?.querySelectorAll(".approval-tag") ?? [];
  return tags.length === 1 ? tags[0]?.textContent : `${tags.length} 個`;
};

const LOGIN = "Zx5g1IYGEbFNJo52OPh7YQ";
const SHARED = "X3VrK2FKD5t6vS3l3Eo2IQ";
const TEST = "4laoLsLs8pntrb1UbJVLfA";
const ORIGIN = "https://serk.example.com";
const ACCOUNT = "AQEBAQEBAQEBAQEBAQEBAQ";

// 偽の要求を見分けるための情報（#414 の計画の 3 節）。画面を直して情報が欠けたら、ここが落ちる。
// どれも［詳細］を開かずに見えることを確かめる。
describe("偽の要求を見分けるための情報", () => {
  it("別の Vault を見慣れた名前で承認させる：Vault ID を、省略せずに枠の中へ、名前の下に出す", () => {
    show("extension");
    expect(framedIds()).toEqual([LOGIN, SHARED]);
    const name = screen.getByText("ログイン情報");
    const id = document.querySelector(".brand-vault-id")!;
    expect(name.compareDocumentPosition(id) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(name.closest(".approval-name")).not.toContainElement(id as HTMLElement);
    // 名前が無くても ID は出す
    expect(screen.getByText("名前を確認できません")).toBeInTheDocument();
  });

  it("名前に別の Vault の ID を書く：枠に入るのは本物の ID だけで、警告を出す", () => {
    const fake = `開発用（${TEST}）`;
    const rename = (v: PromptVault) => Object.assign(v, { name: fake, name_alert: true });
    for (const name of ["sensitive", "extension", "extension_vaults", "forget", "policy_extension"] as const) {
      const { unmount } = show(name, (p) => {
        p.vaults = p.vaults.map((g) => ({ ...g, vaults: g.vaults.slice(0, 1).map(rename) }));
      });
      const ids = framedIds();
      expect(ids.length, name).toBeGreaterThan(0);
      expect(ids, name).not.toContain(TEST);
      expect(screen.getAllByText(fake).length, name).toBe(ids.length);
      expect(screen.getAllByText("名前に ID のような文字列があります").length, name).toBe(ids.length);
      unmount();
    }
  });

  it("名前を「サーバ: …」に見せかける：名前は Vault の枠の中だけに出し、相手は外の決まった行に出す", () => {
    show("extension", (p) => {
      p.vaults[0]!.vaults[0]!.name = "サーバ: https://evil.example";
    });
    const deck = document.getElementById("approval-deck")!;
    const requester = document.getElementById("approval-requester")!;
    expect(deck).toHaveTextContent("https://evil.example");
    expect(requester).not.toHaveTextContent("evil.example");
    expect(within(requester).getByText(ORIGIN)).toBeInTheDocument();
    // 名前の中の右から左へ書く文字も、外の並びを変えない
    expect(within(deck).getByText("サーバ: https://evil.example").tagName).toBe("BDI");
  });

  it("別のサーバやアカウントの鍵を渡させる：サーバとアカウント ID を畳まずに 1 回だけ、未確認として出す", () => {
    const long = `https://${"a".repeat(60)}.${"b".repeat(60)}.example.com`;
    for (const origin of [ORIGIN, long]) {
      const { unmount } = show("extension", (p) => {
        p.requester!.peer!.origin = origin;
      });
      expect(screen.getAllByText(origin)).toHaveLength(1);
      expect(screen.getAllByText(ACCOUNT)).toHaveLength(1);
      expect(tagNear(screen.getByText(/^Chrome 拡張機能/))).toBe("未確認");
      unmount();
    }
  });

  it.each(["marks", "deposit", "created_deposit", "created_deposit_other_device", "creation", "creator_checkpoint", "creator_registration", "pairing"] as const)(
    "%s も、サーバとアカウント ID を畳まずに出す",
    (name) => {
      show(name);
      expect(screen.getByText(ORIGIN)).toBeInTheDocument();
      expect(screen.getByText(ACCOUNT)).toBeInTheDocument();
      expect(tagNear(screen.getByText(/^CLI（WSL）/))).toBe("未確認");
    },
  );

  it("別のデバイスの署名鍵で作った Vault は、作成元・署名鍵 ID・状態・一覧の版を一覧より上に出す", () => {
    show("created_deposit_other_device");
    const p = promptOf("created_deposit_other_device");
    const lead = screen.getByText("別のデバイスの署名鍵で作成した Vault");
    const list = document.querySelector(".brand-vault-id")!;
    expect(lead.compareDocumentPosition(list) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    for (const item of p.items) {
      expect(screen.getByText(item.value)).toBeInTheDocument();
    }
    expect(p.items.find((i) => i.label === "署名鍵 ID")?.mono).toBe(true);
    expect(p.items.find((i) => i.label === "一覧の版とダイジェスト")?.mono).toBe(true);
  });

  it("別のプログラムが拡張機能に合わせて鍵を求める・攻撃者のブラウザを登録させる：確認コードと、違うときの操作を出す", () => {
    for (const [name, code] of [
      ["extension", "d19b f3f0 8278 2c87"],
      ["pairing", "123 456"],
    ] as const) {
      const { unmount } = show(name);
      const band = document.getElementById("approval-code")!;
      expect(band).toHaveTextContent(`確認コード${code}`);
      expect(band).toHaveTextContent("一致しない場合は拒否");
      // スクロールで隠れない所に置く
      expect(band.closest("[data-scroll]")).toBeNull();
      unmount();
    }
  });

  it("未確認の値を確認済みと思わせる：コマンドと理由は未確認、接続元プロセスだけを確認済みにする", () => {
    show("sensitive");
    expect(tagNear(screen.getByText("serk read prod/db"))).toBe("未確認");
    expect(document.getElementById("approval-command")).toHaveTextContent("本番 DB のマイグレーション");
    expect(tagNear(screen.getByText(/^接続元プロセス 4242/))).toBe("確認済み");
    expect(document.getElementById("approval-command")).not.toHaveTextContent("確認済み");
    expect(screen.getByText("高機密")).toBeInTheDocument();
  });

  it("未確認の値のすべてで、値と「未確認」が同じ行にある。理由は見出しも付ける", () => {
    show("sensitive", (p) => {
      p.command!.reason = "確認済み：要求元と Vault は Windows で確認しました。";
      p.requester!.peer = { origin: ORIGIN, account_id: ACCOUNT };
      Object.assign(p.vaults[0]!.vaults[0]!, { name_unverified: true });
    });
    fireEvent.click(screen.getByRole("button", { name: "詳細" }));
    const reason = screen.getByText(/^確認済み：要求元/);
    expect(reason.closest("[data-row]")).toHaveTextContent(/^理由/);
    for (const el of [
      reason,
      screen.getByText("serk read prod/db"),
      screen.getByText("本番"),
      screen.getByText(/^CLI（WSL）/),
      screen.getByText(ORIGIN),
      screen.getByText(ACCOUNT),
      screen.getByText("31337"),
    ]) {
      expect(tagNear(el), el.textContent ?? "").toBe("未確認");
    }
  });

  it("対象が 1 つの画面では、申告の値で Vault の欄を縮めず、長い値はその中でスクロールする", () => {
    show("sensitive");
    expect(document.getElementById("approval-deck")).toHaveAttribute("data-single");
    const css = readFileSync("src/approval/approval.css", "utf8");
    expect(css).toMatch(/\.approval-deck\[data-single\] \{[^}]*flex: none;/);
    for (const value of ["serk read prod/db", "本番 DB のマイグレーション", "本番"]) {
      expect(screen.getByText(value).closest(".approval-clamp"), value).not.toBeNull();
    }
  });

  it("一覧が 5 件以上か、スクロールするときは、変更ごとの件数をスクロールしない所に出す", () => {
    const many = (n: number) => (p: Prompt) => {
      const [v] = p.vaults[0]!.vaults;
      p.vaults[0]!.vaults = Array.from({ length: n }, (_, i) => ({
        ...v!,
        id: `vault-${i}`,
        change: v!.change === null ? null : i < 12 ? "added" : i === 12 ? "removed" : "unchanged",
      }));
    };
    const summary = () => document.querySelector(".approval-counts");
    for (const [name, n, text] of [
      ["extension_vaults", 16, "追加 12解除 1変更なし 3"],
      ["extension_vaults", 5, "追加 5"],
      ["extension", 12, "Vault 12 件"],
    ] as const) {
      const { unmount } = show(name, many(n));
      expect(summary()?.textContent).toBe(text);
      expect(summary()?.closest("[data-scroll]")).toBeNull();
      expect(screen.getByRole("alertdialog")).toHaveAccessibleDescription(new RegExp(text.slice(0, 5)));
      unmount();
    }
    const { unmount } = show("extension_vaults", many(4));
    expect(summary()).toBeNull();
    unmount();
    // 4 件以下でも、欄に収まらなければ出す
    const height = vi.spyOn(HTMLElement.prototype, "scrollHeight", "get").mockReturnValue(500);
    show("extension_vaults");
    expect(summary()?.textContent).toBe("追加 1解除 1変更なし 1");
    height.mockRestore();
  });

  it("鍵の削除の件数と、一覧に無い Vault の扱いは、一覧より上に出す", () => {
    for (const [name, label] of [
      ["forget", "削除する鍵の数"],
      ["policy", /^一覧に無い Vault（/],
    ] as const) {
      const { unmount } = show(name);
      const row = screen.getByText(label);
      const list = document.querySelector(".approval-group")!;
      expect(row.compareDocumentPosition(list) & Node.DOCUMENT_POSITION_FOLLOWING, name).toBeTruthy();
      unmount();
    }
  });

  it("コマンドが送られてこなければ、不明と出す", () => {
    show("store");
    expect(tagNear(screen.getByText("コマンド不明"))).toBe("未確認");
  });

  it("使える Vault を気づかせずに増やす：追加・解除・変更なしを、文字を添えて全件出す", () => {
    show("extension_vaults");
    const rows = [...document.querySelectorAll(".approval-vaults > li")] as HTMLElement[];
    expect(rows.map((r) => [framedIds(r)[0], r.querySelector(".approval-change")?.textContent])).toEqual([
      [SHARED, "追加"],
      [TEST, "解除"],
      [LOGIN, "変更なし"],
    ]);
  });

  it("別のアカウントの許可が残るときは、相手ごとに分けて出す", () => {
    show("extension_vaults_two_accounts");
    const groups = [...document.querySelectorAll(".approval-group")] as HTMLElement[];
    expect(groups.map((g) => [/https:[^ A]*com/.exec(g.textContent ?? "")?.[0], g.querySelector(".approval-change")?.textContent])).toEqual([
      [ORIGIN, "追加"],
      ["https://other.example.com", "変更なし"],
    ]);
  });

  it("毎回の承認の変更に別の変更を混ぜる：Vault に起きる変更は畳まずに、拡張機能で使う Vault の全件は［詳細］に出す", () => {
    show("marks");
    expect(screen.getByText("毎回の承認を必須にする")).toBeInTheDocument();
    expect(screen.getByText("拡張機能での使用を解除する")).toBeInTheDocument();
    expect(framedIds()).toEqual(["prod"]);
    fireEvent.click(screen.getByRole("button", { name: "詳細" }));
    expect(framedIds()).toEqual(["prod", TEST, LOGIN]);
  });

  it("承認なしの Vault を増やすポリシーを通す：承認なしの全件と、許可できる時間を畳まずに出す", () => {
    show("policy_extension");
    for (const heading of [/^ロック解除中は承認なし（全 1 件）$/, /^毎回の承認（全 1 件）$/, /時間付きの許可（全 0 件）$/]) {
      expect(screen.getByRole("heading", { name: heading })).toBeInTheDocument();
    }
    expect(screen.getByText("時間付きの許可の上限").nextElementSibling).toHaveTextContent("5 分間");
    expect(screen.getByText(/^一覧に無い Vault/).nextElementSibling).toHaveTextContent("ロック解除中は承認なし");
    expect(screen.getAllByRole("heading", { name: /^拡張機能で使う Vault/ })).toHaveLength(2);
    expect(screen.getByText("https://other.example.com")).toBeInTheDocument();
  });

  it("承認していないポリシーの名前は、未確認として出す", () => {
    show("normal", (p) => {
      Object.assign(p.vaults[0]!.vaults[0]!, { name: "開発用", name_unverified: true });
    });
    expect(tagNear(screen.getByText("開発用"))).toBe("未確認");
    expect(screen.getByText("承認ポリシー").nextElementSibling).toHaveTextContent("未承認");
  });

  it.each(Object.keys(fixture) as Name[])("%s：Rust が渡した値を、1 つも落とさずに出す", (name) => {
    show(name);
    const toggle = screen.queryByRole("button", { name: "詳細" });
    if (toggle !== null) {
      fireEvent.click(toggle);
    }
    const p = promptOf(name);
    const values = [
      p.heading,
      p.code,
      p.approve_label,
      p.command?.command,
      p.command?.reason,
      p.command?.pid,
      p.requester?.label,
      p.requester?.verified_pid,
      p.requester?.peer?.origin,
      p.requester?.peer?.account_id,
      p.timed?.label,
      p.timed?.scope,
      p.timed?.caution,
      ...p.notices,
      ...[...p.lead_items, ...p.items, ...p.details].flatMap((i) => [i.label, i.value]),
      ...p.vaults.flatMap((g) => [
        g.label,
        g.peer?.origin,
        g.peer?.account_id,
        ...g.vaults.flatMap((v) => [v.id, v.name, ...v.effects]),
      ]),
    ];
    for (const v of values) {
      if (v !== null && v !== undefined) {
        expect(document.body).toHaveTextContent(String(v), { normalizeWhitespace: false });
      }
    }
  });
});
