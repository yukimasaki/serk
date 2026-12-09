import { KeyGate } from "./keys";

function armed(gen = 1): KeyGate {
  const g = new KeyGate();
  g.show();
  g.guard();
  g.armed(gen);
  return g;
}

/** `event.key` から、テストで使う物理キー（`event.code`）。 */
const CODE: Record<string, string> = { Enter: "Enter", " ": "Space", Escape: "Escape", Tab: "Tab", a: "KeyA" };

function down(g: KeyGate, key: string, target: string | null = null, repeat = false, code = CODE[key] ?? key) {
  return g.keydown(key, code, repeat, target);
}

function up(g: KeyGate, key: string, target: string | null = null, code = CODE[key] ?? key) {
  return g.keyup(key, code, target);
}

describe("KeyGate（設計書の 7-1）", () => {
  it("ガードの外で押して離した Enter とスペースは、フォーカスのあるボタンを押す", () => {
    for (const key of ["Enter", " "]) {
      const g = armed(3);
      expect(down(g, key, "deny")).toBe(true);
      expect(up(g, key, "deny")).toEqual({ kind: "press-focused", gen: 3 });
    }
  });

  it("押しているあいだにフォーカスが別のボタンへ移ったら、取り消す", () => {
    const g = armed(1);
    down(g, " ", "deny");
    expect(up(g, " ", "timed")).toBeNull();
    down(g, "Enter", null);
    expect(up(g, "Enter", null)).toBeNull();
  });

  it("押し始めたボタンからフォーカスが外れたら、戻してから離しても押したことにしない", () => {
    const g = armed(1);
    down(g, " ", "deny");
    g.leave("deny");
    expect(up(g, " ", "deny")).toBeNull();
  });

  it("ほかのボタンからフォーカスが外れても、押している記録は消さない", () => {
    const g = armed(1);
    down(g, " ", "deny");
    g.leave("approve");
    expect(up(g, " ", "deny")).toEqual({ kind: "press-focused", gen: 1 });
  });

  it("Esc は、フォーカスに関係なく拒否にする（ボタンからフォーカスが外れても消さない）", () => {
    const g = armed(2);
    down(g, "Escape", "approve");
    g.leave("approve");
    expect(up(g, "Escape", null)).toEqual({ kind: "deny", gen: 2 });
  });

  it("メインの Enter とテンキーの Enter を取り違えない（物理キーで対応を取る）", () => {
    const g = new KeyGate();
    g.show();
    // ガードのあいだにメインの Enter を押し始め、押し続ける
    down(g, "Enter", "deny", false, "Enter");
    g.armed(1);
    // 明けてからテンキーの Enter を押す
    down(g, "Enter", "deny", false, "NumpadEnter");
    // 先に、ガードのあいだに押し始めたメインの Enter を離しても、押したことにしない
    expect(up(g, "Enter", "deny", "Enter")).toBeNull();
    // テンキーの Enter を離せば、押したことになる
    expect(up(g, "Enter", "deny", "NumpadEnter")).toEqual({ kind: "press-focused", gen: 1 });
  });

  it("show のあと、armed を受けるまでは押したことにしない（最初の show はガードの中）", () => {
    const g = new KeyGate();
    g.show();
    expect(down(g, "Enter", "deny")).toBe(true);
    expect(up(g, "Enter", "deny")).toBeNull();
    expect(g.currentGen()).toBeNull();
  });

  it("ガードのあいだに押し始め、明けてから離しても、押したことにしない", () => {
    const g = new KeyGate();
    g.guard();
    down(g, "Enter", "deny");
    g.armed(1);
    expect(up(g, "Enter", "deny")).toBeNull();
  });

  it("ほかのアプリで押し続けていたキーのリピートと、記録の無い離した入力は捨てる", () => {
    const g = armed();
    // 押し始めはほかのアプリ。こちらにはリピートだけが届く
    expect(down(g, "Enter", "deny", true)).toBe(true);
    expect(up(g, "Enter", "deny")).toBeNull();
    expect(up(g, "Escape")).toBeNull();
  });

  it("押し始めたあとにガードが入れば、離しても押したことにしない（世代が変わる）", () => {
    const g = armed(1);
    down(g, "Enter", "deny");
    g.guard();
    g.armed(2);
    expect(up(g, "Enter", "deny")).toBeNull();
  });

  it("ガードを処理する前の世代で押したキーは、前の世代を付けて返す（Rust が世代で捨てる）", () => {
    const g = armed(1);
    down(g, "Enter", "approve");
    // まだ guard を受けていない
    expect(up(g, "Enter", "approve")).toEqual({ kind: "press-focused", gen: 1 });
  });

  it("窓のフォーカスが外れたら、押した記録を消す", () => {
    const g = armed();
    down(g, " ", "deny");
    g.blur();
    expect(up(g, " ", "deny")).toBeNull();
  });

  it("新しい show で記録を消し、ガードの中に戻る", () => {
    const g = armed();
    down(g, "Enter", "deny");
    g.show();
    expect(up(g, "Enter", "deny")).toBeNull();
    expect(g.currentGen()).toBeNull();
  });

  it("扱わないキーは見ない（既定の動きも止めない）", () => {
    const g = armed();
    expect(down(g, "Tab")).toBe(false);
    expect(up(g, "Tab")).toBeNull();
    expect(down(g, "a")).toBe(false);
  });

  it("同じ物理キーを押したまま 2 回目の keydown（リピートでない）が来ても、最初の世代を保つ", () => {
    const g = armed(1);
    down(g, "Enter", "deny");
    g.armed(5);
    down(g, "Enter", "deny");
    expect(up(g, "Enter", "deny")).toBeNull();
  });
});
