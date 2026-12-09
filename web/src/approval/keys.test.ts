import { KeyGate } from "./keys";

function armed(gen = 1): KeyGate {
  const g = new KeyGate();
  g.show();
  g.guard();
  g.armed(gen);
  return g;
}

describe("KeyGate（設計書の 7-1）", () => {
  it("ガードの外で押して離した Enter とスペースは、フォーカスのあるボタンを押す", () => {
    for (const key of ["Enter", " "]) {
      const g = armed(3);
      expect(g.keydown(key, false, "deny")).toBe(true);
      expect(g.keyup(key, "deny")).toEqual({ kind: "press-focused", gen: 3 });
    }
  });

  it("押しているあいだにフォーカスが別のボタンへ移ったら、取り消す", () => {
    const g = armed(1);
    g.keydown(" ", false, "deny");
    expect(g.keyup(" ", "timed")).toBeNull();
    g.keydown("Enter", false, null);
    expect(g.keyup("Enter", null)).toBeNull();
  });

  it("Esc は、フォーカスに関係なく拒否にする", () => {
    const g = armed(2);
    g.keydown("Escape", false);
    expect(g.keyup("Escape")).toEqual({ kind: "deny", gen: 2 });
  });

  it("show のあと、armed を受けるまでは押したことにしない（最初の show はガードの中）", () => {
    const g = new KeyGate();
    g.show();
    expect(g.keydown("Enter", false)).toBe(true);
    expect(g.keyup("Enter")).toBeNull();
    expect(g.currentGen()).toBeNull();
  });

  it("ガードのあいだに押し始め、明けてから離しても、押したことにしない", () => {
    const g = new KeyGate();
    g.guard();
    g.keydown("Enter", false);
    g.armed(1);
    expect(g.keyup("Enter")).toBeNull();
  });

  it("ほかのアプリで押し続けていたキーのリピートと、記録の無い離した入力は捨てる", () => {
    const g = armed();
    // 押し始めはほかのアプリ。こちらにはリピートだけが届く
    expect(g.keydown("Enter", true)).toBe(true);
    expect(g.keyup("Enter")).toBeNull();
    expect(g.keyup("Escape")).toBeNull();
  });

  it("押し始めたあとにガードが入れば、離しても押したことにしない（世代が変わる）", () => {
    const g = armed(1);
    g.keydown("Enter", false);
    g.guard();
    g.armed(2);
    expect(g.keyup("Enter")).toBeNull();
  });

  it("ガードを処理する前の世代で押したキーは、前の世代を付けて返す（Rust が世代で捨てる）", () => {
    const g = armed(1);
    g.keydown("Enter", false, "approve");
    // まだ guard を受けていない
    expect(g.keyup("Enter", "approve")).toEqual({ kind: "press-focused", gen: 1 });
  });

  it("窓のフォーカスが外れたら、押した記録を消す", () => {
    const g = armed();
    g.keydown(" ", false);
    g.blur();
    expect(g.keyup(" ")).toBeNull();
  });

  it("新しい show で記録を消し、ガードの中に戻る", () => {
    const g = armed();
    g.keydown("Enter", false);
    g.show();
    expect(g.keyup("Enter")).toBeNull();
    expect(g.currentGen()).toBeNull();
  });

  it("扱わないキーは見ない（既定の動きも止めない）", () => {
    const g = armed();
    expect(g.keydown("Tab", false)).toBe(false);
    expect(g.keyup("Tab")).toBeNull();
    expect(g.keydown("a", false)).toBe(false);
  });

  it("同じキーを押したまま 2 回目の keydown（リピートでない）が来ても、最初の世代を保つ", () => {
    const g = armed(1);
    g.keydown("Enter", false);
    g.armed(5);
    g.keydown("Enter", false);
    expect(g.keyup("Enter")).toBeNull();
  });
});
