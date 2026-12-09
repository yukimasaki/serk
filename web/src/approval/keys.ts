// 承認の画面のキーの扱い（#67。設計は docs/design/67-webview2-approval.md の 7-1）。
//
// ほかのアプリで押し続けていたキーや、ガード（INPUT_GUARD）のあいだに押し始めたキーで、
// 承認や拒否にならないようにする。ガードの状態は Rust だけが知っているので、Rust の `guard`・`armed`
// の知らせ（世代 `gen` つき）に従う。
//
// - リピート（`event.repeat`）は捨てる
// - `armed` を受けるまで（ガードのあいだ）に押し始めたキーは記録しない
// - 記録したキーを同じ世代のまま離したときだけ押したことにする
//   - Enter・スペース：フォーカスのあるボタンを押す
//   - Esc：フォーカスに関係なく拒否
// - `guard`・`show`・窓の `blur` で、押した記録を消す

/** 押したことにしたときの動き。`gen` は、押し始めたときの `armed` の世代。 */
export type KeyAction = { kind: "press-focused"; gen: number } | { kind: "deny"; gen: number };

/** 扱うキー。ほかのキーは見ない。 */
const PRESS_KEYS = new Set(["Enter", " "]);
const DENY_KEY = "Escape";

export class KeyGate {
  /** ガードが明けている世代。ガードのあいだは `null`。最初の `show` はガードの中として扱う。 */
  private armedGen: number | null = null;
  /** 押し始めたキーと、そのときの世代・フォーカスのあったボタン。 */
  private readonly pressed = new Map<string, { gen: number; target: string | null }>();

  /** Rust がガードを始めた。 */
  guard(): void {
    // ガードは安全側なので、世代に関係なく閉じる。押した記録も消す
    this.armedGen = null;
    this.pressed.clear();
  }

  /** Rust がガードを明けた。 */
  armed(gen: number): void {
    this.armedGen = gen;
  }

  /** Rust から新しい文面を受けた。押した記録を消し、ガードの中として扱う。 */
  show(): void {
    this.armedGen = null;
    this.pressed.clear();
  }

  /** 窓のフォーカスが外れた。押した記録を消す（離した入力は、移った先に届く）。 */
  blur(): void {
    this.pressed.clear();
  }

  /** 今の世代（ガードの外なら番号、ガードの中なら `null`）。マウスのクリックに付ける。 */
  currentGen(): number | null {
    return this.armedGen;
  }

  /**
   * キーを押した。`target` は、そのときフォーカスのあるボタン（無ければ `null`）。
   * 既定の動き（ボタンの `click` など）を止めるべきなら `true`（扱うキーは常に止める）。
   */
  keydown(key: string, repeat: boolean, target: string | null = null): boolean {
    if (!PRESS_KEYS.has(key) && key !== DENY_KEY) {
      return false;
    }
    if (repeat || this.armedGen === null) {
      return true;
    }
    if (!this.pressed.has(key)) {
      this.pressed.set(key, { gen: this.armedGen, target });
    }
    return true;
  }

  /**
   * キーを離した。`target` は、そのときフォーカスのあるボタン。押したことにするなら、その動きを返す。
   */
  keyup(key: string, target: string | null = null): KeyAction | null {
    if (!PRESS_KEYS.has(key) && key !== DENY_KEY) {
      return null;
    }
    const pressed = this.pressed.get(key);
    this.pressed.delete(key);
    // 記録の無いキー（ガードのあいだ・ほかのアプリで押し始めたキー）は捨てる。
    // 押し始めたあとにガードが入った（世代が変わった・閉じた）ときも捨てる
    if (pressed === undefined || pressed.gen !== this.armedGen) {
      return null;
    }
    const { gen } = pressed;
    if (key === DENY_KEY) {
      return { kind: "deny", gen };
    }
    // 押しているあいだにフォーカスが別のボタンへ移ったら、押し始めたボタンでも移った先でもなく、取り消す
    if (pressed.target === null || pressed.target !== target) {
      return null;
    }
    return { kind: "press-focused", gen };
  }
}
