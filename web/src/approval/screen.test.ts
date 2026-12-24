import { VAULT_SEPARATOR } from "./body";
import fixture from "./screens.fixture.json";
import { type Screen, type ShowView, screenOf } from "./screen";

// 見本は Rust のテスト（engine.rs の approval_screen_fixture_matches_the_confirm_texts）が書き出したもの
const views = fixture as Record<string, ShowView>;

function view(name: string): ShowView {
  const v = views[name];
  if (v === undefined) {
    throw new Error(`見本に ${name} がありません`);
  }
  return v;
}

function flow(name: string): Extract<Screen, { kind: "flow" }> {
  const s = screenOf(view(name));
  if (s.kind !== "flow") {
    throw new Error(`${name} がつながりの形になりません`);
  }
  return s;
}

const sentence = (s: Extract<Screen, { kind: "flow" }>) => s.sentence.map((p) => p.text).join("");
const notice = (s: Extract<Screen, { kind: "flow" }>) => s.notice?.map((p) => p.text).join("") ?? null;

describe("screenOf", () => {
  it("通常の読み取り：短い見出しと、確かめた値だけの 1 文。申告は［詳細］に印付きで出す", () => {
    const s = flow("normal");
    expect(s.heading).toBe("読み取りの承認");
    expect(s.sensitive).toBe(false);
    expect(sentence(s)).toBe("プログラムが dev のアイテム 0f8c2d1e の読み取りを要求しています");
    expect(s.sentence.find((p) => p.text === "dev")).toEqual({ text: "dev", vaults: true });
    expect(s.details).toEqual([
      { label: "呼び出し元", value: "pid 31337 / serk read dev/github-token", tag: "declared", code: true },
      { label: "理由", value: "GitHub の API の動作確認", tag: "declared" },
      { label: "アイテム", value: "0f8c2d1e", code: true },
      { label: "接続元", value: "pid 4242", tag: "verified" },
    ]);
    expect(s.scope).toBeNull();
    // ポリシーが未承認なことは畳まずに出す
    expect(notice(s)).toBe("ポリシー: 未承認");
  });

  it("1 文と見出しには、WSL 側の申告（コマンド・理由・WSL の pid）を入れない", () => {
    for (const name of ["normal", "sensitive", "store", "device", "forget", "extension", "unlock"]) {
      const s = flow(name);
      const text = `${s.heading} ${sentence(s)}`;
      for (const declared of ["serk read", "serk unlock", "serk logout", "31337", "31338", "31339", "マイグレーション", "GitHub", "ログアウト", "WSL"]) {
        expect(text, name).not.toContain(declared);
      }
    }
  });

  it("高機密の読み取り：琥珀の印を付け、時間付きの範囲の 1 行を残す", () => {
    const s = flow("sensitive");
    expect(s.heading).toBe("読み取りの承認");
    expect(s.sensitive).toBe(true);
    expect(s.sentence.find((p) => p.text === "prod（本番）")).toEqual({ text: "prod（本番）", mark: true, vaults: true });
    expect(s.scope).toBe(
      "［5 分間承認］を選ぶと: この Vault の読み取り（ほかの接続からの要求にも適用）",
    );
    expect(s.details.map((r) => r.label)).toEqual(["呼び出し元", "理由", "アイテム", "接続元"]);
  });

  it("鍵の保存：見出しは操作の名前、操作の行は［詳細］に残す", () => {
    const s = flow("store");
    expect(s.heading).toBe("鍵の保存の承認");
    expect(s.sensitive).toBe(true);
    expect(sentence(s)).toBe("プログラムが prod（本番） の鍵 acc:v:30c1c98b の保存を要求しています");
    expect(s.details).toContainEqual({ label: "操作", value: "エージェントに Vault の鍵を保存", code: false });
    expect(s.details).toContainEqual({ label: "呼び出し元", value: "不明（申告なし）", tag: "declared", code: false });
  });

  it("拡張の解錠：主語は確かめていないので「プログラム」。指紋は畳まない", () => {
    const s = flow("extension");
    expect(s.heading).toBe("ブラウザ拡張の解錠");
    expect(sentence(s)).toBe(`プログラムが Vault 2 件（dev（開発用）${VAULT_SEPARATOR}personal） の鍵を要求しています`);
    expect(s.fingerprint).toBe("d19b f3f0 8278 2c87");
    // 相手のサーバとアカウント ID も、［詳細］に畳まずに出す（#368）
    expect(s.peer).toEqual([
      { label: "要求されたサーバ", value: "https://serk.example.com", code: true },
      { label: "要求されたアカウント ID", value: "AQEBAQEBAQEBAQEBAQEBAQ", code: true },
    ]);
    // 常駐エージェントも解錠することは、［詳細］に畳まずに出す
    expect(notice(s)).toBe("常駐エージェントも解錠します");
    expect(s.details).toEqual([{ label: "Vault（2 件）", value: `dev（開発用）${VAULT_SEPARATOR}personal`, vaults: true }]);
  });

  it("拡張に出す相手の行がある表だけ、行を詰める", () => {
    const { lines, ...rest } = view("policy");
    expect(screenOf({ ...rest, lines })).toMatchObject({ kind: "table", dense: false });
    expect(screenOf({ ...rest, lines: [...lines, "サーバ: https://serk.example.com"] })).toMatchObject({ kind: "table", dense: true });
  });

  it("拡張の解錠：相手の行が欠けていれば、全部の行を表のまま出す", () => {
    const { lines, ...rest } = view("extension");
    for (const label of ["要求されたサーバ", "要求されたアカウント ID"]) {
      expect(screenOf({ ...rest, lines: lines.filter((l) => !l.startsWith(`${label}: `)) }).kind).toBe("table");
    }
  });

  it("拡張の解錠：名前に「、」が入っていても、名前をそのまま出す", () => {
    const s = screenOf({
      heading: "ブラウザ拡張を解錠しますか",
      lines: ["渡す Vault（1 件）: web（仕事、個人）", "要求されたサーバ: https://serk.example.com", "要求されたアカウント ID: AQEBAQEBAQEBAQEBAQEBAQ", "受取先の指紋: 0000 0000 0000 0000"],
    });
    expect(s.kind === "flow" && sentence(s)).toBe("プログラムが Vault 1 件（web（仕事、個人）） の鍵を要求しています");
  });

  it("拡張の解錠：件数と ID の数が合わないか、ID で始まらない Vault があれば、全部の行を表で出す", () => {
    for (const passing of ["渡す Vault（2 件）: a、b", "渡す Vault（1 件）: 開発（a）", `渡す Vault（1 件）: a${VAULT_SEPARATOR}b`]) {
      expect(screenOf({ heading: "ブラウザ拡張を解錠しますか", lines: [passing, "要求されたサーバ: https://serk.example.com", "要求されたアカウント ID: AQEBAQEBAQEBAQEBAQEBAQ", "受取先の指紋: 0000 0000 0000 0000"] }).kind, passing).toBe("table");
    }
  });

  it("拡張の解錠：3 件からも名前の一覧を出す", () => {
    const s = screenOf({
      heading: "ブラウザ拡張を解錠しますか",
      lines: [`渡す Vault（3 件）: ${["a", "b", "c"].join(VAULT_SEPARATOR)}`, "要求されたサーバ: https://serk.example.com", "要求されたアカウント ID: AQEBAQEBAQEBAQEBAQEBAQ", "受取先の指紋: 0000 0000 0000 0000"],
    });
    expect(s.kind === "flow" && sentence(s)).toBe(`プログラムが Vault 3 件（${["a", "b", "c"].join(VAULT_SEPARATOR)}） の鍵を要求しています`);
  });

  it("常駐エージェントだけの解錠・鍵の削除・端末鍵も、同じ形にする", () => {
    const unlock = flow("unlock");
    expect(unlock.heading).toBe("常駐エージェントの解錠");
    expect(unlock.details).toEqual([]);
    const forget = flow("forget");
    expect(forget.heading).toBe("鍵の削除の承認");
    expect(notice(forget)).toBe("承認が要る Vault: prod（本番）");
    expect(sentence(forget)).toBe("プログラムが 鍵 2 件（acc: で始まるもの）の削除を要求しています");
    expect(forget.details.map((r) => r.label)).toEqual([
      "呼び出し元",
      "理由",
      "承認が要る Vault",
      "鍵",
      "操作",
      "接続元",
    ]);
    const device = flow("device");
    expect(device.heading).toBe("端末鍵での復号の承認");
    expect(sentence(device)).toBe("プログラムが serk:acc の端末鍵での復号（Secret Key（secret-key））を要求しています");
    expect(device.flow.target).toBe("key");
    expect(device.details.map((r) => r.label)).not.toContain("操作");
  });

  it("端末鍵の保存：保存先の鍵の ID も 1 文に出す", () => {
    const s = screenOf({
      heading: "端末鍵の保存を承認しますか",
      lines: ["端末鍵の ID: serk:acc", "鍵: acc:d:2", "操作: エージェントに端末鍵を保存", "接続元（Windows 側で確認）: pid 1"],
    });
    expect(s.kind === "flow" && sentence(s)).toBe("プログラムが serk:acc の端末鍵の保存（鍵 acc:d:2）を要求しています");
  });

  it("知らない形（ポリシーの承認など）は、見出しも行もそのまま表で出す", () => {
    const s = screenOf(view("policy"));
    expect(s.kind).toBe("table");
    expect(s.heading).toBe(view("policy").heading);
  });

  it("見本の行は、1 文と重なる Vault・操作のほかは全部［詳細］か 1 文か指紋か相手か範囲に出る", () => {
    for (const [name, v] of Object.entries(views)) {
      const s = screenOf(v);
      if (s.kind !== "flow") {
        continue;
      }
      const shown = [
        sentence(s),
        s.fingerprint ?? "",
        ...(s.peer ?? []).map((r) => r.value),
        s.scope ?? "",
        notice(s) ?? "",
        ...s.details.map((r) => r.value),
      ].join("\n");
      for (const line of v.lines.filter((l) => l.trim() !== "")) {
        const at = line.indexOf(": ");
        const value = at > 0 ? line.slice(at + 2) : line;
        if (line.startsWith("Vault: ") || line.startsWith("操作: ")) {
          continue;
        }
        // 時間付きの範囲の行は、上のテストで確かめる
        if (line.startsWith("［")) {
          expect(s.scope, name).not.toBeNull();
          continue;
        }
        expect(shown, `${name}: ${line}`).toContain(value);
      }
    }
  });
});
