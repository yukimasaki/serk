import { groupRows, isSensitive, isVaultRow, parseRow, VAULT_SEPARATOR, vaultLabels } from "./body";

describe("parseRow", () => {
  it("最初の「: 」で名前と値に分ける", () => {
    expect(parseRow("呼び出し元（WSL 側の申告・未確認）: pid 7 / a: b")).toEqual({
      kind: "field",
      label: "呼び出し元（WSL 側の申告・未確認）",
      value: "pid 7 / a: b",
    });
  });

  it("「: 」が無い・値が空・名前が長すぎる行は文のまま", () => {
    expect(parseRow("Windows Hello で本人確認すると、使えるようになります")).toEqual({
      kind: "text",
      text: "Windows Hello で本人確認すると、使えるようになります",
    });
    expect(parseRow("操作: ")).toEqual({ kind: "text", text: "操作: " });
    expect(parseRow(": 値")).toEqual({ kind: "text", text: ": 値" });
    const long = `${"あ".repeat(41)}: 値`;
    expect(parseRow(long)).toEqual({ kind: "text", text: long });
  });
});

describe("vaultLabels", () => {
  const OTHER = "PVUtj5kGX1a5Wh4v5hy300";

  it("名前に何が書かれていても、先頭の ID と残りに分ける", () => {
    for (const name of [`開発用（${OTHER}）`, `）、${OTHER}（`, "開発: 本番", "a（b", "a）b", " — 毎回の承認", OTHER]) {
      expect(vaultLabels(`dev（${name}）`)).toEqual([{ id: "dev", rest: `（${name}）` }]);
      expect(vaultLabels(`dev（${name}）${VAULT_SEPARATOR}web-2`)).toEqual([
        { id: "dev", rest: `（${name}）` },
        { id: "web-2", rest: "" },
      ]);
    }
  });

  it("ID の形で始まらないものは、ID にしない", () => {
    for (const text of ["なし", "ほか 3 件", "開発（dev）", "dev x", ""]) {
      expect(vaultLabels(text)).toEqual([{ id: null, rest: text }]);
    }
  });

  it("1 件ずつ並べた行は、名前に「: 」があっても項目名と値に分けない", () => {
    const line = `- ${OTHER}（サーバ: https://serk.example.com）`;
    expect(parseRow(line)).toEqual({ kind: "text", text: line });
  });

  it("Vault を並べる行だけを見分ける", () => {
    for (const label of ["Vault", "承認が要る Vault", "Vault（1 件）", "都度承認の Vault（全 2 件）", "渡す Vault（2 件）"]) {
      expect(isVaultRow(label), label).toBe(true);
    }
    for (const label of ["一覧に無い Vault（あとから追加する Vault を含む）", "うち一覧に無い Vault", "解錠中は承認なしの端末鍵（Secret Key と Vault の名前の一覧の暗号化。全 1 件）", "サーバ"]) {
      expect(isVaultRow(label), label).toBe(false);
    }
  });
});

describe("groupRows", () => {
  it("空の行でまとまりに分け、空のまとまりを作らない", () => {
    expect(groupRows(["", "a: 1", "", "", "b: 2", "c", ""])).toEqual([
      [{ kind: "field", label: "a", value: "1" }],
      [
        { kind: "field", label: "b", value: "2" },
        { kind: "text", text: "c" },
      ],
    ]);
    expect(groupRows([])).toEqual([]);
  });
});

describe("isSensitive", () => {
  it("見出しが「高機密」で始まるときだけ", () => {
    expect(isSensitive("高機密 Vault の読み取りを承認しますか")).toBe(true);
    expect(isSensitive("Vault の読み取りを承認しますか")).toBe(false);
    expect(isSensitive("エージェントを解錠しますか")).toBe(false);
  });
});
