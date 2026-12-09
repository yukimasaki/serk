import { groupRows, isSensitive, parseRow } from "./body";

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
