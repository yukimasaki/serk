import { describe, expect, it } from "vitest";
import { emptyPayload, type ItemPayload } from "../../vault/types";
import { formatShortTime, itemSubtitle, primaryCopyField, tagCounts } from "./itemSummary";

function payload(fields: { name: string; value: string; type: string }[], tags: string[] = []): ItemPayload {
  return {
    ...emptyPayload(),
    title: "t",
    tags,
    sections: [{ name: "", fields: fields.map((f) => ({ ...f, protected: false })) }],
  };
}

describe("一覧の行の要約", () => {
  it("補足には秘密の型の値を出さず、テキストか URL の最初の値を出す", () => {
    const p = payload([
      { name: "password", value: "s3cret", type: "hidden" },
      { name: "otp", value: "JBSWY3DP", type: "totp" },
      { name: "user", value: "dev@example.com", type: "text" },
    ]);
    expect(itemSubtitle(p)).toBe("dev@example.com");
    expect(itemSubtitle(payload([{ name: "key", value: "x", type: "ssh_key" }]))).toBe("");
  });

  it("コピーするフィールドは、パスワードを先に選ぶ", () => {
    const p = payload([
      { name: "user", value: "dev", type: "text" },
      { name: "password", value: "s3cret", type: "hidden" },
    ]);
    expect(primaryCopyField(p)?.name).toBe("password");
    expect(primaryCopyField(payload([{ name: "user", value: "dev", type: "text" }]))?.name).toBe("user");
    expect(primaryCopyField(payload([{ name: "user", value: "", type: "text" }]))).toBeNull();
    // セットアップキーや秘密鍵は選ばない
    expect(primaryCopyField(payload([{ name: "otp", value: "JBSWY3DP", type: "totp" }]))).toBeNull();
    expect(primaryCopyField(payload([{ name: "key", value: "-----BEGIN", type: "ssh_key" }]))).toBeNull();
  });

  it("更新日時は、今日なら時刻、今年なら月日、前の年なら年月日", () => {
    const now = new Date(2026, 11, 9, 18, 0).getTime();
    expect(formatShortTime(new Date(2026, 11, 9, 9, 5).getTime(), now)).toBe("09:05");
    expect(formatShortTime(new Date(2026, 0, 3, 9, 5).getTime(), now)).toBe("01/03");
    expect(formatShortTime(new Date(2025, 11, 31).getTime(), now)).toBe("2025/12/31");
  });

  it("タグは件数の多い順に数える（同じアイテムの重複は 1 件）", () => {
    expect(tagCounts([payload([], ["db", "ssh", "db"]), payload([], ["db"]), null])).toEqual([
      ["db", 2],
      ["ssh", 1],
    ]);
  });
});
