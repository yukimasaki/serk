import { describe, expect, it } from "vitest";
import { matches, searchableText } from "../vault/search";
import { emptyPayload, type ItemPayload } from "../vault/types";
import { fromBase64Url, randomId, toBase64Url } from "./encoding";
import { formatSecretKey, parseSecretKey } from "./secretKey";

describe("base64url", () => {
  it("パディングなしで往復する", () => {
    for (const len of [0, 1, 2, 3, 16, 32]) {
      const bytes = Uint8Array.from({ length: len }, (_, i) => (i * 37 + 250) & 0xff);
      const text = toBase64Url(bytes);
      expect(text).not.toMatch(/[+/=]/);
      expect(fromBase64Url(text)).toEqual(bytes);
    }
  });

  it("ID はサーバが受け付ける文字だけで作る", () => {
    expect(randomId()).toMatch(/^[A-Za-z0-9_-]{1,128}$/);
  });
});

describe("Secret Key の表記", () => {
  it("5 文字ずつ区切った base32 で往復し、小文字や空白も読む", () => {
    const bytes = Uint8Array.from({ length: 16 }, (_, i) => i * 17);
    const text = formatSecretKey(bytes);
    expect(text).toMatch(/^[A-Z2-7]{5}(-[A-Z2-7]{5}){4}-[A-Z2-7]$/);
    expect(parseSecretKey(text)).toEqual(bytes);
    expect(parseSecretKey(` ${text.toLowerCase().replace(/-/g, " ")} `)).toEqual(bytes);
  });

  // serk-core の golden vector（`SECRET_KEY_TEXT_VECTORS`）の一部。serk-core にまとめる前の
  // WebUI（TypeScript の実装）と CLI で作った表記が、WebUI からもそのまま読めることを確かめる。
  it.each([
    ["8f3a2c19d04e7b6510aa55c3e9f0127d", "R45CY-GOQJZ-5WKEF-KKXB6-T4ASP-U"], // 前の WebUI
    ["7a3fb074ceabbd6acf83e00043813da4", "PI73A-5GOVO-6WVT4-D4AAE-HAJ5U-Q"], // 前の WebUI
    ["000102030405060708090a0b0c0d0e0f", "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-4"], // 前の CLI
    ["0123456789abcdeffedcba9876543210", "AERUK-Z4JVP-G677W-4XKMH-MVBSC-A"], // 前の CLI
  ])("前の実装で作った表記を読み書きできる（%s）", (hex, text) => {
    const bytes = Uint8Array.from(hex.match(/../g)!.map((h) => parseInt(h, 16)));
    expect(formatSecretKey(bytes)).toBe(text);
    expect(parseSecretKey(text)).toEqual(bytes);
    expect(parseSecretKey(`\uFEFF${text.toLowerCase().replace(/-/g, "\u3000")}\n`)).toEqual(bytes);
  });

  it("前の WebUI が toUpperCase() で読めた文字（ı・ſ・ß・合字）も読む", () => {
    const hex = (b: Uint8Array | null) => (b ? [...b].map((x) => x.toString(16).padStart(2, "0")).join("") : null);
    expect(hex(parseSecretKey("r45cy-goqjz-5wkef-kkxb6-t4a\u017fp-u"))).toBe("8f3a2c19d04e7b6510aa55c3e9f0127d");
    expect(hex(parseSecretKey("\u0131".repeat(5) + "-" + "\u0131".repeat(5) + "-AAAAA-AAAAA-AAAAA-A"))).toBe(
      "42108421084200000000000000000000",
    );
    expect(hex(parseSecretKey("\u00dfAAA-AAAAA-\ufb00AAA-AAAAA-\ufb06AAA-A"))).toBe("9480000000000a5000000000094c0000");
    // ß は 2 文字（SS）になるので、27 文字になって読まない。
    expect(parseSecretKey("\u00dfAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A")).toBeNull();
  });

  it("16 バイトでなければ表記しない", () => {
    expect(() => formatSecretKey(new Uint8Array(15))).toThrow();
  });

  it("長さ・文字・余りのビットが違えば読まない", () => {
    const text = formatSecretKey(new Uint8Array(16));
    expect(parseSecretKey(text.slice(0, -1))).toBeNull();
    expect(parseSecretKey(`${text.slice(0, -1)}1`)).toBeNull();
    // 最後の文字の下位 2 ビットは 0 でなければならない。
    expect(parseSecretKey(`${text.slice(0, -1)}B`)).toBeNull();
  });
});

describe("検索", () => {
  const item: ItemPayload = {
    ...emptyPayload(),
    title: "本番 DB",
    tags: ["infra"],
    notes: "毎月ローテーション",
    sections: [
      {
        name: "接続",
        fields: [
          { name: "host", value: "db.example.com", type: "url", protected: false },
          { name: "password", value: "hunter2-secret", type: "hidden", protected: false },
        ],
      },
    ],
  };
  const index = searchableText(item);

  it("タイトル・タグ・メモ・フィールド名・秘密でない値で見つかる", () => {
    for (const q of ["本番", "INFRA", "ローテーション", "password", "db.example", "本番 infra"]) {
      expect(matches(index, q), q).toBe(true);
    }
  });

  it("秘密の型の値では見つからない", () => {
    expect(matches(index, "hunter2")).toBe(false);
    expect(index).not.toContain("hunter2");
  });

  it("種類の表示名でも見つかる（一覧を種類で絞り込める）", () => {
    const card = { ...emptyPayload(), kind: "card", title: "T" };
    expect(matches(searchableText(card), "カード")).toBe(true);
    expect(matches(searchableText(card), "ログイン")).toBe(false);
  });
});
