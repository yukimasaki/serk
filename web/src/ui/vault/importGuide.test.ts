import { describe, expect, it } from "vitest";
import { IMPORT_GUIDE_URL, agentPrompt, importCommands, shellQuote } from "./importGuide";

describe("agentPrompt", () => {
  it("サーバの URL と手順の場所を 1 行に入れる", () => {
    const text = agentPrompt("https://serk.example.com");
    expect(text).toContain("https://serk.example.com");
    expect(text).toContain(IMPORT_GUIDE_URL);
    expect(text).not.toContain("\n");
  });
});

describe("importCommands", () => {
  it("サーバ・メールアドレス・Vault を入れたコマンドを並べる", () => {
    expect(importCommands("https://serk.example.com", "dev@example.com", "dev").split("\n")).toEqual([
      "serk login --server https://serk.example.com --email dev@example.com",
      "serk import bitwarden <書き出したファイル> --vault dev",
      "serk import env .env --vault dev --title <タイトル>",
    ]);
  });

  it("Vault が決まっていなければ <Vault> のままにする", () => {
    expect(importCommands("https://serk.example.com", "dev@example.com", null)).toContain("--vault <Vault>");
  });

  it("空白や引用符を含む Vault 名は、シェルに貼れる形にする", () => {
    expect(importCommands("https://serk.example.com", "dev@example.com", "it's mine")).toContain(
      `--vault 'it'\\''s mine'`,
    );
  });
});

describe("shellQuote", () => {
  it("使える文字だけならそのまま返す", () => {
    expect(shellQuote("dev-01")).toBe("dev-01");
  });

  it("$ や ` はシングルクォートで囲む", () => {
    expect(shellQuote("a$b`c")).toBe("'a$b`c'");
  });
});
