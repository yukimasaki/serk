import { describe, expect, it } from "vitest";
import { IMPORT_GUIDE_URL, agentPrompt, importCommands, loginCommand, shellQuote } from "./importGuide";

describe("agentPrompt", () => {
  it("サーバの URL と手順の場所を 1 行に入れる", () => {
    const text = agentPrompt("https://serk.example.com");
    expect(text).toContain("https://serk.example.com");
    expect(text).toContain(IMPORT_GUIDE_URL);
    expect(text).not.toContain("\n");
  });
});

describe("loginCommand", () => {
  it("サーバとメールアドレスを入れ、--no-agent の注記を添える", () => {
    const text = loginCommand("https://serk.example.com", "dev@example.com");
    expect(text).toContain("serk login --server https://serk.example.com --email dev@example.com");
    expect(text).toContain("--no-agent");
  });
});

describe("importCommands", () => {
  it("serk status のあとに、Vault を ID で指した取り込みのコマンドを並べる", () => {
    const lines = importCommands("uHDZb1UW9G1srXDbW9c5AQ").split("\n");
    expect(lines.slice(1)).toEqual([
      "serk status",
      "serk import 1password --list",
      "serk import 1password --map '<1Password の保管庫>=uHDZb1UW9G1srXDbW9c5AQ' --ref-map '<対応表のファイル>'",
      "serk import 1password '<1PUX のファイル>' --list",
      "serk import 1password '<1PUX のファイル>' --map '<1Password の保管庫>=uHDZb1UW9G1srXDbW9c5AQ' --ref-map '<対応表のファイル>'",
      "serk import bitwarden '<書き出したファイル>' --vault uHDZb1UW9G1srXDbW9c5AQ",
      "serk import env .env --vault uHDZb1UW9G1srXDbW9c5AQ --title '<タイトル>'",
    ]);
  });

  it("Vault が決まっていなければ '<Vault>' にする", () => {
    expect(importCommands(null)).toContain("--vault '<Vault>'");
    expect(importCommands(null)).toContain("--map '<1Password の保管庫>=<Vault>'");
  });

  it("置き換える箇所を引用符で囲まずに < > を書かない", () => {
    expect(importCommands(null)).not.toMatch(/ <[^']/);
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
