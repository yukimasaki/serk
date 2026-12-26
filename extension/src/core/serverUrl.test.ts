import { describe, expect, it } from "vitest";
import { isApprovalPage } from "./serverUrl";

describe("isApprovalPage", () => {
  it("ログイン先のサーバの承認の画面だけを開く", () => {
    expect(isApprovalPage("https://serk.example.com", "https://serk.example.com/login/approve#code=ABCD-EFGH")).toBe(true);
    // ループバックどうしは、スキームとポートが同じなら同じとみなす。
    expect(isApprovalPage("http://127.0.0.1:8080", "http://localhost:8080/login/approve#code=ABCD-EFGH")).toBe(true);
    expect(isApprovalPage("http://127.0.0.1:8080", "http://localhost:9090/login/approve")).toBe(false);
    expect(isApprovalPage("https://serk.example.com", "https://evil.example.com/login/approve")).toBe(false);
    expect(isApprovalPage("https://serk.example.com", "https://serk.example.com.evil.example/login/approve")).toBe(false);
    expect(isApprovalPage("https://serk.example.com", "https://serk.example.com/other")).toBe(false);
    expect(isApprovalPage("https://serk.example.com", "https://serk.example.com/login/approve?x=1")).toBe(false);
    expect(isApprovalPage("https://serk.example.com", "https://serk.example.com/login/approve?flow=cli")).toBe(false);
    expect(isApprovalPage("https://serk.example.com", "https://serk.example.com/login/approve?flow=extension&x=1")).toBe(false);
    expect(isApprovalPage("https://serk.example.com", "https://evil.example.com/login/approve?flow=extension")).toBe(false);
    expect(isApprovalPage("https://serk.example.com", "javascript:alert(1)")).toBe(false);
    expect(isApprovalPage("https://serk.example.com", "https://user@serk.example.com/login/approve")).toBe(false);
  });
});
