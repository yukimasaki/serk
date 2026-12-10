import { describe, expect, it } from "vitest";
import { DEFAULT_DEVICE_NAME, DEVICE_NAME_MAX_CHARS, normalizeDeviceName } from "./deviceName";

describe("normalizeDeviceName", () => {
  it("双方向の制御・ゼロ幅の文字・制御文字を取り除く", () => {
    expect(normalizeDeviceName("my‮gpj.exe")).toBe("mygpj.exe");
    expect(normalizeDeviceName("lap​top﻿⁦")).toBe("laptop");
    expect(normalizeDeviceName("a\nb\tc\u007F\u0085")).toBe("abc");
  });

  it("前後の空白を削る", () => {
    expect(normalizeDeviceName("  ​ serk-cli (host) 　")).toBe("serk-cli (host)");
  });

  it("空や、取り除くと空になる名前は既定の名前にする", () => {
    expect(normalizeDeviceName("")).toBe(DEFAULT_DEVICE_NAME);
    expect(normalizeDeviceName(null)).toBe(DEFAULT_DEVICE_NAME);
    expect(normalizeDeviceName(" ‮‍\n ")).toBe(DEFAULT_DEVICE_NAME);
  });

  it("100 文字（コードポイント）に切り、切ったあとの末尾の空白を削る", () => {
    expect(normalizeDeviceName(`${"あ".repeat(99)} ${"い".repeat(10)}`)).toBe("あ".repeat(99));
    expect([...normalizeDeviceName("😀".repeat(150))]).toHaveLength(DEVICE_NAME_MAX_CHARS);
    expect(normalizeDeviceName(`${"​".repeat(200)}name`)).toBe("name");
  });
});
