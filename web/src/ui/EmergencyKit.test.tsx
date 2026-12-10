import { afterEach, describe, expect, it, vi } from "vitest";
import {
  PrintCancelledError,
  PrintNotOpenedError,
  discardEmergencyKits,
  printEmergencyKit,
  printer,
} from "./EmergencyKit";

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  for (const f of document.querySelectorAll("iframe")) f.remove();
});

const DATA = {
  serverUrl: "https://serk.example.com",
  email: "user@example.com",
  secretKey: "ABCDE-FGHIJ-KLMNO-PQRST-UVWXY-Z",
  createdAt: new Date(2026, 11, 10),
};

/** 印刷の画面が開いた（afterprint はまだ来ない）。 */
const opens = (frame: Window) => frame.dispatchEvent(new Event("beforeprint"));

const frames = () => document.querySelectorAll<HTMLIFrameElement>("iframe.serk-print-frame");

describe("緊急キットの紙面（#165）", () => {
  it("印刷専用の iframe に、サーバ・メールアドレス・Secret Key と、マスターパスワードを書く欄を載せて印刷する", async () => {
    let text = "";
    let sheet: Element | null = null;
    let title = "";
    vi.spyOn(printer, "print").mockImplementation((frame) => {
      sheet = frame.document.querySelector(".serk-print-sheet");
      text = sheet?.textContent ?? "";
      title = frame.document.title;
      opens(frame);
    });
    await printEmergencyKit(DATA);
    for (const s of ["serk 緊急キット", "2026年12月10日", DATA.serverUrl, DATA.email, DATA.secretKey, "マスターパスワード"]) {
      expect(text).toContain(s);
    }
    expect(sheet!.querySelector('[aria-label="手で書く欄"]')).not.toBeNull();
    expect(title).toBe("serk 緊急キット");
    // 元のページの DOM には紙面を入れない（ふつうに印刷しても Secret Key が入らない）。
    expect(document.body.textContent).not.toContain(DATA.secretKey);
    expect(document.querySelector(".serk-print-sheet")).toBeNull();
  });

  it("iframe には <style> の要素を入れず、元のページの <style> と用紙の指定を構築したスタイルシートで渡す（CSP の style-src 'self'）", async () => {
    const own = document.createElement("style");
    own.textContent = ".serk-test-rule { color: red; }";
    document.head.append(own);
    let styles = -1;
    let rules: string[] = [];
    try {
      vi.spyOn(printer, "print").mockImplementation((frame) => {
        styles = frame.document.querySelectorAll("style").length;
        rules = [...frame.document.adoptedStyleSheets].flatMap((s) => [...s.cssRules].map((r) => r.cssText));
        opens(frame);
      });
      await printEmergencyKit(DATA);
    } finally {
      own.remove();
    }
    expect(styles).toBe(0);
    expect(rules.some((r) => r.includes(".serk-test-rule"))).toBe(true);
    expect(rules.some((r) => r.startsWith("@page"))).toBe(true);
  });

  it("印刷の画面を閉じたら、iframe ごと取り除く", async () => {
    vi.spyOn(printer, "print").mockImplementation((frame) => frame.dispatchEvent(new Event("afterprint")));
    await printEmergencyKit(DATA);
    expect(frames().length).toBe(0);
  });

  it("印刷の画面が開いたまま afterprint が来なくても、次の操作で取り除く", async () => {
    vi.spyOn(printer, "print").mockImplementation(opens);
    await printEmergencyKit(DATA);
    expect(frames().length).toBe(1);
    window.dispatchEvent(new KeyboardEvent("keydown"));
    expect(frames().length).toBe(0);
  });

  it("afterprint も操作も無ければ、時間で取り除く", async () => {
    vi.useFakeTimers();
    vi.spyOn(printer, "print").mockImplementation(opens);
    await printEmergencyKit(DATA);
    expect(frames().length).toBe(1);
    vi.advanceTimersByTime(60_000);
    expect(frames().length).toBe(0);
  });

  it("準備のあいだに取り消されたら、印刷せずに取り除く", async () => {
    const print = vi.spyOn(printer, "print").mockImplementation(() => {});
    await expect(printEmergencyKit(DATA, { cancelled: () => true })).rejects.toBeInstanceOf(PrintCancelledError);
    expect(print).not.toHaveBeenCalled();
    expect(frames().length).toBe(0);
  });

  it("準備のあいだにページを離れたら、印刷せずに取り除く", async () => {
    const print = vi.spyOn(printer, "print").mockImplementation(() => {});
    const pending = printEmergencyKit(DATA);
    window.dispatchEvent(new Event("pagehide"));
    await expect(pending).rejects.toBeInstanceOf(PrintCancelledError);
    expect(print).not.toHaveBeenCalled();
    expect(frames().length).toBe(0);
  });

  it("取り消しの合図が来たら、読み込みを待たずに紙面をその場で取り除く", async () => {
    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = "data:text/css,";
    document.head.append(link);
    try {
      const print = vi.spyOn(printer, "print").mockImplementation(() => {});
      const controller = new AbortController();
      const pending = printEmergencyKit(DATA, { signal: controller.signal });
      await vi.waitFor(() => expect(frames().length).toBe(1));
      controller.abort();
      expect(frames().length).toBe(0);
      await expect(pending).rejects.toBeInstanceOf(PrintCancelledError);
      expect(print).not.toHaveBeenCalled();
    } finally {
      link.remove();
    }
  });

  it("スタイルを読み込めなければ、印刷せずにエラーにする", async () => {
    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = "data:text/css,";
    document.head.append(link);
    try {
      const print = vi.spyOn(printer, "print").mockImplementation(() => {});
      const pending = printEmergencyKit(DATA);
      const assertion = expect(pending).rejects.toThrow("スタイルを読み込めませんでした");
      await vi.waitFor(() => expect(frames().length).toBe(1));
      frames()[0]!.contentDocument!.querySelector("link")!.dispatchEvent(new Event("error"));
      await assertion;
      expect(print).not.toHaveBeenCalled();
      expect(frames().length).toBe(0);
    } finally {
      link.remove();
    }
  });

  it("スタイルの読み込みが終わらなければ、時間で諦めて取り除く", async () => {
    vi.useFakeTimers();
    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = "data:text/css,";
    document.head.append(link);
    try {
      const print = vi.spyOn(printer, "print").mockImplementation(() => {});
      const pending = printEmergencyKit(DATA);
      const assertion = expect(pending).rejects.toThrow("時間内に終わりませんでした");
      await vi.advanceTimersByTimeAsync(15_000);
      await assertion;
      expect(print).not.toHaveBeenCalled();
      expect(frames().length).toBe(0);
    } finally {
      link.remove();
    }
  });

  it("前の iframe が残っていれば、次の印刷の前に取り除く", async () => {
    vi.spyOn(printer, "print").mockImplementation(opens);
    await printEmergencyKit(DATA);
    await printEmergencyKit({ ...DATA, secretKey: "ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-Q" });
    expect(frames().length).toBe(1);
    // 残っているのは新しい紙面で、前の紙面の片付け（の関数）は一覧から外れている。
    expect(frames()[0]!.contentDocument!.body.textContent).toContain("ZZZZZ-ZZZZZ");
    discardEmergencyKits();
    expect(frames().length).toBe(0);
  });
});

describe("印刷の画面が開かなかったとき・ロックとログアウト（#165）", () => {
  it("beforeprint が来なければ、iframe を取り除いて PrintNotOpenedError にする", async () => {
    vi.useFakeTimers();
    vi.spyOn(printer, "print").mockImplementation(() => {});
    const pending = printEmergencyKit(DATA);
    const assertion = expect(pending).rejects.toBeInstanceOf(PrintNotOpenedError);
    await vi.advanceTimersByTimeAsync(1_000);
    await assertion;
    expect(frames().length).toBe(0);
  });

  it("print() が戻ってから beforeprint が来るブラウザでは、開いたとみなす", async () => {
    vi.useFakeTimers();
    vi.spyOn(printer, "print").mockImplementation((frame) => {
      setTimeout(() => opens(frame), 200);
    });
    const pending = printEmergencyKit(DATA);
    await vi.advanceTimersByTimeAsync(200);
    await expect(pending).resolves.toBeUndefined();
    expect(frames().length).toBe(1);
  });

  it("discardEmergencyKits で、afterprint を待たずにすべて取り除く", async () => {
    vi.spyOn(printer, "print").mockImplementation(opens);
    await printEmergencyKit(DATA);
    expect(frames().length).toBe(1);
    discardEmergencyKits();
    expect(frames().length).toBe(0);
    expect(document.body.textContent).not.toContain(DATA.secretKey);
  });
});
