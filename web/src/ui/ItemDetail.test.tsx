import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clipboardGuard } from "../lib/clipboard";
import { FieldRow } from "./ItemDetail";

const url = (value: string) => ({ name: "url", value, type: "url", protected: false });

describe("FieldRow の URL", () => {
  it("値があれば、リンクにする", () => {
    render(<FieldRow field={url("https://example.com")} />);
    expect(screen.getByRole("link", { name: "https://example.com" })).toHaveAttribute("href", "https://example.com/");
  });

  it.each(["ms-settings:privacy", "javascript:alert(1)", "file:///etc/hosts", "example.com"])(
    "http・https 以外の %s はリンクにせず、文字で出す（#221）",
    (value) => {
      const { container } = render(<FieldRow field={url(value)} />);
      expect(container.querySelector("a")).toBeNull();
      expect(screen.getByText(value)).toBeInTheDocument();
    },
  );

  it("値が空なら、リンクにしない", () => {
    const { container } = render(<FieldRow field={url("")} />);
    expect(container.querySelector("a")).toBeNull();
  });
});

describe("FieldRow の秘密の値", () => {
  const secret = { name: "password", value: "s3cret-value", type: "hidden", protected: true };

  /** DOM のどの属性にも値が入っていないか */
  const inAttributes = (root: Element, value: string) =>
    [root, ...root.querySelectorAll("*")].some((el) => [...el.attributes].some((a) => a.value.includes(value)));

  it("伏せ字で出し、［表示］で文字にし、［非表示］で戻す。値は属性に入れない", async () => {
    const { container } = render(<FieldRow field={secret} />);
    expect(screen.queryByText("s3cret-value")).not.toBeInTheDocument();
    expect(inAttributes(container, "s3cret-value")).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "passwordを表示" }));
    expect(screen.getByText("s3cret-value")).toBeInTheDocument();
    expect(inAttributes(container, "s3cret-value")).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "passwordを非表示" }));
    expect(screen.queryByText("s3cret-value")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "passwordをコピー" })).toBeInTheDocument();
  });
});

describe("FieldRow のカード", () => {
  afterEach(() => vi.restoreAllMocks());

  it("カード番号とセキュリティコードは伏せ字で出し、［表示］で文字にし、伏せたままコピーできる", async () => {
    const copy = vi.spyOn(clipboardGuard, "copy").mockResolvedValue(undefined);
    const inAttributes = (root: Element, value: string) =>
      [root, ...root.querySelectorAll("*")].some((el) => [...el.attributes].some((a) => a.value.includes(value)));
    const { container } = render(
      <FieldRow field={{ name: "number", value: "4111111111111111", type: "hidden", protected: false }} />,
    );
    expect(screen.getByRole("button", { name: "numberを表示" })).toBeInTheDocument();
    expect(container.textContent).not.toContain("4111");
    expect(inAttributes(container, "4111")).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "numberを表示" }));
    expect(screen.getByText("4111111111111111")).toBeInTheDocument();
    expect(inAttributes(container, "4111")).toBe(false);

    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "numberをコピー" }));
    });
    expect(copy).toHaveBeenCalledWith("4111111111111111", expect.any(Number));
  });
});

describe("FieldRow のワンタイムパスワード", () => {
  // RFC 6238 の付録 B の SHA-1 のセットアップキー（ASCII の 12345678901234567890 を Base32 にしたもの）
  const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  const otp = (value: string) => ({ name: "otp", value, type: "totp", protected: false });
  const inAttributes = (root: Element, value: string) =>
    [root, ...root.querySelectorAll("*")].some((el) => [...el.attributes].some((a) => a.value.includes(value)));

  beforeEach(() => {
    vi.useFakeTimers();
    // 59 秒：RFC 6238 の 8 桁 94287082 の下 6 桁、残り 1 秒
    vi.setSystemTime(59_000);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("今のコードと残りの秒数を出し、秒が替わると更新する。セットアップキーは出さない", () => {
    const { container } = render(<FieldRow field={otp(seed)} otp />);
    expect(screen.getByText("287 082")).toBeInTheDocument();
    expect(screen.getByText("残り 1 秒")).toBeInTheDocument();
    expect(container.textContent).not.toContain(seed);
    expect(inAttributes(container, seed)).toBe(false);
    expect(inAttributes(container, "287082")).toBe(false);

    // 60 秒で次のコード（RFC の 2 つめの区間）に替わり、残りは 30 秒に戻る
    act(() => vi.advanceTimersByTime(1010));
    expect(screen.queryByText("287 082")).not.toBeInTheDocument();
    expect(screen.getByText("残り 30 秒")).toBeInTheDocument();
  });

  it("otpauth:// の URI の桁数と間隔を読む", () => {
    vi.setSystemTime(1_111_111_109_000);
    render(<FieldRow field={otp(`otpauth://totp/x?secret=${seed}&digits=8&period=30`)} otp />);
    expect(screen.getByText("0708 1804")).toBeInTheDocument();
  });

  it("［コピー］で区切りの無いコードをコピーする", async () => {
    const copy = vi.spyOn(clipboardGuard, "copy").mockResolvedValue(undefined);
    render(<FieldRow field={otp(seed)} otp />);
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "otpをコピー" }));
    });
    expect(copy).toHaveBeenCalledWith("287082", expect.any(Number));
  });

  it("セットアップキーは伏せたままコピーでき、［表示］で出して［非表示］で戻す", async () => {
    const copy = vi.spyOn(clipboardGuard, "copy").mockResolvedValue(undefined);
    const { container } = render(<FieldRow field={otp(seed)} otp />);
    expect(screen.getByText("••••••••")).toBeInTheDocument();
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "otpのセットアップキーをコピー" }));
    });
    expect(copy).toHaveBeenCalledWith(seed, expect.any(Number));
    expect(container.textContent).not.toContain(seed);

    fireEvent.click(screen.getByRole("button", { name: "otpのセットアップキーを表示" }));
    expect(screen.getByText(seed)).toBeInTheDocument();
    expect(inAttributes(container, seed)).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "otpのセットアップキーを非表示" }));
    expect(screen.queryByText(seed)).not.toBeInTheDocument();
    expect(screen.getByText("••••••••")).toBeInTheDocument();
  });

  it("読めない値は、値を含まない理由の文を出し、コードのコピーを出さない", () => {
    const value = "not-a-key-0189";
    const { container } = render(<FieldRow field={otp(value)} otp />);
    expect(
      screen.getByText("ワンタイムパスワードのセットアップキーを読めません（Base32 ではない文字があります）"),
    ).toBeInTheDocument();
    expect(container.textContent).not.toContain("not-a-key");
    expect(inAttributes(container, "not-a-key")).toBe(false);
    expect(screen.queryByRole("button", { name: "otpをコピー" })).not.toBeInTheDocument();
  });

  it("理由の文は値ごとに替わる（短すぎる値）", () => {
    render(<FieldRow field={otp("JBSWY3DP")} otp />);
    expect(
      screen.getByText("ワンタイムパスワードのセットアップキーを読めません（セットアップキーが Base32 で 16 文字より短いです）"),
    ).toBeInTheDocument();
  });

  it("履歴の版（otp なし）では、今までどおり伏せ字で出す", () => {
    const { container } = render(<FieldRow field={otp(seed)} />);
    expect(screen.queryByText("287 082")).not.toBeInTheDocument();
    expect(container.textContent).not.toContain(seed);
    expect(screen.getByRole("button", { name: "otpを表示" })).toBeInTheDocument();
  });
});
