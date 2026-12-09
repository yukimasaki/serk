import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { FieldRow } from "./ItemDetail";

const url = (value: string) => ({ name: "url", value, type: "url", protected: false });

describe("FieldRow の URL", () => {
  it("値があれば、リンクにする", () => {
    render(<FieldRow field={url("https://example.com")} />);
    expect(screen.getByRole("link", { name: "https://example.com" })).toHaveAttribute("href", "https://example.com");
  });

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
    expect(screen.getByRole("button", { name: "passwordを非表示" })).toHaveAttribute("aria-pressed", "true");
    expect(inAttributes(container, "s3cret-value")).toBe(false);

    fireEvent.click(screen.getByRole("button", { name: "passwordを非表示" }));
    expect(screen.queryByText("s3cret-value")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "passwordをコピー" })).toBeInTheDocument();
  });
});
