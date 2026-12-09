import { render, screen } from "@testing-library/react";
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
