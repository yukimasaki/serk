import { render, screen } from "@testing-library/react";
import { VaultBackdrop, VaultDock, VaultId, VaultMark, type VaultMarkState, VerificationCode, VerificationCodeBand } from ".";

const ID = "Zx5g1IYGEbFNJo52OPh7YQ";

describe("Vault の図形の部品", () => {
  it("同じ Vault を何個並べても SVG の id が重ならず、参照先がすべてある", () => {
    const { container } = render(
      <>
        <VaultDock vaultId={ID} size={52} />
        <VaultDock vaultId={ID} size={52} state="adding" />
        <VaultMark vaultId={ID} size={24} />
        <VaultBackdrop vaultId={ID} />
      </>,
    );
    const ids = [...container.querySelectorAll("[id]")].map((el) => el.id);
    expect(ids.length).toBeGreaterThan(0);
    expect(new Set(ids).size).toBe(ids.length);
    const refs = [...container.innerHTML.matchAll(/url\(#([^)]+)\)/g)].map((m) => m[1]);
    expect(refs.length).toBeGreaterThan(0);
    for (const ref of refs) expect(ids).toContain(ref);
  });

  it.each<[VaultMarkState, string, string]>([
    ["seated", "0px", "0"],
    ["adding", "9px -9px", "14"],
    ["removing", "9px 9px", "14"],
  ])("溝に載った図形の %s の位置", (state, translate, height) => {
    const { container } = render(<VaultDock vaultId={ID} size={52} state={state} />);
    const mark = container.querySelector<HTMLElement>(".brand-mark")!;
    expect(mark.dataset.state).toBe(state);
    expect(mark.style.getPropertyValue("translate")).toBe(translate);
    expect(mark.style.getPropertyValue("--brand-h")).toBe(height);
  });
});

describe("Vault ID の枠", () => {
  it("4 文字ごとに分け、空白の文字を入れない。読み上げには区切らない ID を渡す", () => {
    const { container } = render(<VaultId vaultId={ID} />);
    const groups = [...container.querySelectorAll(".brand-vault-id-group")];
    expect(groups.map((g) => g.textContent)).toEqual(["Zx5g", "1IYG", "EbFN", "Jo52", "OPh7", "YQ"]);
    expect(container.querySelector("[aria-hidden]")?.textContent).toBe(ID);
    expect(screen.getByText(`Vault ID ${ID}`)).toBeInTheDocument();
  });

  it("128 文字の ID も省略しない", () => {
    const long = "aB3-_".repeat(26).slice(0, 128);
    const { container } = render(<VaultId vaultId={long} />);
    expect(container.querySelector("[aria-hidden]")?.textContent).toBe(long);
  });
});

describe("確認コード", () => {
  it("帯に見出しとコードを出す", () => {
    render(<VerificationCodeBand code="d19b f3f0 8278 2c87" />);
    expect(screen.getByText("確認コード")).toBeInTheDocument();
    expect(screen.getByText("d19b f3f0 8278 2c87")).toBeInTheDocument();
  });

  it("2 行に分けても、コードの文字は変わらない", () => {
    const { container } = render(<VerificationCode code="d19b f3f0 8278 2c87" lines={2} />);
    expect(container.querySelectorAll("br")).toHaveLength(1);
    expect(container.textContent).toBe("d19b f3f0 8278 2c87");
  });
});
