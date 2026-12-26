import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

describe("同梱する書体", () => {
  it("fonts.css が指すファイルがすべてあり、外の URL を指していない", () => {
    const css = readFileSync(join(import.meta.dirname, "fonts.css"), "utf8");
    const urls = [...css.matchAll(/url\("([^"]+)"\)/g)].map((m) => m[1]!);
    expect(urls).toHaveLength(12);
    for (const url of urls) {
      expect(url).toMatch(/^\.\.\/.+\.woff2$/);
      expect(existsSync(join(import.meta.dirname, url)), url).toBe(true);
    }
  });
});
