// 配布物に入れる第三者ライセンスの一覧（THIRD-PARTY-NOTICES.txt）を、使っている部品から作る（#120）。
//
//   bun third-party/generate.mjs --profile <名前> --out <ファイル>
//   bun third-party/generate.mjs --check            # ライセンスの検査だけ（全プロファイル）
//
// プロファイルは、配布物ごとに入る部品の組を表す（下の PROFILES）。
// - Rust の crate：cargo-about（third-party/about.toml）に、配る exe ごとの依存を数えさせる
// - npm のパッケージ：本番の依存（dependencies）だけをたどる。devDependencies は入れない
// - 配布物に同梱する Microsoft のバイナリなど、手で書く告知：third-party/static/
//
// 許すライセンスは third-party/about.toml の accepted。一覧に無いライセンスの部品が入ると、非ゼロで終わる。

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CONFIG = join(ROOT, "third-party/about.toml");
const WIN = "x86_64-pc-windows-gnu";
const LINUX = "x86_64-unknown-linux-gnu";
const WASM = "wasm32-unknown-unknown";
const PSL = "public-suffix-list.txt";
// 画面に同梱する書体の著作権の表示。npm のパッケージの LICENSE に、正しい著作権者が書かれていないため手で書く
const FONTS = "fonts.txt";

const PROFILES = {
  // MSI（serk-win-agent.exe・serk-wsl-bridge.exe・serk-approver.exe。承認の画面の npm のパッケージを埋め込む）と serk-setup.exe
  windows: {
    intro: "The Windows installer of serk (serk-<version>-x64.msi) and serk-setup.exe include the following third-party software.",
    rust: [
      { crate: "serk-win-agent", target: WIN, features: "webview-ui" },
      { crate: "serk-win-setup", target: WIN },
    ],
    npm: ["web"],
    static: ["webview2.txt", FONTS, PSL],
  },
  // WSL の CLI（serk と、同梱の serk-wsl-bridge.exe）
  "linux-cli": {
    intro: "The serk command-line tool (serk-<version>-x86_64-linux.tar.gz) includes the following third-party software.",
    rust: [
      { crate: "serk-cli", target: LINUX },
      { crate: "serk-win-agent", target: WIN },
    ],
    npm: [],
    static: [PSL],
  },
  // serk-server と、それに埋め込む WebUI（web/dist）。WebUI の本番のバンドルには serk-wasm（WASM）が入る
  server: {
    intro: "serk-server and the WebUI embedded in it include the following third-party software.",
    rust: [
      { crate: "serk-server", target: LINUX },
      { crate: "serk-wasm", target: WASM },
    ],
    npm: ["web"],
    static: [FONTS, PSL],
  },
  // Chrome 拡張（拡張の zip）。WebUI と共有するコード（web/src）の依存も、拡張のバンドルに入りうる
  extension: {
    intro: "The serk browser extension (Chrome) includes the following third-party software.",
    rust: [{ crate: "serk-wasm", target: WASM }],
    npm: ["extension", "web"],
    static: [FONTS, PSL],
  },
};

function fail(msg) {
  console.error(`generate.mjs: ${msg}`);
  process.exit(1);
}

// ---- 設定（許すライセンス） ----

function loadAccepted() {
  const toml = Bun.TOML.parse(readFileSync(CONFIG, "utf8"));
  if (!Array.isArray(toml.accepted) || toml.accepted.length === 0) fail(`${CONFIG} に accepted がありません`);
  return new Set(toml.accepted);
}

// SPDX の式（"MIT OR Apache-2.0"、"(MIT AND Zlib) OR ISC"、"Apache-2.0 WITH LLVM-exception"）を評価する。
// 許される組があれば、その組で選んだライセンスの一覧を返す。無ければ null。
function pickLicenses(expression, accepted) {
  const tokens = expression.replace(/\(/g, " ( ").replace(/\)/g, " ) ").split(/\s+/).filter(Boolean);
  let pos = 0;
  const peek = () => tokens[pos];
  const orExpr = () => {
    let left = andExpr();
    while (peek()?.toUpperCase() === "OR") {
      pos += 1;
      const right = andExpr();
      left = left ?? right; // 先に許せたほうを使う
    }
    return left;
  };
  const andExpr = () => {
    let left = term();
    while (peek()?.toUpperCase() === "AND") {
      pos += 1;
      const right = term();
      left = left && right ? [...left, ...right] : null;
    }
    return left;
  };
  const term = () => {
    const t = tokens[pos++];
    if (t === "(") {
      const inner = orExpr();
      if (tokens[pos++] !== ")") throw new Error(`閉じ括弧がありません: ${expression}`);
      return inner;
    }
    if (t === undefined) throw new Error(`式が途中で終わっています: ${expression}`);
    let id = t.replace(/\+$/, "");
    if (peek()?.toUpperCase() === "WITH") {
      pos += 1;
      id = `${id} WITH ${tokens[pos++]}`;
    }
    return accepted.has(id) ? [id] : null;
  };
  const result = orExpr();
  if (pos !== tokens.length) throw new Error(`式を読み切れません: ${expression}`);
  return result;
}

// ---- Rust（cargo-about） ----

function rustPart({ crate, target, features }) {
  const dir = join(ROOT, "crates", crate);
  const out = mkdtempSync(join(tmpdir(), "serk-about-"));
  const file = join(out, "about.json");
  const args = ["about", "generate", "--format", "json", "-c", CONFIG, "--target", target, "-o", file, "--fail", "--locked"];
  if (features) args.push("--features", features);
  const r = spawnSync("cargo", args, { cwd: dir, encoding: "utf8" });
  if (r.status !== 0) {
    rmSync(out, { recursive: true, force: true });
    fail(`cargo about が失敗しました（${crate}、${target}）:\n${r.stdout}${r.stderr}`);
  }
  const json = JSON.parse(readFileSync(file, "utf8"));
  rmSync(out, { recursive: true, force: true });
  const items = [];
  for (const lic of json.licenses) {
    for (const used of lic.used_by) {
      const pkg = used.crate;
      if (pkg.source === null) continue; // serk 自身の crate
      items.push({
        name: pkg.name,
        version: pkg.version,
        url: pkg.repository ?? "",
        licenseId: lic.id,
        text: lic.text.trim(),
      });
    }
  }
  return items;
}

// ---- npm ----

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function findPackageDir(name, fromDir, stopDir) {
  let dir = fromDir;
  for (;;) {
    const candidate = join(dir, "node_modules", name);
    if (existsSync(join(candidate, "package.json"))) return candidate;
    if (dir === stopDir || dirname(dir) === dir) return null;
    dir = dirname(dir);
  }
}

function licenseExpression(pkg) {
  if (typeof pkg.license === "string") return pkg.license;
  if (pkg.license && typeof pkg.license.type === "string") return pkg.license.type;
  if (Array.isArray(pkg.licenses)) return pkg.licenses.map((l) => l.type).join(" OR ");
  return null;
}

function licenseText(dir) {
  const files = readdirSync(dir)
    .filter((f) => /^(licen[sc]e|copying|notice)(\..*)?$/i.test(f))
    .sort();
  const texts = files.map((f) => readFileSync(join(dir, f), "utf8").trim()).filter(Boolean);
  return texts.join("\n\n");
}

// バンドルにコードが入る devDependencies（ビルドの道具が出力に書き込むもの）。そのパッケージだけを数え、依存はたどらない。
// 出力を見て確かめた：Tailwind の preflight（CSS）、WXT の content script のランタイム、Vite の modulepreload の polyfill、
// rolldown の CommonJS の読み込みのランタイム、@wxt-dev/browser の browser と chrome の切り替え（拡張の content script と background）
// 一覧は third-party/bundled-dev.json に置き、脆弱性の検査（scripts/bun-audit.mjs）も同じ一覧を本番の依存として扱う
const BUNDLED_DEV = readJson(join(ROOT, "third-party", "bundled-dev.json"));

const MIT_TEXT = (author) => `MIT License

Copyright (c) ${author}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.`;

function npmPart(project, accepted, problems) {
  const projectDir = join(ROOT, project);
  const root = readJson(join(projectDir, "package.json"));
  if (!existsSync(join(projectDir, "node_modules"))) fail(`${project}/node_modules がありません。bun install --frozen-lockfile を先に流してください`);
  const seen = new Map();
  const queue = Object.keys(root.dependencies ?? {}).map((name) => ({ name, from: projectDir }));
  for (const name of BUNDLED_DEV[project] ?? []) queue.push({ name, from: projectDir, shallow: true });
  while (queue.length > 0) {
    const { name, from, shallow } = queue.shift();
    const dir = findPackageDir(name, from, projectDir);
    if (!dir) {
      // 入れられなかった任意の依存（別の OS 向けのバイナリなど）は数えない。本番の依存が見つからないときは落とす
      if (from === projectDir) problems.push(`${project}: ${name} が node_modules にありません`);
      continue;
    }
    if (seen.has(dir)) continue;
    const pkg = readJson(join(dir, "package.json"));
    seen.set(dir, pkg);
    if (shallow) continue;
    const next = { ...pkg.dependencies, ...pkg.optionalDependencies };
    for (const dep of Object.keys(next)) queue.push({ name: dep, from: dir });
    for (const dep of Object.keys(pkg.peerDependencies ?? {})) {
      if (pkg.peerDependenciesMeta?.[dep]?.optional) continue;
      queue.push({ name: dep, from: dir });
    }
  }
  const items = [];
  for (const [dir, pkg] of seen) {
    const label = `${pkg.name}@${pkg.version}`;
    const expression = licenseExpression(pkg);
    if (!expression) {
      problems.push(`${project}: ${label} にライセンスの記載がありません`);
      continue;
    }
    let picked;
    try {
      picked = pickLicenses(expression, accepted);
    } catch (e) {
      problems.push(`${project}: ${label} のライセンス（${expression}）を読めません: ${e.message}`);
      continue;
    }
    if (!picked) {
      problems.push(`${project}: ${label} のライセンス（${expression}）は許していません`);
      continue;
    }
    let text = licenseText(dir);
    // ライセンスのファイルを同梱しない MIT のパッケージ（wxt など）は、package.json の著者名で標準の MIT の文を作る
    if (!text && picked.length === 1 && picked[0] === "MIT") {
      const author = typeof pkg.author === "string" ? pkg.author.replace(/\s*[<(].*$/, "") : pkg.author?.name;
      if (author) text = `${MIT_TEXT(author)}\n\n(The package does not ship a license file; this text is generated from its package.json.)`;
    }
    if (!text) {
      problems.push(`${project}: ${label} にライセンスのファイルがありません`);
      continue;
    }
    const url = typeof pkg.repository === "string" ? pkg.repository : (pkg.repository?.url ?? pkg.homepage ?? "");
    items.push({ name: pkg.name, version: pkg.version, url, licenseId: picked.join(" AND "), text });
  }
  return items;
}

// ---- 出力 ----

function group(items) {
  // ライセンスの本文ごとにまとめる（著作権の行が違えば別の項目になる）
  const byText = new Map();
  for (const it of items) {
    const key = `${it.licenseId}\n${it.text}`;
    if (!byText.has(key)) byText.set(key, { licenseId: it.licenseId, text: it.text, packages: new Map() });
    byText.get(key).packages.set(`${it.name}@${it.version}`, it);
  }
  return [...byText.values()].sort(
    (a, b) => a.licenseId.localeCompare(b.licenseId) || [...a.packages.keys()][0].localeCompare([...b.packages.keys()][0]),
  );
}

const RULE = "-".repeat(78);

function renderSection(title, items) {
  const groups = group(items);
  const count = new Set(items.map((i) => `${i.name}@${i.version}`)).size;
  const lines = [`${title} (${count})`, "=".repeat(78), ""];
  for (const g of groups) {
    lines.push(RULE, `License: ${g.licenseId}`, "", "Used by:");
    for (const key of [...g.packages.keys()].sort()) {
      const p = g.packages.get(key);
      lines.push(`  ${key}${p.url ? `  ${p.url.replace(/^git\+/, "").replace(/\.git$/, "")}` : ""}`);
    }
    lines.push("", g.text, "");
  }
  return lines.join("\n");
}

function build(profileName, accepted, problems) {
  const profile = PROFILES[profileName];
  const rust = profile.rust.flatMap((p) => rustPart(p));
  const npm = profile.npm.flatMap((p) => npmPart(p, accepted, problems));
  const parts = [
    "serk - third-party notices",
    "",
    `${profile.intro} serk itself is licensed under the Apache License 2.0 (see LICENSE in the source repository).`,
    "",
    "This file is generated from the dependencies of this build (third-party/generate.mjs). Do not edit it by hand.",
    "",
  ];
  for (const name of profile.static) {
    parts.push(RULE, "", readFileSync(join(ROOT, "third-party/static", name), "utf8").trimEnd(), "");
  }
  if (rust.length > 0) parts.push("", renderSection("Rust crates", rust));
  if (npm.length > 0) parts.push("", renderSection("npm packages", npm));
  return `${parts.join("\n").replace(/\n{3,}/g, "\n\n").trimEnd()}\n`;
}

const argv = process.argv.slice(2);
const opt = (name) => {
  const i = argv.indexOf(name);
  return i === -1 ? undefined : argv[i + 1];
};
const accepted = loadAccepted();
const problems = [];

if (argv.includes("--check")) {
  for (const name of Object.keys(PROFILES)) {
    build(name, accepted, problems);
    console.log(`ok: ${name}`);
  }
} else {
  const profile = opt("--profile");
  const out = opt("--out");
  if (!profile || !PROFILES[profile]) fail(`--profile は ${Object.keys(PROFILES).join("・")} のどれかです`);
  if (!out) fail("--out が要ります");
  const text = build(profile, accepted, problems);
  if (problems.length === 0) {
    mkdirSync(dirname(resolve(out)), { recursive: true });
    writeFileSync(out, text);
    console.log(`wrote ${out}（${text.length} bytes）`);
  }
}

if (problems.length > 0) {
  console.error(["許していない、または確かめられない部品があります:", ...[...new Set(problems)].map((p) => `  - ${p}`)].join("\n"));
  process.exit(1);
}
