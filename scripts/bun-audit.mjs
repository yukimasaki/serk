#!/usr/bin/env bun
// npm 系の依存（bun.lock）の既知の脆弱性を調べる（#156）。
//
//   bun scripts/bun-audit.mjs <web|extension>
//
// - 配布物に入る依存：重さに関係なく、1 件でもあれば失敗する。本番の依存（bun audit --prod が数えるもの）と、
//   コードがバンドルに入る開発用の依存（third-party/bundled-dev.json）がこれに当たる
// - それ以外の開発用の依存：high と critical は失敗、moderate と low は警告だけにする
// - bun audit そのものが失敗したとき（レジストリに届かないなど）は、脆弱性とは別のメッセージで失敗する
//
// 無視する advisory は scripts/bun-audit-ignore.txt に、理由と一緒に書く。
// bun audit の --json は --ignore を見ず、重さを分けずに終了コード 1 を返すので、判定はここで行う。
// 終了コードが 0 か 1 で、出力が JSON として読めたときだけ、監査ができたとみなす。

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const project = process.argv[2];
if (!project) {
  console.error("使い方：bun scripts/bun-audit.mjs <web|extension>");
  process.exit(2);
}
const projectDir = join(ROOT, project);
const inActions = Boolean(process.env.GITHUB_ACTIONS);

function configError(message) {
  console.error(message);
  if (inActions) console.log(`::error title=bun audit（${project}）::${message}`);
  process.exit(2);
}

// 1 行に 1 つ、「GHSA の ID（か数字の ID）  # 理由」。理由の無い行と、形の違う行は設定の誤りとして止める
function readIgnores() {
  const file = join(ROOT, "scripts", "bun-audit-ignore.txt");
  if (!existsSync(file)) return new Set();
  const ids = new Set();
  readFileSync(file, "utf8")
    .split("\n")
    .forEach((line, i) => {
      const text = line.trim();
      if (text === "" || text.startsWith("#")) return;
      const m = /^(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|[0-9]+)\s+#\s*(\S.*)$/i.exec(text);
      if (!m) {
        configError(`scripts/bun-audit-ignore.txt の ${i + 1} 行目：「GHSA の ID  # 理由」の形で書いてください（理由が要ります）`);
      }
      ids.add(m[1]);
    });
  return ids;
}

const SEVERITIES = new Set(["low", "moderate", "high", "critical"]);

// 判定に要る形（パッケージごとに advisory の配列があり、どれにも ID と既知の重さがある）かを確かめる
function isAuditResult(parsed) {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return false;
  return Object.values(parsed).every(
    (list) =>
      Array.isArray(list) &&
      list.every(
        (a) =>
          a !== null &&
          typeof a === "object" &&
          (typeof a.id === "number" || typeof a.id === "string") &&
          SEVERITIES.has(a.severity),
      ),
  );
}

function audit(extraArgs) {
  const r = spawnSync("bun", ["audit", "--json", ...extraArgs], {
    cwd: projectDir,
    encoding: "utf8",
    timeout: 5 * 60 * 1000,
  });
  let parsed = null;
  if (r.status === 0 || r.status === 1) {
    try {
      parsed = JSON.parse(r.stdout);
    } catch {
      parsed = null;
    }
  }
  if (!isAuditResult(parsed)) {
    const why = r.error
      ? String(r.error.message)
      : parsed === null
        ? `終了コード ${r.status}`
        : "応答の形が想定と違う（ID か重さが無い）";
    const cmd = ["bun audit", ...extraArgs].join(" ");
    console.error(`${cmd} そのものが失敗しました（${why}）。脆弱性の有無は分かっていません`);
    if (r.stderr) console.error(r.stderr.trim());
    if (inActions) {
      console.log(`::error title=bun audit（${project}）::bun audit そのものが失敗しました（${why}）。脆弱性の有無を確かめられていません`);
    }
    process.exit(2);
  }
  return parsed;
}

function advisoryIds(a) {
  const ids = [String(a.id)];
  const m = /GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}/i.exec(a.url ?? "");
  if (m) ids.push(m[0]);
  return ids;
}

const ignores = readIgnores();
const all = audit([]);
const prod = audit(["--prod"]);
const bundledDev = JSON.parse(readFileSync(join(ROOT, "third-party", "bundled-dev.json"), "utf8"))[project] ?? [];
// 同じパッケージの別の版が本番と開発用の両方にあると、パッケージの名前だけでは分けられないので、
// 本番の依存は、パッケージの名前と advisory の ID の組で照らす
const prodKeys = new Set(Object.entries(prod).flatMap(([pkg, list]) => list.map((a) => `${pkg}\0${a.id}`)));
const isShipped = (pkg, a) => bundledDev.includes(pkg) || prodKeys.has(`${pkg}\0${a.id}`);

// 2 回の問い合わせのあいだに advisory が増えることもあるので、本番の依存だけに出たものも判定に入れる
const found = new Map();
for (const result of [all, prod]) {
  for (const [pkg, list] of Object.entries(result)) {
    const byId = found.get(pkg) ?? new Map();
    for (const a of list) byId.set(a.id, a);
    found.set(pkg, byId);
  }
}

const failures = [];
const warnings = [];
let ignored = 0;
for (const [pkg, byId] of found) {
  const advisories = [...byId.values()];
  for (const a of advisories) {
    if (advisoryIds(a).some((id) => ignores.has(id))) {
      ignored++;
      continue;
    }
    const line = `${pkg}：${a.severity}：${a.title}（${a.vulnerable_versions}）${a.url}`;
    if (isShipped(pkg, a)) failures.push(`配布物に入る依存 ${line}`);
    else if (a.severity === "high" || a.severity === "critical") failures.push(`開発用の依存 ${line}`);
    else warnings.push(`開発用の依存 ${line}`);
  }
}

console.log(`${project}：${found.size} 個のパッケージに advisory（無視 ${ignored} 件、失敗 ${failures.length} 件、警告 ${warnings.length} 件）`);
for (const f of failures) {
  console.log(`失敗：${f}`);
  if (inActions) console.log(`::error title=bun audit（${project}）::${f}`);
}
for (const w of warnings) {
  console.log(`警告：${w}`);
  if (inActions) console.log(`::warning title=bun audit（${project}）::${w}`);
}
if (failures.length > 0) {
  console.log("直し方：bun audit fix で上げられるか試す。上げられず影響も無いなら、理由を付けて scripts/bun-audit-ignore.txt に書く");
  process.exit(1);
}
