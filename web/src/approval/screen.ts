// 承認の画面の組み立て（#149）。Rust の `show`（見出しと「名前: 値」の行）から、短い見出し・呼び出し元から
// Vault へのつながり・1 文・畳んだ［詳細］を作る。
//
// - 1 文には、Windows 側で確かめた値と、承認する操作そのもの（Vault・操作・鍵の数）だけを書く。WSL 側の
//   申告（コマンド、理由、WSL 側の pid）は［詳細］の中に「申告」の印を付けて出す。接続元が WSL の
//   プログラムか、ブラウザ拡張のネイティブホストかは、Windows 側では確かめていない（パイプの相手は
//   同じユーザーのプロセスであることと PID だけを確かめる。ADR 0011・ADR 0014 の 7）ので、1 文の主語は
//   「プログラム」にする
// - 行は全部［詳細］に残す（1 文と重なる Vault・操作の行だけを除く）。知らない形の見出しは、今までの
//   表のまま全部を出す（`kind: "table"`）
// - Rust の書き方（engine.rs の `vault_lines`・`device_lines`・`forget_prompt_text`・`caller_lines`・
//   `ConfirmText::unlock`・`ConfirmText::extension_unlock`）を変えたら、ここも直す。見本は
//   screens.fixture.json（Rust のテストが書き出し、食い違えば落ちる）
// - 高機密の判定（`isSensitive`）と表への分け方（`groupRows`）は body.ts のまま使う

import { type BodyRow, groupRows, isSensitive, isVaultRow, parseRow, vaultLabels } from "./body";

/** 1 文の一部。`strong` は太字、`mark` は高機密の琥珀の印、`code` は等幅（ID）、`vaults` は Vault の ID と名前の並び。 */
export type Segment = { text: string; strong?: boolean; mark?: boolean; code?: boolean; vaults?: boolean };

/** ［詳細］の 1 行。`tag` は値の出どころ（WSL 側の申告か、Windows 側で確かめたか）。 */
export type DetailRow = {
  label: string;
  value: string;
  tag?: "declared" | "verified";
  /** 値を等幅で出す（コマンド、ID）。 */
  code?: boolean;
  /** Vault の ID と名前の並び。 */
  vaults?: boolean;
};

/** つながりの右のアイコン（左の呼び出し元は、確かめていないので、どの画面でも汎用のアイコン）。 */
export type Flow = { target: "vault" | "key" };

export type Screen =
  | {
      kind: "flow";
      heading: string;
      sensitive: boolean;
      flow: Flow;
      sentence: Segment[];
      /** 拡張の解錠の受取先の指紋（畳まない）。 */
      fingerprint: string | null;
      /** 拡張の解錠で、拡張が申告したサーバとアカウントの行（畳まない。#368）。 */
      peer: DetailRow[] | null;
      details: DetailRow[];
      /** 時間付きの承認の範囲の 1 行。 */
      scope: string | null;
      /** 畳まずに出す、取り違えると困る結果（拡張の解錠で常駐エージェントも解錠すること）。 */
      notice: Segment[] | null;
    }
  | {
      kind: "table";
      heading: string;
      sensitive: boolean;
      groups: BodyRow[][];
      /** 拡張に出す相手（サーバとアカウント）の行があるので、開いた直後に見えるよう行を詰める（#368）。 */
      dense: boolean;
    };

export type ShowView = { heading: string; lines: readonly string[] };

const SUBJECT = "プログラム";
const CALLER = "呼び出し元（WSL 側の申告・未確認）";
const INTENT = "理由（申告）";
const PEER = "接続元（Windows 側で確認）";
const FINGERPRINT = "受取先の指紋";
const PEER_LABELS = ["要求されたサーバ", "要求されたアカウント ID"];
/** ポリシーの画面の、拡張に出す相手の行（engine.rs の `account_lines`）。 */
export const isPeerLabel = (label: string) => label === "サーバ" || label === "アカウント ID";
/** この長さを超える相手の値は、いつもの組み方では、開いた直後に末尾まで見えない。 */
const LONG_PEER_CHARS = 80;
export const isLongPeer = (peer: DetailRow[] | null) => peer?.some((r) => r.value.length > LONG_PEER_CHARS) ?? false;
const UNLOCK_AGENT_TOO = "常駐エージェントも解錠します";

type Field = { label: string; value: string };

/** 行を「名前: 値」と文に分け、時間付きの範囲の行（「［…］を選ぶと: …」）を抜き出す。 */
function split(lines: readonly string[]): { fields: Field[]; texts: string[]; scope: string | null } {
  const fields: Field[] = [];
  const texts: string[] = [];
  let scope: string | null = null;
  for (const line of lines) {
    if (line.trim() === "") {
      continue;
    }
    const row = parseRow(line);
    if (row.kind === "text") {
      texts.push(row.text);
    } else if (row.label.startsWith("［") && row.label.endsWith("を選ぶと")) {
      // 「［5 分間承認］を選ぶと: 5 分間、この Vault の…」の値の頭の時間は、ボタンの名前と重なるので外す
      const duration = /^［(.+)承認］を選ぶと$/.exec(row.label)?.[1];
      const value =
        duration !== undefined && row.value.startsWith(`${duration}、`)
          ? row.value.slice(duration.length + 1)
          : row.value;
      scope = `${row.label}: ${value}`;
    } else {
      fields.push({ label: row.label, value: row.value });
    }
  }
  return { fields, texts, scope };
}

/** 呼び出し元・理由・接続元の行を［詳細］の行にする。ほかの行はそのまま。 */
function detailOf(f: Field, codeLabels: readonly string[]): DetailRow[] {
  switch (f.label) {
    case CALLER:
      // `pid N / コマンド` のように、申告の pid とコマンドを連結した 1 行（engine.rs の caller_lines）。連結した
      // あとでは分けられない（コマンドが pid の表記に見えることもある）ので、1 行のまま出す
      return [{ label: "呼び出し元", value: f.value, tag: "declared", code: !f.value.startsWith("不明") }];
    case INTENT:
      return [{ label: "理由", value: f.value, tag: "declared" }];
    case PEER:
      return [{ label: "接続元", value: f.value, tag: "verified" }];
    default:
      return [{ label: f.label, value: f.value, code: codeLabels.includes(f.label), ...(isVaultRow(f.label) && { vaults: true }) }];
  }
}

/** 呼び出し元・理由・接続元は、そのほかの行のあとに、この順で並べる。 */
function details(fields: Field[], skip: readonly string[], codeLabels: readonly string[]): DetailRow[] {
  const order = (f: Field) => [CALLER, INTENT, PEER].indexOf(f.label);
  const own = fields.filter((f) => !skip.includes(f.label) && order(f) < 0);
  const caller = fields.filter((f) => order(f) >= 0).sort((a, b) => order(a) - order(b));
  // 申告（コマンド・理由）を先に、確かめた接続元を最後に
  return [...caller.filter((f) => f.label !== PEER), ...own, ...caller.filter((f) => f.label === PEER)].flatMap(
    (f) => detailOf(f, codeLabels),
  );
}

const value = (fields: Field[], label: string) => fields.find((f) => f.label === label)?.value;

/** 画面の形を決める。 */
export function screenOf(view: ShowView): Screen {
  const sensitive = isSensitive(view.heading);
  const { fields, texts, scope } = split(view.lines);
  const table = (): Screen => ({
    kind: "table",
    heading: view.heading,
    sensitive,
    groups: groupRows(view.lines),
    dense: fields.some((f) => isPeerLabel(f.label)),
  });

  // Vault の操作（engine.rs の vault_lines）：「(高機密 )Vault の(種別の)操作を承認しますか」
  const vault = /^(?:高機密 )?Vault の(.+)を承認しますか$/.exec(view.heading);
  if (vault?.[1] !== undefined && texts.length === 0) {
    const what = vault[1];
    const name = value(fields, "Vault");
    const op = value(fields, "操作");
    if (name === undefined) {
      return table();
    }
    // 「アイテムの読み取り」なら見出しは「読み取りの承認」。「鍵の保存」はそのまま
    const short = op !== undefined && what.endsWith(op) ? op : what;
    const skip = ["Vault", ...(op !== undefined && what.endsWith(op) ? ["操作"] : [])];
    // 「アイテムの読み取り」の「アイテム」（engine.rs の record_kind の名前）。アイテムの行の名前と同じ
    const kind = op !== undefined && what.endsWith(`の${op}`) ? what.slice(0, -(op.length + 1)) : undefined;
    const item = kind !== undefined ? fields.find((f) => f.label === kind) : undefined;
    const key = value(fields, "鍵");
    const policy = value(fields, "ポリシー");
    return {
      kind: "flow",
      heading: `${short}の承認`,
      sensitive,
      flow: { target: "vault" },
      // 今回のみの承認はアイテムごとに効くので、アイテムの ID（承認の対象。申告ではない）も 1 文に出す
      sentence: [
        { text: `${SUBJECT}が ` },
        { text: name, vaults: true, ...(sensitive && { mark: true }) },
        ...(item !== undefined
          ? [{ text: ` の${kind} ` }, { text: item.value, strong: true, code: true }, { text: ` の${op ?? what}を要求しています` }]
          : key !== undefined && what.startsWith("鍵の")
            ? // 鍵の保存は、保存先が鍵の ID（Vault の作成世代と鍵の世代を含む）で決まるので、ID も出す
              [{ text: " の鍵 " }, { text: key, strong: true, code: true }, { text: ` の${what.slice(2)}を要求しています` }]
            : [{ text: ` の${what}を要求しています` }]),
      ],
      fingerprint: null,
      peer: null,
      // アイテムと鍵の ID は、1 文に出したうえで［詳細］にも残す
      details: details(fields, [...skip, ...(policy !== undefined ? ["ポリシー"] : [])], ["アイテム", "鍵"]),
      scope,
      // ポリシーが未承認なら、Vault の名前はまだ承認していないポリシーのもの。［詳細］に畳まずに出す
      notice: policy !== undefined ? [{ text: `ポリシー: ${policy}` }] : null,
    };
  }

  // CLI の端末鍵の操作（engine.rs の device_lines）：「端末鍵…を承認しますか」
  const device = /^(端末鍵.+)を承認しますか$/.exec(view.heading);
  if (device?.[1] !== undefined && texts.length === 0) {
    const what = device[1];
    const op = value(fields, "操作");
    const id = value(fields, "端末鍵の ID");
    const target = value(fields, "対象");
    // 端末鍵の保存は、保存先が鍵の ID で決まる（端末鍵の ID は所属先）ので、鍵の ID も出す
    const key = value(fields, "鍵");
    return {
      kind: "flow",
      heading: `${what}の承認`,
      sensitive,
      flow: { target: "key" },
      // 時間付きの承認は端末鍵の ID ごとに効くので、どのアカウントの端末鍵かを 1 文に出す
      // 同じ端末鍵で何を扱うか（Secret Key か Vault の名前の一覧か）も見分けられるよう、対象も出す
      sentence: [
        { text: `${SUBJECT}が ` },
        ...(id !== undefined ? [{ text: id, strong: true, code: true }, { text: ` の${what}` }] : [{ text: what, strong: true }]),
        ...(target !== undefined ? [{ text: "（" }, { text: target, strong: true }, { text: "）" }] : []),
        ...(key !== undefined ? [{ text: "（鍵 " }, { text: key, strong: true, code: true }, { text: "）" }] : []),
        { text: id !== undefined && target === undefined && key === undefined ? " を要求しています" : "を要求しています" },
      ],
      fingerprint: null,
      peer: null,
      details: details(
        fields,
        [...(op !== undefined && what.endsWith(op) ? ["操作"] : [])],
        ["端末鍵の ID", "鍵"],
      ),
      scope,
      notice: null,
    };
  }

  // 預けた鍵の削除（engine.rs の forget_prompt_text）
  if (view.heading === "預けた鍵の削除を承認しますか" && texts.length === 0) {
    const count = value(fields, "消す鍵の数");
    const guarded = value(fields, "承認が要る Vault");
    const keys = value(fields, "鍵");
    if (count === undefined) {
      return table();
    }
    return {
      kind: "flow",
      heading: "鍵の削除の承認",
      sensitive,
      flow: { target: "key" },
      // 件数と鍵の指定（ID か「… で始まるもの」）を先に出す。承認が要る Vault の一覧は、長くなり得るので下の行
      sentence: [
        { text: `${SUBJECT}が 鍵 ` },
        { text: `${count} 件`, strong: true },
        ...(keys !== undefined ? [{ text: "（" }, { text: keys, strong: true, code: true }, { text: "）" }] : []),
        { text: "の削除を要求しています" },
      ],
      fingerprint: null,
      peer: null,
      details: details(fields, ["消す鍵の数"], ["鍵"]),
      scope,
      notice: guarded !== undefined ? [{ text: "承認が要る Vault: " }, { text: guarded, vaults: true }] : null,
    };
  }

  // 常駐エージェントだけの解錠（ConfirmText::unlock。本文は無い）
  if (view.heading === "エージェントを解錠しますか" && fields.length === 0 && texts.length === 0) {
    return {
      kind: "flow",
      heading: "常駐エージェントの解錠",
      sensitive: false,
      flow: { target: "vault" },
      sentence: [{ text: `${SUBJECT}が ` }, { text: "常駐エージェント", strong: true }, { text: "の解錠を要求しています" }],
      fingerprint: null,
      peer: null,
      details: [],
      scope,
      notice: null,
    };
  }

  // ブラウザ拡張への鍵の受け渡し（ConfirmText::extension_unlock）
  const passing = fields.find((f) => /^渡す Vault（\d+ 件）$/.test(f.label));
  const fingerprint = value(fields, FINGERPRINT);
  const peer = PEER_LABELS.flatMap((label) => fields.filter((f) => f.label === label)).map((f) => ({ ...f, code: true }));
  const count = Number(/（(\d+) 件）/.exec(passing?.label ?? "")?.[1] ?? "0");
  const labels = passing === undefined ? [] : vaultLabels(passing.value);
  if (
    view.heading === "ブラウザ拡張を解錠しますか" &&
    passing !== undefined &&
    // ID と名前の境目が決まらなければ、全部の行を表で出す
    labels.length === count &&
    labels.every((l) => l.id !== null) &&
    fingerprint !== undefined &&
    peer.length === PEER_LABELS.length &&
    texts.every((t) => t === UNLOCK_AGENT_TOO)
  ) {
    // 渡す Vault は、件数を先に出し、ID と名前を全部続ける（一覧が長く、1 文の中をスクロールしても、全部で何件かが
    // 分かる）
    const target: Segment[] = [
      { text: `Vault ${count} 件（` },
      { text: passing.value, vaults: true },
      { text: "）" },
    ];
    const rows: DetailRow[] = [{ label: `Vault（${count} 件）`, value: passing.value, vaults: true }];
    for (const f of fields) {
      if (f !== passing && f.label !== FINGERPRINT && !PEER_LABELS.includes(f.label)) {
        rows.push({ label: f.label, value: f.value });
      }
    }
    return {
      kind: "flow",
      heading: "ブラウザ拡張の解錠",
      sensitive: false,
      // 要求元が正規の拡張かは確かめていないので、呼び出し元は汎用のアイコンにする（拡張は見出しと指紋で示す）
      flow: { target: "vault" },
      sentence: [{ text: `${SUBJECT}が ` }, ...target, { text: " の鍵を要求しています" }],
      fingerprint,
      peer,
      details: rows,
      scope,
      notice: texts.length > 0 ? [{ text: UNLOCK_AGENT_TOO }] : null,
    };
  }

  return table();
}
