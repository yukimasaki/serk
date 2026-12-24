/** ロックを解除したあとの画面：開いているページのログイン情報とアイテムの一覧、アイテムの詳細、設定。 */
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { VaultBackdrop, VaultMark, vaultMaterialStyle } from "@web/brand";
import type { ItemView, LoginField, MatchView, PageView, Request, Response, VaultView, View } from "../core/messages";
import { Icon, IconButton, SensitiveMark, Shell, link, subtle } from "./parts";

type SendFull = (req: Request) => Promise<Response | null>;

/** 候補を選んだあとの表示。候補は 1 回しか使えないので、選んだときのカードを押せない形で残す。 */
export type Used = { id: string; matches: MatchView[]; page: PageView | null; filled: boolean };

const FIELD_LABEL: Record<LoginField, string> = { username: "ユーザー名", password: "パスワード" };
const COPIED_MS = 1300;

/**
 * クリップボードに書き込む。service worker に消す期限を先に決めてもらい、決まらなければ書き込まない（#430）。
 * 書き込めたら `true`。
 */
async function copySecret(send: SendFull, value: string): Promise<boolean> {
  if (!(await send({ type: "clipboard", step: "begin" }))?.ok) return false;
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    await send({ type: "clipboard", step: "failed" });
    return false;
  }
  await send({ type: "clipboard", step: "done" });
  return true;
}

/** 値を受け取ってクリップボードに入れる。値は表示も保存もしない。 */
function useCopy(send: SendFull, item: { vaultId: string; itemId: string }, field: LoginField) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = async () => {
    setCopied(false);
    setFailed(false);
    const res = await send({ type: "getLoginField", vaultId: item.vaultId, itemId: item.itemId, field });
    // 渡せなかった理由は、App がエラーとして出す。
    if (!res?.ok || res.value === undefined) return;
    if (!(await copySecret(send, res.value))) {
      setFailed(true);
      return;
    }
    setCopied(true);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(false), COPIED_MS);
  };
  return { copied, failed, copy };
}

type CopyProps = { send: SendFull; vaultId: string; itemId: string; title: string; field: LoginField; disabled?: boolean };

/** コピーの結果の読み上げ。入れ物は常に置く。 */
function CopyResult({ copied, failed }: { copied: boolean; failed: boolean }) {
  return (
    <span className="brand-sr-only" aria-live="polite">
      {copied ? "コピーしました" : failed ? "コピーできませんでした" : ""}
    </span>
  );
}

function CopyButton(props: CopyProps) {
  const { copied, failed, copy } = useCopy(props.send, props, props.field);
  return (
    <button
      type="button"
      className="pop-copy"
      data-copied={copied}
      aria-label={`${props.title}の${FIELD_LABEL[props.field]}をコピー`}
      disabled={props.disabled}
      onClick={() => void copy()}
    >
      <Icon name={copied ? "done" : failed ? "warning" : "copy"} />
      {FIELD_LABEL[props.field]}
      <CopyResult copied={copied} failed={failed} />
    </button>
  );
}

function CopyIcon(props: CopyProps & { icon: "copy" | "user" | "key" }) {
  const { copied, failed, copy } = useCopy(props.send, props, props.field);
  return (
    <span>
      <IconButton
        icon={copied ? "done" : failed ? "warning" : props.icon}
        label={`${props.title}の${FIELD_LABEL[props.field]}をコピー`}
        disabled={props.disabled}
        onClick={() => void copy()}
      />
      <CopyResult copied={copied} failed={failed} />
    </span>
  );
}

/** 選ぶと入力する、ログイン情報のカード。 */
function MatchCard(props: { match: MatchView; page: PageView | null; disabled: boolean; filled: boolean; autoFocus: boolean; onFill: () => void }) {
  const { match: m } = props;
  const action = m.submit ? "自動入力して送信" : "自動入力";
  return (
    <button
      type="button"
      className="pop-card brand-lift"
      style={vaultMaterialStyle(m.vaultId)}
      disabled={props.disabled}
      // 最初の候補にフォーカスを置き、ショートカットで開いたあと Enter で入れられるようにする。
      autoFocus={props.autoFocus}
      aria-label={`${m.title} を${action}`}
      onClick={props.onFill}
    >
      <VaultBackdrop vaultId={m.vaultId} />
      <span className="pop-card-title">{m.title}</span>
      {m.username && <span className="pop-card-sub">{m.username}</span>}
      {/* 見出しのホストと違う（別のサイトのフレームに入力する）ときだけ、入力先のホストも出す。 */}
      {m.host !== props.page?.host && <span className="pop-card-sub brand-mono">{m.host}</span>}
      {m.insecure && (
        <span className="pop-card-warning">
          <Icon name="warning" />
          暗号化されていない接続
        </span>
      )}
      <span className="pop-card-action">
        {props.filled ? "入力しました" : action}
        {props.filled && <Icon name="done" />}
      </span>
    </button>
  );
}

/** 開いているページと、一致するログイン情報。 */
function Site(props: {
  view: View;
  checked: boolean;
  used: Used | null;
  busy: boolean;
  autoFocus: boolean;
  send: SendFull;
  onFill: (id: string) => void;
}) {
  const { view, used, busy } = props;
  const page = used ? used.page : (view.page ?? null);
  const matches = used ? used.matches : view.matches;
  if (!props.checked) {
    return (
      <>
        <div className="pop-site" aria-hidden="true">
          &nbsp;
        </div>
        <div className="pop-slot">
          <div className="pop-hole">
            <p role="status">確認中…</p>
          </div>
        </div>
      </>
    );
  }
  const card = (m: MatchView, i: number) => (
    <MatchCard
      match={m}
      page={page}
      disabled={busy || used !== null}
      filled={used !== null && used.filled && used.id === m.id}
      autoFocus={props.autoFocus && i === 0}
      onFill={() => props.onFill(m.id)}
    />
  );
  const target = (m: MatchView) => ({ send: props.send, vaultId: m.vaultId, itemId: m.itemId, title: m.title });
  const [only] = matches;
  return (
    <>
      {page && <h2 className="pop-site">{page.host}</h2>}
      {only && matches.length === 1 ? (
        <>
          <ul aria-label="候補" className="pop-slot">
            <li>
              <div className="pop-hole" />
              {card(only, 0)}
            </li>
          </ul>
          <div className="pop-copies">
            <CopyButton {...target(only)} field="username" disabled={!only.username} />
            <CopyButton {...target(only)} field="password" />
          </div>
        </>
      ) : only ? (
        <ul aria-label="候補" className="pop-cards">
          {matches.map((m, i) => (
            <li key={m.id}>
              {card(m, i)}
              <CopyIcon {...target(m)} field="username" icon="user" disabled={!m.username} />
              <CopyIcon {...target(m)} field="password" icon="key" />
            </li>
          ))}
        </ul>
      ) : (
        page && (
          <div className="pop-slot">
            <div className="pop-hole">
              {page.urlMatched ? (
                <p>入力できるフィールドなし</p>
              ) : (
                <>
                  <p>一致なし</p>
                  {view.serverUrl !== null && (
                    <a className="pop-button pop-button-primary brand-lift" href={view.serverUrl} target="_blank" rel="noreferrer">
                      アイテムに URL を追加
                    </a>
                  )}
                </>
              )}
            </div>
          </div>
        )
      )}
    </>
  );
}

const itemKey = (i: { vaultId: string; id: string }) => `${i.vaultId}/${i.id}`;

function Items(props: { items: ItemView[]; returnTo: string | null; send: SendFull; onOpen: (item: ItemView) => void }) {
  const [query, setQuery] = useState("");
  const q = query.trim().toLowerCase();
  const items = q === "" ? props.items : props.items.filter((i) => `${i.title}\n${i.username ?? ""}`.toLowerCase().includes(q));
  return (
    <>
      <label className="pop-search">
        <Icon name="search" />
        <input
          type="text"
          spellCheck={false}
          autoComplete="off"
          aria-label="すべてのアイテムを検索"
          placeholder="すべてのアイテムを検索"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </label>
      {q !== "" && items.length === 0 && (
        <p className="px-5 py-2 text-sm" role="status">
          該当なし
        </p>
      )}
      <ul className="pop-items" aria-label="アイテム">
        {items.map((i) => (
          <li key={itemKey(i)}>
            <button type="button" className="pop-item" autoFocus={props.returnTo === itemKey(i)} onClick={() => props.onOpen(i)}>
              <VaultMark vaultId={i.vaultId} size={24} />
              <span className="min-w-0">
                <b>{i.title}</b>
                {i.username && <small>{i.username}</small>}
              </span>
            </button>
            {i.hasPassword && <CopyIcon send={props.send} vaultId={i.vaultId} itemId={i.id} title={i.title} field="password" icon="copy" />}
          </li>
        ))}
      </ul>
    </>
  );
}

type ItemOptions = Extract<Request, { type: "setItemOptions" }>;

/** アイテムの詳細：コピー、ワンタイムパスワード、自動入力の設定。 */
function ItemDetail(props: { item: ItemView; vault: VaultView | undefined; busy: boolean; send: SendFull; onOptions: (req: ItemOptions) => void }) {
  const { item, vault, busy, send } = props;
  const set = (patch: Partial<Pick<ItemView, "fillOnly" | "hostOnly">>) =>
    props.onOptions({ type: "setItemOptions", vaultId: item.vaultId, itemId: item.id, fillOnly: item.fillOnly, hostOnly: item.hostOnly, ...patch });
  const target = { send, vaultId: item.vaultId, itemId: item.id, title: item.title };
  return (
    <>
      <div className="mx-5 mt-2 mb-3">
        <div className="pop-card pop-card-still brand-lift" style={vaultMaterialStyle(item.vaultId)}>
          <VaultBackdrop vaultId={item.vaultId} />
          <h2 className="pop-card-title">{item.title}</h2>
          {item.username && <p className="pop-card-sub">{item.username}</p>}
          <p className="pop-card-action text-sm!">{vault?.name ?? "（名前を確認できません）"}</p>
        </div>
      </div>
      {item.kind === "login" && (
        <div className="pop-copies mb-3">
          <CopyButton {...target} field="username" disabled={!item.username} />
          <CopyButton {...target} field="password" disabled={!item.hasPassword} />
        </div>
      )}
      <div className="pop-rows">
        {item.hasTotp && <TotpRow item={item} send={send} />}
        {item.kind === "login" && (
          <>
            <label className="pop-row">
              <span className="text-sm font-bold">自動で送信しない</span>
              <input type="checkbox" checked={item.fillOnly} disabled={busy} onChange={(e) => set({ fillOnly: e.target.checked })} />
            </label>
            <div className="pop-row" role="radiogroup" aria-labelledby="url-match">
              <span id="url-match" className="text-sm font-bold">
                URL の一致
              </span>
              <span className="pop-segments">
                {[
                  { label: "ドメイン", hostOnly: false },
                  { label: "ホスト", hostOnly: true },
                ].map((o) => (
                  <label key={o.label}>
                    <input
                      type="radio"
                      name="url-match"
                      checked={item.hostOnly === o.hostOnly}
                      disabled={busy}
                      onChange={() => set({ hostOnly: o.hostOnly })}
                    />
                    {o.label}
                  </label>
                ))}
              </span>
            </div>
          </>
        )}
      </div>
    </>
  );
}

/** 分で表した時間を、「1 時間 30 分」「30 秒」の形にする。 */
function duration(minutes: number): string {
  const secs = Math.round(minutes * 60);
  const parts: [number, string][] = [[Math.floor(secs / 3600), "時間"], [Math.floor(secs / 60) % 60, "分"], [secs % 60, "秒"]];
  return parts.filter(([n]) => n > 0).map(([n, unit]) => `${n} ${unit}`).join(" ");
}

const STATE_LABEL: Record<string, string> = { needsUnlock: "ロック中", rollback: "サーバのデータが古い", missing: "見つかりません" };

function Settings(props: { view: View; busy: boolean; send: SendFull; extra: ReactNode; onReselect: () => void }) {
  const { view, busy, send } = props;
  return (
    <div className="px-5 pb-6">
      <h2 className="pop-title">設定</h2>
      <h3 className="text-sm font-bold">拡張機能で使う Vault</h3>
      <ul className="mb-3" aria-label="Vault">
        {view.vaults.map((v) => (
          <li key={v.id} className="flex min-h-12 items-center gap-3 text-sm">
            <VaultMark vaultId={v.id} size={24} />
            <span className="min-w-0 flex-1 wrap-anywhere">
              {v.name ?? "（名前を確認できません）"}
              {v.sensitive && (
                <span className="ml-2">
                  <SensitiveMark />
                </span>
              )}
              {v.state !== "ok" && <span className="pop-warning block text-xs font-bold">{STATE_LABEL[v.state]}</span>}
            </span>
            <span className="shrink-0 text-(--brand-ink-2)">{v.itemCount} 件</span>
          </li>
        ))}
      </ul>
      {view.agent === null && (
        <button type="button" className={`${subtle} mb-5`} disabled={busy} onClick={props.onReselect}>
          Vault を選び直す
        </button>
      )}
      <label className="pop-row text-sm">
        <span className="font-bold">自動ロック</span>
        <select
          className="pop-input w-auto!"
          value={view.autoLockMinutes}
          disabled={busy}
          onChange={(e) => void send({ type: "setAutoLock", minutes: Number(e.target.value) })}
        >
          {view.autoLockChoices.map((m) => (
            <option key={m} value={m}>
              {duration(m)}
            </option>
          ))}
        </select>
      </label>
      <div className="pop-row text-sm">
        <span className="min-w-0 flex-1 wrap-anywhere">{view.email}</span>
        <button type="button" className={link} disabled={busy} onClick={() => void send({ type: "logout" })}>
          ログアウト
        </button>
      </div>
      {props.extra && <div className="pop-row">{props.extra}</div>}
    </div>
  );
}

/** コードの区切り（6 桁は 3・3、8 桁は 4・4）。コピーする値には区切りを入れない（`@web/lib/totp` の groupCode と同じ）。 */
function groupCode(code: string): string {
  const half = Math.floor(code.length / 2);
  return `${code.slice(0, half)} ${code.slice(half)}`;
}

/**
 * ワンタイムパスワード：［表示］で今のコードと残り秒数を出し、［コピー］で区切りなしのコードを
 * クリップボードに入れる。コードは service worker（`getTotp`）が作り、セットアップキーはポップアップに
 * 渡らない。表示しているあいだは 1 秒ごとに数え、0 秒になったら次のコードを取る（消えたらタイマーを消す）。
 */
function TotpRow(props: { item: ItemView; send: SendFull }) {
  const { item, send } = props;
  const [totp, setTotp] = useState<{ code: string; remaining: number; period: number } | null>(null);
  const [left, setLeft] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  // 取得が重ならないようにする（0 秒のあと、応答が返る前に次の取得を始めない）。
  const loading = useRef(false);

  const load = useCallback(async () => {
    if (loading.current) return;
    loading.current = true;
    try {
      const res = await send({ type: "getTotp", vaultId: item.vaultId, itemId: item.id });
      if (res?.ok && res.totp) {
        setTotp(res.totp);
        setLeft(res.totp.remaining);
        setError(null);
        setCopied(false);
      } else {
        setTotp(null);
        setError(res && !res.ok ? res.error : "ワンタイムパスワードを取得できませんでした。");
      }
    } finally {
      loading.current = false;
    }
  }, [send, item.vaultId, item.id]);

  useEffect(() => {
    if (!totp) return;
    if (left <= 0) {
      void load();
      return;
    }
    const timer = setTimeout(() => setLeft((n) => n - 1), 1000);
    return () => clearTimeout(timer);
  }, [totp, left, load]);

  const copy = async () => {
    if (!totp) return;
    if (await copySecret(send, totp.code)) setCopied(true);
    else setError("コピーできませんでした。");
  };

  return (
    <div className="pop-row">
      <span className="text-sm font-bold">ワンタイムパスワード</span>
      <button
        type="button"
        className={link}
        aria-expanded={totp !== null}
        aria-label={totp ? "ワンタイムパスワードを非表示" : "ワンタイムパスワードを表示"}
        onClick={() => (totp ? setTotp(null) : void load())}
      >
        {totp ? "非表示" : "表示"}
      </button>
      {totp && (
        <div className="flex w-full items-center gap-3">
          <span className="brand-mono text-3xl font-semibold tabular-nums">{groupCode(totp.code)}</span>
          <span className="flex-1 text-sm" aria-hidden="true">
            {left}秒
          </span>
          <button type="button" className="pop-copy px-4" data-copied={copied} aria-label="ワンタイムパスワードをコピー" onClick={() => void copy()}>
            <Icon name={copied ? "done" : "copy"} />
            {copied ? "コピーしました" : "コピー"}
          </button>
        </div>
      )}
      {error && (
        <span className="pop-warning w-full text-sm" role="alert">
          {error}
        </span>
      )}
    </div>
  );
}

type Screen = { name: "main" } | { name: "settings" } | { name: "item"; key: string };

export function Unlocked(props: {
  view: View;
  busy: boolean;
  checked: boolean;
  used: Used | null;
  sendFull: SendFull;
  /** 通知・エラー・確認の案内。どの画面でも上に出す。 */
  notes: ReactNode;
  /** メインの画面で、ログイン情報の上に出す案内。 */
  prompts: ReactNode;
  /** 設定の画面の最後に出す操作。 */
  extra: ReactNode;
  onFill: (id: string) => void;
  onReselect: () => void;
  onOptions: (req: ItemOptions) => void;
}) {
  const { view, busy, sendFull } = props;
  const [screen, setScreen] = useState<Screen>({ name: "main" });
  // 戻ったときに、開いた行かボタンへフォーカスを戻す。
  const [returnTo, setReturnTo] = useState<string | null>(null);
  // 開いているあいだにアイテムが無くなったら、メインの画面に戻す。
  const item = screen.name === "item" ? view.items.find((i) => itemKey(i) === screen.key) : undefined;

  if (screen.name === "settings" || item) {
    const back = () => {
      setReturnTo(item ? itemKey(item) : "settings");
      setScreen({ name: "main" });
    };
    return (
      <Shell key={screen.name} actions={<IconButton icon="back" label="戻る" autoFocus onClick={back} />}>
        {props.notes}
        {item ? (
          <ItemDetail item={item} vault={view.vaults.find((v) => v.id === item.vaultId)} busy={busy} send={sendFull} onOptions={props.onOptions} />
        ) : (
          <Settings view={view} busy={busy} send={sendFull} extra={props.extra} onReselect={props.onReselect} />
        )}
      </Shell>
    );
  }
  return (
    <Shell
      key="main"
      actions={
        <>
          <IconButton icon="settings" label="設定" autoFocus={returnTo === "settings"} onClick={() => setScreen({ name: "settings" })} />
          <IconButton icon="sync" label="同期" disabled={busy || view.syncing} onClick={() => void sendFull({ type: "sync" })} />
          <IconButton icon="lock" label="ロック" disabled={busy} onClick={() => void sendFull({ type: "lock" })} />
        </>
      }
    >
      {props.notes}
      {props.prompts}
      <Site
        view={view}
        checked={props.checked}
        used={props.used}
        busy={busy}
        autoFocus={returnTo === null}
        send={sendFull}
        onFill={props.onFill}
      />
      <Items items={view.items} returnTo={returnTo} send={sendFull} onOpen={(i) => setScreen({ name: "item", key: itemKey(i) })} />
    </Shell>
  );
}
