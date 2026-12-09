/**
 * content script の中身（ADR 0014 の 4）。鍵もアイテムの値も持たず、次の 3 つだけを行う。
 *
 * - 見えているパスワードの入力欄を探し、その送り先を答える（`scan`・`destination`）
 * - 渡された値を入れる。入れる前に、送り先が service worker の照合したものと同じかを確かめる（`fill`）
 * - 送るときは、入れたあとにもう一度確かめ、照合した送り先に固定して送る
 *
 * ページの JavaScript は DOM を書き換えられる。名前を付けた入力欄でフォームのプロパティを上書きする手口
 * （`<input name="action">` で `form.action` が要素になる）を避けるため、DOM の値はプロトタイプの
 * getter で読む（content script は独立した JavaScript の世界で動くので、ページはプロトタイプを差し替えられない）。
 */
import type { DestinationResult, FillMessage, FillResult, ScanResult } from "../core/autofill/protocol";

function getter<T>(proto: object, name: string): (target: unknown) => T {
  const desc = Object.getOwnPropertyDescriptor(proto, name);
  const get = desc?.get;
  if (!get) throw new Error(`no getter: ${name}`);
  return (target) => get.call(target) as T;
}

const inputType = getter<string>(HTMLInputElement.prototype, "type");
const inputForm = getter<HTMLFormElement | null>(HTMLInputElement.prototype, "form");
const inputDisabled = getter<boolean>(HTMLInputElement.prototype, "disabled");
const inputReadOnly = getter<boolean>(HTMLInputElement.prototype, "readOnly");
const inputAutocomplete = getter<string>(HTMLInputElement.prototype, "autocomplete");
const inputFormAction = getter<string>(HTMLInputElement.prototype, "formAction");
const inputFormMethod = getter<string>(HTMLInputElement.prototype, "formMethod");
const inputFormEnctype = getter<string>(HTMLInputElement.prototype, "formEnctype");
const buttonType = getter<string>(HTMLButtonElement.prototype, "type");
const buttonFormAction = getter<string>(HTMLButtonElement.prototype, "formAction");
const buttonFormMethod = getter<string>(HTMLButtonElement.prototype, "formMethod");
const buttonFormEnctype = getter<string>(HTMLButtonElement.prototype, "formEnctype");
const formAction = getter<string>(HTMLFormElement.prototype, "action");
const formMethod = getter<string>(HTMLFormElement.prototype, "method");
const formEnctype = getter<string>(HTMLFormElement.prototype, "enctype");
const formElements = getter<HTMLFormControlsCollection>(HTMLFormElement.prototype, "elements");
const nodeIsConnected = getter<boolean>(Node.prototype, "isConnected");
const nodeOwnerDocument = getter<Document>(Node.prototype, "ownerDocument");
const documentUrl = getter<string>(Document.prototype, "URL");
const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
const textAreaValueSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
const removeChild = Node.prototype.removeChild;
const querySelectorAll = Document.prototype.querySelectorAll;
const hasAttribute = Element.prototype.hasAttribute;
const getAttribute = Element.prototype.getAttribute;
const setAttribute = Element.prototype.setAttribute;
const getBoundingClientRect = Element.prototype.getBoundingClientRect;
const checkVisibility = Element.prototype.checkVisibility as ((this: Element, options?: object) => boolean) | undefined;
const compareDocumentPosition = Node.prototype.compareDocumentPosition;
const appendChild = Node.prototype.appendChild;
const dispatchEvent = EventTarget.prototype.dispatchEvent;
const attachShadow = Element.prototype.attachShadow;
const createElement = Document.prototype.createElement;
const submitForm = HTMLFormElement.prototype.submit;
const documentElement = getter<Element | null>(Document.prototype, "documentElement");

type Submitter = HTMLButtonElement | HTMLInputElement;

/** 表示されていて、操作できる入力欄か（隠した入力欄に値を入れさせない）。 */
export function isUsable(input: HTMLInputElement): boolean {
  if (!nodeIsConnected(input) || inputDisabled(input) || inputReadOnly(input)) return false;
  if (checkVisibility && !checkVisibility.call(input, { checkOpacity: true, checkVisibilityCSS: true })) return false;
  const rect = getBoundingClientRect.call(input);
  return rect.width >= 2 && rect.height >= 2;
}

function inputs(doc: Document): HTMLInputElement[] {
  return Array.from(querySelectorAll.call(doc, "input") as NodeListOf<HTMLInputElement>);
}

/** `autocomplete` が新しいパスワードか（`section-x new-password` のような書き方も含め、最後の語で見る）。 */
function isNewPassword(input: HTMLInputElement): boolean {
  return inputAutocomplete(input).trim().split(/\s+/).at(-1)?.toLowerCase() === "new-password";
}

/** 見えている最初のパスワードの入力欄（新しいパスワードの入力欄は除く。登録・変更の画面に今の値を入れないため）。 */
export function findPasswordField(doc: Document): HTMLInputElement | null {
  return inputs(doc).find((i) => inputType(i) === "password" && !isNewPassword(i) && isUsable(i)) ?? null;
}

const USERNAME_TYPES = new Set(["text", "email", "tel"]);

/** パスワードの入力欄の前にある、見えているユーザー名の入力欄（同じフォームの中）。 */
export function findUsernameField(password: HTMLInputElement): HTMLInputElement | null {
  const doc = password.ownerDocument;
  const form = inputForm(password);
  let found: HTMLInputElement | null = null;
  for (const i of inputs(doc)) {
    if (i === password) break;
    if (inputForm(i) !== form || !USERNAME_TYPES.has(inputType(i)) || !isUsable(i)) continue;
    // パスワードより前にあるものだけ（`compareDocumentPosition` で確かめる。ループの順と同じだが念のため）。
    if (!(compareDocumentPosition.call(i, password) & Node.DOCUMENT_POSITION_FOLLOWING)) continue;
    found = i;
    if (inputAutocomplete(i) === "username") break;
  }
  return found;
}

/** フォームの送るボタン（`form.elements` の順で最初のもの）。 */
export function findSubmitter(form: HTMLFormElement): Submitter | null {
  for (const el of Array.from(formElements(form))) {
    if (el instanceof HTMLButtonElement && buttonType(el) === "submit") return el;
    if (el instanceof HTMLInputElement && (inputType(el) === "submit" || inputType(el) === "image")) return el;
  }
  return null;
}

function submitterAction(s: Submitter): string {
  return s instanceof HTMLButtonElement ? buttonFormAction(s) : inputFormAction(s);
}

function submitterMethod(s: Submitter): string {
  return s instanceof HTMLButtonElement ? buttonFormMethod(s) : inputFormMethod(s);
}

function submitterEnctype(s: Submitter): string {
  return s instanceof HTMLButtonElement ? buttonFormEnctype(s) : inputFormEnctype(s);
}

/** フォームの実際の送り先：送るボタンの `formaction`、無ければフォームの `action`（無ければページの URL）。 */
export function destinationOf(form: HTMLFormElement): string {
  const s = findSubmitter(form);
  if (s && hasAttribute.call(s, "formaction")) return submitterAction(s);
  return formAction(form);
}

function withoutFragment(url: string): string {
  const i = url.indexOf("#");
  return i < 0 ? url : url.slice(0, i);
}

/**
 * 送り先を、ページと別の文書として属性で書いているか（送るボタンの `formaction`、無ければフォームの `action`）。
 * 次のときは書いていないとみなす（JavaScript で送るサイトに多い。ADR 0014 の 4）：属性が無い・空、`#` で始まる、
 * 解決した送り先が `javascript:`、解決した送り先がページの URL と fragment だけ違う（同じ文書を指す）。
 */
export function hasExplicitDestination(form: HTMLFormElement): boolean {
  const s = findSubmitter(form);
  const raw = s && hasAttribute.call(s, "formaction") ? getAttribute.call(s, "formaction") : getAttribute.call(form, "action");
  const value = (raw ?? "").trim();
  if (value === "" || value.startsWith("#")) return false;
  const resolved = destinationOf(form);
  let protocol: string;
  try {
    protocol = new URL(resolved).protocol;
  } catch {
    return false;
  }
  if (protocol === "javascript:") return false;
  return withoutFragment(resolved) !== withoutFragment(documentUrl(nodeOwnerDocument(form)));
}

function methodOf(form: HTMLFormElement): string {
  const s = findSubmitter(form);
  return s && hasAttribute.call(s, "formmethod") ? submitterMethod(s) : formMethod(form);
}

function enctypeOf(form: HTMLFormElement): string {
  const s = findSubmitter(form);
  return s && hasAttribute.call(s, "formenctype") ? submitterEnctype(s) : formEnctype(form);
}

/** 値を入れ、ページのフレームワーク（React など）が気づくように `input`・`change` を起こす。 */
function setValue(input: HTMLInputElement, value: string): void {
  valueSetter.call(input, value);
  dispatchEvent.call(input, new Event("input", { bubbles: true }));
  dispatchEvent.call(input, new Event("change", { bubbles: true }));
}

/**
 * 照合した送り先に固定して送る。
 *
 * 元のフォームを送ると、ページの `submit`・`formdata` の処理が送り先を書き換えられる。そこで、元のフォームの
 * 中身（`FormData`）を写した新しいフォームを、閉じた Shadow DOM の中に作り、`action` を照合した送り先にして
 * `HTMLFormElement.prototype.submit` で送る。`submit()` は `submit` イベントを起こさず、`formdata` イベントは
 * Shadow DOM の外に出ない（composed でない）ので、ページの JavaScript は、作ってから送るまでのあいだに
 * 送り先を変えられない（この処理は 1 つのタスクの中で終わり、ページの JavaScript を挟まない）。
 */
function pinnedSubmit(doc: Document, destination: string, entries: [string, string][], enctype: string, acceptCharset: string | null): void {
  const host = createElement.call(doc, "div") as HTMLDivElement;
  setAttribute.call(host, "hidden", "");
  const root = attachShadow.call(host, { mode: "closed" });
  // ページの CSS が `[hidden]` を表示に変えても、写しは見せない。
  const style = createElement.call(doc, "style") as HTMLStyleElement;
  style.textContent = ":host { display: none !important; }";
  appendChild.call(root, style);
  const form = createElement.call(doc, "form") as HTMLFormElement;
  setAttribute.call(form, "action", destination);
  setAttribute.call(form, "method", "post");
  setAttribute.call(form, "enctype", enctype);
  setAttribute.call(form, "target", "_self");
  if (acceptCharset !== null) setAttribute.call(form, "accept-charset", acceptCharset);
  // 値は textarea に入れる（hidden の入力欄の値は `value` 属性に書かれ、DOM に残るため。textarea の値は属性に出ず、
  // 改行もそのまま送られる）。
  const fields: HTMLTextAreaElement[] = [];
  for (const [name, value] of entries) {
    const field = createElement.call(doc, "textarea") as HTMLTextAreaElement;
    setAttribute.call(field, "name", name);
    textAreaValueSetter.call(field, value);
    appendChild.call(form, field);
    fields.push(field);
  }
  appendChild.call(root, form);
  const parent = documentElement(doc);
  if (!parent) throw new Error("no document element");
  appendChild.call(parent, host);
  try {
    submitForm.call(form);
  } finally {
    // 送る中身は `submit()` の中で作られている。次のタスクで値を消して写しを外す（送れなかったときに残さない）。
    setTimeout(() => {
      for (const f of fields) textAreaValueSetter.call(f, "");
      if (host.parentNode) removeChild.call(host.parentNode, host);
    }, 0);
  }
}

/** 入力欄を探した結果と、使い捨ての値から入力欄を引く表。 */
export class PageAgent {
  private fields = new Map<string, HTMLInputElement>();

  constructor(
    private readonly doc: Document,
    private readonly origin: () => string,
    private readonly newToken: () => string,
  ) {}

  scan(): ScanResult {
    this.fields.clear();
    const password = findPasswordField(this.doc);
    if (!password) return { origin: this.origin(), field: null };
    const token = this.newToken();
    this.fields.set(token, password);
    const form = inputForm(password);
    return {
      origin: this.origin(),
      field: { token, destination: form ? destinationOf(form) : null, explicit: form ? hasExplicitDestination(form) : false },
    };
  }

  destination(token: string): DestinationResult {
    const field = this.fields.get(token);
    if (!field || !isUsable(field)) return { found: false, destination: null, explicit: false };
    const form = inputForm(field);
    return { found: true, destination: form ? destinationOf(form) : null, explicit: form ? hasExplicitDestination(form) : false };
  }

  /** 値を入れる（`msg.submit` なら送る）。受け取った値は、終わったら参照を外す。 */
  fill(msg: FillMessage): FillResult {
    try {
      return this.fillInner(msg);
    } finally {
      msg.password = "";
      msg.username = "";
    }
  }

  private fillInner(msg: FillMessage): FillResult {
    const field = this.fields.get(msg.token);
    // 候補のあとに種類を変えられた入力欄（パスワードが画面に出る）には入れない。
    if (!field || !isUsable(field) || inputType(field) !== "password") return { result: "missing" };
    const form = inputForm(field);
    const before = form ? destinationOf(form) : null;
    // 入れる前に、送り先が照合したものと同じかを確かめる（違えば入れない）。
    if (before !== msg.destination) return { result: "destinationChanged" };
    const user = findUsernameField(field);
    if (user && msg.username !== "") {
      setValue(user, msg.username);
      // ユーザー名を入れたときの `input`・`change` の処理で、送り先や入力欄のフォームが変わっていれば、パスワードは入れない。
      const now = inputForm(field);
      if (now !== form || (form ? destinationOf(form) : null) !== msg.destination) return { result: "destinationChanged" };
    }
    setValue(field, msg.password);
    this.fields.clear();
    if (!msg.submit) return { result: "filled" };
    if (!form || msg.destination === null) return { result: "filledNotSubmitted", reason: "noForm" };
    // 送り先を属性で書いていないフォームは、JavaScript で送るサイト（SPA）のことが多い。写しを送るとページの送信の
    // 処理が走らずにサインインを壊すので、送らない（利用者がサイトのボタンで送る）。
    if (!hasExplicitDestination(form)) return { result: "filledNotSubmitted", reason: "noAction" };
    if (methodOf(form) !== "post") return { result: "filledNotSubmitted", reason: "method" };
    const enctype = enctypeOf(form);
    const acceptCharset = getAttribute.call(form, "accept-charset");
    const submitter = findSubmitter(form);
    let data: FormData;
    try {
      data = submitter ? new FormData(form, submitter) : new FormData(form);
    } catch {
      return { result: "filledNotSubmitted", reason: "unsupported" };
    }
    const entries: [string, string][] = [];
    for (const [name, value] of data) {
      if (typeof value !== "string") return { result: "filledNotSubmitted", reason: "unsupported" };
      entries.push([name, value]);
    }
    // 送る直前に照合し直す。入れたときの `input`・`change` の処理や、`FormData` を作るときの `formdata` の処理で、
    // ページが送り先を変えていれば送らない（送るのは照合した送り先に固定した写しなので、変えられた先には送られない）。
    if (destinationOf(form) !== msg.destination) return { result: "filledNotSubmitted", reason: "destinationChanged" };
    try {
      pinnedSubmit(this.doc, msg.destination, entries, enctype, acceptCharset);
    } catch {
      return { result: "filledNotSubmitted", reason: "unsupported" };
    }
    return { result: "submitted" };
  }
}
