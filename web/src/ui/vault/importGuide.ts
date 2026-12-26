/** エージェント向けの移行の手順（リポジトリの docs/agents/import.md）。 */
export const IMPORT_GUIDE_URL = "https://github.com/yukimasaki/serk/blob/main/docs/agents/import.md";

/** シェルにそのまま貼れる形にする（使える文字だけならそのまま、ほかはシングルクォートで囲む）。 */
export function shellQuote(value: string): string {
  return /^[A-Za-z0-9._@:/=+-]+$/.test(value) ? value : `'${value.replaceAll("'", `'\\''`)}'`;
}

/**
 * エージェントに貼る 1 行の指示。サーバの URL と手順の場所だけを入れ、秘密の値は入れない。
 * 改行を入れない（チャットの入力欄で、貼った途端に送られないように）。
 */
export function agentPrompt(serverUrl: string): string {
  return `serk のサーバ ${serverUrl} に、今使っているシークレットマネージャーや .env からインポートしてください。手順：${IMPORT_GUIDE_URL}`;
}

/**
 * 手で進める人のための CLI のログイン。貼ってそのまま流せる形にする。
 * WSL の CLI は既定で Windows の常駐エージェントを使うので、使わないときの指定をコメントで添える。
 */
export function loginCommand(serverUrl: string, email: string): string {
  return [
    "# WSL で Windows Hello を使わないときは --no-agent を付ける",
    `serk login --server ${shellQuote(serverUrl)} --email ${shellQuote(email)}`,
  ].join("\n");
}

/**
 * 手で進める人のための取り込みのコマンド。先に `serk status` でサーバとアカウントを確かめる。
 * 1Password は `op` から読む形を先に、書き出した 1PUX から読む形をあとに置く。`op://` の対応表は、
 * その回に作ったアイテムしか載らないので、最初の取り込みで `--ref-map` を付ける。
 * Vault は名前が重なることがあるので ID で指す。決まっていなければ置き換える箇所にする。
 * 置き換える箇所は引用符で囲み、貼ってもシェルのリダイレクトにならないようにする。
 */
export function importCommands(vaultId: string | null): string {
  const vault = vaultId === null ? "'<Vault>'" : shellQuote(vaultId);
  // 1Password は保管庫ごとに入れる先を指す。一覧で保管庫の名前を確かめてから流す。
  const map = shellQuote(`<1Password の保管庫>=${vaultId ?? "<Vault>"}`);
  return [
    "# サーバとアカウントが合っていることを確認してから、' ' の中を置き換えて実行する",
    "serk status",
    "serk import 1password --list",
    `serk import 1password --map ${map} --ref-map '<対応表のファイル>'`,
    "serk import 1password '<1PUX のファイル>' --list",
    `serk import 1password '<1PUX のファイル>' --map ${map} --ref-map '<対応表のファイル>'`,
    `serk import bitwarden '<書き出したファイル>' --vault ${vault}`,
    `serk import env .env --vault ${vault} --title '<タイトル>'`,
  ].join("\n");
}
