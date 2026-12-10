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

/** 手で進める人のための CLI のコマンド。Vault が決まっていなければ `<Vault>` のままにする。 */
export function importCommands(serverUrl: string, email: string, vaultName: string | null): string {
  const vault = vaultName === null ? "<Vault>" : shellQuote(vaultName);
  return [
    `serk login --server ${shellQuote(serverUrl)} --email ${shellQuote(email)}`,
    `serk import bitwarden <書き出したファイル> --vault ${vault}`,
    `serk import env .env --vault ${vault} --title <タイトル>`,
  ].join("\n");
}
