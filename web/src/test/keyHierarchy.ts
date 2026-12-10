/**
 * テスト用：アカウントを鍵の階層の版 2 に切り替える（ADR 0017 の 1）。WebUI と拡張は、まだ自分では
 * 切り替えない（`POST /account/key-hierarchy` を呼ばない）ので、CLI の代わりにここで切り替える。
 *
 * 暗号は本物（serk-wasm）で、モックのサーバにも手元の `serk-server` にも送れる。WASM は呼ぶ前に
 * 読み込んでおくこと。
 */
import { ApiClient, type MasterKdf, type ServerVault } from "../api/client";
import { fromBase64Url, toBase64Url, utf8 } from "../lib/encoding";
import { KdfFirstStage, generate_master_kdf_salt, parse_secret_key, type Keyring } from "../wasm";

/**
 * `keyring`（Master Key と、`vaults` の全 Vault Key を開いてある版 1 の鍵束）で、新しい Account Key を
 * 作り、全 Vault のラップを置き換えて版 2 に切り替える。成功したら `keyring` は版 2 になる
 * （Account Key を確定する）。`masterKdf` は切り替えたあとの第 2 段（今と同じなら Master Key は変わらない）。
 * Account Key の ID を返す。
 */
export async function switchToKeyHierarchyV2(
  api: ApiClient,
  keyring: Keyring,
  vaults: ServerVault[],
  expectedGeneration: number,
  masterKdf: MasterKdf,
): Promise<string> {
  const accountKeyId = keyring.create_account_key();
  try {
    const body = {
      expected_generation: expectedGeneration,
      master_kdf: masterKdf,
      account_key_id: accountKeyId,
      wrapped_account_key: keyring.wrap_pending_account_key_for(keyring),
      vaults: vaults.map((v) => ({
        vault_id: v.id,
        generation: v.generation,
        version: v.version,
        key_epoch: v.key_epoch,
        wrapped_key: keyring.rewrap_vault_with_pending_account_key(v.id, BigInt(v.key_epoch)),
      })),
    };
    await api.request("POST", "/account/key-hierarchy", { body });
  } catch (err) {
    keyring.discard_account_key();
    throw err;
  }
  keyring.commit_account_key(accountKeyId);
  return accountKeyId;
}

/**
 * マスターパスワードと Secret Key で別の端末としてログインし、アカウントを版 2 に切り替える。v1（第 2 段
 * なし）のアカウントは、同じ切り替えで第 2 段（`masterKdf`、無ければ今の第 1 段と同じコスト）も入れる。
 * Account Key の ID を返す。
 */
export async function upgradeAccountToV2(
  email: string,
  password: string,
  secretKey: string,
  baseUrl = "",
): Promise<string> {
  const api = new ApiClient({ baseUrl, credentials: "omit" });
  const kdf = await api.kdfParams(email);
  const pw = utf8(password);
  const secret = parse_secret_key(secretKey);
  if (!secret) throw new Error("Secret Key の形が違います");
  const stage = KdfFirstStage.derive(pw, secret, kdf.memory_kib, kdf.iterations, kdf.parallelism, fromBase64Url(kdf.salt));
  pw.fill(0);
  secret.fill(0);
  let keyring: Keyring | null = null;
  try {
    const result = await api.login(email, toBase64Url(stage.take_auth_key()), "switch");
    if (result.kind !== "signedIn") throw new Error("ログインできません");
    const state = await api.masterKdf();
    const current = state.master_kdf;
    const next: MasterKdf = current ?? {
      memory_kib: kdf.memory_kib,
      iterations: kdf.iterations,
      parallelism: kdf.parallelism,
      salt: toBase64Url(generate_master_kdf_salt()),
    };
    const vaults: ServerVault[] = [];
    let after = 0;
    for (;;) {
      const page = await api.vaultsPage(after);
      vaults.push(...page.vaults);
      if (!page.has_more) break;
      after = page.cursor;
    }
    // 今の Master Key で Vault Key を開き、新しい第 2 段の鍵束に移してから切り替える。
    const opener = current === null ? stage.keyring_v1() : keyringFor(stage, current);
    keyring = current === null ? keyringFor(stage, next) : opener;
    for (const v of vaults) opener.unlock_vault(v.id, BigInt(v.key_epoch), v.wrapped_key);
    if (keyring !== opener) {
      // v1 → 版 2：Vault Key を v1 の鍵束から写す手段が無いので、v1 の鍵束で開いて取り出し直す。
      for (const v of vaults) {
        const wrapped = opener.rewrap_vault_for(keyring, v.id, BigInt(v.key_epoch));
        keyring.unlock_vault(v.id, BigInt(v.key_epoch), wrapped);
      }
      opener.clear();
      opener.free();
    }
    const id = await switchToKeyHierarchyV2(api, keyring, vaults, state.master_key_generation, next);
    await api.logout();
    return id;
  } finally {
    keyring?.clear();
    keyring?.free();
    stage.clear();
    stage.free();
  }
}

function keyringFor(stage: KdfFirstStage, master: MasterKdf): Keyring {
  return stage.keyring_v2(master.memory_kib, master.iterations, master.parallelism, fromBase64Url(master.salt));
}
