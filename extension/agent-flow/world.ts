/**
 * 本物の `serk-server`・常駐サービス・WebUI のセッション・拡張の `Controller` をつないだ 1 台の端末。
 * CLI の代わりに、CLI と同じ要求を同じ順で送る。
 */
import { createHash, randomBytes } from "node:crypto";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { ApiClient, type CreatorRegistry, type CreatorRegistryPin, type ServerVault } from "@web/api/client";
import { fromBase64Url, jsonBytes, randomId, toBase64Url, utf8 } from "@web/lib/encoding";
import { KdfFirstStage, parse_secret_key } from "@web/wasm/pkg/serk_wasm.js";
import { localCheckpointTransport } from "@web/lib/creatorCheckpointTransfer";
import type { LocalTransferOffer } from "@web/vault/localTransfer";
import { VaultSession } from "@web/vault/session";
import { createdVaultSubject } from "@web/wasm/publicVaultWrap";
import { startSerkServer, tempDir, type ServerHandle } from "../e2e/harness";
import { externalRequest } from "../src/core/checkpointTransfer";
import { Controller } from "../src/core/controller";
import type { Request, Response } from "../src/core/messages";
import { fakePlatform, type FakePlatform } from "../src/test/fakeChrome";
import { loginPayload, seedAccount, type SeedVault, type Seeded } from "../src/test/seed";
import { AgentHarness } from "./harness";

const PASSWORD = "correct horse battery staple";
const TAG = "001122334455";
/** 受け付ける範囲でいちばん軽いコスト（テストを速くする）。 */
const KDF_TARGET = "65536,3,1";

/** サーバの Vault の行のうち、どの Vault のどの鍵かを決める値。 */
export type VaultKeyRow = Pick<ServerVault, "id" | "encrypted_metadata" | "wrapped_key">;

export type Draft = Record<string, unknown> & {
  id: string;
  account_key_id: string;
  key_id: string;
  recipient_generation: number;
  encrypted_metadata: string;
  wrapped_key: string;
};

export class World {
  private constructor(
    readonly server: ServerHandle,
    readonly agent: AgentHarness,
    readonly seeded: Seeded,
    readonly api: ApiClient,
    readonly web: VaultSession,
    readonly controller: Controller,
    private readonly platform: FakePlatform,
    private readonly email: string,
    private readonly dir: { path: string; remove(): void },
    private readonly page: { origin: string; agent?: AgentHarness },
  ) {}

  /** `vaults` は、対称ラップの Vault としてサーバに作っておく。 */
  static async start(vaults: SeedVault[] = []): Promise<World> {
    const dir = tempDir();
    // WebUI のコードは、このプロセスで前に使ったアカウントを覚えている。テストごとに別のアカウントにする
    const email = `${randomId()}@example.com`;
    const server = await startSerkServer(dir.path, {
      SERK_KEY_HIERARCHY_V2: "true",
      SERK_PUBLIC_VAULT_WRAP: "true",
      SERK_KDF_TARGET: KDF_TARGET,
    });
    const agent = new AgentHarness();
    await agent.cli("unlock");
    const page = { origin: server.url };
    stubPage(page, agent);
    return World.signIn(server, agent, vaults, email, dir, page);
  }

  private static async signIn(
    server: ServerHandle, agent: AgentHarness, vaults: SeedVault[], email: string, dir: { path: string; remove(): void }, page: { origin: string; agent?: AgentHarness },
  ): Promise<World> {
    const seeded = await seedAccount(server.url, email, PASSWORD, vaults, { keyHierarchy: 2 });
    const api = new ApiClient({ baseUrl: server.url, credentials: "omit" });
    const web = await VaultSession.login(api, email, PASSWORD, seeded.secretKey, "WebUI", undefined, undefined, true);
    const platform = fakePlatform();
    platform.connectNative = agent.connect;
    return new World(server, agent, seeded, api, web, new Controller(platform), platform, email, dir, page);
  }

  /** 同じ端末で、同じサーバの別のアカウント（攻撃者のもの）を使う。`stop` は元のほうで呼ぶ。 */
  otherAccount(vaults: SeedVault[] = []): Promise<World> {
    return World.signIn(this.server, this.agent, vaults, `${randomId()}@example.com`, this.dir, this.page);
  }

  /**
   * 同じサーバの同じアカウントを、別の PC（別の常駐サービス・WebUI）から開く。
   * その PC の署名鍵を今の署名鍵一覧に追加し、WebUI のページは元の端末へ戻す。`stop` は元のほうで呼ぶ。
   */
  async otherDevice(): Promise<World> {
    const agent = new AgentHarness();
    await agent.cli("unlock");
    this.page.agent = agent;
    const api = new ApiClient({ baseUrl: this.server.url, credentials: "omit" });
    const web = await VaultSession.login(
      api, this.email, PASSWORD, this.seeded.secretKey, `WebUI-${randomId()}`, undefined, undefined, true,
    );
    const platform = fakePlatform();
    platform.connectNative = agent.connect;
    const other = new World(
      this.server, agent, this.seeded, api, web, new Controller(platform), platform, this.email, this.dir, this.page,
    );
    await other.pair();
    await other.registerCreator(false);
    this.page.agent = this.agent;
    return other;
  }

  /** WebUI のページが中継する常駐サービスを切り替える（別 PC の確認値の登録など）。 */
  bindPageAgent(agent: AgentHarness): void {
    this.page.agent = agent;
  }

  /** 署名鍵を失効させ、一覧の版を進める（Account Key で MAC を付け、サーバの API で更新する）。 */
  async revokeCreator(signerId: string): Promise<void> {
    const params = await this.api.kdfParams(this.email);
    const pw = utf8(PASSWORD);
    const sk = parse_secret_key(this.seeded.secretKey)!;
    const stage = KdfFirstStage.derive(
      pw, sk, params.memory_kib, params.iterations, params.parallelism, fromBase64Url(params.salt),
    );
    pw.fill(0);
    sk.fill(0);
    const authKey = toBase64Url(stage.take_auth_key());
    try {
      const login = await this.api.login(this.email, authKey, "test revoke");
      if (login.kind !== "signedIn") throw new Error("login failed");
      const { master_kdf, wrapped_account_key, account_key_id } = await this.api.masterKdf();
      const ring = stage.keyring_v2(
        master_kdf!.memory_kib, master_kdf!.iterations, master_kdf!.parallelism, fromBase64Url(master_kdf!.salt),
      );
      ring.unlock_account_key_with_master(account_key_id!, wrapped_account_key!);
      const current = (await this.api.creatorRegistry())!;
      const draft: CreatorRegistry = {
        ...current,
        version: current.version + 1,
        mac: "",
        signers: current.signers.map((s) => (s.signer_id === signerId ? { ...s, revoked: true } : s)),
      };
      const [updated] = JSON.parse(ring.authenticate_creator_registry(JSON.stringify(draft))) as [
        CreatorRegistry, CreatorRegistryPin,
      ];
      const vaults = (await this.api.sync(0)).vaults.map((v) => v.id);
      await this.api.request("PUT", "/account/creator-keys", {
        body: { registry: updated, current_auth_key: authKey, acknowledged_vaults: vaults },
      });
    } finally {
      stage.free();
    }
  }

  /** `serk trust-creator-checkpoint --local`：サーバの一覧の署名鍵 ID の状態をこの端末に取り込む。 */
  async registerCheckpoint(): Promise<void> {
    const { offer } = await this.agent.cli<{ offer: LocalTransferOffer }>("local_creator_key_states_begin", {
      transfer_account_tag: TAG,
      transfer_scope: {
        origin: this.page.origin,
        account_id: this.account.account_id,
        account_key_id: (await this.api.masterKdf()).account_key_id,
        subject: { purpose: "creator_checkpoint" },
      },
      transfer_signer_ids: (await this.api.creatorRegistry())?.signers
        .filter((s) => !s.revoked)
        .map((s) => s.signer_id) ?? [],
    });
    this.bindPageAgent(this.agent);
    await this.web.sendCreatorCheckpoint(offer);
  }

  /**
   * 拡張の `checkpointBegin` から、開いた WebUI の登録、`checkpointCompleted` までを進める
   * （`background.ts` の中継と同じ順）。
   */
  async checkpointFromExtension(): Promise<Response> {
    const opened: string[] = [];
    this.platform.openTab = async (url) => { opened.push(url); };
    const forward = this.agent.forward.bind(this.agent);
    this.agent.forward = async (message: object) => {
      const reply = await forward(message);
      const result = reply as { ok?: boolean; result?: { stored?: boolean; remaining_unverified?: number } } | undefined;
      if (result?.ok === true && result.result?.stored === true) {
        await this.controller.checkpointCompleted(true, result.result.remaining_unverified ?? 0);
      }
      return reply;
    };
    try {
      const begun = await this.call({ type: "checkpointBegin" });
      if (!begun.ok) return begun;
      const hash = new URL(opened.at(-1)!).hash;
      const requestId = new URLSearchParams(hash.slice(1)).get("request");
      if (!requestId) throw new Error("登録画面の要求 ID がありません");
      const offer = await localCheckpointTransport().offer(requestId);
      await this.web.sendCreatorCheckpoint(offer);
      return this.call({ type: "getState" });
    } finally {
      this.agent.forward = forward;
      this.platform.openTab = undefined;
    }
  }

  async stop(): Promise<void> {
    this.agent.stop();
    await this.server.stop();
    this.dir.remove();
  }

  get account(): { origin: string; account_id: string; account_tag: string } {
    return { origin: this.page.origin, account_id: this.web.accountId!, account_tag: TAG };
  }

  /** WebUI のページを、別の origin で開く（CLI の要求も、その origin のサーバのものになる）。 */
  openPage(origin: string): void {
    this.page.origin = origin;
  }

  /** `serk agent pair-web --manual` と、WebUI でのペアリング。`fresh` は、WebUI の側だけで鍵を作り直す。 */
  async pair(replace = false, fresh = replace): Promise<void> {
    const { code, sealed } = await this.web.prepareLocalPairing(fresh);
    const { receipt } = await this.agent.cli<{ receipt: string }>("local_pair", {
      transfer_origin: this.page.origin,
      transfer_account_id: this.account.account_id,
      transfer_account_tag: TAG,
      material: Buffer.from(code, "base64url").toString("base64"),
      replace_web_pairing: replace,
    });
    await this.web.saveLocalPairing(sealed, receipt);
  }

  /** `serk account register-vault-creator` と、WebUI での登録。 */
  async registerCreator(initialize = true): Promise<void> {
    const enrolled = await this.agent.cli<{ signer_id: string; service_id: string; public_key: string }>("creator_enrollment", {
      account_id: this.account.account_id,
      request_nonce: randomBytes(32).toString("base64url"),
    });
    const { offer } = await this.agent.cli<{ offer: { request: { request_id: string } } }>("local_transfer_begin", {
      transfer_account_tag: TAG,
      transfer_scope: {
        origin: this.page.origin,
        account_id: this.account.account_id,
        account_key_id: (await this.api.masterKdf()).account_key_id,
        subject: {
          purpose: "creator_registration",
          account_tag: TAG,
          signer_id: enrolled.signer_id,
          service_id: enrolled.service_id,
          public_key: enrolled.public_key,
          initialize,
        },
      },
    });
    await this.web.registerLocalCreator(await localCheckpointTransport(true).offer(offer.request.request_id));
  }

  /** Vault の作成の前半：常駐サービスが、Vault の ID と鍵と署名つきのラップを作る。 */
  async beginVault(name: string): Promise<Draft> {
    const setup = await this.agent.cli("creator_setup", { creator_account: this.account });
    if (setup === null) throw new Error("Vault 作成用の公開鍵が登録されていません");
    return this.agent.cli<Draft>("begin_vault_creation", { vault_creation: { setup, request_id: randomId(), name, description: "" } });
  }

  /** サーバが、Vault の行を差し替える（サーバも攻撃に加わった状態）。 */
  replaceVaultRow(id: string, row: VaultKeyRow): void {
    const db = new DatabaseSync(join(this.dir.path, "e2e.db"));
    try {
      const { changes } = db
        .prepare("UPDATE vaults SET id = ?, encrypted_metadata = ?, wrapped_key = ? WHERE id = ?")
        .run(row.id, row.encrypted_metadata, row.wrapped_key, id);
      if (changes !== 1) throw new Error("Vault の行がありません");
    } finally {
      db.close();
    }
  }

  /** サーバが、`genuine` を消し、別のアカウントの Vault を、中身ごとこのアカウントのものに見せる。どの鍵で包んだかの値も `genuine` に合わせる。 */
  takeOverVault(genuine: ServerVault, foreign: ServerVault): void {
    const db = new DatabaseSync(join(this.dir.path, "e2e.db"));
    try {
      const own = db.prepare("SELECT user_id FROM vaults WHERE id = ?").get(genuine.id) as { user_id: number };
      db.prepare("DELETE FROM vaults WHERE id = ?").run(genuine.id);
      const { changes } = db
        .prepare("UPDATE vaults SET user_id = ?, account_key_id = ?, recipient_key_id = ?, recipient_key_generation = ? WHERE id = ?")
        .run(own.user_id, genuine.account_key_id ?? null, genuine.recipient_key_id ?? null, genuine.recipient_key_generation ?? null, foreign.id);
      if (changes !== 1) throw new Error("Vault の行がありません");
      db.prepare("UPDATE items SET user_id = ? WHERE vault_pk = (SELECT pk FROM vaults WHERE id = ?)").run(own.user_id, foreign.id);
      // 移した行の変更番号が、このアカウントの同期の範囲に入るようにする
      db.prepare("UPDATE users SET sync_seq = sync_seq + 1000 WHERE id = ?").run(own.user_id);
    } finally {
      db.close();
    }
  }

  /** 常駐サービスが Vault の鍵も記録も持たない状態にする（別の端末で作った Vault など）。 */
  async forgetVault(vault: ServerVault): Promise<void> {
    await this.agent.cli("forget_keys", { key_ids: [this.vaultKeyId(vault, "c")] });
    await this.agent.removeKeyRecords();
    // 作成の下書きの控えも捨てる
    await this.agent.cli("lock");
    await this.agent.cli("unlock");
  }

  /** `serk vault create --require-windows-hello`。 */
  async createVault(name: string): Promise<ServerVault> {
    const draft = await this.beginVault(name);
    const vault = await this.api.request<ServerVault>("POST", "/vaults", {
      body: {
        id: draft.id,
        encrypted_metadata: draft.encrypted_metadata,
        wrapped_key: draft.wrapped_key,
        key_hierarchy: 2,
        account_key_id: draft.account_key_id,
        key_wrap_kind: "hpke",
        recipient_key_id: draft.key_id,
        recipient_key_generation: draft.recipient_generation,
      },
    });
    const { signature } = await this.api.request<{ signature: string }>("GET", `/vaults/${draft.id}/creation-receipt`);
    await this.agent.cli("commit_vault_creation", {
      creator_account: this.account,
      created_vault: draft,
      server_generation: vault.generation,
      vault_receipt: signature,
    });
    return vault;
  }

  /** 預けた鍵の ID（`v`：CLI、`w`：WebUI、`c`：公開鍵ラップ。`serk_core::local_transfer::vault_key_id` など）。 */
  private vaultKeyId(vault: ServerVault, kind: "v" | "w" | "c", account = this.account): string {
    const be64 = (n: number) => {
      const b = Buffer.alloc(8);
      b.writeBigUInt64BE(BigInt(n));
      return b;
    };
    const digest = createHash("sha256").update("serk/v3/agent-vault-key-id");
    for (const text of [account.origin, account.account_id, vault.id]) digest.update(be64(Buffer.byteLength(text))).update(text);
    const hex = digest.update(be64(vault.generation)).update(be64(vault.key_epoch)).digest("hex");
    return `${TAG}:${kind}:${hex.slice(0, 32)}`;
  }

  /** `serk unlock`：CLI が対称ラップの Vault の鍵（`:v:`）を預ける。`account` を渡すと、その相手の鍵として預ける。 */
  async storeVaultKey(vault: ServerVault, account = this.account): Promise<void> {
    await this.agent.cli("store_key", {
      key_id: this.vaultKeyId(vault, "v", account),
      vault_id: vault.id,
      material: Buffer.from(this.seeded.vaultKeys[vault.id]!).toString("base64"),
      persist: true,
    });
  }

  /** `serk unlock --web`：対称ラップの Vault の鍵を WebUI から預ける（`:w:`）。 */
  async depositSymmetric(vault: ServerVault): Promise<void> {
    const { offer } = await this.agent.cli<{ offer: LocalTransferOffer }>("local_vault_deposit_begin", {
      transfer_account_tag: TAG,
      transfer_scope: {
        origin: this.page.origin,
        account_id: this.account.account_id,
        account_key_id: vault.account_key_id,
        subject: { purpose: "vault_key", vault_id: vault.id, generation: vault.generation, key_epoch: vault.key_epoch },
      },
    });
    await this.api.request("POST", "/local-transfer", { body: offer });
    await this.web.submitLocalVault(offer);
    await this.finishDeposit(offer.request.request_id);
  }

  /** `serk agent deposit-vault` の前半：常駐サービスで要求を始め、サーバに中継を頼む。 */
  async beginDeposit(vault: ServerVault): Promise<LocalTransferOffer> {
    const { offer } = await this.agent.cli<{ offer: LocalTransferOffer }>("local_vault_deposit_begin", {
      transfer_account_tag: TAG,
      transfer_scope: {
        origin: this.page.origin,
        account_id: this.account.account_id,
        account_key_id: vault.account_key_id,
        subject: await this.depositSubject(vault),
      },
    });
    await this.api.request("POST", "/local-transfer", { body: offer });
    return offer;
  }

  private async depositSubject(vault: ServerVault): Promise<unknown> {
    if (vault.key_wrap_kind !== "hpke") {
      return { purpose: "vault_key", vault_id: vault.id, generation: vault.generation, key_epoch: vault.key_epoch };
    }
    const setup = await this.agent.cli<{ signer_id: string } | null>("creator_setup", { creator_account: this.account });
    return createdVaultSubject(vault, setup?.signer_id === vault.wrapped_key.split(":")[3]);
  }

  /** `serk agent deposit-vault` の後半：WebUI の応答を受け取り、承認して保存する。 */
  async finishDeposit(id: string): Promise<{ recorded: boolean; reason: string | null }> {
    const reply = await this.api.request("GET", `/local-transfer/${id}/reply`);
    await this.agent.cli("local_transfer_finish", { transfer_reply: reply });
    return this.agent.cli("local_transfer_commit", { request_nonce: id });
  }

  /** ログイン情報を 1 件取り込む（常駐サービスが預かっている鍵で暗号化する）。 */
  async importLogin(vault: ServerVault, title: string): Promise<void> {
    const id = randomId();
    const { envelope } = await this.agent.cli<{ envelope: string }>("encrypt", {
      key_id: this.vaultKeyId(vault, "c"),
      item_id: id,
      revision: 1,
      plaintext: Buffer.from(jsonBytes(loginPayload(title, "alice", "site-password-1"))).toString("base64"),
      current_metadata: vault.encrypted_metadata,
    });
    await this.api.createItem(vault.id, {
      id,
      encrypted_payload: envelope,
      revision: 1,
      vault_generation: vault.generation,
      key_epoch: vault.key_epoch,
    });
  }

  /** `serk agent extension-vaults --add`。 */
  async exposeToExtension(vault: ServerVault): Promise<void> {
    await this.agent.cli("set_extension_vaults", {
      transfer_origin: this.account.origin,
      transfer_account_id: this.account.account_id,
      add: [{
        vault_id: vault.id,
        generation: vault.generation,
        key_epoch: vault.key_epoch,
        metadata_ciphertext: (await this.api.vault(vault.id)).encrypted_metadata,
      }],
    });
  }

  /** ポリシーで、`vaults` をどの相手の拡張にも出す（許可のほかの守りを確かめるため）。前の許可は消える。 */
  async permitForAll(vaults: ServerVault[], peers: { origin: string; account_id: string }[]): Promise<void> {
    const accounts = peers.map(({ origin, account_id }) => ({ origin, account_id }));
    await this.agent.cli("set_policy", {
      policy: JSON.stringify({ vaults: Object.fromEntries(vaults.map((v) => [v.id, { extension_accounts: accounts }])) }),
    });
  }

  /** 拡張に、常駐エージェントにつなぐ形でログインする。 */
  extensionLogin(): Promise<Response> {
    return this.call({
      type: "login",
      serverUrl: this.server.url,
      email: this.email,
      password: PASSWORD,
      secretKey: this.seeded.secretKey,
      storeSecretKey: false,
      reselect: false,
    });
  }

  call(request: Request): Promise<Response> {
    return this.controller.handle(request);
  }
}

/** WebUI のページのふりをする。拡張への要求は、拡張の検査を通してホストに渡す。 */
function stubPage(page: { origin: string; agent?: AgentHarness }, agent: AgentHarness): void {
  page.agent = agent;
  const stored = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (k: string) => stored.get(k) ?? null,
    setItem: (k: string, v: string) => void stored.set(k, v),
    removeItem: (k: string) => void stored.delete(k),
    key: (i: number) => [...stored.keys()][i] ?? null,
    get length() {
      return stored.size;
    },
    clear: () => stored.clear(),
  });
  vi.stubGlobal("window", { location: page, crypto: globalThis.crypto });
  vi.stubGlobal("chrome", {
    runtime: {
      sendMessage: async (_id: string, message: unknown) => {
        const { origin } = page;
        const url = `${origin}/setup/creator-checkpoint`;
        const request = externalRequest(message, { url, origin, frameId: 0 });
        return request ? page.agent?.forward(request) : undefined;
      },
    },
  });
}
