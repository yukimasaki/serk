/** 記録の無い Vault（前の版で作った）を WebUI から預けると、拡張の候補に出る（ADR 0020）。 */
import type { LocalTransferOffer } from "@web/vault/localTransfer";
import { World } from "./world";

let world: World | undefined;

afterEach(async () => {
  await world?.stop();
  world = undefined;
  vi.unstubAllGlobals();
});

it("既にある Vault を WebUI から預けると、ログイン情報が拡張の候補に出る", async () => {
  const w = (world = await World.start());
  await w.pair();
  await w.registerCreator();
  const vault = await w.createVault("移行先");
  await w.importLogin(vault, "Example");
  // 前の版で作った Vault と同じ状態：鍵はあるが、記録が無い
  await w.agent.removeKeyRecords();
  await expect(w.exposeToExtension(vault)).rejects.toThrow("WebUI から保存し直してから");

  const id = (await w.beginDeposit(vault)).request.request_id;
  const shown = await w.web.localVaultOffer(id);
  expect(shown).toMatchObject({ vaultName: "移行先", extension: true });
  // 知らない用途（新しい常駐サービスとの組み合わせ）と、中継の途中で書き換えられた要求には応えない
  const scope = shown.offer.request.scope;
  const altered = (subject: object) =>
    ({ ...shown.offer, request: { ...shown.offer.request, scope: { ...scope, subject } } }) as LocalTransferOffer;
  await expect(w.web.submitLocalVault(altered({ purpose: "future_key", vault_id: vault.id }))).rejects.toThrow("Vault の鍵を保存する要求が必要です。");
  await expect(w.web.submitLocalVault(altered({ ...scope.subject, extension: false }))).rejects.toThrow();
  await w.web.submitLocalVault(shown.offer);
  expect(await w.finishDeposit(id)).toEqual({ stored: true, recorded: true, reason: null });
  expect(w.agent.approvals.at(-1)?.body).toContain("拡張機能での使用: 可");
  await w.exposeToExtension(vault);
  expect((await w.extensionLogin()).ok).toBe(true);
  const unlocked = await w.call({ type: "unlockAgent" });
  expect(unlocked.view.vaults).toMatchObject([{ id: vault.id, name: "移行先", state: "ok" }]);
  const synced = await w.call({ type: "sync" });
  expect(synced.view.items.map((i) => i.title)).toEqual(["Example"]);
});

it("預託の途中でサーバが Vault の行か署名鍵の一覧を替えたら、WebUI は鍵を封じない", async () => {
  const w = (world = await World.start());
  await w.pair();
  await w.registerCreator();
  const vault = await w.createVault("移行先");
  const other = await w.createVault("別の Vault");
  await w.agent.removeKeyRecords();
  const id = (await w.beginDeposit(vault)).request.request_id;
  const { offer } = await w.web.localVaultOffer(id);
  const refused = async () => {
    await expect(w.web.submitLocalVault(offer)).rejects.toThrow();
    // 応答は送られていない
    expect(await w.api.request("GET", `/local-transfer/${id}/reply`)).not.toHaveProperty("ciphertext");
  };
  const sync = w.api.sync.bind(w.api);
  const creatorRegistry = w.api.creatorRegistry.bind(w.api);

  // 確かめたあとの一覧だけを替える（版を下げる・失効を足す・無くす）
  const registry = (await creatorRegistry())!;
  for (const altered of [
    { ...registry, version: registry.version - 1 },
    { ...registry, signers: registry.signers.map((s) => ({ ...s, revoked: true })) },
    { ...registry, signers: [] },
    null,
  ]) {
    const spy = vi.spyOn(w.api, "creatorRegistry").mockImplementationOnce(creatorRegistry).mockResolvedValueOnce(altered);
    await refused();
    expect(spy).toHaveBeenCalledTimes(2);
    spy.mockRestore();
  }

  // 封じているあいだに、行を別のラップに替える
  const swapped = vi.spyOn(w.api, "sync").mockImplementation(async (...args) => {
    const page = await sync(...args);
    return { ...page, vaults: [{ ...vault, wrapped_key: other.wrapped_key, version: vault.version + 1 }] };
  });
  swapped.mockImplementationOnce(sync);
  const during = vi.spyOn(w.api, "creatorRegistry").mockImplementationOnce(creatorRegistry).mockImplementationOnce(async () => {
    await w.web.sync();
    return creatorRegistry();
  });
  await refused();
  expect(during.mock.calls.length).toBeGreaterThanOrEqual(2);
  // 送る前に替わっていたとき
  await refused();
});
