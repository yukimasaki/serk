/** Windows Hello で作った Vault を WebUI でローテーションし、ロックせずにそのまま預ける（#387）。 */
import { World } from "./world";

let world: World | undefined;

afterEach(async () => {
  await world?.stop();
  world = undefined;
  vi.unstubAllGlobals();
});

it("ローテーションした直後に、同じ画面から預けられ、拡張の候補に出る", async () => {
  const w = (world = await World.start());
  await w.pair();
  await w.registerCreator();
  const created = await w.createVault("移行先");
  await w.importLogin(created, "Example");

  await w.web.rotateVaultKey(created.id);
  const vault = await w.api.vault(created.id);
  expect(vault.key_epoch).toBe(created.key_epoch + 1);
  const id = (await w.beginDeposit(vault)).request.request_id;
  const shown = await w.web.localVaultOffer(id);
  expect(shown).toMatchObject({ vaultName: "移行先", extension: null });
  await w.web.submitLocalVault(shown.offer);
  expect(await w.finishDeposit(id)).toMatchObject({ stored: true });

  await w.exposeToExtension(vault);
  expect((await w.extensionLogin()).ok).toBe(true);
  const unlocked = await w.call({ type: "unlockAgent" });
  expect(unlocked.view.vaults).toMatchObject([{ id: vault.id, name: "移行先", state: "ok" }]);
  const synced = await w.call({ type: "sync" });
  expect(synced.view.items.map((i) => i.title)).toEqual(["Example"]);
});
