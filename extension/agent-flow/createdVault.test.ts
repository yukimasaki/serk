/**
 * Windows Hello で作った Vault を拡張の候補に出すまで（ADR 0020 の「常駐サービスから拡張への検証結果の引き渡し」）。
 *
 * サーバ・常駐サービス・WebUI のセッション・拡張は、製品と同じコードを通る。記録は手で作らない。
 */
import { World } from "./world";

let world: World | undefined;

afterEach(async () => {
  await world?.stop();
  world = undefined;
  vi.unstubAllGlobals();
});

it("Windows Hello で作った Vault のログイン情報が、拡張の候補に出る", async () => {
  const w = (world = await World.start());
  await w.pair();
  await w.registerCreator();
  const vault = await w.createVault("移行先");
  await w.importLogin(vault, "Example");
  await w.exposeToExtension(vault);
  expect((await w.extensionLogin()).ok).toBe(true);
  const unlocked = await w.call({ type: "unlockAgent" });
  expect(unlocked.ok).toBe(true);
  expect(w.agent.received.filter((m) => m.type === "unlock").at(-1)!.v2_vault_ids).toEqual([vault.id]);
  expect(unlocked.view.vaults).toMatchObject([{ id: vault.id, name: "移行先", state: "ok" }]);
  const synced = await w.call({ type: "sync" });
  expect(synced.view.items.map((i) => i.title)).toEqual(["Example"]);
});
