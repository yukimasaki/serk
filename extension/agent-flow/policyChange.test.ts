/** 解錠中にポリシーを変えても、許可が残る Vault は解錠したまま使える（ADR 0014 の 6、#420）。 */
import { World } from "./world";

let world: World | undefined;

afterEach(async () => {
  await world?.stop();
  world = undefined;
  vi.unstubAllGlobals();
});

it("解錠中に Vault を外すと、その Vault の鍵だけを捨てる。ロックすれば、残りもロックする", async () => {
  const w = (world = await World.start());
  await w.pair();
  await w.registerCreator();
  const kept = await w.createVault("残す");
  const removed = await w.createVault("外す");
  await w.importLogin(kept, "Kept");
  await w.importLogin(removed, "Removed");
  await w.permitForAll([kept, removed], [w.account]);
  expect((await w.extensionLogin()).ok).toBe(true);
  expect((await w.call({ type: "unlockAgent" })).view.items.map((i) => i.title).sort()).toEqual(["Kept", "Removed"]);

  await w.permitForAll([kept], [w.account]);
  await vi.waitFor(() => expect(w.controller.holdsVaultKey(removed.id)).toBe(false), { timeout: 10_000 });
  expect(w.controller.holdsVaultKey(kept.id)).toBe(true);
  const synced = await w.call({ type: "sync" });
  expect(synced.view.status).toBe("unlocked");
  expect(synced.view.items.map((i) => i.title)).toEqual(["Kept"]);
  expect(w.agent.received.filter((m) => m.type === "unlock")).toHaveLength(1);

  await w.agent.cli("lock", {});
  await vi.waitFor(() => expect(w.controller.status()).toBe("locked"), { timeout: 10_000 });
});
