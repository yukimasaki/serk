/** 記録の無い鍵（前の版で預けた鍵）は、拡張に出せない（ADR 0020 の「どの経路の記録を信じるか」）。 */
import { World } from "./world";

let world: World | undefined;

afterEach(async () => {
  await world?.stop();
  world = undefined;
  vi.unstubAllGlobals();
});

it("記録の無い鍵しか預かっていない Vault は、拡張に出せない", async () => {
  const w = (world = await World.start());
  await w.pair();
  await w.registerCreator();
  const vault = await w.createVault("移行先");
  await w.importLogin(vault, "Example");
  await w.agent.removeKeyRecords();
  await expect(w.exposeToExtension(vault)).rejects.toThrow("WebUI から保存し直してから");
});
