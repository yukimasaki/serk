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

it("記録の無い鍵しか預かっていない Vault は、拡張に出せない", async () => {
  const w = (world = await World.start());
  await w.pair();
  await w.registerCreator();
  const vault = await w.createVault("移行先");
  await w.importLogin(vault, "Example");
  await w.agent.removeKeyRecords();
  await expect(w.exposeToExtension(vault)).rejects.toThrow("WebUI から預け直してから");
});
