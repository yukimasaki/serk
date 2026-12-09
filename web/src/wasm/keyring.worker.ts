/// <reference lib="webworker" />
/**
 * 鍵束を持つ Web Worker。鍵の導出（Argon2id）と暗号化・復号をここで行い、画面のスレッドを止めない。
 */
import { KeyringHost, READY_ID, transferables, type KeyringRequest, type KeyringResponse } from "./keyringHost";

declare const self: DedicatedWorkerGlobalScope;

const host = new KeyringHost();

self.onmessage = async (event: MessageEvent<KeyringRequest>) => {
  const res = await host.handle(event.data);
  self.postMessage(res, res.ok ? transferables(res.value) : []);
};

// 読み込めたことを知らせる。このあとで Worker が止まったら、読み込みの失敗ではなく、処理の途中で
// 止まった（鍵導出でメモリが足りなかった、など）とみなす。
self.postMessage({ id: READY_ID, ok: true, value: null } satisfies KeyringResponse);
