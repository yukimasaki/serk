/// <reference lib="webworker" />
/**
 * 鍵束を持つ Web Worker。鍵の導出（Argon2id）と暗号化・復号をここで行い、画面のスレッドを止めない。
 */
import { KeyringHost, transferables, type KeyringRequest } from "./keyringHost";

declare const self: DedicatedWorkerGlobalScope;

const host = new KeyringHost();

self.onmessage = async (event: MessageEvent<KeyringRequest>) => {
  const res = await host.handle(event.data);
  self.postMessage(res, res.ok ? transferables(res.value) : []);
};
