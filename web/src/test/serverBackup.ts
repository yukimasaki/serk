/** テスト用：`FakeServer` の DB にあたる部分を控え、あとで戻す（サーバをバックアップから復元したことにする）。 */
import type { FakeServer } from "./fakeServer";

const TABLES = [
  "users", "vaults", "items", "revisions", "tombstones", "rotations", "seq", "tombstoneFloor",
  "accountEncryption", "creatorRegistries", "prfWraps", "recoveryKeys",
] as const;

/** 今の状態を控え、その状態に戻す関数を返す（何度でも呼べる）。セッションは失効させない。 */
export function backupServer(server: FakeServer): () => void {
  const saved = structuredClone(Object.fromEntries(TABLES.map((name) => [name, server[name]])));
  return () => {
    Object.assign(server, structuredClone(saved));
    // 作り直しで失効したセッションも生き返る。
    for (const s of server.sessions.values()) s.revoked = false;
  };
}
