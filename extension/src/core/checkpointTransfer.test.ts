import { describe, expect, it } from "vitest";
import { checkpointRequest } from "./checkpointTransfer";

const origin = "https://example.com";
const sender = { origin, url: origin + "/setup/creator-checkpoint", frameId: 0 };
const scope = { origin, account_id: "AAAAAAAAAAAAAAAAAAAAAA", account_key_id: "a".repeat(32) };

describe("WebUI の確認値の受け渡し", () => {
  it("最上位の専用ページからの要求を確認値の用途に限定する", () => {
    const request = { type: "checkpoint_begin", scope: { ...scope, subject: { purpose: "vault_key" } } };
    expect(checkpointRequest(request, sender)).toEqual({
      id: 1,
      type: "checkpoint_begin",
      checkpoint_scope: { ...scope, subject: { purpose: "creator_checkpoint" } },
    });
    expect(checkpointRequest(request, { ...sender, frameId: 1 })).toBeNull();
    expect(checkpointRequest(request, { ...sender, url: origin + "/" })).toBeNull();
    expect(checkpointRequest(request, {
      ...sender, origin: "https://other.example.com", url: "https://other.example.com/setup/creator-checkpoint",
    })).toBeNull();
  });

  it("通常の解錠やペアリング要求を WebUI から転送しない", () => {
    expect(checkpointRequest({ type: "unlock" }, sender)).toBeNull();
    expect(checkpointRequest({ type: "local_pair" }, sender)).toBeNull();
  });
});
