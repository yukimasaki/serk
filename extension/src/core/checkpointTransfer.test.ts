import { describe, expect, it } from "vitest";
import { checkpointRequest } from "./checkpointTransfer";

const origin = "https://example.com";
const sender = { origin, url: origin + "/setup/creator-checkpoint", frameId: 0 };
const requestId = "AAAAAAAAAAAAAAAAAAAAAA";

describe("WebUI の確認値の受け渡し", () => {
  it("最上位の専用ページからの照会に、ブラウザが検証した origin を使う", () => {
    const request = { type: "checkpoint_offer", requestId, origin: "https://other.example.com" };
    expect(checkpointRequest(request, sender)).toEqual({
      id: 1, type: "checkpoint_offer", checkpoint_origin: origin, checkpoint_request_id: requestId,
    });
    expect(checkpointRequest(request, { ...sender, frameId: 1 })).toBeNull();
    expect(checkpointRequest(request, { ...sender, url: origin + "/" })).toBeNull();
    expect(checkpointRequest(request, { ...sender, origin: "https://other.example.com" })).toBeNull();
  });

  it("確認値専用ページに通常の解錠やペアリングを許可しない", () => {
    expect(checkpointRequest({ type: "unlock" }, sender)).toBeNull();
    expect(checkpointRequest({ type: "local_pair" }, sender)).toBeNull();
  });
});
