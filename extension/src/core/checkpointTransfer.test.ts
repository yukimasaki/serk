import { describe, expect, it } from "vitest";
import { checkpointBeginMessage, externalRequest } from "./checkpointTransfer";

const origin = "https://example.com";
const sender = { origin, url: origin + "/setup/creator-checkpoint", frameId: 0 };
const requestId = "AAAAAAAAAAAAAAAAAAAAAA";
const value = "B".repeat(43);

describe("WebUI の確認値の受け渡し", () => {
  it("最上位の専用ページからの照会に、ブラウザが検証した origin を使う", () => {
    const request = { type: "checkpoint_offer", requestId, origin: "https://other.example.com" };
    expect(externalRequest(request, sender)).toEqual({
      id: 1, type: "checkpoint_offer", checkpoint_origin: origin, checkpoint_request_id: requestId,
    });
    expect(externalRequest(request, { ...sender, frameId: 1 })).toBeNull();
    expect(externalRequest(request, { ...sender, url: origin + "/" })).toBeNull();
    expect(externalRequest(request, { ...sender, origin: "https://other.example.com" })).toBeNull();
  });

  it("ポップアップから確認値の登録を始める要求を作る", () => {
    expect(checkpointBeginMessage(origin, "AQEBAQEBAQEBAQEBAQEBAQ", "a".repeat(32))).toEqual({
      id: 1, type: "checkpoint_begin", checkpoint_origin: origin,
      checkpoint_account_id: "AQEBAQEBAQEBAQEBAQEBAQ", account_key_id: "a".repeat(32),
    });
  });

  it("確認値専用ページに通常の解錠やペアリングを許可しない", () => {
    expect(externalRequest({ type: "unlock" }, sender)).toBeNull();
    expect(externalRequest({ type: "local_pair" }, sender)).toBeNull();
  });
});

describe("WebUI のペアリングの中継", () => {
  it("専用ページからの 3 つの要求に、ブラウザが検証した origin と決まったフィールドだけを入れる", () => {
    expect(externalRequest({ type: "pair_commit", requestId, commitment: value }, sender)).toEqual({
      id: 1, type: "pair_commit", pair_origin: origin, pair_request_id: requestId, pair_commitment: value,
    });
    expect(externalRequest({ type: "pair_reveal", requestId, browserPublic: value, browserRandom: value }, sender)).toEqual({
      id: 1, type: "pair_reveal", pair_origin: origin, pair_request_id: requestId,
      pair_public: value, pair_random: value,
    });
    expect(externalRequest({ type: "pair_cancel", requestId }, sender)).toEqual({
      id: 1, type: "pair_cancel", pair_origin: origin, pair_request_id: requestId,
    });
  });

  it("別のページ・iframe・別の拡張からの要求を断る", () => {
    const request = { type: "pair_cancel", requestId };
    expect(externalRequest(request, { ...sender, url: origin + "/login" })).toBeNull();
    expect(externalRequest(request, { ...sender, frameId: 2 })).toBeNull();
    expect(externalRequest(request, { ...sender, id: "other-extension" })).toBeNull();
  });

  it("余分なフィールドと、長さ・形の違う値を断る", () => {
    expect(externalRequest({ type: "pair_cancel", requestId, extra: true }, sender)).toBeNull();
    expect(externalRequest({ type: "pair_cancel", requestId: "short" }, sender)).toBeNull();
    expect(externalRequest({ type: "pair_commit", requestId, commitment: "short" }, sender)).toBeNull();
    expect(externalRequest({ type: "pair_commit", requestId }, sender)).toBeNull();
    expect(externalRequest({ type: "pair_reveal", requestId, browserPublic: value }, sender)).toBeNull();
    expect(externalRequest({ type: "pair_reveal", requestId, browserPublic: value, browserRandom: "!" }, sender)).toBeNull();
  });
});
