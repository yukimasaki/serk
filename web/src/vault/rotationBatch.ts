/**
 * Vault Key のローテーションで送るかけらを、リクエストの JSON 本文のバイト数で分ける（ADR 0013）。
 *
 * 暗号文の長さだけで分けると、小さなアイテムや履歴が多い Vault では、ID・版番号・JSON のキーの
 * 分だけ本文がサーバの上限を超え、同じまとまりで 413 になり続ける。
 */
import type { RotationPiece } from "../api/client";

/** 1 回のリクエストの本文の上限（サーバの上限 3 MiB + 16 KiB より小さくする）。 */
export const ROTATION_BODY_LIMIT = 3 * 1024 * 1024;

const encoder = new TextEncoder();
const byteLength = (value: unknown) => encoder.encode(JSON.stringify(value)).byteLength;

export class RotationBatcher {
  private readonly limit: number;
  private readonly send: (pieces: RotationPiece[]) => Promise<void>;
  /** かけらの無い本文（`{"rotation_id": ..., "pieces": []}`）のバイト数。 */
  private readonly base: number;
  private pieces: RotationPiece[] = [];
  private bytes = 0;

  constructor(rotationId: string, send: (pieces: RotationPiece[]) => Promise<void>, limit = ROTATION_BODY_LIMIT) {
    this.limit = limit;
    this.send = send;
    this.base = byteLength({ rotation_id: rotationId, pieces: [] });
  }

  /** 足すと上限を超えるなら、先にそれまでのものを送る。 */
  async add(piece: RotationPiece): Promise<void> {
    const size = byteLength(piece) + (this.pieces.length > 0 ? 1 : 0);
    if (this.pieces.length > 0 && this.base + this.bytes + size > this.limit) await this.flush();
    this.bytes += byteLength(piece) + (this.pieces.length > 0 ? 1 : 0);
    this.pieces.push(piece);
  }

  async flush(): Promise<void> {
    if (this.pieces.length === 0) return;
    const pieces = this.pieces;
    this.pieces = [];
    this.bytes = 0;
    await this.send(pieces);
  }
}
