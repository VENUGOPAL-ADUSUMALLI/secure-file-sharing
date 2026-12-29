// Moving ciphertext to and from the server: the protocol of blob_transfer.py.
//
// A small ciphertext travels inline as base64 in the JSON request. A larger
// one goes to an upload session first, in checksummed parts, and the request
// then names the session.

import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { ApiError, del, getStream, putBytes, sendJson } from './api';
import { b64, concat, hex, sha256, unb64 } from './bytes';

const INLINE_LIMIT = 256 * 1024;
const PART_SIZE = 4 * 1024 * 1024;
const PART_ATTEMPTS = 3;

export type BlobFields = { blob_b64: string } | { blob_upload: string };

export async function discard(fields: Partial<{ blob_upload: string }>): Promise<void> {
  if (!fields.blob_upload) return;
  try {
    await del(`/api/blobs/${fields.blob_upload}/`);
  } catch {
    // The server purges abandoned sessions on its own.
  }
}

/** Deliver an already-encrypted stream; return the request fields naming it. */
export async function sendCiphertext(pieces: AsyncIterable<Uint8Array>): Promise<BlobFields> {
  let buffer: Uint8Array = new Uint8Array(0);
  let session: string | null = null;
  let partSize = PART_SIZE;
  let number = 0;
  let total = 0;
  const digest = nobleSha256.create();

  const put = async (part: Uint8Array) => {
    const checksum = hex(await sha256(part));
    for (let attempt = 0; attempt < PART_ATTEMPTS; attempt++) {
      try {
        await putBytes(`/api/blobs/${session}/parts/${number}/`, part, { 'X-Content-SHA256': checksum });
        break;
      } catch (error) {
        const status = error instanceof ApiError ? error.status : 599;
        const body = error instanceof ApiError ? (error.body as Record<string, unknown> | null) : null;
        // A retry of a part that did arrive: the server already has it.
        if (status === 409 && body?.next_part === number + 1) break;
        if ((status < 500 && status !== 422) || attempt === PART_ATTEMPTS - 1) throw error;
      }
    }
    digest.update(part);
    total += part.length;
    number += 1;
  };

  try {
    for await (const piece of pieces) {
      buffer = concat([buffer, piece]);
      if (session === null && buffer.length > INLINE_LIMIT) {
        const started = await sendJson<{ upload_id: string; max_part_bytes?: number }>('/api/blobs/', {});
        session = started.upload_id;
        partSize = Math.min(PART_SIZE, started.max_part_bytes ?? PART_SIZE);
      }
      while (session !== null && buffer.length >= partSize) {
        await put(buffer.slice(0, partSize));
        buffer = buffer.slice(partSize);
      }
    }
    if (session === null) return { blob_b64: b64(buffer) };
    if (buffer.length) await put(buffer);
    await sendJson(`/api/blobs/${session}/complete/`, { parts: number, size: total, sha256: hex(digest.digest()) });
    return { blob_upload: session };
  } catch (error) {
    if (session) await discard({ blob_upload: session });
    throw error;
  }
}

export interface FilePayload {
  file_id: string;
  blob_b64: string | null;
  blob_size: number;
}

/** A file's ciphertext, given the server's /file/ answer for it. */
export async function* fetchCiphertext(payload: FilePayload): AsyncGenerator<Uint8Array> {
  if (payload.blob_b64 !== null && payload.blob_b64 !== undefined) {
    yield unb64(payload.blob_b64);
    return;
  }
  yield* getStream(`/api/blobs/file/${encodeURI(payload.file_id)}/`);
}
