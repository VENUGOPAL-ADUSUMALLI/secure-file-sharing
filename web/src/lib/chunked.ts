// Chunked file encryption, byte-for-byte the format of chunked_crypto.py.
//
//   header   "SFSC" | version (1) | chunk size (4, big endian) | prefix (7)
//   chunk*   AES-256-GCM(plaintext chunk), header as associated data
//            nonce = prefix (7) | chunk index (4, big endian) | last? (1)
//
// A blob without the header is the older single-shot format
// (nonce (12) | AES-GCM ciphertext), which still opens.

import { concat, plain } from './bytes';

const MAGIC = [0x53, 0x46, 0x53, 0x43]; // "SFSC"
const VERSION = 1;
const HEADER_LENGTH = 16;
const TAG_LENGTH = 16;
export const CHUNK_SIZE = 1024 * 1024;

export class ChunkedCryptoError extends Error {}

export function generateDek(): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(32));
}

function aesKey(dek: Uint8Array, usage: KeyUsage): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', plain(dek), 'AES-GCM', false, [usage]);
}

function nonce(prefix: Uint8Array, index: number, last: boolean): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(12);
  out.set(prefix);
  new DataView(out.buffer).setUint32(7, index);
  out[11] = last ? 1 : 0;
  return out;
}

/** Pieces of exactly `size` bytes (the last shorter) from a Blob, read lazily. */
async function* blobChunks(source: Blob, size: number): AsyncGenerator<Uint8Array<ArrayBuffer>> {
  for (let offset = 0; offset < source.size; offset += size) {
    yield new Uint8Array(await source.slice(offset, offset + size).arrayBuffer());
  }
}

/** Yield the ciphertext of `source`: the header, then one sealed chunk at a time. */
export async function* encryptChunks(
  source: Blob,
  dek: Uint8Array,
  onProgress?: (plaintextBytes: number) => void,
  chunkSize = CHUNK_SIZE,
): AsyncGenerator<Uint8Array<ArrayBuffer>> {
  const key = await aesKey(dek, 'encrypt');
  const prefix = crypto.getRandomValues(new Uint8Array(7));
  const header = new Uint8Array(HEADER_LENGTH);
  header.set(MAGIC);
  header[4] = VERSION;
  new DataView(header.buffer).setUint32(5, chunkSize);
  header.set(prefix, 9);
  yield header;

  const total = Math.max(1, Math.ceil(source.size / chunkSize));
  let index = 0;
  let done = 0;
  if (source.size === 0) {
    // An empty file is one empty, last chunk.
    yield new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce(prefix, 0, true), additionalData: header }, key, new Uint8Array(0)));
    return;
  }
  for await (const chunk of blobChunks(source, chunkSize)) {
    const last = index === total - 1;
    yield new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce(prefix, index, last), additionalData: header }, key, chunk));
    index += 1;
    done += chunk.length;
    onProgress?.(done);
  }
}

/** Yield the plaintext of a ciphertext stream that arrives in pieces of any size. */
export async function* decryptChunks(
  ciphertext: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  dek: Uint8Array,
  onProgress?: (ciphertextBytes: number) => void,
): AsyncGenerator<Uint8Array<ArrayBuffer>> {
  const key = await aesKey(dek, 'decrypt');
  let buffer: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  let header: Uint8Array<ArrayBuffer> | null = null;
  let legacy = false;
  let chunkSize = 0;
  let prefix: Uint8Array = new Uint8Array(0);
  let index = 0;
  let seen = 0;

  const open = async (sealed: Uint8Array, last: boolean) => {
    try {
      return new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonce(prefix, index, last), additionalData: header! }, key, plain(sealed)));
    } catch {
      throw new ChunkedCryptoError('The file could not be decrypted: wrong key, or it was damaged.');
    }
  };

  for await (const piece of ciphertext) {
    seen += piece.length;
    onProgress?.(seen);
    buffer = concat([buffer, piece]);
    if (header === null && !legacy) {
      if (buffer.length < HEADER_LENGTH) continue;
      if (MAGIC.every((byte, i) => buffer[i] === byte) && buffer[4] === VERSION) {
        header = buffer.slice(0, HEADER_LENGTH);
        chunkSize = new DataView(header.buffer).getUint32(5);
        prefix = header.slice(9, 16);
        buffer = buffer.slice(HEADER_LENGTH);
      } else {
        legacy = true;
      }
    }
    if (header !== null) {
      // Hold one sealed chunk back: only the end of the stream says which is last.
      const sealedSize = chunkSize + TAG_LENGTH;
      while (buffer.length > sealedSize) {
        yield await open(buffer.subarray(0, sealedSize), false);
        buffer = buffer.slice(sealedSize);
        index += 1;
      }
    }
  }

  if (header !== null) {
    yield await open(buffer, true);
    return;
  }
  // The older single-shot format.
  try {
    yield new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: buffer.slice(0, 12) }, key, buffer.slice(12)));
  } catch {
    throw new ChunkedCryptoError('The file could not be decrypted: wrong key, or it was damaged.');
  }
}

/** Decrypt then re-encrypt under a new key, streamed. For a naive revocation. */
export async function* reencryptChunks(
  ciphertext: AsyncIterable<Uint8Array>,
  oldDek: Uint8Array,
  newDek: Uint8Array,
  onProgress?: (bytes: number) => void,
): AsyncGenerator<Uint8Array<ArrayBuffer>> {
  // Collected per stream: the plaintext is re-chunked by encryptChunks.
  const parts: Uint8Array<ArrayBuffer>[] = [];
  for await (const chunk of decryptChunks(ciphertext, oldDek)) parts.push(chunk);
  yield* encryptChunks(new Blob(parts), newDek, onProgress);
}
