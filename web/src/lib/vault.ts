// What the app can do with the vault: accounts, and the mechanisms.
//
// This is the browser counterpart of owner_client.py and recipient_client.py.
// Every function here encrypts, wraps or signs IN THE BROWSER and sends the
// server only what those scripts send: ciphertext, wrapped keys, key
// fragments. Plaintext and file keys never leave this module.

import * as umbral from '@nucypher/umbral-pre';
import { ApiError, getJson, metered, sendJson } from './api';
import { b64, plain, unb64 } from './bytes';
import { decryptChunks, encryptChunks, generateDek, reencryptChunks } from './chunked';
import {
  generateIdentity, generateRecoveryCode, Identity, KeyBundle, lockBundle, pemToDer, signLogin,
  umbralPublicB64, unlockBundle,
} from './keys';
import * as lkh from './lkh';
import { BlobFields, discard, fetchCiphertext, FilePayload, sendCiphertext } from './transfer';

export type Mechanism = 'naive' | 'tree' | 'pre' | 'abe';

/** Mechanisms the browser can run today. ABE still needs the Python client. */
export const BROWSER_MECHANISMS: Mechanism[] = ['naive', 'tree', 'pre'];

export const MECHANISM_LABEL: Record<Mechanism, string> = {
  naive: 'Naive re-encryption',
  tree: 'Key tree',
  pre: 'Proxy re-encryption',
  abe: 'Attribute-based',
};

export interface FileSummary {
  file_id: string;
  owner: string;
  mechanism: Mechanism;
  created_at: string;
  size: number;
  recipients: string[];
  authorized?: string[] | null;
  policy?: string;
  threshold?: number;
  shares?: number;
}

/** What one action cost, measured here in the browser. */
export interface Cost {
  action: 'upload' | 'share' | 'revoke';
  keyOps: number;
  requests: number;
  bytesSent: number;
  ms: number;
  reencrypted: boolean;
  note: string;
}

export class VaultError extends Error {}

const idPath = (fileId: string) => fileId.split('/').map(encodeURIComponent).join('/');

/** Everyone who can currently read a file, whatever the mechanism calls them. */
export function readersOf(file: FileSummary): string[] {
  const names = file.mechanism === 'tree' ? file.authorized ?? [] : file.recipients;
  return Array.from(new Set([file.owner, ...names]));
}

export function displayName(file: FileSummary): string {
  const prefix = `${file.owner}/`;
  return file.file_id.startsWith(prefix) ? file.file_id.slice(prefix.length) : file.file_id;
}

// ===========================================================================
// Accounts
// ===========================================================================

export interface RecoveryFile {
  type: 'secureshare-recovery';
  username: string;
  key_bundle: KeyBundle;
}

async function tokenFor(identity: Identity): Promise<string> {
  const { nonce } = await sendJson<{ nonce: string }>('/api/auth/challenge/', { username: identity.username });
  const answer = await sendJson<{ token: string }>('/api/auth/token/', {
    username: identity.username, nonce, signature_b64: b64(signLogin(identity, nonce)),
  });
  return answer.token;
}

export async function usernameTaken(username: string): Promise<boolean> {
  const users = await getJson<{ username: string }[]>('/api/users/');
  return users.some((user) => user.username === username);
}

/** Make keys here, lock them with the password, register the public halves. */
export async function createAccount(username: string, password: string, onStep?: (step: number) => void) {
  onStep?.(1);
  const identity = await generateIdentity(username);
  onStep?.(2);
  const bundle = await lockBundle(identity, password);
  const recoveryCode = generateRecoveryCode();
  const recovery: RecoveryFile = {
    type: 'secureshare-recovery', username, key_bundle: await lockBundle(identity, recoveryCode),
  };
  onStep?.(3);
  await sendJson('/api/users/', {
    username,
    public_key_pem: identity.rsaPublicPem,
    umbral_public_key_b64: umbralPublicB64(identity),
    key_bundle: bundle,
  });
  const token = await tokenFor(identity);
  onStep?.(4);
  return { identity, token, recoveryCode, recovery };
}

/** Fetch the locked bundle, unlock it locally, then prove possession of the key. */
export async function signIn(username: string, password: string) {
  let bundle: KeyBundle;
  try {
    bundle = (await getJson<{ key_bundle: KeyBundle }>(`/api/users/${encodeURIComponent(username)}/key-bundle/`)).key_bundle;
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) {
      throw new VaultError('No web account with that username. Accounts made with the command-line client keep their keys on that computer.');
    }
    throw error;
  }
  // A wrong password stops here: nothing has been sent to the login endpoints.
  const identity = await unlockBundle(username, bundle, password);
  return { identity, token: await tokenFor(identity) };
}

/** Sign in with the recovery file and its code, and set a new password. */
export async function recoverAccount(recovery: RecoveryFile, code: string, newPassword: string) {
  if (recovery?.type !== 'secureshare-recovery') throw new VaultError('That is not a SecureShare recovery file.');
  const identity = await unlockBundle(recovery.username, recovery.key_bundle, code.trim().toUpperCase());
  const token = await tokenFor(identity);
  return { identity, token, newBundle: await lockBundle(identity, newPassword) };
}

export async function storeBundle(bundle: KeyBundle): Promise<void> {
  await sendJson('/api/account/', { key_bundle: bundle }, 'PUT');
}

export async function changePassword(identity: Identity, currentPassword: string, newPassword: string): Promise<void> {
  const { key_bundle } = await getJson<{ key_bundle: KeyBundle }>(`/api/users/${encodeURIComponent(identity.username)}/key-bundle/`);
  await unlockBundle(identity.username, key_bundle, currentPassword); // throws on a wrong password
  await storeBundle(await lockBundle(identity, newPassword));
}

// ===========================================================================
// Directory
// ===========================================================================

export interface PublicKeys {
  public_key_pem: string;
  umbral_public_key_b64: string;
}

export async function publicKeys(usernames: string[]): Promise<Record<string, PublicKeys>> {
  if (!usernames.length) return {};
  return (await sendJson<{ keys: Record<string, PublicKeys> }>('/api/users/public-keys/', { usernames })).keys;
}

export const listFiles = () => getJson<FileSummary[]>('/api/files/');
export const getFile = (fileId: string) => getJson<FileSummary>(`/api/files/${idPath(fileId)}/`);
export const listUsers = () => getJson<{ username: string; created_at: string }[]>('/api/users/');

// ===========================================================================
// RSA key wrapping (naive)
// ===========================================================================

async function wrapFor(publicPem: string, dek: Uint8Array): Promise<string> {
  const key = await crypto.subtle.importKey('spki', pemToDer(publicPem), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  return b64(new Uint8Array(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, plain(dek))));
}

async function unwrap(identity: Identity, wrappedB64: string): Promise<Uint8Array> {
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, identity.rsaPrivate, unb64(wrappedB64)));
  } catch {
    throw new VaultError('Your key could not open this file key.');
  }
}

// ===========================================================================
// Key tree helpers
// ===========================================================================

const b64Links = (links: Record<string, Record<string, Uint8Array>>) =>
  Object.fromEntries(Object.entries(links).map(([node, byChild]) =>
    [node, Object.fromEntries(Object.entries(byChild).map(([child, sealed]) => [child, b64(sealed)]))]));

interface TreePayload extends FilePayload {
  height: number;
  leaf: number;
  leaf_wrap_b64: string;
  path_links: string[];
  wrapped_dek_b64: string;
  // Only in the owner's answer: what the group manager needs.
  manager_secret_b64?: string;
  members?: Record<string, number>;
  versions?: Record<string, number>;
}

/** Unwrap the tree secret with OUR private key. Only the owner's answer carries it. */
async function openTreeAsManager(identity: Identity, payload: TreePayload) {
  if (!payload.manager_secret_b64 || !payload.members || !payload.versions) {
    throw new VaultError('Only the owner can change who has access to this file.');
  }
  const secret = await unwrap(identity, payload.manager_secret_b64);
  const topology: lkh.Topology = { height: payload.height, members: { ...payload.members }, versions: { ...payload.versions } };
  return { secret, topology };
}

// ===========================================================================
// Upload
// ===========================================================================

export interface UploadOptions {
  mechanism: Mechanism;
  recipients: string[];
  threshold?: number;
  shares?: number;
  onProgress?: (fraction: number) => void;
}

async function postWithBlob<T>(path: string, body: Record<string, unknown> & Partial<{ blob_upload: string }>): Promise<T> {
  try {
    return await sendJson<T>(path, body);
  } catch (error) {
    await discard(body); // the ciphertext was delivered but the request refused: drop it
    throw error;
  }
}

async function freeFileId(owner: string, name: string): Promise<string> {
  const clean = name.replace(/[\\/?#%]+/g, '_').trim() || 'file';
  const taken = new Set((await listFiles()).map((file) => file.file_id));
  const dot = clean.lastIndexOf('.');
  const [stem, extension] = dot > 0 ? [clean.slice(0, dot), clean.slice(dot)] : [clean, ''];
  for (let n = 1; ; n++) {
    const candidate = `${owner}/${n === 1 ? clean : `${stem} (${n})${extension}`}`;
    if (!taken.has(candidate)) return candidate;
  }
}

export async function uploadFile(identity: Identity, file: File, options: UploadOptions): Promise<{ summary: FileSummary; cost: Cost }> {
  const { mechanism, onProgress } = options;
  const recipients = Array.from(new Set(options.recipients)).filter((name) => name !== identity.username);
  const started = performance.now();
  let keyOps = 0;

  const { result: summary, meter } = await metered(async () => {
    const fileId = await freeFileId(identity.username, file.name);
    const dek = generateDek();
    const ciphertext = () => sendCiphertext(encryptChunks(file, dek, (done) => onProgress?.(file.size ? done / file.size : 1)));

    if (mechanism === 'naive') {
      // The owner is always wrapped for: sharing and revoking both start by
      // unwrapping the file key with the owner's own key.
      const names = [identity.username, ...recipients];
      const keys = await publicKeys(recipients);
      const wrapped: Record<string, string> = {};
      for (const name of names) {
        const pem = name === identity.username ? identity.rsaPublicPem : keys[name]?.public_key_pem;
        if (!pem) throw new VaultError(`'${name}' is not a registered user.`);
        wrapped[name] = await wrapFor(pem, dek);
        keyOps += 1;
      }
      const blob = await ciphertext();
      return postWithBlob<FileSummary>('/api/naive/upload/', { file_id: fileId, ...blob, wrapped_keys: wrapped });
    }

    if (mechanism === 'tree') {
      // The owner is the group manager, so the tree secret is made here. What
      // is sent is ciphertext only: each leaf key under its member's public
      // key, each node key under its children's keys, the file key under the
      // root key, and the tree secret under OUR OWN public key.
      const names = [identity.username, ...recipients];
      const keys = await publicKeys(recipients);
      for (const name of recipients) if (!keys[name]) throw new VaultError(`'${name}' is not a registered user.`);
      const pemOf = (name: string) => (name === identity.username ? identity.rsaPublicPem : keys[name].public_key_pem);

      const secret = lkh.newSecret();
      const topology = lkh.create(names);
      const { links, operations } = await lkh.allLinks(secret, topology);
      keyOps += operations;
      const leafWraps: Record<string, string> = {};
      for (const name of names) {
        leafWraps[name] = await wrapFor(pemOf(name), await lkh.leafKey(secret, topology, name));
        keyOps += 1;
      }
      const wrappedDek = await lkh.seal(dek, await lkh.rootKey(secret, topology));
      const managerSecret = await wrapFor(identity.rsaPublicPem, secret);
      keyOps += 2;
      const blob = await ciphertext();
      return postWithBlob<FileSummary>('/api/tree/upload/', {
        file_id: fileId, ...blob,
        height: topology.height, members: topology.members, versions: topology.versions,
        links: b64Links(links), leaf_wraps: leafWraps,
        wrapped_dek_b64: b64(wrappedDek), manager_secret_b64: managerSecret,
      });
    }

    if (mechanism === 'pre') {
      const threshold = options.threshold ?? 1;
      const shares = options.shares ?? 1;
      if (!(threshold >= 1 && threshold <= shares)) throw new VaultError('The number of proxies needed must be between 1 and the number of proxies.');
      const ownerPk = identity.umbralSecret.publicKey();
      const [capsule, dekCiphertext] = umbral.encrypt(ownerPk, dek);
      keyOps += 1;
      const blob = await ciphertext();
      let result = await postWithBlob<FileSummary>('/api/pre/upload/', {
        file_id: fileId, ...blob,
        capsule_b64: b64(capsule.toBytes()),
        dek_ciphertext_b64: b64(dekCiphertext),
        owner_public_key_b64: b64(ownerPk.toCompressedBytes()),
        ...(shares > 1 ? { threshold, shares } : {}),
      });
      for (const recipient of recipients) {
        result = await sharePre(identity, fileId, recipient, threshold, shares);
        keyOps += 1;
      }
      return result;
    }

    throw new VaultError(`${MECHANISM_LABEL[mechanism]} is not available in the browser yet.`);
  });

  return {
    summary,
    cost: {
      action: 'upload', keyOps, requests: meter.requests, bytesSent: meter.bytesSent,
      ms: performance.now() - started, reencrypted: false,
      note: mechanism === 'naive'
        ? `The file key was wrapped once for each of ${keyOps} people.`
        : mechanism === 'tree'
          ? `A key tree of height ${summary.authorized ? Math.ceil(Math.log2(Math.max(1, summary.authorized.length))) : 0} was built: one leaf key per person, one link per branch, and the file key under the root key.`
          : `The file key was sealed under your key, and one re-encryption key was made per person.`,
    },
  };
}

// ===========================================================================
// Share
// ===========================================================================

async function sharePre(identity: Identity, fileId: string, recipient: string, threshold: number, shares: number): Promise<FileSummary> {
  const keys = await publicKeys([recipient]);
  if (!keys[recipient]) throw new VaultError(`'${recipient}' is not a registered user.`);
  const recipientPk = umbral.PublicKey.fromCompressedBytes(unb64(keys[recipient].umbral_public_key_b64));
  // The one PRE step that needs the owner's secret key, which is why it runs here.
  const kfrags = umbral.generateKFrags(
    identity.umbralSecret, recipientPk, new umbral.Signer(identity.umbralSecret), threshold, shares, true, true);
  if (shares === 1) {
    return sendJson<FileSummary>('/api/pre/share/', { file_id: fileId, recipient, kfrag_b64: b64(kfrags[0].toBytes()) });
  }
  let summary!: FileSummary;
  // One fragment per proxy. Each proxy is told only about its own.
  for (let proxy = 0; proxy < kfrags.length; proxy++) {
    summary = await sendJson<FileSummary>(`/api/pre/proxy/${proxy}/kfrag/`, {
      file_id: fileId, recipient, kfrag_b64: b64(kfrags[proxy].toBytes()),
    });
  }
  return summary;
}

interface NaivePayload extends FilePayload {
  wrapped_key_b64: string;
  recipients?: string[];
}

export async function shareFile(identity: Identity, file: FileSummary, recipient: string): Promise<{ summary: FileSummary; cost: Cost }> {
  if (file.owner !== identity.username) throw new VaultError('Only the owner can share this file.');
  if (readersOf(file).includes(recipient)) throw new VaultError(`${recipient} already has access.`);
  const started = performance.now();
  let keyOps = 0;
  let note = '';

  const { result: summary, meter } = await metered(async () => {
    if (file.mechanism === 'naive') {
      const payload = await getJson<NaivePayload>(`/api/naive/file/${idPath(file.file_id)}/`);
      const keys = await publicKeys([recipient]);
      if (!keys[recipient]) throw new VaultError(`'${recipient}' is not a registered user.`);
      const dek = await unwrap(identity, payload.wrapped_key_b64);
      const wrapped = await wrapFor(keys[recipient].public_key_pem, dek);
      keyOps = 2;
      note = 'One unwrap with your key and one wrap for the new person. The file was not touched.';
      return sendJson<FileSummary>('/api/naive/share/', { file_id: file.file_id, recipient, wrapped_key_b64: wrapped });
    }
    if (file.mechanism === 'tree') {
      const payload = await getJson<TreePayload>(`/api/tree/file/${idPath(file.file_id)}/`);
      const { secret, topology } = await openTreeAsManager(identity, payload);
      const keys = await publicKeys([recipient]);
      if (!keys[recipient]) throw new VaultError(`'${recipient}' is not a registered user.`);
      // The newcomer is put at a free leaf and connected to the keys the tree
      // already uses. Nothing is rotated and the file is not re-encrypted.
      const joined = await lkh.join(secret, topology, recipient);
      const body: Record<string, unknown> = {
        file_id: file.file_id, recipient,
        height: joined.topology.height, leaf: joined.topology.members[recipient],
        versions: joined.patch.versions, links: b64Links(joined.patch.links),
        leaf_wrap_b64: await wrapFor(keys[recipient].public_key_pem, await lkh.leafKey(secret, joined.topology, recipient)),
      };
      keyOps = joined.operations + 1;
      if (joined.grew) {
        // The tree grew a level, so there is a new root key: move the file key under it.
        const dek = await lkh.unseal(unb64(payload.wrapped_dek_b64), await lkh.rootKey(secret, topology));
        body.wrapped_dek_b64 = b64(await lkh.seal(dek, await lkh.rootKey(secret, joined.topology)));
        keyOps += 1;
      }
      note = `${recipient} was given a leaf of the key tree and connected to the existing keys${joined.grew ? '; the tree grew one level, so the file key was re-wrapped under the new root key' : ''}. The file was not touched.`;
      return sendJson<FileSummary>('/api/tree/share/', body);
    }
    if (file.mechanism === 'pre') {
      keyOps = 1;
      note = `One re-encryption key was made${(file.shares ?? 1) > 1 ? ` and split across ${file.shares} proxies` : ''}. The file was not touched.`;
      return sharePre(identity, file.file_id, recipient, file.threshold ?? 1, file.shares ?? 1);
    }
    throw new VaultError(`Sharing a ${MECHANISM_LABEL[file.mechanism]} file is not available in the browser yet.`);
  });

  return {
    summary,
    cost: { action: 'share', keyOps, requests: meter.requests, bytesSent: meter.bytesSent, ms: performance.now() - started, reencrypted: false, note },
  };
}

// ===========================================================================
// Revoke
// ===========================================================================

export async function revokeFile(identity: Identity, file: FileSummary, username: string): Promise<{ summary: FileSummary; cost: Cost }> {
  if (file.owner !== identity.username) throw new VaultError('Only the owner can remove access.');
  if (username === file.owner) throw new VaultError('The owner cannot be removed.');
  const started = performance.now();
  let keyOps = 0;
  let reencrypted = false;
  let note = '';

  const { result: summary, meter } = await metered(async () => {
    if (file.mechanism === 'naive') {
      const payload = await getJson<NaivePayload>(`/api/naive/file/${idPath(file.file_id)}/`);
      const remaining = (payload.recipients ?? []).filter((name) => name !== username);
      const oldDek = await unwrap(identity, payload.wrapped_key_b64);
      const keys = await publicKeys(remaining.filter((name) => name !== identity.username));
      // A new file key, the WHOLE file re-encrypted under it, and the new key
      // wrapped once per person who keeps access. This is the naive cost.
      const newDek = generateDek();
      const blob: BlobFields = await sendCiphertext(reencryptChunks(fetchCiphertext(payload), oldDek, newDek));
      const wrapped: Record<string, string> = {};
      for (const name of remaining) {
        const pem = name === identity.username ? identity.rsaPublicPem : keys[name].public_key_pem;
        wrapped[name] = await wrapFor(pem, newDek);
        keyOps += 1;
      }
      reencrypted = true;
      note = `The file was re-encrypted under a new key, and that key was wrapped again for the ${remaining.length} people who keep access.`;
      return postWithBlob<FileSummary>('/api/naive/commit-revoke/', {
        file_id: file.file_id, revoked: username, ...blob, wrapped_keys: wrapped,
      });
    }
    if (file.mechanism === 'tree') {
      const payload = await getJson<TreePayload>(`/api/tree/file/${idPath(file.file_id)}/`);
      const { secret, topology } = await openTreeAsManager(identity, payload);
      const oldDek = await lkh.unseal(unb64(payload.wrapped_dek_b64), await lkh.rootKey(secret, topology));
      // Replace every key the removed person knew: only the keys on their path.
      const revoked = await lkh.revoke(secret, topology, username);
      // New file key, the file re-encrypted, and that key wrapped under the NEW root key.
      const newDek = generateDek();
      const blob: BlobFields = await sendCiphertext(reencryptChunks(fetchCiphertext(payload), oldDek, newDek));
      const wrappedDek = await lkh.seal(newDek, await lkh.rootKey(secret, revoked.topology));
      keyOps = revoked.operations + 1;
      reencrypted = true;
      const remaining = Object.keys(revoked.topology.members).length;
      note = `Only the keys on ${username}'s path up the tree were replaced: ${keyOps} key encryptions for ${remaining} remaining people, where naive re-encryption would need ${remaining}. The file was re-encrypted under a new key.`;
      return postWithBlob<FileSummary>('/api/tree/commit-revoke/', {
        file_id: file.file_id, revoked: username, ...blob,
        versions: revoked.patch.versions, links: b64Links(revoked.patch.links), drop: revoked.patch.drop,
        wrapped_dek_b64: b64(wrappedDek),
      });
    }
    if (file.mechanism === 'pre') {
      const shares = file.shares ?? 1;
      const body = { file_id: file.file_id, revoke: username };
      if (shares === 1) {
        note = `The proxy deleted ${username}'s re-encryption key. The stored file is unchanged and nobody else's keys changed.`;
        return sendJson<FileSummary>('/api/pre/revoke/', body);
      }
      let last: FileSummary | null = null;
      let firstError: unknown = null;
      for (let proxy = 0; proxy < shares; proxy++) {
        try {
          last = await sendJson<FileSummary>(`/api/pre/proxy/${proxy}/revoke/`, body);
        } catch (error) {
          firstError ??= error;
        }
      }
      if (!last) throw firstError;
      note = `Each of the ${shares} proxies deleted ${username}'s re-encryption key. The stored file is unchanged and nobody else's keys changed.`;
      return last;
    }
    throw new VaultError(`Removing access from a ${MECHANISM_LABEL[file.mechanism]} file is not available in the browser yet.`);
  });

  return {
    summary,
    cost: { action: 'revoke', keyOps, requests: meter.requests, bytesSent: meter.bytesSent, ms: performance.now() - started, reencrypted, note },
  };
}

// ===========================================================================
// Read
// ===========================================================================

interface PrePayload extends FilePayload {
  capsule_b64: string;
  dek_ciphertext_b64: string;
  owner_public_key_b64: string;
  threshold: number;
  shares: number;
  is_owner: boolean;
  cfrag_b64?: string;
}

export class AccessDeniedError extends Error {}

async function fileKeyAndPayload(identity: Identity, file: FileSummary): Promise<{ dek: Uint8Array; payload: FilePayload }> {
  const path = idPath(file.file_id);
  try {
    if (file.mechanism === 'naive') {
      const payload = await getJson<NaivePayload>(`/api/naive/file/${path}/`);
      return { dek: await unwrap(identity, payload.wrapped_key_b64), payload };
    }
    if (file.mechanism === 'tree') {
      const payload = await getJson<TreePayload>(`/api/tree/file/${path}/`);
      // Our leaf key opens with our private key; each link then opens with the
      // key below it, up to the root key, which opens the file key.
      try {
        const ownLeaf = await unwrap(identity, payload.leaf_wrap_b64);
        const rootKey = await lkh.climb(ownLeaf, payload.path_links.map(unb64));
        return { dek: await lkh.unseal(unb64(payload.wrapped_dek_b64), rootKey), payload };
      } catch (error) {
        if (error instanceof VaultError) throw error;
        throw new VaultError('Your keys could not climb this file\'s key tree.');
      }
    }
    if (file.mechanism === 'pre') {
      const payload = await getJson<PrePayload>(`/api/pre/file/${path}/`);
      const capsule = umbral.Capsule.fromBytes(unb64(payload.capsule_b64));
      const sealed = unb64(payload.dek_ciphertext_b64);
      if (payload.is_owner) return { dek: umbral.decryptOriginal(identity.umbralSecret, capsule, sealed), payload };

      const ownerPk = umbral.PublicKey.fromCompressedBytes(unb64(payload.owner_public_key_b64));
      const cfrags: string[] = [];
      if (payload.shares === 1 && payload.cfrag_b64) {
        cfrags.push(payload.cfrag_b64);
      } else {
        // Ask the proxies one by one until enough of them have answered.
        for (let proxy = 0; proxy < payload.shares && cfrags.length < payload.threshold; proxy++) {
          try {
            cfrags.push((await getJson<{ cfrag_b64: string }>(`/api/pre/proxy/${proxy}/cfrag/${path}/`)).cfrag_b64);
          } catch (error) {
            if (!(error instanceof ApiError)) throw error;
          }
        }
        if (cfrags.length < payload.threshold) {
          throw new AccessDeniedError(`Only ${cfrags.length} of the ${payload.threshold} proxies needed would re-encrypt for you.`);
        }
      }
      // Each fragment is checked against the owner's key before it is used.
      const verified = cfrags.map((text) => umbral.CapsuleFrag.fromBytes(unb64(text))
        .verify(capsule, ownerPk, ownerPk, identity.umbralSecret.publicKey()));
      return { dek: umbral.decryptReencrypted(identity.umbralSecret, ownerPk, capsule, verified, sealed), payload };
    }
  } catch (error) {
    if (error instanceof ApiError && error.status === 403) throw new AccessDeniedError(error.message);
    throw error;
  }
  throw new VaultError(`Opening a ${MECHANISM_LABEL[file.mechanism]} file is not available in the browser yet. Use the Python client for this file.`);
}

/** Download and decrypt a file, here. Returns the plaintext as a Blob. */
export async function openFile(identity: Identity, file: FileSummary, onProgress?: (fraction: number) => void): Promise<Blob> {
  const { dek, payload } = await fileKeyAndPayload(identity, file);
  const parts: Uint8Array<ArrayBuffer>[] = [];
  const total = payload.blob_size || file.size || 1;
  for await (const chunk of decryptChunks(fetchCiphertext(payload), dek, (seen) => onProgress?.(Math.min(1, seen / total)))) {
    parts.push(chunk);
  }
  onProgress?.(1);
  return new Blob(parts);
}
