// The key tree (Logical Key Hierarchy): lkh_topology.py and lkh_tree.py, in
// the browser. Same node names, same key derivation, same ciphertext layout,
// so a tree built here opens in the Python clients and the reverse.
//
// Every node of a binary tree has a key. A member sits at a leaf and knows the
// keys on the path from their leaf to the root; the root key wraps the file
// key. What is stored is ciphertext only:
//
//   leaf wrap    a member's leaf key, under THEIR RSA public key
//   link         a node's key, encrypted under ONE child's key
//   wrapped DEK  the file key, encrypted under the root key
//
// The owner can compute every node key, because each derives from one 32-byte
// tree secret:  key(node, version) = HKDF-SHA256(secret, "lkh-node|node|version").
// Replacing a key means raising that node's version.

import { concat, plain, utf8 } from './bytes';

// --- shape: no keys, no cryptography ----------------------------------------

export interface Topology {
  height: number;
  members: Record<string, number>;
  versions: Record<string, number>;
}

/** versions to set, links to set, and entries to forget ("node" or "node>child"). */
export interface Patch<Link> {
  versions: Record<string, number>;
  links: Record<string, Record<string, Link>>;
  drop: string[];
}

const nodeId = (height: number, index: number) => `${height}:${index}`;
const parse = (node: string) => node.split(':').map(Number) as [number, number];
const leaf = (index: number) => nodeId(0, index);
export const root = (height: number) => nodeId(height, 0);

function parent(node: string): string {
  const [height, index] = parse(node);
  return nodeId(height + 1, Math.floor(index / 2));
}

function children(node: string): string[] {
  const [height, index] = parse(node);
  return height === 0 ? [] : [nodeId(height - 1, 2 * index), nodeId(height - 1, 2 * index + 1)];
}

const capacity = (height: number) => 2 ** height;

function heightFor(memberCount: number): number {
  let height = 0;
  while (capacity(height) < memberCount) height += 1;
  return height;
}

/** Every node from a leaf up to the root, the leaf first. */
function path(leafIndex: number, height: number): string[] {
  const nodes = [leaf(leafIndex)];
  while (parse(nodes[nodes.length - 1])[0] < height) nodes.push(parent(nodes[nodes.length - 1]));
  return nodes;
}

/** The (parent, child) hops a member climbs, bottom-up. */
function pathSteps(leafIndex: number, height: number): [string, string][] {
  const nodes = path(leafIndex, height);
  return nodes.slice(0, -1).map((lower, i) => [nodes[i + 1], lower]);
}

/** Every node that has at least one member at or below it. */
function occupied(members: Record<string, number>, height: number): Set<string> {
  const nodes = new Set<string>();
  for (const index of Object.values(members)) for (const node of path(index, height)) nodes.add(node);
  return nodes;
}

function firstVacantLeaf(members: Record<string, number>, height: number): number | null {
  const taken = new Set(Object.values(members));
  for (let index = 0; index < capacity(height); index++) if (!taken.has(index)) return index;
  return null;
}

const copy = (topology: Topology): Topology => ({
  height: topology.height, members: { ...topology.members }, versions: { ...topology.versions },
});

// --- keys --------------------------------------------------------------------

export function newSecret(): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(32));
}

/** The AES-256 key of one node at one version. */
export async function nodeKey(secret: Uint8Array, node: string, version: number): Promise<Uint8Array> {
  const material = await crypto.subtle.importKey('raw', plain(secret), 'HKDF', false, ['deriveBits']);
  // An empty salt is HKDF's "no salt", which is what the Python side uses.
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8(`lkh-node|${node}|${version}`) }, material, 256));
}

const keyOf = (secret: Uint8Array, topology: Topology, node: string) => nodeKey(secret, node, topology.versions[node]);

export const rootKey = (secret: Uint8Array, topology: Topology) => keyOf(secret, topology, root(topology.height));
export const leafKey = (secret: Uint8Array, topology: Topology, username: string) =>
  keyOf(secret, topology, leaf(topology.members[username]));

/** file_crypto.encrypt_file: nonce (12) | AES-256-GCM ciphertext. Used for links and the wrapped file key. */
export async function seal(data: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aes = await crypto.subtle.importKey('raw', plain(key), 'AES-GCM', false, ['encrypt']);
  return concat([iv, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aes, plain(data)))]);
}

export async function unseal(sealed: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const aes = await crypto.subtle.importKey('raw', plain(key), 'AES-GCM', false, ['decrypt']);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: plain(sealed.subarray(0, 12)) }, aes, plain(sealed.subarray(12))));
}

/** `upper`'s key, encrypted under `lower`'s key. */
async function link(secret: Uint8Array, topology: Topology, upper: string, lower: string): Promise<Uint8Array> {
  return seal(await keyOf(secret, topology, upper), await keyOf(secret, topology, lower));
}

// --- building a tree ----------------------------------------------------------

export function create(usernames: string[]): Topology {
  const members: Record<string, number> = {};
  Array.from(new Set(usernames)).forEach((name, index) => { members[name] = index; });
  if (!Object.keys(members).length) throw new Error('a key tree needs at least one member');
  const height = heightFor(Object.keys(members).length);
  const versions: Record<string, number> = {};
  for (const node of occupied(members, height)) versions[node] = 1;
  return { height, members, versions };
}

/** Every link of a freshly built tree, and how many encryptions that took. */
export async function allLinks(secret: Uint8Array, topology: Topology) {
  const live = occupied(topology.members, topology.height);
  const links: Record<string, Record<string, Uint8Array>> = {};
  let operations = 0;
  for (const node of live) {
    for (const child of children(node)) {
      if (!live.has(child)) continue;
      (links[node] ??= {})[child] = await link(secret, topology, node, child);
      operations += 1;
    }
  }
  return { links, operations };
}

const emptyPatch = (): Patch<Uint8Array> => ({ versions: {}, links: {}, drop: [] });

// --- revoking a member: at most two encryptions per level ---------------------

export async function revoke(secret: Uint8Array, before: Topology, username: string) {
  if (!(username in before.members)) throw new Error(`${username} is not a member`);
  const topology = copy(before);
  const vacated = topology.members[username];
  delete topology.members[username];
  const live = occupied(topology.members, topology.height);
  const patch = emptyPatch();
  let operations = 0;

  // Walk up from the vacated leaf's parent to the root.
  for (const [upper] of pathSteps(vacated, topology.height)) {
    if (!live.has(upper)) {
      patch.drop.push(upper); // nobody is left under this node: it needs no key
      continue;
    }
    // Somebody remains under `upper`, and the revoked member knew its key.
    topology.versions[upper] += 1;
    patch.versions[upper] = topology.versions[upper];
    for (const child of children(upper)) {
      if (live.has(child)) {
        // The child on the path already has its NEW key (we go bottom-up); the
        // sibling keeps a key the revoked member never had.
        (patch.links[upper] ??= {})[child] = await link(secret, topology, upper, child);
        operations += 1;
      } else {
        patch.drop.push(`${upper}>${child}`);
      }
    }
  }
  return { topology, patch, operations };
}

// --- joining after upload: no file re-encryption -------------------------------

export async function join(secret: Uint8Array, before: Topology, username: string) {
  if (username in before.members) throw new Error(`${username} is already a member`);
  const topology = copy(before);
  const patch = emptyPatch();
  let operations = 0;
  let grew = false;

  let vacant = firstVacantLeaf(topology.members, topology.height);
  if (vacant === null) {
    // Full: put a new root on top. The old tree becomes its left child and no
    // existing node is renamed.
    const oldRoot = root(topology.height);
    topology.height += 1;
    const newRoot = root(topology.height);
    topology.versions[newRoot] = (topology.versions[newRoot] ?? 0) + 1;
    patch.versions[newRoot] = topology.versions[newRoot];
    patch.links[newRoot] = { [oldRoot]: await link(secret, topology, newRoot, oldRoot) };
    operations += 1;
    grew = true;
    vacant = capacity(topology.height - 1); // first leaf of the new half
  }

  const keyedBefore = occupied(topology.members, topology.height);
  const leafNode = leaf(vacant);
  // A reused leaf gets a fresh key version, so whoever sat there before cannot use the key they held.
  topology.versions[leafNode] = (topology.versions[leafNode] ?? 0) + 1;
  patch.versions[leafNode] = topology.versions[leafNode];
  topology.members[username] = vacant;

  for (const [upper, lower] of pathSteps(vacant, topology.height)) {
    if (keyedBefore.has(upper)) {
      // Reached a node the tree already uses: hook on, and stop.
      (patch.links[upper] ??= {})[lower] = await link(secret, topology, upper, lower);
      operations += 1;
      break;
    }
    // An empty stretch of the tree: bring this node into use.
    topology.versions[upper] = (topology.versions[upper] ?? 0) + 1;
    patch.versions[upper] = topology.versions[upper];
    patch.links[upper] = { [lower]: await link(secret, topology, upper, lower) };
    operations += 1;
  }
  return { topology, patch, operations, grew };
}

// --- a member climbing to the root: no tree secret involved --------------------

/** Open each link on our path with the key below it. Returns the root key. */
export async function climb(ownLeafKey: Uint8Array, pathLinks: Uint8Array[]): Promise<Uint8Array> {
  let key = ownLeafKey;
  for (const ciphertext of pathLinks) key = await unseal(ciphertext, key);
  return key;
}
