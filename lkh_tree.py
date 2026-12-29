"""
lkh_tree.py -- a real hierarchical key tree (Logical Key Hierarchy).

This replaces key_tree.py, the fixed four-user prototype whose two "branch
keys" were held by the server.  The idea is the same -- share one key among a
whole subtree of members so that removing someone touches only the keys above
them -- but here it is built properly:

  * ANY GROUP SIZE.  A binary tree, as tall as the group needs; it grows a
    level when it fills up.
  * ANY MEMBER can be revoked, not just one hardcoded name.
  * MEMBERS CAN JOIN after upload.
  * NO KEY ON THE SERVER.  The server stores only ciphertexts of keys.

How the keys are arranged
-------------------------
Every node of the tree has a key.  A member sits at a leaf and knows exactly
the keys on the path from their leaf to the root -- log2(n) keys.  The root key
is the group key: it wraps the file's DEK.

What is stored (all of it ciphertext, all of it safe to hand to the server):

    leaf wrap    a member's leaf key, wrapped under THEIR RSA public key
    link         a node's key, encrypted under ONE child's key
                 (so a node with two occupied children has two links)
    wrapped DEK  the file key, encrypted under the root key

A member unwraps their leaf key with their own private key, then "climbs":
each link on their path is opened with the key just below it, until they hold
the root key and can open the DEK.  Somebody not in the tree has no leaf key
to start from; the server has no private key, so neither does it.

Revoking a member
-----------------
The revoked member knew every key on their path, so every one of those keys is
replaced -- and each new key has to reach the members who remain under that
node.  It is encrypted once per occupied child: under the (already replaced)
key of the child on the path, and under the unchanged key of the sibling
subtree, which the revoked member never knew.  That is at most two
encryptions per level:

    naive   n - 1 wraps          (one per remaining member)
    tree    <= 2 * log2(n)       (two per level of the path)

For 1,000 members: 999 against at most 20.  The file itself is still
re-encrypted under a new DEK, exactly as in the naive mechanism -- the saving
is in key distribution, not in file encryption.

Who can rebuild the tree
------------------------
Replacing keys along a path needs the sibling keys, which an ordinary member
does not have.  The file's OWNER is the group manager and can compute every
node key, because every key is DERIVED from one 32-byte tree secret:

    key(node, version) = HKDF(tree secret, node name, version)

Rotating a key means bumping that node's version number.  So the manager's
entire state is the secret (stored on the server wrapped under the owner's own
RSA public key -- only the owner can open it) plus a table of small integers
that are not secret at all.

Everything here is a pure function over plain dicts; state lives in the caller.
The file encryption and the AES-GCM used for links are file_crypto's, unchanged.
"""

from __future__ import annotations

import copy
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import lkh_topology as shape
from file_crypto import decrypt_file, encrypt_file

# ===========================================================================
# Keys -- everything derives from one tree secret
# ===========================================================================


def new_secret() -> bytes:
    """A fresh 32-byte tree secret. One per file; known only to the owner."""
    return os.urandom(32)


def node_key(secret: bytes, node: str, version: int) -> bytes:
    """The AES-256 key of one node at one version."""
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=f"lkh-node|{node}|{version}".encode(),
    ).derive(secret)


def _key(secret: bytes, topology: dict, node: str) -> bytes:
    return node_key(secret, node, topology["versions"][node])


def root_key(secret: bytes, topology: dict) -> bytes:
    """The group key: the one that wraps the DEK."""
    return _key(secret, topology, shape.root(topology["height"]))


def leaf_key(secret: bytes, topology: dict, username: str) -> bytes:
    """One member's leaf key -- what gets wrapped under their RSA public key."""
    return _key(secret, topology, shape.leaf(topology["members"][username]))


def _link(secret: bytes, topology: dict, upper: str, lower: str) -> bytes:
    """`upper`'s key, encrypted under `lower`'s key."""
    return encrypt_file(_key(secret, topology, upper), _key(secret, topology, lower))


# ===========================================================================
# Building a tree
# ===========================================================================


def create(usernames: list[str]) -> dict:
    """Lay out a tree for these members. Returns its topology (no keys).

    topology = {"height": H, "members": {name: leaf index}, "versions": {node: n}}
    """
    members = {name: index for index, name in enumerate(dict.fromkeys(usernames))}
    if not members:
        raise ValueError("a key tree needs at least one member")
    height = shape.height_for(len(members))
    return {
        "height": height,
        "members": members,
        "versions": {node: 1 for node in shape.occupied(members, height)},
    }


def all_links(secret: bytes, topology: dict) -> tuple[dict, int]:
    """Every link of a freshly built tree. Returns (links, encryptions done)."""
    live = shape.occupied(topology["members"], topology["height"])
    links: dict[str, dict[str, bytes]] = {}
    operations = 0
    for node in live:
        for child in shape.children(node):
            if child in live:
                links.setdefault(node, {})[child] = _link(secret, topology, node, child)
                operations += 1
    return links, operations


def _empty_patch() -> dict:
    # versions: {node: new version}      links: {node: {child: ciphertext}} to set
    # drop: ["node"] forgets a node's links, ["node>child"] forgets one link
    return {"versions": {}, "links": {}, "drop": []}


# ===========================================================================
# Revoking a member -- at most two encryptions per level
# ===========================================================================


def revoke(secret: bytes, topology: dict, username: str) -> tuple[dict, dict, int]:
    """Remove `username` and replace every key they knew.

    Returns (new topology, patch, encryptions done).  The patch is the set of
    changes to send to the server; it is O(log n) in size.

    The caller still has to pick a new DEK, re-encrypt the file and wrap that
    DEK under the new root_key() -- that part is the same in every mechanism.
    """
    if username not in topology["members"]:
        raise KeyError(username)

    topology = copy.deepcopy(topology)
    height = topology["height"]
    vacated = topology["members"].pop(username)
    live = shape.occupied(topology["members"], height)

    patch = _empty_patch()
    operations = 0

    # Walk up from the vacated leaf's parent to the root.
    for upper, lower in shape.path_steps(vacated, height):
        if upper not in live:
            # Nobody is left under this node at all: it needs no key.
            patch["drop"].append(upper)
            continue

        # Somebody remains under `upper`, and the revoked member knew its key.
        topology["versions"][upper] += 1
        patch["versions"][upper] = topology["versions"][upper]

        for child in shape.children(upper):
            if child in live:
                # The child on the path already has its NEW key (we go
                # bottom-up); the sibling keeps a key the revoked member never
                # had. Either way the revoked member cannot open this link.
                patch["links"].setdefault(upper, {})[child] = _link(secret, topology, upper, child)
                operations += 1
            else:
                patch["drop"].append(f"{upper}>{child}")

    return topology, patch, operations


# ===========================================================================
# Joining after upload -- no file re-encryption
# ===========================================================================


def join(secret: bytes, topology: dict, username: str) -> tuple[dict, dict, int, bool]:
    """Add `username` at a free leaf, growing the tree by one level if it is full.

    Returns (new topology, patch, encryptions done, grew).

    Nothing is rotated: the newcomer is being given access to the file as it
    is, so they are simply connected to the existing keys.  If the tree grew,
    the root key is new and the caller must re-wrap the DEK under it (one more
    encryption -- of the 32-byte DEK, not of the file).

    A reused leaf gets a fresh key version, so whoever sat there before a
    revocation cannot use the leaf key they once held.
    """
    if username in topology["members"]:
        raise KeyError(f"{username} is already a member")

    topology = copy.deepcopy(topology)
    patch = _empty_patch()
    operations = 0
    grew = False

    vacant = shape.first_vacant_leaf(topology["members"], topology["height"])
    if vacant is None:
        # Full: put a new root on top. The old tree becomes its left child and
        # no existing node is renamed.
        old_root = shape.root(topology["height"])
        topology["height"] += 1
        new_root = shape.root(topology["height"])
        topology["versions"][new_root] = topology["versions"].get(new_root, 0) + 1
        patch["versions"][new_root] = topology["versions"][new_root]
        patch["links"][new_root] = {old_root: _link(secret, topology, new_root, old_root)}
        operations += 1
        grew = True
        vacant = shape.capacity(topology["height"] - 1)   # first leaf of the new half

    height = topology["height"]
    keyed_before = shape.occupied(topology["members"], height)

    leaf_node = shape.leaf(vacant)
    topology["versions"][leaf_node] = topology["versions"].get(leaf_node, 0) + 1
    patch["versions"][leaf_node] = topology["versions"][leaf_node]
    topology["members"][username] = vacant

    for upper, lower in shape.path_steps(vacant, height):
        if upper in keyed_before:
            # Reached a node the tree already uses: hook on, and stop. Every
            # link above here exists already.
            patch["links"].setdefault(upper, {})[lower] = _link(secret, topology, upper, lower)
            operations += 1
            break
        # An empty stretch of the tree: bring this node into use.
        topology["versions"][upper] = topology["versions"].get(upper, 0) + 1
        patch["versions"][upper] = topology["versions"][upper]
        patch["links"][upper] = {lower: _link(secret, topology, upper, lower)}
        operations += 1

    return topology, patch, operations, grew


# ===========================================================================
# A member climbing to the root -- no tree secret involved
# ===========================================================================


def climb(own_leaf_key: bytes, path_links: list[bytes]) -> bytes:
    """Open each link on our path with the key below it. Returns the root key.

    `path_links` are the ciphertexts on this member's path, bottom-up.  This is
    all an ordinary member can do, and all they need: they never see the tree
    secret or any key off their own path.
    """
    key = own_leaf_key
    for ciphertext in path_links:
        key = decrypt_file(ciphertext, key)
    return key


def apply_patch(links: dict, patch: dict) -> dict:
    """Apply a patch's link changes to a links dict. Used by clients and tests;
    the server has its own copy of this bookkeeping (it works on base64)."""
    links = {node: dict(by_child) for node, by_child in links.items()}
    for entry in patch["drop"]:
        if ">" in entry:
            upper, lower = entry.split(">")
            links.get(upper, {}).pop(lower, None)
        else:
            links.pop(entry, None)
    for upper, by_child in patch["links"].items():
        links.setdefault(upper, {}).update(by_child)
    return {node: by_child for node, by_child in links.items() if by_child}


if __name__ == "__main__":
    people = ["alice", "bob", "carol", "dave"] + [f"user{i}" for i in range(12)]
    secret = new_secret()
    tree = create(people)
    links, setup_ops = all_links(secret, tree)
    print(f"[tree] {len(people)} members, height {tree['height']}, {setup_ops} links")

    def can_reach_root(name, tree, links):
        steps = shape.path_steps(tree["members"][name], tree["height"])
        try:
            return climb(leaf_key(secret, tree, name),
                         [links[upper][lower] for upper, lower in steps]) == root_key(secret, tree)
        except Exception:
            return False

    print("everyone reaches the root:", all(can_reach_root(p, tree, links) for p in people))

    old_tree, old_links = tree, links
    tree, patch, ops = revoke(secret, tree, "bob")
    links = apply_patch(links, patch)
    print(f"[revoke-tree] revoked bob with {ops} key encryptions "
          f"(naive would need {len(people) - 1} wraps)")
    print("the rest still reach the root:",
          all(can_reach_root(p, tree, links) for p in people if p != "bob"))

    bobs_old_leaf = leaf_key(secret, old_tree, "bob")
    steps = shape.path_steps(old_tree["members"]["bob"], old_tree["height"])
    try:
        climb(bobs_old_leaf, [links[u][l] for u, l in steps])
        print("bob still reaches the root: True  <- BUG")
    except Exception:
        print("bob still reaches the root: False")
