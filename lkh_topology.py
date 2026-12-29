"""
lkh_topology.py -- the SHAPE of the key tree. No keys, no cryptography.

A binary tree with members at the leaves.  Nodes are named "<height>:<index>":

    height 0 = the leaves        "0:0" "0:1" "0:2" "0:3" ...
    height 1 = their parents     "1:0"       "1:1"
    ...                                "2:0"            <- the root, at `height`

The parent of "h:i" is "h+1:i//2".  Naming a node by its height and position
means that when a full tree has to grow, a new root is simply added on top and
no existing node changes its name.

This module is imported by the client (lkh_tree.py), which holds the keys, and
by the server, which never does: the server only needs the shape, to work out
which stored ciphertexts lie on a member's path and to check that what a
client submits is structurally complete.
"""

from __future__ import annotations


def node_id(height: int, index: int) -> str:
    return f"{height}:{index}"


def parse(node: str) -> tuple[int, int]:
    height, index = node.split(":")
    return int(height), int(index)


def leaf(index: int) -> str:
    return node_id(0, index)


def root(height: int) -> str:
    return node_id(height, 0)


def parent(node: str) -> str:
    height, index = parse(node)
    return node_id(height + 1, index // 2)


def children(node: str) -> list[str]:
    height, index = parse(node)
    if height == 0:
        return []
    return [node_id(height - 1, 2 * index), node_id(height - 1, 2 * index + 1)]


def capacity(height: int) -> int:
    """How many leaves a tree of this height has."""
    return 1 << height


def height_for(member_count: int) -> int:
    """The smallest height whose tree has room for `member_count` members."""
    height = 0
    while capacity(height) < member_count:
        height += 1
    return height


def path(leaf_index: int, height: int) -> list[str]:
    """Every node from a leaf up to the root, the leaf first."""
    nodes = [leaf(leaf_index)]
    while parse(nodes[-1])[0] < height:
        nodes.append(parent(nodes[-1]))
    return nodes


def path_steps(leaf_index: int, height: int) -> list[tuple[str, str]]:
    """The (parent, child) hops a member climbs, bottom-up."""
    nodes = path(leaf_index, height)
    return [(nodes[i + 1], nodes[i]) for i in range(len(nodes) - 1)]


def occupied(members: dict[str, int], height: int) -> set[str]:
    """Every node that has at least one member at or below it."""
    nodes: set[str] = set()
    for leaf_index in members.values():
        nodes.update(path(leaf_index, height))
    return nodes


def first_vacant_leaf(members: dict[str, int], height: int) -> int | None:
    taken = set(members.values())
    for index in range(capacity(height)):
        if index not in taken:
            return index
    return None


def structure_problems(height: int, members: dict[str, int], versions: dict[str, int],
                       links: dict[str, dict[str, str]], leaf_wraps: dict[str, str]) -> list[str]:
    """Why a submitted tree could not work -- or [] if it is structurally whole.

    Pure bookkeeping: it checks that every member has a leaf, a wrapped leaf
    key, and an unbroken chain of links from that leaf to the root, and that
    nothing is stored for a place where no member sits.  It cannot tell whether
    the ciphertexts are *correct* -- the server has no key to check that with
    -- only that none is missing.
    """
    problems = []

    leaves = list(members.values())
    if len(set(leaves)) != len(leaves):
        problems.append("two members share a leaf")
    for name, index in members.items():
        if not isinstance(index, int) or not 0 <= index < capacity(height):
            problems.append(f"'{name}' is at leaf {index}, outside a tree of height {height}")
    if problems:
        return problems

    if set(leaf_wraps) != set(members):
        problems.append("the wrapped leaf keys do not match the member list")

    live = occupied(members, height)
    for name, index in members.items():
        for upper, lower in path_steps(index, height):
            if lower not in links.get(upper, {}):
                problems.append(f"'{name}' has no link from {lower} up to {upper}")
    for node in live:
        if versions.get(node, 0) < 1:
            problems.append(f"node {node} is in use but has no key version")

    for upper, by_child in links.items():
        if upper not in live:
            problems.append(f"links are stored for {upper}, which no member is under")
            continue
        for lower in by_child:
            if lower not in children(upper):
                problems.append(f"{lower} is not a child of {upper}")
            elif lower not in live:
                problems.append(f"a link is stored for {lower}, which no member is under")
    return problems
