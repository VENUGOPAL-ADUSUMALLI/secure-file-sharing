"""
benchmark.py

Compares the cost of REVOKING ONE PERSON under:
1. Naive full re-encryption (rewrap for every remaining user)
2. Hierarchical key tree (rewrap only along the revoked person's path)

across increasing group sizes, to show how the two mechanisms scale.

Simplification for this benchmark: we use AES key generation to simulate
each "wrap" operation (instead of the RSA wrapping from users.py). This is
because RSA key generation is deliberately slow (that's what makes it
secure), which would make it impractical to quickly set up test groups of
hundreds of people. We already proved the RSA wrapping mechanism works
correctly in naive_revocation.py and key_tree.py - this benchmark is only
measuring HOW MANY wrap operations each mechanism needs as the group
grows, which is independent of which specific wrapping algorithm is used.
"""

import time
from file_crypto import generate_dek, encrypt_file


def build_balanced_tree(users):
    """
    Build a balanced binary tree over a list of usernames.
    Returns a dict: {username: [ancestor_node_ids from immediate parent up to root]}
    """
    nodes = list(users)
    parent = {}
    level = 0
    while len(nodes) > 1:
        next_level = []
        for i in range(0, len(nodes), 2):
            if i + 1 < len(nodes):
                pid = f"L{level}_{i // 2}"
                parent[nodes[i]] = pid
                parent[nodes[i + 1]] = pid
                next_level.append(pid)
            else:
                next_level.append(nodes[i])  # odd one out carries up unchanged
        nodes = next_level
        level += 1

    ancestors = {}
    for user in users:
        chain = []
        cur = user
        while cur in parent:
            cur = parent[cur]
            chain.append(cur)
        ancestors[user] = chain
    return ancestors


def naive_revoke_cost(n_remaining, plaintext):
    start = time.perf_counter()
    new_dek = generate_dek()
    encrypt_file(plaintext, new_dek)
    for _ in range(n_remaining):
        encrypt_file(new_dek, generate_dek())
    elapsed = time.perf_counter() - start
    return elapsed, n_remaining


def tree_revoke_cost(n_users, plaintext):
    users = [f"user{i}" for i in range(n_users)]
    ancestors = build_balanced_tree(users)
    chain = ancestors[users[0]]

    start = time.perf_counter()
    new_dek = generate_dek()
    encrypt_file(plaintext, new_dek)
    for _ in chain:
        encrypt_file(new_dek, generate_dek())  #
    elapsed = time.perf_counter() - start
    return elapsed, len(chain)


if __name__ == "__main__":
    content = b"Quarterly financial report - confidential." * 50  # a slightly bigger file
    group_sizes = [5, 20, 50, 100, 500, 1000]

    print(f"{'Group size':>10} | {'Naive (ms)':>10} | {'Naive ops':>9} | {'Tree (ms)':>9} | {'Tree ops':>8}")
    for n in group_sizes:
        naive_time, naive_ops = naive_revoke_cost(n - 1, content)
        tree_time, tree_ops = tree_revoke_cost(n, content)
        print(f"{n:>10} | {naive_time*1000:>10.3f} | {naive_ops:>9} | {tree_time*1000:>9.3f} | {tree_ops:>8}")