"""
benchmark.py

Compares the cost of REVOKING ONE PERSON under:
1. Naive full re-encryption (rewrap for every remaining user)      O(n)
2. Hierarchical key tree (rewrap only along the revoked person's path)  O(log n)
3. Proxy re-encryption (delete one kfrag)                          O(1)

across increasing group sizes, to show how the three mechanisms scale.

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


def pre_revoke_cost(n_remaining):
    """Cost of revoking one person under proxy re-encryption.

    This function looks almost empty, and that is the finding, not a shortcut.

    Under PRE the server holds one re-encryption key fragment (kfrag) per
    recipient.  Revoking someone means deleting theirs.  The file is not
    re-encrypted, no new DEK is minted, and nobody else's key material is
    touched -- so there is genuinely nothing to measure except the deletion
    itself.  See pre_sharing.revoke() and services.pre_revoke(), both of which
    perform zero cryptographic operations (enforced by tests that patch every
    crypto entry point and assert none is called).

    `n_remaining` is accepted only to match the signatures of the other two
    cost functions, and to make the point that the result does not depend on
    it.  We build a grants dict of that size first so the pop() is measured
    against a realistically sized structure.
    """
    grants = {f"user{i}": b"kfrag-placeholder" for i in range(n_remaining + 1)}

    start = time.perf_counter()
    grants.pop("user0")          # <- the entire revocation
    elapsed = time.perf_counter() - start

    return elapsed, 0            # 0 wrap/encrypt operations, always


if __name__ == "__main__":
    content = b"Quarterly financial report - confidential." * 50  # a slightly bigger file
    group_sizes = [5, 20, 50, 100, 500, 1000]

    header = (f"{'Group size':>10} | {'Naive (ms)':>10} | {'Naive ops':>9} | "
              f"{'Tree (ms)':>9} | {'Tree ops':>8} | {'PRE (ms)':>9} | {'PRE ops':>7}")
    print(header)
    print("-" * len(header))
    for n in group_sizes:
        naive_time, naive_ops = naive_revoke_cost(n - 1, content)
        tree_time, tree_ops = tree_revoke_cost(n, content)
        pre_time, pre_ops = pre_revoke_cost(n - 1)
        print(f"{n:>10} | {naive_time*1000:>10.3f} | {naive_ops:>9} | "
              f"{tree_time*1000:>9.3f} | {tree_ops:>8} | {pre_time*1000:>9.6f} | {pre_ops:>7}")

    print()
    print("ops = number of encrypt/wrap operations the revocation had to perform.")
    print("Naive grows with the group, the tree grows with its depth, and PRE is")
    print("flat at zero: it deletes one kfrag and re-encrypts nothing.")
    print()
    print("The tradeoff PRE makes in exchange is NOT visible in this table --")
    print("see BACKEND.md section 7: sharing requires the owner online to mint a")
    print("kfrag, and the proxy is semi-trusted (it must actually delete).")