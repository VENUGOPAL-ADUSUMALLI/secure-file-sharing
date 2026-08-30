from file_crypto import generate_dek
from file_crypto import generate_dek, encrypt_file, decrypt_file
node_keys = {
    "root": generate_dek(),
    "n1": generate_dek(),
    "n2": generate_dek(),
    "alice": generate_dek(),
    "bob": generate_dek(),
    "carol": generate_dek(),
    "dave": generate_dek(),
}
known_paths = {
    "alice": ["alice", "n1", "root"],
    "bob": ["bob", "n1", "root"],
    "carol": ["carol", "n2", "root"],
    "dave": ["dave", "n2", "root"],
}

def upload_with_tree(plaintext):
    dek = generate_dek()
    blob = encrypt_file(plaintext, dek)
    wrapped_for_branch = {
        "n1": encrypt_file(dek, node_keys["n1"]),
        "n2": encrypt_file(dek, node_keys["n2"]),
    }
    return blob, wrapped_for_branch


def try_decrypt_with_tree(blob, wrapped_for_branch, person):
    if person not in known_paths:
        print(f"[access] {person} has no path in the tree -> DENIED")
        return None
    branch = known_paths[person][1]
    branch_key = node_keys[branch]
    try:
        dek = decrypt_file(wrapped_for_branch[branch], branch_key)
        plaintext = decrypt_file(blob, dek)
        print(f"[access] {person} decrypted: {plaintext!r}")
        return plaintext
    except Exception as e:
        print(f"[access] {person} FAILED -> {type(e).__name__}")
        return None


import time

def revoke_bob(plaintext):
    start = time.perf_counter()
    wrap_count = 0

    node_keys["n1"] = generate_dek()
    wrap_count += 1

    new_dek = generate_dek()
    new_blob = encrypt_file(plaintext, new_dek)

    new_wrapped_for_branch = {
        "n1": encrypt_file(new_dek, node_keys["n1"]),
        "n2": encrypt_file(new_dek, node_keys["n2"]),
    }
    wrap_count += 2

    del known_paths["bob"]

    elapsed = time.perf_counter() - start
    print(f"[revoke-tree] {wrap_count} wrap operations for {len(known_paths)} remaining users, {elapsed*1000:.3f} ms")
    return new_blob, new_wrapped_for_branch, elapsed

if __name__ == "__main__":
    content = b"Quarterly financial report - confidential."
    blob, wrapped_for_branch = upload_with_tree(content)

    print("--- everyone has access ---")
    for person in ["alice", "bob", "carol", "dave"]:
        try_decrypt_with_tree(blob, wrapped_for_branch, person)

    print("\n--- revoking Bob via key tree ---")
    blob, wrapped_for_branch, elapsed = revoke_bob(content)

    print("\n--- access after revocation ---")
    for person in ["alice", "bob", "carol", "dave"]:
        try_decrypt_with_tree(blob, wrapped_for_branch, person)