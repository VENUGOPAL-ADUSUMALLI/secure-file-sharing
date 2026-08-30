from file_crypto import generate_dek, encrypt_file, decrypt_file
from users import User
import time


class Server:
    def __init__(self):
        self.files = {}

    def store_file(self, file_id, blob, wrapped_keys):
        self.files[file_id] = {"blob": blob, "wrapped_keys": dict(wrapped_keys)}

    def get_file(self, file_id):
        return self.files[file_id]

def upload_and_share(server, file_id, plaintext, recipients):
    dek = generate_dek()
    blob = encrypt_file(plaintext, dek)

    wrapped_keys = {}
    for user in recipients:
        wrapped_keys[user.name] = user.wrap_key(dek)

    server.store_file(file_id, blob, wrapped_keys)
    print(f"[upload] '{file_id}' shared with: {[u.name for u in recipients]}")

def try_decrypt_as(server, file_id, user):
    record = server.get_file(file_id)
    wrapped = record["wrapped_keys"].get(user.name)

    if wrapped is None:
        print(f"[access] {user.name} has no key for '{file_id}' -> DENIED")
        return None

    try:
        dek = user.unwrap_key(wrapped)
        plaintext = decrypt_file(record["blob"], dek)
        print(f"[access] {user.name} decrypted '{file_id}': {plaintext!r}")
        return plaintext
    except Exception as e:
        print(f"[access] {user.name} FAILED to decrypt -> {type(e).__name__}")
        return None


def naive_revoke(server, file_id, plaintext, remaining_users):
    start = time.perf_counter()

    new_dek = generate_dek()
    new_blob = encrypt_file(plaintext, new_dek)

    new_wrapped_keys = {}
    for user in remaining_users:
        new_wrapped_keys[user.name] = user.wrap_key(new_dek)

    server.store_file(file_id, new_blob, new_wrapped_keys)

    elapsed = time.perf_counter() - start
    print(f"[revoke] re-encrypted + rewrapped for {len(remaining_users)} users in {elapsed*1000:.3f} ms")
    return elapsed

if __name__ == "__main__":
    server = Server()
    alice = User("Alice")
    bob = User("Bob")
    carol = User("Carol")

    content = b"Quarterly financial report - confidential."
    upload_and_share(server, "report.pdf", content, [alice, bob, carol])

    print("\n--- everyone has access ---")
    try_decrypt_as(server, "report.pdf", alice)
    try_decrypt_as(server, "report.pdf", bob)
    try_decrypt_as(server, "report.pdf", carol)

    print("\n--- revoking Bob ---")
    naive_revoke(server, "report.pdf", content, remaining_users=[alice, carol])

    print("\n--- access after revocation ---")
    try_decrypt_as(server, "report.pdf", alice)
    try_decrypt_as(server, "report.pdf", carol)
    try_decrypt_as(server, "report.pdf", bob)