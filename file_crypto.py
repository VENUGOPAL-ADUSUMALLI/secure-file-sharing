from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

def generate_dek() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt_file(plaintext: bytes, dek: bytes) -> bytes:
    aesgcm = AESGCM(dek)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return nonce + ciphertext

def decrypt_file(blob: bytes, dek: bytes) -> bytes:
    aesgcm = AESGCM(dek)
    nonce = blob[:12]
    ciphertext = blob[12:]
    return aesgcm.decrypt(nonce, ciphertext, associated_data=None)

if __name__ == "__main__":
    dek = generate_dek()
    original = b"This is a secret message."

    encrypted_blob = encrypt_file(original, dek)
    decrypted = decrypt_file(encrypted_blob, dek)

    print("DEK (hex):", dek.hex())
    print("Encrypted blob (hex):", encrypted_blob.hex())
    print("Decrypted:", decrypted)
    print("Matches original:", decrypted == original)