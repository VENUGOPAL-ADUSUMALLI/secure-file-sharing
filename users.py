from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes


class User:
    def __init__(self, name: str):
        self.name = name
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.private_key.public_key()

    def wrap_key(self, dek: bytes) -> bytes:
        return self.public_key.encrypt(
            dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    def unwrap_key(self, wrapped_dek: bytes) -> bytes:
        return self.private_key.decrypt(
            wrapped_dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

if __name__ == "__main__":
    alice = User("Alice")
    fake_dek = b"0" * 32

    wrapped = alice.wrap_key(fake_dek)
    unwrapped = alice.unwrap_key(wrapped)

    print("Original DEK:", fake_dek)
    print("Wrapped (hex, first 30 bytes):", wrapped[:30].hex(), "...")
    print("Unwrapped matches original:", unwrapped == fake_dek)