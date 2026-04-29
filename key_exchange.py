from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

class KeyExchange:
    def __init__(self):
        # Generate ECC Private Key (SECP256R1 is a standard elliptic curve)
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.public_key = self.private_key.public_key()

    def get_public_key(self):
        """Returns the public key to be shared with the peer."""
        return self.public_key

    def derive_shared_secret(self, peer_public_key):
        """
        Derives a shared symmetric secret using the peer's public key (ECDH).
        """
        # Perform Elliptic Curve Diffie-Hellman Key Exchange
        shared_key = self.private_key.exchange(ec.ECDH(), peer_public_key)
        
        # Derive a usable symmetric key (32 bytes / 256 bits) using HKDF
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'drone-station-key-exchange',
        ).derive(shared_key)
        
        return derived_key
