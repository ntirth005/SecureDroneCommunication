import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

class CryptoToolkit:

    # Asymmetric Cryptography (RSA for Key Exchange)

    @staticmethod
    def generate_rsa_keys():
        """Generate RSA 2048-bit key pair (used for exchanging AES key)."""
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        return private_key, public_key

    @staticmethod
    def save_rsa_keys(private_key, public_key, folder="data", prefix="ground_station"):
        """Save RSA keys to PEM files."""
        os.makedirs(folder, exist_ok=True)
        
        priv_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        )
        with open(f"{folder}/{prefix}_rsa_private.pem", "wb") as f:
            f.write(priv_pem)
            
        pub_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(f"{folder}/{prefix}_rsa_public.pem", "wb") as f:
            f.write(pub_pem)
        print(f"[{prefix.replace('_', ' ').title()}] RSA keys generated and saved to '{folder}/' directory.")

    @staticmethod
    def rsa_encrypt(public_key, data):
        """Encrypt data using RSA Public Key (OAEP padding)."""
        ciphertext = public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return ciphertext

    @staticmethod
    def rsa_decrypt(private_key, ciphertext):
        """Decrypt data using RSA Private Key."""
        plaintext = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return plaintext


    # ECC Digital Signatures (ECDSA)

    @staticmethod
    def generate_ecc_keys():
        """Generate ECC key pair for Digital Signatures."""
        private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        public_key = private_key.public_key()
        return private_key, public_key

    @staticmethod
    def save_ecc_keys(private_key, public_key, folder="data", prefix="drone"):
        """Save ECC keys to PEM files."""
        os.makedirs(folder, exist_ok=True)
        
        priv_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        with open(f"{folder}/{prefix}_ecc_private.pem", "wb") as f:
            f.write(priv_pem)
            
        pub_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with open(f"{folder}/{prefix}_ecc_public.pem", "wb") as f:
            f.write(pub_pem)
        print(f"[{prefix.replace('_', ' ').title()}] ECC keys generated and saved to '{folder}/' directory.")


    @staticmethod
    def ecdsa_sign_data(private_key, data):
        """Sign data using ECDSA."""
        signature = private_key.sign(
            data,
            ec.ECDSA(hashes.SHA256())
        )
        return signature

    @staticmethod
    def ecdsa_verify_signature(public_key, data, signature):
        """Verify ECDSA signature."""
        try:
            public_key.verify(
                signature,
                data,
                ec.ECDSA(hashes.SHA256())
            )
            return True
        except Exception:
            return False


    # Symmetric Cryptography (AES CTR)

    @staticmethod
    def generate_aes_key():
        """Generate a random 32-byte key for AES-256."""
        return os.urandom(32)

    @staticmethod
    def aes_encrypt(key, plaintext):
        """
        Encrypt data using AES in CTR mode.
        Using os.urandom(16) creates a secure random nonce for each encryption, 
        ensuring we never reuse the nonce + key pair.
        """
        nonce = os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CTR(nonce), backend=default_backend())
        encryptor = cipher.encryptor()
        
        # CTR mode doesn't need padding
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        return nonce, ciphertext

    @staticmethod
    def aes_decrypt(key, nonce, ciphertext):
        """Decrypt AES CTR mode ciphertext."""
        cipher = Cipher(algorithms.AES(key), modes.CTR(nonce), backend=default_backend())
        decryptor = cipher.decryptor()
        
        # CTR mode doesn't need padding removal
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        return plaintext


    # Message Integrity (MAC)

    @staticmethod
    def generate_mac(key, data):
        """Generate HMAC-SHA256 for data."""
        h = hmac.HMAC(key, hashes.SHA256(), backend=default_backend())
        h.update(data)
        return h.finalize()

    @staticmethod
    def verify_mac(key, data, mac_value):
        """Verify HMAC-SHA256."""
        h = hmac.HMAC(key, hashes.SHA256(), backend=default_backend())
        h.update(data)
        try:
            h.verify(mac_value)
            return True
        except Exception:
            return False
