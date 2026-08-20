from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.exceptions import InvalidTag
from src.crypto.hkdf import HKDFKeyManager

class AEADEngine:
    """
    A unified cryptographic wrapper that supports both AES-GCM and ChaCha20-Poly1305
    with native HKDF key derivation support.
    """
    
    def __init__(self, algorithm_id: str, key: bytes):
        self.algorithm_id = algorithm_id.upper()
        self.key = key
        
        if len(key) != 32:
            raise ValueError("Cryptographic key must be exactly 32 bytes (256 bits).")
            
        if self.algorithm_id == "AES-GCM":
            self.cipher = AESGCM(self.key)
        elif self.algorithm_id == "CHACHA20-POLY1305":
            self.cipher = ChaCha20Poly1305(self.key)
        else:
            raise ValueError("Unsupported algorithm. Use 'AES-GCM' or 'CHACHA20-POLY1305'.")

    @classmethod
    def from_master_key(
        cls, 
        algorithm_id: str, 
        master_key: bytes, 
        context_info: bytes, 
        salt: bytes=None
    ) -> "AEADEngine":
        """
        Derives a context-specific sub-session key via HKDF-SHA256 and instantiates
        an AEADEngine bound strictly to that derived key.
        """
        derived_key = HKDFKeyManager.derive_subsession_key(
            master_key=master_key,
            context_info=context_info,
            salt=salt,
            key_length=32
        )
        return cls(algorithm_id=algorithm_id, key=derived_key)

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        return self.cipher.encrypt(nonce, plaintext, aad)

    def decrypt(self, nonce: bytes, ciphertext_with_tag: bytes, aad: bytes) -> bytes:
        return self.cipher.decrypt(nonce, ciphertext_with_tag, aad)

    @staticmethod
    def generate_key() -> bytes:
        return AESGCM.generate_key(bit_length=256)