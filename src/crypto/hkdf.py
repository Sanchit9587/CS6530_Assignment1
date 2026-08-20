from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

class HKDFKeyManager:
    """
    Handles key derivation using HKDF-SHA256 to isolate sub-session keys
    from a master secret, preventing key overuse and cross-context leakage.
    """

    @staticmethod
    def derive_subsession_key(
        master_key: bytes, 
        context_info: bytes, 
        salt: bytes=None, 
        key_length: int = 32
    ) -> bytes:
        """
        Derives a cryptographically strong sub-session key.

        Args:
            master_key (bytes): Input Key Material (IKM), must be at least 32 bytes.
            context_info (bytes): Application/session context string (e.g., b"session-01-aes-gcm").
            salt (bytes, optional): Non-secret random value for entropy extraction. Defaults to zero-bytes if None.
            key_length (int): Length of output derived key in bytes (default 32 bytes for 256-bit keys).

        Returns:
            bytes: The derived 256-bit sub-session key.
        """
        if len(master_key) < 32:
            raise ValueError("Master key must be at least 32 bytes (256 bits) of entropy.")

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=key_length,
            salt=salt,
            info=context_info,
        )
        return hkdf.derive(master_key)