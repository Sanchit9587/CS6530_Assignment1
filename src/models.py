from dataclasses import dataclass

@dataclass
class ApplicationRecord:
    """
    Represents the generic chunked application data before cryptographic processing.
    """
    sequence_number: int
    payload: bytes


@dataclass
class ProtectedRecord:
    """
    Represents the finalized, secure packet transmitted from the Sender to the Receiver.
    Contains both the encrypted payload and the cleartext metadata required for verification.
    """
    sequence_number: int
    algorithm_id: str          # e.g., "AES-GCM" or "CHACHA20-POLY1305"
    nonce: bytes               # The 12-byte unique value used during encryption
    aad: bytes                 # Associated Data cryptographically bound to the ciphertext
    ciphertext_with_tag: bytes # The encrypted payload with the 16-byte tag appended