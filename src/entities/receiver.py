from typing import Iterable, Iterator
from cryptography.exceptions import InvalidTag
from src.models import ApplicationRecord, ProtectedRecord
from src.crypto.aead import AEADEngine

class ReplayError(Exception):
    """Custom exception raised when a replayed record is detected."""
    pass

class AuthenticationError(Exception):
    """Custom exception raised when AEAD tag or AAD verification fails."""
    pass

class SlidingWindowTracker:
    """
    Maintains a 64-bit window to allow out-of-order packets while strictly 
    preventing duplicate replays.
    """
    def __init__(self, window_size: int = 64):
        self.window_size = window_size
        self.highest_seen = 0
        self.window_mask = 0

    def check_valid(self, sequence_number: int) -> bool:
        if sequence_number <= 0:
            return False
        if sequence_number > self.highest_seen:
            return True
            
        offset = self.highest_seen - sequence_number
        if offset >= self.window_size:
            return False
            
        is_seen = (self.window_mask & (1 << offset)) != 0
        return not is_seen

    def update(self, sequence_number: int):
        if sequence_number > self.highest_seen:
            shift = sequence_number - self.highest_seen
            self.window_mask = (self.window_mask << shift) | 1
            self.highest_seen = sequence_number
        else:
            offset = self.highest_seen - sequence_number
            self.window_mask |= (1 << offset)
            
        self.window_mask &= ((1 << self.window_size) - 1)


class Receiver:
    """
    Simulates the receiving entity with fault-tolerant sliding window replay tracking.
    """
    
    def __init__(self, engine: AEADEngine):
        self.engine = engine
        self.tracker = SlidingWindowTracker(window_size=64)

    def process_record(self, record: ProtectedRecord) -> ApplicationRecord:
        """Validates and decrypts a single received ProtectedRecord."""
        if not self.tracker.check_valid(record.sequence_number):
            raise ReplayError(
                f"Replay rejected! Sequence {record.sequence_number} is either "
                f"a duplicate or falls outside the 64-record tracking window."
            )

        try:
            plaintext_payload = self.engine.decrypt(
                nonce=record.nonce,
                ciphertext_with_tag=record.ciphertext_with_tag,
                aad=record.aad
            )
        except InvalidTag as e:
            raise AuthenticationError(
                "Authentication verification failed! Record modified or wrong key."
            ) from e

        self.tracker.update(record.sequence_number)

        return ApplicationRecord(
            sequence_number=record.sequence_number,
            payload=plaintext_payload
        )

    def process_stream(self, protected_stream: Iterable[ProtectedRecord]) -> Iterator[ApplicationRecord]:
        """
        Lazily consumes a stream of ProtectedRecords, validates them, and 
        yields the recovered ApplicationRecords on the fly.
        """
        for record in protected_stream:
            yield self.process_record(record)