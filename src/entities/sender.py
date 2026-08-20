from typing import Iterable, Iterator
from src.models import ApplicationRecord, ProtectedRecord
from src.crypto.aead import AEADEngine
from src.crypto.nonce import NonceManager

class Sender:
    """
    Simulates the sending entity within the secure data protection subsystem.
    Responsible for securing application records before transmission.
    """
    
    def __init__(self, engine: AEADEngine, nonce_manager: NonceManager):
        self.engine = engine
        self.nonce_manager = nonce_manager

    def _construct_aad(self, sequence_number: int) -> bytes:
        """
        Constructs the Associated Data (AAD) by binding the sequence number 
        and the algorithm identifier.
        """
        seq_bytes = sequence_number.to_bytes(8, byteorder='big')
        algo_bytes = self.engine.algorithm_id.encode('utf-8')
        return seq_bytes + b"|" + algo_bytes

    def process_record(self, record: ApplicationRecord) -> ProtectedRecord:
        """
        Processes a single unencrypted ApplicationRecord into a ProtectedRecord.
        """
        nonce = self.nonce_manager.get_next_nonce()
        aad = self._construct_aad(record.sequence_number)

        ciphertext_with_tag = self.engine.encrypt(
            nonce=nonce,
            plaintext=record.payload,
            aad=aad
        )

        return ProtectedRecord(
            sequence_number=record.sequence_number,
            algorithm_id=self.engine.algorithm_id,
            nonce=nonce,
            aad=aad,
            ciphertext_with_tag=ciphertext_with_tag
        )

    def process_stream(self, records_stream: Iterable[ApplicationRecord]) -> Iterator[ProtectedRecord]:
        """
        Ingests a continuous stream of ApplicationRecords and yields 
        ProtectedRecords on the fly using Python generators.
        This provides an O(1) memory footprint for continuous data feeds.
        """
        for record in records_stream:
            yield self.process_record(record)