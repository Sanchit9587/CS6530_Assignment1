from src.models import ProtectedRecord

class MaliciousActor:
    """
    Simulates an active adversary that intercepts and mutates protected 
    application records to test subsystem resilience (TR-2 to TR-5).
    """

    @staticmethod
    def corrupt_ciphertext(record: ProtectedRecord) -> ProtectedRecord:
        """
        Flips bits within the encrypted payload while keeping the tag intact (TR-2).
        """
        raw_data = bytearray(record.ciphertext_with_tag)
        # Flip bits in the first byte of the ciphertext portion
        if len(raw_data) > 16:
            raw_data[0] ^= 0xFF
            
        return ProtectedRecord(
            sequence_number=record.sequence_number,
            algorithm_id=record.algorithm_id,
            nonce=record.nonce,
            aad=record.aad,
            ciphertext_with_tag=bytes(raw_data)
        )

    @staticmethod
    def corrupt_tag(record: ProtectedRecord) -> ProtectedRecord:
        """
        Flips bits exclusively inside the trailing 16-byte authentication tag (TR-3).
        """
        raw_data = bytearray(record.ciphertext_with_tag)
        # The last 16 bytes represent the Poly1305 or GHASH tag
        raw_data[-1] ^= 0xFF
        
        return ProtectedRecord(
            sequence_number=record.sequence_number,
            algorithm_id=record.algorithm_id,
            nonce=record.nonce,
            aad=record.aad,
            ciphertext_with_tag=bytes(raw_data)
        )

    @staticmethod
    def corrupt_aad(record: ProtectedRecord) -> ProtectedRecord:
        """
        Alters the Associated Data (AAD) metadata in cleartext (TR-4).
        """
        corrupted_aad = bytearray(record.aad)
        if len(corrupted_aad) > 0:
            corrupted_aad[0] ^= 0xFF
            
        return ProtectedRecord(
            sequence_number=record.sequence_number,
            algorithm_id=record.algorithm_id,
            nonce=record.nonce,
            aad=bytes(corrupted_aad),
            ciphertext_with_tag=record.ciphertext_with_tag
        )

    @staticmethod
    def replay_record(record: ProtectedRecord) -> ProtectedRecord:
        """
        Returns an identical clone of a previously transmitted record (TR-5).
        """
        return ProtectedRecord(
            sequence_number=record.sequence_number,
            algorithm_id=record.algorithm_id,
            nonce=record.nonce,
            aad=record.aad,
            ciphertext_with_tag=record.ciphertext_with_tag
        )