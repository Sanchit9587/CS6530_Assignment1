import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent))

from src.models import ApplicationRecord
from src.crypto.aead import AEADEngine
from src.crypto.nonce import NonceManager
from src.entities.sender import Sender
from src.entities.receiver import Receiver, ReplayError, AuthenticationError
from src.entities.malicious import MaliciousActor

def run_test_suite(algorithm_id: str):
    print(f"\n==========================================")
    print(f" Running Test Suite for: {algorithm_id}")
    print(f"==========================================")

    master_key = AEADEngine.generate_key()
    context_session_a = b"subsession-channel-alpha"
    context_session_b = b"subsession-channel-beta"

    # Instantiate engines using HKDF key derivation
    engine = AEADEngine.from_master_key(algorithm_id, master_key, context_info=context_session_a)
    nonce_mgr = NonceManager()
    sender = Sender(engine, nonce_mgr)
    receiver = Receiver(engine)

    # TR-1: Positive Baseline Test
    try:
        rec = ApplicationRecord(sequence_number=1, payload=b"Valid Payload")
        protected = sender.process_record(rec)
        recovered = receiver.process_record(protected)
        assert recovered.payload == rec.payload
        print("[PASS] TR-1: Positive Baseline Test")
    except Exception as e:
        print(f"[FAIL] TR-1: Positive Baseline Test -> {e}")

    # TR-2: Ciphertext Integrity Test
    try:
        rec = ApplicationRecord(sequence_number=2, payload=b"Ciphertext Tamper Test")
        protected = sender.process_record(rec)
        corrupted = MaliciousActor.corrupt_ciphertext(protected)
        receiver.process_record(corrupted)
        print("[FAIL] TR-2: Failed to reject corrupted ciphertext")
    except AuthenticationError:
        print("[PASS] TR-2: Ciphertext Integrity Test")

    # TR-3: Authentication Tag Test
    try:
        rec = ApplicationRecord(sequence_number=3, payload=b"Tag Tamper Test")
        protected = sender.process_record(rec)
        corrupted = MaliciousActor.corrupt_tag(protected)
        receiver.process_record(corrupted)
        print("[FAIL] TR-3: Failed to reject corrupted tag")
    except AuthenticationError:
        print("[PASS] TR-3: Authentication Tag Test")

    # TR-4: Associated Data (AAD) Test
    try:
        rec = ApplicationRecord(sequence_number=4, payload=b"AAD Tamper Test")
        protected = sender.process_record(rec)
        corrupted = MaliciousActor.corrupt_aad(protected)
        receiver.process_record(corrupted)
        print("[FAIL] TR-4: Failed to reject corrupted AAD")
    except AuthenticationError:
        print("[PASS] TR-4: Associated Data (AAD) Test")

    # TR-5: Advanced Replay Test (Sliding Window)
    try:
        p10 = sender.process_record(ApplicationRecord(sequence_number=10, payload=b"P10"))
        p11 = sender.process_record(ApplicationRecord(sequence_number=11, payload=b"P11"))
        p12 = sender.process_record(ApplicationRecord(sequence_number=12, payload=b"P12"))
        p13 = sender.process_record(ApplicationRecord(sequence_number=13, payload=b"P13"))
        
        receiver.process_record(p10)
        receiver.process_record(p13)
        receiver.process_record(p11)
        receiver.process_record(p12)

        failed = False
        try:
            receiver.process_record(p10)
            failed = True
        except ReplayError: pass
            
        try:
            receiver.process_record(p11)
            failed = True
        except ReplayError: pass

        if failed:
            print("[FAIL] TR-5: Failed to reject replayed sequences")
        else:
            print("[PASS] TR-5: Replay Test (Sliding window handled out-of-order flawlessly)")
            
    except Exception as e:
        print(f"[FAIL] TR-5: Replay Test -> Unexpected error: {e}")

    # TR-6: Wrong-Key Test
    try:
        rec = ApplicationRecord(sequence_number=14, payload=b"Wrong Key Test")
        protected = sender.process_record(rec)
        
        wrong_engine = AEADEngine(algorithm_id, AEADEngine.generate_key())
        wrong_receiver = Receiver(wrong_engine)
        wrong_receiver.tracker.highest_seen = 13 
        
        wrong_receiver.process_record(protected)
        print("[FAIL] TR-6: Failed to reject wrong key")
    except AuthenticationError:
        print("[PASS] TR-6: Wrong-Key Test")

    # TR-7: Nonce Management Verification (10,000 Records)
    try:
        nonces_seen = set()
        bulk_nonce_mgr = NonceManager()
        for _ in range(10000):
            n = bulk_nonce_mgr.get_next_nonce()
            if n in nonces_seen:
                raise ValueError("Duplicate nonce generated!")
            nonces_seen.add(n)
        assert len(nonces_seen) == 10000
        print("[PASS] TR-7: Nonce Management Verification (10,000 unique nonces verified)")
    except Exception as e:
        print(f"[FAIL] TR-7: Nonce Management Verification -> {e}")

    # Bonus 1: Streaming Data Pipeline Verification
    try:
        def live_data_feed():
            for i in range(15, 20):
                yield ApplicationRecord(
                    sequence_number=i, 
                    payload=f"Live stream chunk {i}".encode('utf-8')
                )
        
        raw_stream = live_data_feed()
        encrypted_stream = sender.process_stream(raw_stream)
        recovered_stream = receiver.process_stream(encrypted_stream)
        
        recovered_list = list(recovered_stream)
        assert len(recovered_list) == 5
        assert recovered_list[0].payload == b"Live stream chunk 15"
        print("[PASS] Bonus 1: Streaming Data Pipeline (Generators chained successfully)")
    except Exception as e:
        print(f"[FAIL] Bonus 1: Streaming Data Pipeline -> {e}")

    # Bonus 2: HKDF Cryptographic Isolation Test
    try:
        # Derive engine B from the SAME master key, but DIFFERENT context info
        engine_channel_b = AEADEngine.from_master_key(
            algorithm_id, master_key, context_info=context_session_b
        )
        receiver_channel_b = Receiver(engine_channel_b)
        receiver_channel_b.tracker.highest_seen = 19

        rec_isolation = ApplicationRecord(sequence_number=20, payload=b"Context Isolation Test")
        protected_a = sender.process_record(rec_isolation)

        # Receiver on Channel B must fail to decrypt record protected under Channel A's derived key
        receiver_channel_b.process_record(protected_a)
        print("[FAIL] Bonus 2: HKDF Isolation (Cross-context decryption succeeded unexpectedly)")
    except AuthenticationError:
        print("[PASS] Bonus 2: HKDF Sub-Session Isolation (Domain separation verified)")
    except Exception as e:
        print(f"[FAIL] Bonus 2: HKDF Isolation -> Unexpected error: {e}")

if __name__ == "__main__":
    run_test_suite("AES-GCM")
    run_test_suite("CHACHA20-POLY1305")