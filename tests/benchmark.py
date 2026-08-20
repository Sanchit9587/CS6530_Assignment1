import os
import sys
import time
from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np

# Add project root directory to sys.path
sys.path.append(str(Path(__file__).parent.parent))

from src.models import ApplicationRecord
from src.crypto.aead import AEADEngine
from src.crypto.nonce import NonceManager
from src.entities.sender import Sender
from src.entities.receiver import Receiver

PAYLOAD_SIZES = {
    "64 Bytes": 64,
    "1 KiB": 1024,
    "64 KiB": 65536
}
ITERATIONS = 1000

def run_benchmarks():
    """Runs TR-8 benchmarks, prints numerical tables, and stores results for visualization."""
    algorithms = ["AES-GCM", "CHACHA20-POLY1305"]
    results = {algo: {} for algo in algorithms}

    for algo in algorithms:
        print(f"\n==========================================================================")
        print(f" TR-8 Performance Evaluation: {algo} ({ITERATIONS} Iterations)")
        print(f"==========================================================================")
        print(f"{'Payload Size':<15} | {'Avg Protect (μs)':<18} | {'Avg Recover (μs)':<18} | {'Throughput (MB/s)':<18}")
        print("-" * 75)

        key = AEADEngine.generate_key()
        engine = AEADEngine(algo, key)

        for label, size_bytes in PAYLOAD_SIZES.items():
            payload = os.urandom(size_bytes)
            protect_times = []
            recover_times = []

            for seq in range(1, ITERATIONS + 1):
                nonce_mgr = NonceManager(starting_value=seq)
                sender = Sender(engine, nonce_mgr)
                receiver = Receiver(engine)
                rec = ApplicationRecord(sequence_number=seq, payload=payload)

                t0 = time.perf_counter()
                protected = sender.process_record(rec)
                t1 = time.perf_counter()
                protect_times.append(t1 - t0)

                t2 = time.perf_counter()
                receiver.process_record(protected)
                t3 = time.perf_counter()
                recover_times.append(t3 - t2)

            avg_protect_us = (sum(protect_times) / ITERATIONS) * 1e6
            avg_recover_us = (sum(recover_times) / ITERATIONS) * 1e6
            total_time_s = sum(protect_times) + sum(recover_times)
            total_data_mb = (size_bytes * ITERATIONS * 2) / (1024 * 1024)
            throughput_mbps = total_data_mb / total_time_s

            results[algo][label] = {
                "protect_us": avg_protect_us,
                "recover_us": avg_recover_us,
                "throughput_mbps": throughput_mbps
            }

            print(f"{label:<15} | {avg_protect_us:<18.2f} | {avg_recover_us:<18.2f} | {throughput_mbps:<18.2f}")

    return results

def plot_results(results):
    """Generates and saves performance graphs using Matplotlib."""
    labels = list(PAYLOAD_SIZES.keys())
    x = np.arange(len(labels))
    width = 0.35

    # 1. Plot Throughput (MB/s)
    fig, ax = plt.subplots(figsize=(10, 6))
    aes_throughput = [results["AES-GCM"][l]["throughput_mbps"] for l in labels]
    chacha_throughput = [results["CHACHA20-POLY1305"][l]["throughput_mbps"] for l in labels]

    ax.bar(x - width/2, aes_throughput, width, label='AES-GCM', color='#1f77b4')
    ax.bar(x + width/2, chacha_throughput, width, label='ChaCha20-Poly1305', color='#ff7f0e')

    ax.set_ylabel('Throughput (MB/s)')
    ax.set_title('Cryptographic Throughput Comparison by Payload Size')
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.legend()
    ax.grid(axis='y', linestyle='--', alpha=0.7)
    
    plt.tight_layout()
    plt.savefig("throughput_comparison.png", dpi=300)
    print("\nSaved 'throughput_comparison.png'")

    # 2. Plot Latency (Protection vs Recovery) for 64 KiB
    fig2, ax2 = plt.subplots(figsize=(8, 6))
    ops = ['Protect (Encrypt)', 'Recover (Decrypt)']
    x2 = np.arange(len(ops))
    
    aes_lat = [results["AES-GCM"]["64 KiB"]["protect_us"], results["AES-GCM"]["64 KiB"]["recover_us"]]
    chacha_lat = [results["CHACHA20-POLY1305"]["64 KiB"]["protect_us"], results["CHACHA20-POLY1305"]["64 KiB"]["recover_us"]]

    ax2.bar(x2 - width/2, aes_lat, width, label='AES-GCM', color='#1f77b4')
    ax2.bar(x2 + width/2, chacha_lat, width, label='ChaCha20-Poly1305', color='#ff7f0e')

    ax2.set_ylabel('Latency (Microseconds - μs)')
    ax2.set_title('64 KiB Record Latency: Protection vs Recovery')
    ax2.set_xticks(x2)
    ax2.set_xticklabels(ops)
    ax2.legend()
    ax2.grid(axis='y', linestyle='--', alpha=0.7)

    plt.tight_layout()
    plt.savefig("latency_comparison.png", dpi=300)
    print("Saved 'latency_comparison.png'")

if __name__ == "__main__":
    benchmark_data = run_benchmarks()
    plot_results(benchmark_data)