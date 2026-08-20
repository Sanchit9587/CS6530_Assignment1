# Secure Data Protection Subsystem (AEAD & Cryptographic Engineering)

A robust, production-grade cryptographic data protection subsystem implementing **AES-GCM** and **ChaCha20-Poly1305** authenticated encryption with associated data (AEAD). Built with advanced security features including a 64-bit sliding window replay tracker, HKDF-SHA256 sub-session key derivation, streaming generator pipelines, and strict monotonic nonce management.

---

## Features & Security Architecture

1. **Dual AEAD Support:** Abstracted engine supporting both `AES-GCM` and `ChaCha20-Poly1305` using 256-bit keys (`src/crypto/aead.py`).
2. **Strict Nonce Management:** Stateful 96-bit monotonic counter ensuring zero nonce reuse and explicit overflow protection (`src/crypto/nonce.py`).
3. **Sliding-Window Replay Protection:** Fault-tolerant 64-bit bitwise tracking window that permits out-of-order packet arrival while strictly blocking duplicate replays (`src/entities/receiver.py`).
4. **Sub-Session Key Derivation:** Cryptographic domain separation using HKDF-SHA256 to isolate sub-session keys from a root master secret (`src/crypto/hkdf.py`).
5. **Streaming Data Pipelines:** Python generator-based ingestion (`process_stream`) providing an $O(1)$ memory footprint for continuous data streams (`src/entities/sender.py`, `src/entities/receiver.py`).
6. **Active Adversary Simulation:** Comprehensive fuzzing module capable of mutating ciphertext, authentication tags, AAD metadata, and injecting replay attacks (`src/entities/malicious.py`).

---

## Project Structure

secure_subsystem/
│
├── src/
│   ├── crypto/
│   │   ├── __init__.py
│   │   ├── aead.py       # Unified AES-GCM / ChaCha20-Poly1305 engine
│   │   ├── hkdf.py       # HKDF-SHA256 key derivation manager
│   │   └── nonce.py      # Stateful 96-bit monotonic counter
│   ├── entities/
│   │   ├── __init__.py
│   │   ├── sender.py     # Sender entity & streaming generator
│   │   ├── receiver.py   # Receiver entity, sliding window, & streaming consumer
│   │   └── malicious.py  # Active adversary/fuzzing utility
│   └── models.py         # Data structures (ApplicationRecord, ProtectedRecord)
│
├── tests/
│   ├── validate.py       # Automated requirement test harness (TR-1 to TR-7 + Bonus)
│   └── benchmark.py      # Performance evaluation harness (TR-8 & Matplotlib graphing)
│
├── requirements.txt      # Project dependencies
└── README.md             # Project documentation

Installation & Setup
Clone or navigate to the project directory:

Bash

cd secure_subsystem
Create and activate a virtual environment (Recommended):

Bash

python -m venv venv
source venv/bin/activate  # On Windows use: venv\Scripts\activate
Install dependencies:

Bash

pip install -r requirements.txt


Execution Instructions
1. Run Verification Test Suite (TR-1 through TR-7 + Bonus)
Execute the verification script to validate positive baselines, integrity checks, tag tampering, AAD mismatch, out-of-order sliding window replay protection, wrong-key rejections, 10,000-record nonce uniqueness, streaming generators, and HKDF isolation:

Bash

python -m tests.validate


2. Run Performance Benchmarks & Generate Graphs (TR-8)
Execute the performance evaluator to measure microsecond latencies and throughput across 64 Bytes, 1 KiB, and 64 KiB record sizes. This script will also automatically compile and save high-resolution analytics charts (throughput_comparison.png and latency_comparison.png):

Bash

python -m tests.benchmark

---

## `requirements.txt`

cryptography>=41.0.0
matplotlib>=3.5.0
numpy>=1.22.0