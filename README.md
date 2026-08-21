# Secure Data Protection Subsystem

**AES-GCM & ChaCha20-Poly1305 Authenticated Encryption Engineering**

A secure data protection subsystem for generic chunked/packetized application data,
built around modern Authenticated Encryption with Associated Data (AEAD). The system
supports two interchangeable AEAD configurations — **AES-GCM** and
**ChaCha20-Poly1305** — behind a single unified interface, and adds several
production-grade hardening layers on top of the baseline requirements: a fault-tolerant
sliding-window replay tracker, HKDF-SHA256 sub-session key derivation, streaming
generator pipelines, and strict monotonic nonce management.

Built for **CS6530 — Applied Cryptography (Jul–Nov 2026), IIT Madras**.

> **Author:** Sanchit Lodha (CE24B107)
> **Repository:** https://github.com/Sanchit9587/CS6530_Assignment1

---

## Table of Contents

- [Overview](#overview)
- [Security Architecture](#security-architecture)
- [Project Structure](#project-structure)
- [Software Requirements](#software-requirements)
- [Installation](#installation)
- [Usage](#usage)
  - [Running the Test Suite](#1-running-the-test-suite-tr-1-to-tr-7--bonus)
  - [Running Performance Benchmarks](#2-running-performance-benchmarks-tr-8)
- [Requirement Coverage](#requirement-coverage)
- [Design Notes](#design-notes)
- [License](#license)

---

## Overview

Application records are protected end-to-end through a fixed processing pipeline:

```
Application Record
      │
      ▼
Nonce Management  ──►  Associated Data (AAD)  ──►  AEAD Encryption
      │
      ▼
Protected Application Record
```

On the receiving side, every record passes through replay verification and
authentication *before* decryption is even attempted, so a tampered or replayed packet
never reaches the point of releasing plaintext:

```
Protected Application Record
      │
      ▼
Replay Verification  ──►  Authentication Verification  ──►  Decryption
      │
      ▼
Recovered Application Record
```

The same code path is used regardless of which AEAD configuration is active — the
algorithm choice only changes which primitive is invoked underneath, never the
surrounding logic.

---

## Security Architecture

| Capability | Description | Location |
|---|---|---|
| **Dual AEAD Support** | Unified engine abstracting `AES-GCM` and `ChaCha20-Poly1305`, both using 256-bit keys, behind one interface. | `src/crypto/aead.py` |
| **Strict Nonce Management** | Stateful 96-bit monotonic counter (big-endian encoded) guaranteeing zero nonce reuse per key, with an explicit `OverflowError` guard as the $2^{96}$ limit is approached. | `src/crypto/nonce.py` |
| **Sliding-Window Replay Protection** | Fault-tolerant 64-bit bitwise tracking window that accepts legitimate out-of-order delivery while strictly rejecting duplicate replays, in $O(1)$ time. | `src/entities/receiver.py` |
| **HKDF Sub-Session Key Derivation** | HKDF-SHA256 (RFC 5869) derives context-isolated sub-session keys from a root master secret, so the root key is never handed directly to the AEAD engine. | `src/crypto/hkdf.py` |
| **Streaming Data Pipelines** | Generator-based `process_stream` ingestion on both sender and receiver, giving an $O(1)$ memory footprint for continuous data such as telemetry or audio chunks. | `src/entities/sender.py`, `src/entities/receiver.py` |
| **Active Adversary Simulation** | Fuzzing utility that mutates ciphertext bytes, corrupts authentication tags, tampers with AAD, and clones packets for replay injection — used to drive the negative test cases. | `src/entities/malicious.py` |

---

## Project Structure

```
secure_subsystem/
│
├── src/
│   ├── crypto/
│   │   ├── __init__.py
│   │   ├── aead.py        # Unified AES-GCM / ChaCha20-Poly1305 engine
│   │   ├── hkdf.py        # HKDF-SHA256 key derivation manager
│   │   └── nonce.py       # Stateful 96-bit monotonic counter
│   │
│   ├── entities/
│   │   ├── __init__.py
│   │   ├── sender.py      # Sender entity & streaming generator
│   │   ├── receiver.py    # Receiver entity, sliding window, streaming consumer
│   │   └── malicious.py   # Active adversary / fuzzing utility
│   │
│   └── models.py          # Data structures: ApplicationRecord, ProtectedRecord
│
├── tests/
│   ├── validate.py        # Automated requirement test harness (TR-1–TR-7 + Bonus)
│   └── benchmark.py       # Performance evaluation harness (TR-8, Matplotlib graphing)
│
├── requirements.txt       # Project dependencies
└── README.md              # This file
```

---

## Software Requirements

- **Python** 3.9 or later
- **pip** (bundled with Python)
- A POSIX shell or Windows PowerShell/Command Prompt

### External Libraries

| Library | Minimum Version | Purpose |
|---|---|---|
| [`cryptography`](https://cryptography.io/) | `>=41.0.0` | AES-GCM, ChaCha20-Poly1305, and HKDF-SHA256 primitives |
| [`matplotlib`](https://matplotlib.org/) | `>=3.5.0` | Auto-generated throughput/latency comparison charts |
| [`numpy`](https://numpy.org/) | `>=1.22.0` | Numerical support for the benchmarking harness |

All three are pinned in [`requirements.txt`](requirements.txt).

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/Sanchit9587/CS6530_Assignment1.git
cd CS6530_Assignment1

# 2. Create and activate a virtual environment (recommended)
python -m venv venv
source venv/bin/activate        # On Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt
```

---

## Usage

### 1. Running the Test Suite (TR-1 to TR-7 + Bonus)

```bash
python -m tests.validate
```

This runs the full positive and negative test suite — positive baseline, ciphertext
integrity, authentication tag tampering, AAD mismatch, out-of-order/replay handling via
the sliding window, wrong-key rejection, 10,000-record nonce uniqueness, streaming
generator correctness, and HKDF domain-separation isolation — separately against
**both** AES-GCM and ChaCha20-Poly1305, and prints a `[PASS]`/`[FAIL]` line per check.

### 2. Running Performance Benchmarks (TR-8)

```bash
python -m tests.benchmark
```

This measures mean protect/recover latency ($\mu$s) and throughput (MB/s) for both
AEAD configurations across 64 Bytes, 1 KiB, and 64 KiB payloads (1000 iterations per
size), prints a summary table to the console, and saves two charts to the project root:

- `throughput_comparison.png`
- `latency_comparison.png`

---

## Requirement Coverage

| Requirement | Mechanism |
|---|---|
| FR-2 / FR-9 — AEAD configuration equivalence | Unified `AEADEngine` interface for both algorithms |
| FR-3 / SR-2 — Confidentiality | `Sender.process_record()` — 256-bit keys, 12-byte nonces |
| FR-4 / SR-4 — AAD protection | AAD binds `sequence_number` and `algorithm_id` into the tag |
| FR-5 / SR-3 — Nonce management | `NonceManager` — monotonic 96-bit counter, overflow guard |
| FR-6 / FR-7 / SR-6 — Integrity & fail-closed | `Receiver` rejects on `InvalidTag`, releases nothing |
| FR-8 / SR-5 — Replay protection | `SlidingWindowTracker` — 64-bit bitmask, $O(1)$ checks |
| TR-6 — Wrong-key rejection | Independent key initialization on the `Receiver` |
| TR-8 — Performance | `tests/benchmark.py` across 64 B / 1 KiB / 64 KiB |

Key establishment and key exchange are explicitly **out of scope** — the sender and
receiver are assumed to already share a secret key before communication begins.

---

## Design Notes

- **Nonce reuse is the single biggest risk** with both AES-GCM and ChaCha20-Poly1305, so
  nonces are never randomly generated — a strictly increasing 96-bit counter per key
  makes reuse structurally impossible during normal operation, and an explicit overflow
  guard prevents silent wraparound near the counter's limit.
- **AAD is authenticated but not encrypted**, exactly matching AEAD semantics: it binds
  the record's sequence number and algorithm ID into the tag so neither can be altered
  or spliced without detection, without needing confidentiality on that metadata.
- **Replay handling favors realism over naivety** — a simple "reject anything not
  strictly increasing" check would break under normal network reordering, so a 64-bit
  sliding bitmask window is used instead, tolerating legitimate reordering while still
  strictly blocking duplicates.
- **The root secret never touches the AEAD engine directly** — HKDF-SHA256 always
  derives a context-isolated sub-session key first, containing the blast radius of any
  single session's compromise.
