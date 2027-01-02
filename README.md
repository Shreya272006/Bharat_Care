# BHARAT TRUST LOG

[![Bharat Trust Log CI](https://github.com/Shreya272006/Bharat_Care/actions/workflows/ci.yml/badge.svg)](https://github.com/Shreya272006/Bharat_Care/actions/workflows/ci.yml)

**Tagline:** *Trust Every Record. Verify Every Change.*  
**Hackathon:** INCURSION 2027 (GDG DIT, Dr. D. Y. Patil Institute of Technology, Pimpri, Pune)  
**Track & PS:** Glass Wall (`GW-4`) — *Bharat Trust Log: A National Transparency Log for Government Records*  
**Team:** Merge Conflict — Kulkarni Aditya Sameer & Kale Shreya Suresh (TE Computer Engineering, GCOEAR Avasari Khurd, Pune)

---

## Key Capabilities Implemented (Round 2 Prototype)
- **RFC 6962 / 9162 Merkle Transparency Log:** Domain-separated SHA-256 (`0x00` leaf, `0x01` node), separated Ed25519 Issuer & Log Operator keys, $O(\log_2 N)$ inclusion & consistency proofs, zero PII on the public log.
- **JCS-Style Canonical JSON (Subset):** Deterministic sorted-key UTF-8 serialization (`json.dumps(..., sort_keys=True, separators=(",", ":"), allow_nan=False)`) shared identically between Python and browser TypeScript.
- **5 Role Profiles, Signed Tokens & Maker-Checker Workflow:** `Maker (Clerk)`, `Checker (Officer)`, `Dept Admin (Keys)`, `Citizen (User)`, and `Independent Auditor` across 6 simulated departments (`MH-REV`, `MH-MUN`, `MH-RTI`, `MH-EDU`, `MH-TRP`, `MH-LIC`), enforcing HMAC-SHA256 `X-BTL-Token` RBAC, `maker_id != checker_id`, and cold-start auto-seeding.
- **True Browser Offline Verifier (`@noble/ed25519` + WebCrypto):** Verifies SHA-256 salted commitment, Ed25519 Issuer & STH signatures, and RFC 6962 Merkle inclusion locally with zero network calls, displaying explicit Honest Scope limits.
- **Multilingual Citizen Experience (`EN / हिं / मरा`) + Voice Accessibility:** Instant static JSON i18n (`frontend/src/i18n/translations.json`) + optional local Kokoro TTS (`http://127.0.0.1:8001/tts`) with browser Web Speech fallback.
- **QR Certificates, W3C VC & Linked Version Chain:** Printable certificate with scannable QR code, `.btlproof.json` & W3C Verifiable Credential export, and `v1 -> v2 -> revoked` history with field-by-field diff inspector.
- **Independent Security Monitor & Insider Attack Lab:** Isolated SQLite checkpoint store detecting `SQL_TAMPER_DETECTED`, `BACKDATE_DETECTED`, `SPLIT_VIEW_FORK`, `ROLLBACK_OR_DELETION`, and `FORGED_POST_REVOKE` (`KEY_REVOKED`).
- **Cross-State Federation & Multi-Witness Quorum (`tlog-witness`):** `NIC-CENTRAL-WITNESS`, `CAG-AUDIT-WITNESS`, and `KA-STATE-WITNESS` verify RFC 6962 consistency proofs before Ed25519 cosigning checkpoints (`>= 2-of-3` threshold quorum, verified offline in browser) and refuse split-view forks.
- **Scalable Batch Sealing (`POST /api/v1/vault/batch-issue`):** Atomically signs and commits up to 500 records under a single Merkle tree update, single STH, and single Witness Quorum cosignature batch.

---

## Implemented vs. Simulated vs. Production Honesty Table

| Component | Implemented Today (Round 2 Prototype) | Planned for Production |
| :--- | :--- | :--- |
| **Database** | SQLite locally by default (`bharat_trust_log.db`) or PostgreSQL 16 via `docker compose up`; Monitor uses an isolated SQLite checkpoint DB | Full 18-table partitioned PostgreSQL (`vault` vs `public_log` schemas, see `docs/architecture/DATABASE_SCHEMA.md`) |
| **Key Custody** | Dev Ed25519 keys generated on bootstrap/rotation and stored in DB (`dev custody`) | Hardware Security Module (HSM) / Cloud KMS signing keys; zero plaintext private keys in DB |
| **Authentication / RBAC** | Signed HMAC-SHA256 `X-BTL-Token` per role (`401`/`403` enforced) + `maker_id != checker_id` | OAuth2 / OIDC / e-Pramaan SSO + hardware MFA per department officer |
| **Witnessing** | Isolated Independent Monitor + 3-node persistent Ed25519 Witness Quorum (`NIC`, `CAG`, `KA-State`, 2-of-3 consistency-checked cosignatures) | Externally hosted multi-organization witness network (NIC, CAG, State Information Commissions, civil society) |
| **Datasets** | 100% synthetic multi-department records (`docs/DATA_SOURCES.md`) | Real department integrations after DPDP Act privacy & legal audit |

---

## Scale Benchmark (100,000 Records)
Measured with `python benchmarks/benchmark_100k.py` on **Python 3.12.10**, **Windows 11 (`Intel64 Family 6 Model 183`)** (saved in `benchmarks/benchmark_results.json`):

| Records (`N`) | Inclusion Proof Hashes | Tree Build | Proof Gen | Verify `p50` | Verify `p95` | Target (`< 2,000 ms`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `1,000` | `10` | `15.42 ms` | `3.667 ms` | `0.041 ms` | `0.047 ms` | PASS |
| `10,000` | `14` | `201.22 ms` | `70.435 ms` | `0.062 ms` | `0.073 ms` | PASS |
| `50,000` | `16` | `672.25 ms` | `274.034 ms` | `0.070 ms` | `0.079 ms` | PASS |
| `100,000` | `17` | `1,237.08 ms` | `517.096 ms` | **`0.069 ms`** | **`0.071 ms`** | **PASS** |

*Benchmark scope note: Times pure-Python in-memory RFC 6962 Merkle tree construction, single inclusion proof generation, and 50-trial single inclusion proof verification. It excludes database I/O and HTTP network latency.*

---

## Quick Start (Local Prototype)

### 1. Backend (FastAPI + RFC 6962 Crypto Engine + Independent Monitor)
```bash
cd backend
pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8000
```
API docs available at `http://127.0.0.1:8000/docs`.

### 2. Frontend (Next.js + TypeScript + Tailwind)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000` (mobile-first responsive, Light/Dark theme, `EN / हिं / मरा`).

### 3. Docker One-Command Run (PostgreSQL 16 + Backend + Frontend)
```bash
docker compose up --build
```

### 4. Run Automated Tests (16/16 Passing)
```bash
python -m pytest backend/tests/ -v
```

### 5. One-Command End-to-End Demo Script
```bash
python scripts/run_demo.py
```

---

## Repository Layout
- `backend/crypto/` — Pure Python JCS-subset canonicalization, SHA-256 (`0x00`/`0x01`), Ed25519 signing, and RFC 6962/9162 Merkle inclusion & consistency proofs.
- `backend/app/` — FastAPI Maker-Checker issuance, `v1 -> v2 -> revoked` lifecycle, `tlog-witness` quorum & batch sealing (`witness.py`), W3C VC export, Cross-State Federation, and Attack Simulator.
- `backend/monitor/` — Independent Security Monitor with isolated SQLite checkpoint store.
- `backend/tests/` — Isolated Pytest suite (`conftest.py`, RFC 6962 property/negative tests, lifecycle & key compromise tests, Zero-PII public API scan, and adversarial monitor tests).
- `frontend/` — Next.js App Router UI (`src/i18n/translations.json`, `@noble/ed25519` offline verifier, `qrcode.react` certificates).
- `benchmarks/` — Reproducible `1k / 10k / 50k / 100k` benchmark script & hardware-stamped JSON report.
- `docs/DATA_SOURCES.md` — Synthetic multi-department dataset documentation and limitations.
- `docs/THREAT_MODEL.md` — Threat matrix, detection mechanisms, and honest cryptographic limitations.
- `docs/architecture/` — System blueprint, 18-table PostgreSQL schema design, and OpenAPI contracts.
