# BHARAT TRUST LOG
**Tagline:** *Trust Every Record. Verify Every Change.*  
**Hackathon:** INCURSION 2027 (GDG DIT, Dr. D. Y. Patil Institute of Technology, Pimpri, Pune)  
**Track & PS:** Glass Wall (`GW-4`) — *Bharat Trust Log: A National Transparency Log for Government Records*  
**Team:** Merge Conflict — Kulkarni Aditya Sameer & Kale Shreya Suresh (TE Computer Engineering, GCOEAR Avasari Khurd, Pune)

---

## Key Capabilities Implemented (Round 2 Prototype)
- **RFC 6962 / 9162 Merkle Transparency Log:** Domain-separated SHA-256 (`0x00` leaf, `0x01` node), Ed25519 separated Issuer & Log Operator keys, $O(\log_2 N)$ inclusion & consistency proofs, zero PII on the public log.
- **5 Role Profiles & Maker-Checker Workflow:** `Maker (Clerk)`, `Checker (Officer)`, `Dept Admin (Keys)`, `Citizen (User)`, and `Independent Auditor` across 6 simulated departments (`MH-REV`, `MH-MUN`, `MH-RTI`, `MH-EDU`, `MH-TRP`, `MH-LIC`).
- **True Browser Offline Verifier (`@noble/ed25519` + WebCrypto):** Verifies SHA-256 salted commitment, Ed25519 signatures, and Merkle inclusion locally with zero network calls, with explicit Honest Scope limits.
- **Multilingual Citizen Experience (`EN / हिं / मरा`) + Voice Accessibility:** Instant static JSON i18n + optional local Kokoro TTS (`http://127.0.0.1:8001/tts`) with Web Speech fallback.
- **QR Certificates, W3C VC & Linked Version Chain:** Printable certificate with scannable QR code, `.btlproof.json` & W3C Verifiable Credential export, and `v1 -> v2 -> revoked` history.
- **Independent Security Monitor & Insider Attack Lab:** Isolated SQLite checkpoint store detecting `SQL_TAMPER_DETECTED`, `BACKDATE_DETECTED`, `SPLIT_VIEW_FORK`, `ROLLBACK_OR_DELETION`, and `FORGED_POST_REVOKE` (`KEY_REVOKED`).
- **100,000-Record Scale Benchmark:** `17` hashes, **`0.102 ms`** verification (target `< 2,000 ms`).
- **Cross-State Federation Bonus:** `MH-STATE-LOG ↔ KA-STATE-LOG` Ed25519 checkpoint cross-anchoring.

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

### 3. Docker One-Command Run
```bash
docker compose up --build
```

### 4. Run Tests & 100,000-Record Benchmark
```bash
# Run all 8 crypto, API, key-lifecycle, and adversarial monitor tests
python -m pytest backend/tests/ -v

# Run 100,000-record RFC 6962 verification benchmark (< 2s target; ~0.102 ms)
python benchmarks/benchmark_100k.py
```

---

## Repository Layout
- `backend/crypto/` — Pure Python RFC 8785 (JCS), SHA-256 (`0x00`/`0x01`), Ed25519 signing, and RFC 6962/9162 Merkle inclusion & consistency proofs.
- `backend/app/` — FastAPI Maker-Checker issuance, `v1 -> v2 -> revoked` lifecycle, W3C VC export, Cross-State Federation, and Attack Simulator.
- `backend/monitor/` — Independent Security Monitor with isolated SQLite checkpoint store.
- `frontend/` — Next.js App Router UI (`src/i18n/translations.json`, `@noble/ed25519` offline verifier, `qrcode.react` certificates).
- `benchmarks/` — Reproducible `1k / 10k / 50k / 100k` verification benchmark (`0.102 ms` at `100,000` records).
- `docs/DATA_SOURCES.md` — Synthetic multi-department dataset documentation and honest limitations.
- `docs/architecture/` — System blueprint, 18-table PostgreSQL schema, and OpenAPI contracts.
- `round1-submission/` — Official Round 1 deck, diagrams, and explainer video.
