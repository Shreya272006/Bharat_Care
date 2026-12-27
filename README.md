# BHARAT TRUST LOG
**Tagline:** *Trust Every Record. Verify Every Change.*  
**Hackathon:** INCURSION 2027 (GDG DIT, Dr. D. Y. Patil Institute of Technology, Pimpri, Pune)  
**Track & PS:** Glass Wall (`GW-4`) — *Bharat Trust Log: A National Transparency Log for Government Records*  
**Team:** Merge Conflict — Kulkarni Aditya Sameer & Kale Shreya Suresh (TE Computer Engineering, GCOEAR Avasari Khurd, Pune)

---

## Quick Start (Local Prototype)

### 1. Backend (FastAPI + RFC 6962 Crypto Engine + Independent Monitor)
```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
API docs available at `http://127.0.0.1:8000/docs`.

### 2. Frontend (Next.js + TypeScript + Tailwind)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000` for the **Department Portal**, **Citizen Verifier (EN/HI/MR)**, and **Monitor & Attack Lab**.

### 3. Run Tests & 100,000-Record Benchmark
```bash
# Run all 8 crypto, API, and adversarial monitor tests
python -m pytest backend/tests/ -v

# Run 100,000-record RFC 6962 verification benchmark (< 2s target; ~0.102 ms)
python benchmarks/benchmark_100k.py
```

---

## Repository Layout
- `backend/crypto/` — Pure Python RFC 8785 (JCS), SHA-256 (`0x00`/`0x01` domain separation), Ed25519 signing, and RFC 6962/9162 Merkle inclusion & consistency proofs.
- `backend/app/` — FastAPI Maker-Checker issuance, `v1 -> v2 -> revoked` lifecycle, `.btlproof.json` export, and Insider Attack Simulator.
- `backend/monitor/` — Independent Security Monitor with isolated SQLite checkpoint store.
- `frontend/` — Next.js App Router UI (6 departments, multilingual Citizen Verifier, Monitor & Attack Lab).
- `benchmarks/` — Reproducible `1k / 10k / 50k / 100k` verification benchmark (`0.102 ms` at `100,000` records).
- `docs/architecture/` — System blueprint, 18-table PostgreSQL schema, and OpenAPI contracts.
- `round1-submission/` — Official Round 1 deck, diagrams, and explainer video.
