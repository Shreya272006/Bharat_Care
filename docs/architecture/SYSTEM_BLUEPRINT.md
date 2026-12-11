# Bharat Trust Log — Technical Architecture & Blueprint (GW-4)

## 1. Cryptographic Standards & Design
- **Canonicalization:** Deterministic sorted-key UTF-8 JSON (RFC 8785 subset) so identical logical documents always hash identically in Python and browser TypeScript.
- **Privacy-Preserving Commitments (Zero PII in Public Log):** Each record includes a 256-bit `privacy_salt` stored in the access-controlled Department Vault and in the citizen's signed credential/QR bundle. Public Merkle leaves store only `SHA-256(0x00 || canonical_public_envelope)` + non-PII metadata (`department_id`, `record_type`, `version_status`).
- **Domain-Separated Merkle Tree (`RFC 6962` / `RFC 9162`):**
  - Leaf hash: `SHA-256(0x00 || envelope_bytes)`
  - Interior node hash: `SHA-256(0x01 || left_hash || right_hash)`
  - Persisting `merkle_nodes` yields `O(log2 N)` inclusion & consistency proofs (`17` hashes for `100,000` records, targeting `< 5 ms` single verification vs. the `< 2 s` bonus target).
- **Separated Ed25519 Signing:**
  - **Department Issuer Keys:** Authenticate record issuance (`issuer_keys` with rotation, expiry, and revocation timestamps).
  - **Log Operator Keys:** Sign Tree Heads (`signed_checkpoints`: `log_id || tree_size || root_hash || timestamp`).

## 2. Cryptographic Guarantees vs. Honest Limitations
| Mechanism | Proves | Cannot Prove |
| :--- | :--- | :--- |
| **SHA-256 Digest** | Exact byte integrity of canonical record | Who issued it or factual truthfulness |
| **Ed25519 Issuer Sig** | Authorized key signed that exact digest | That the officer didn't equivocate or enter false facts |
| **Merkle Inclusion Proof** | Leaf belongs to a specific `root_hash` | That `root_hash` is global or latest |
| **Signed Checkpoint (STH)** | Log committed to `(tree_size, root_hash)` at `timestamp` | Absence of split-view without comparing checkpoints |
| **Consistency Proof** | `STH(M)` is a strict append-only prefix of `STH(N)` | Offline freshness without syncing newer checkpoints |
| **Independent Monitor** | Detects DB tampering, deletion, reordering, split-view forks | Cannot physically block raw SQL access by a DBA |

## 3. Target Stack (Modular Monolith + Isolated Monitor)
- **Backend & Crypto:** Python 3.12+, FastAPI, Pydantic v2, `cryptography` (Ed25519), SQLAlchemy 2.x, Alembic
- **Database:** PostgreSQL (logical split: Department Private Vault vs. Public Transparency Log)
- **Independent Monitor:** Separate Python process + isolated SQLite checkpoint store (`monitor_checkpoints`, `monitor_audit_runs`)
- **Frontend & Offline Verifier:** Next.js (App Router), React, TypeScript, Tailwind CSS, `@noble/ed25519` / WebCrypto
- **Testing & Benchmarking:** Pytest, HTTPX, Docker Compose, reproducible `1k / 10k / 50k / 100k` benchmark scripts

## 4. Ten-Milestone Build Plan
1. Problem understanding & RFC 6962/9162 alignment *(Done)*
2. Architecture, 18-table PostgreSQL ER design & OpenAPI contracts
3. Pure Python Cryptographic Engine (JCS, SHA-256, Ed25519, Merkle Inclusion + Consistency, STH) + Pytest
4. FastAPI Backend + Alembic migrations + Maker-Checker issuance + `v1 -> v2 -> revoked` lifecycle
5. Department Dashboard (6 simulated departments, RBAC, QR issuance, correction/revocation)
6. Citizen Verification Portal + Public Transparency Dashboard (zero PII)
7. Independent Security Monitor + Live Insider Attack Simulator (Modify / Delete / Reorder / Split-View)
8. Offline Verification Package (`.btlproof.json` + client-side verifier + Hindi/Marathi support) + Key Lifecycle
9. Adversarial Pytest Suite + `100,000`-record benchmark (`< 2s` verification)
10. Docker deployment, synthetic dataset, 4-min demo video & Round 2 submission (`<= 25 Dec 12:00 PM IST`)
