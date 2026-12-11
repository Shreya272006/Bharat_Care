# BHARAT TRUST LOG — Official Round 1 PPT Deck Copy & Layout Guide
**Event:** INCURSION 2027 (GDG DIT, Dr. D. Y. Patil Institute of Technology, Pimpri, Pune)  
**Submission Deadline:** 12 Dec 2026, 10:00 PM IST (Submit via official template only, PPT or PDF)  
**Tone:** Crisp systems engineering — concise slide bullets, zero buzzwords, honest security guarantees, exact alignment with GW-4 (Pages 40–41).

---

## Slide 1 — Idea Submission Template (Cover)
*Fill directly into the 4 official boxes of Slide 1:*

- **Team Name:** `Merge Conflict` *(update if finalized differently before Dec 12)*
- **Track & PS Code:** `Glass Wall (GovTech & Transparent Governance) | GW-4`
- **Problem Statement Title:** `Bharat Trust Log: A National Transparency Log for Government Records`
- **College / City:** `Government College of Engineering and Research, Avasari Khurd, Pune`

**Subtitle / Project Tagline (place cleanly below/above fields):**
`BHARAT TRUST LOG — "Trust Every Record. Verify Every Change."`  
`Team (2/4): Kulkarni Aditya Sameer · Kale Shreya Suresh (TE Computer Engineering)`

---

## Slide 2 — Problem Statement
*Keep the official heading `Problem Statement`. Place `slide2-insider-threat-gap.png` on the right/bottom (60% width) and this tight copy on the left (40% width):*

**Core Problem: Government Records Depend Blindly on the Issuer's Own Database**
- Departments issue crores of **land extracts, certificates, licences, tender awards, and RTI replies** yearly (Satark Nagrik Sangathan 2024–25 report card cites **4.13 lakh pending RTI appeals/complaints** as of 30 June).
- **The Insider Threat:** A malicious clerk, contractor, or compromised server can silently **alter records** (`2 acres → 5 acres`), **delete** inconvenient RTI replies, **backdate** records, **forge** with stolen keys, or serve **split-view** versions to different citizens.
- **Why Existing Fixes Fail:**
  - *Database + Internal Audit Table:* Same DBA/attacker can rewrite both.
  - *QR Code → Dept API:* Citizen still trusts a potentially compromised server.
  - *Standalone Hash / "Put It on Blockchain":* Hashes alone don't stop split-view/backdating; naive blockchains leak PII/metadata and lack offline checkpoint proofs.

---

## Slide 3 — Proposed Solution
*Keep the official heading `Proposed Solution`. Place `slide3-end-to-end-flow.png` across the top/center (65% height) and these 4 crisp takeaways underneath:*

**Bharat Trust Log: Certificate-Transparency Infrastructure for Government Records**
- **1. Sign & Blind-Commit (Zero PII in Public Log):** Multi-department records (Land, Municipal, RTI, Education) are deterministically canonicalized, salted (`256-bit`), SHA-256 hashed, and Ed25519-signed. Only salted hashes + non-PII metadata enter the public log.
- **2. Append-Only Merkle Log + Signed Checkpoints:** Every issuance, correction (`v1 → v2`), or revocation appends a new linked leaf (`0x00 || env`) to an RFC 6962/9162 Merkle Tree and updates an Ed25519-signed Tree Head (`STH`).
- **3. Independent Security Monitor (Isolated Store):** Separate auditing process retains witnessed checkpoints externally, runs consistency proofs, and re-hashes DB records—exposing tampering, deletions, or split-view forks with cryptographic evidence.
- **4. Online & Offline Citizen Verification:** Citizens verify via QR/upload/ID online, or completely offline against a cached trusted checkpoint (explicitly stating offline guarantees and limitations).

---

## Slide 4 — Technical Approach
*Keep the official heading `Technical Approach`. Place `slide4-system-and-merkle-architecture.png` prominently and include this structured breakdown:*

| Layer / Mechanism | Standard & Stack | Engineering Purpose |
| :--- | :--- | :--- |
| **Canonicalization & Integrity** | Deterministic JSON (JCS) + **SHA-256** | Guarantees identical logical docs produce identical digests across Python & browser JS. |
| **Authenticity & Non-Repudiation** | **Ed25519** (`cryptography` lib) | Separates **Department Issuer Keys** from **Log Operator STH Keys**; supports rotation & revocation. |
| **Append-Only Log & Proofs** | **RFC 6962 / RFC 9162** Merkle Tree | Domain separation (`0x00` leaf / `0x01` node) prevents tree-forging; Inclusion & Consistency proofs in $O(\log N)$. |
| **App, DB & UI** | **FastAPI · PostgreSQL · Next.js (TS)** | 2-zone DB split (Private PII Vault vs. Public Hash Log) + `merkle_nodes` index for 100k-scale ops. |
| **Credential & Offline Format** | **W3C Verifiable Credentials** + `.btlproof.json` | Browser-side client verification via WebCrypto / `@noble/ed25519` with zero backend calls. |

**Honest Trust Model:** Cryptography proves **integrity, inclusion, and signer identity** at checkpoint time—not whether the issuing officer entered truthful facts initially.

---

## Slide 5 — Key Features & USP
*Keep the official heading `Key Features & USP`. Place `slide5-tamper-and-splitview-usp.png` on the right and highlight these 5 differentiators on the left:*

1. **Independent Monitor + Live "Insider Attack Lab" (Primary USP):** Judges can trigger a live SQL tamper (`2 → 5 acres`), row deletion, or log reorder and watch the Monitor catch it with expected-vs-observed hashes.
2. **Split-View (Equivocation) Detection:** Compares witnessed checkpoints from diverging clients (`STH_A` vs. `STH_B`) and proves non-append-only divergence via failed Consistency Proofs.
3. **Immutable Correction & Revocation Lineage:** Corrections never overwrite `v1`; `v2` links to `v1.leaf_hash`. Scanning an old `v1` QR explicitly warns *"Authentic at issuance, SUPERSEDED by v2."*
4. **Offline Verification With Honest Guardrails:** Verifies document hash, issuer signature, inclusion proof, and checkpoint signature offline—while clearly warning it cannot detect post-checkpoint revocations.
5. **Issuer Key Lifecycle Management:** Compromised keys are revoked with timestamps; post-compromise forgeries fail while pre-compromise historical records remain verifiable via trusted checkpoints.

---

## Slide 6 — Feasibility & Viability
*Keep the official heading `Feasibility & Viability`. Format as a clean 2-column comparison (Prototype MVP vs. Production Scale & Real-World Adoption):*

**1. Why It Is 100% Buildable in Round 2 (Dec 20–25)**
- **Zero Custom Crypto / No Blockchain Overhead:** Built strictly on Python `cryptography` (Ed25519, SHA-256), PostgreSQL, FastAPI, and Next.js—deterministic, fast, and fully testable via Pytest.
- **No External API Bottlenecks:** Runs on synthetic multi-department datasets (Land, Municipal, RTI, Licences) with an isolated SQLite-backed Independent Monitor.
- **Scale Target (GW-4 Bonus):** Persisting Merkle frontier/internal nodes yields $O(\log_2 N)$ proof paths (**17 hashes** for **100,000 records**), targeting **< 2s** (sub-10ms expected) verification latency.

**2. Prototype Scope vs. Production Government Deployment**
- **Hackathon Prototype:** Mock departments, local dev Ed25519 keys, synthetic records, simulated insider attacks, and single-machine multi-process Monitor.
- **Production Requirements (Honest Gap Analysis):** Hardware Security Modules (HSM/KMS) for issuer keys, multi-organization gossip/witness networks (NIC + CAG + Civil Society monitors), DPDP Act privacy audits, and statutory notification rules.

---

## Slide 7 — Impact & Benefits
*Keep the official heading `Impact & Benefits`. Clean 3-pillar layout:*

- **Citizen Trust & Rural Accessibility:** Citizens, banks, and courts verify land extracts, certificates, and RTI replies via QR or offline proof packages—even without trusting live department servers.
- **Institutional Accountability:** Prevents silent deletion of RTI replies (addressing transparency bottlenecks highlighted by **4.13 lakh pending RTI appeals/complaints**), backdating of tender awards, and hidden land-record edits.
- **Reusable National Infrastructure:** One shared, privacy-preserving transparency layer serving multiple departments (Revenue, Municipal, RTI, Education, Transport) with **zero PII leakage** on the public log.

**Bonus Civic Touch:** Plain-language citizen verification statuses in **English, Hindi, and Marathi** explaining *Verified*, *Superseded/Corrected*, *Revoked*, and *Tamper Detected*.

---

## Slide 8 — Roadmap & References
*Keep the official heading `Roadmap & References`. Clean 2-column layout (Milestones + Planned Demo Flow on left, Official References on right):*

**Execution Roadmap & Round 2 Live Demo (`Issue → Verify → Tamper → Detect → Correct → Offline`)**
- **Dec 9–12 (R1):** Finalize architecture, DB schema, and Round 1 submission.
- **Dec 13–18 (Prep):** Cryptographic engine (RFC 6962/9162 Merkle tree, Ed25519, JCS), PostgreSQL schema, FastAPI core + Pytest suite.
- **Dec 19–23 (R2 Build):** Dept Dashboard, Citizen/QR Portal, Independent Monitor + Attack Simulator, Offline Verifier, **100k-record benchmark (< 2s)**.
- **Dec 24–25 (Ship):** Dockerized deployment, 4-min demo video, adversarial test report.
- **Jan 30–31 (Finale Polish):** Split-view gossip demo, key rotation/revocation, Hindi/Marathi UI, cross-state checkpoint cross-anchoring.

**Technical References (GW-4 Sources)**
1. **RFC 6962** — Certificate Transparency (`datatracker.ietf.org/doc/html/rfc6962`)
2. **RFC 9162** — Certificate Transparency Version 2.0 (`datatracker.ietf.org/doc/html/rfc9162`)
3. **W3C Verifiable Credentials Data Model** (`w3.org/TR/vc-data-model/`)
4. **Satark Nagrik Sangathan (2024–25)** — Report Card on RTI Pendency (4.13 lakh pending appeals/complaints)
