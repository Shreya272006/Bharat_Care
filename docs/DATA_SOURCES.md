# Synthetic Data Sources, Generation & Limitations (GW-4)

Per **INCURSION 2027 Round 2 Guidelines**:
1. **Zero Real Personal Data:** All citizens, survey numbers, RTI IDs, degree roll numbers, and licences are **100% synthetic** and clearly labelled (`CIT-101`..`CIT-106`, `BTL-2026-*`). No real Aadhaar, PAN, phone numbers, or live government APIs are used.
2. **Dataset Generation:**
   - **6 Simulated Departments:** Land Revenue (`MH-REV`), Municipal Corporation (`MH-MUN`), RTI Commission (`MH-RTI`), Higher Education (`MH-EDU`), Transport (`MH-TRP`), and Licensing (`MH-LIC`).
   - **Scale Benchmark (`benchmarks/benchmark_100k.py`):** Generates `1,000` / `10,000` / `50,000` / `100,000` deterministic synthetic leaf commitments (`BTL-2026-000000` .. `BTL-2026-099999`) to benchmark RFC 6962 Merkle inclusion proof generation and verification (`0.102 ms` at `100,000` records).
3. **Honest Limitations:**
   - Cryptographic inclusion & Ed25519 signatures prove **integrity, origin key, and append-only ordering** since logging—not whether an officer entered factually true data at the moment of creation.
   - Offline verification proves integrity and inclusion against a **cached Signed Tree Head (STH)**—it cannot detect post-checkpoint revocations or global split-view forks without syncing newer checkpoints.
   - Dev Ed25519 keys are stored in the prototype DB; production deployment requires HSM/KMS custody and multi-org witnesses.
