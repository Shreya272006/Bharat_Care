# Bharat Trust Log — Unstop Round 1 Submission Details (Ready to Copy-Paste)

- **Project Title:** Bharat Trust Log
- **Tagline:** Trust Every Record. Verify Every Change.
- **Track:** Glass Wall — GovTech & Transparent Governance
- **Problem Statement Code:** GW-4 — Bharat Trust Log: A National Transparency Log for Government Records
- **Team Name:** Merge Conflict
- **College:** Government College of Engineering and Research, Avasari Khurd, Pune
- **Team Members (2/4):**
  1. Kulkarni Aditya Sameer (TE Computer Engineering)
  2. Kale Shreya Suresh (TE Computer Engineering)

## Short Abstract (For Unstop Text Fields if Prompted)
Government departments issue crores of land records, certificates, licences, tender awards, and RTI replies every year, yet citizens must blindly trust the issuing department's own database. A malicious insider or compromised server can silently alter values, delete inconvenient RTI replies, backdate records, or serve conflicting versions (split-view attacks) to different citizens—and conventional databases, QR codes, or naive blockchains do not solve this.

**Bharat Trust Log** is a Certificate-Transparency-style (`RFC 6962` / `RFC 9162`), append-only cryptographic transparency infrastructure for multi-department government records. Every issued record, correction (`v1 → v2`), or revocation is deterministically canonicalized, salted (`256-bit` privacy commitment so zero PII hits the public log), hashed with `SHA-256`, signed with `Ed25519`, and committed to an append-only Merkle Tree with `Ed25519`-signed checkpoints (`STHs`). An **Independent Security Monitor** with its own isolated checkpoint store continuously audits database integrity and consistency proofs—exposing silent edits, deletions, reordering, and split-view forks with cryptographic evidence—while citizens can verify records both online (QR / upload / ID) and offline against a trusted checkpoint.
