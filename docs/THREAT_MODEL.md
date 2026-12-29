# Bharat Trust Log — Threat Model & Honest Limitations (GW-4)

## 1. Threat Matrix

| Attacker | Attack Vector | Cryptographic Detection | What Is Not Covered (Honest Scope) |
| :--- | :--- | :--- | :--- |
| **Malicious DBA / Insider Clerk** | Silently alters a record in SQL (`2 → 5 acres`) | Monitor re-hashes `payload_json + privacy_salt` and detects `SQL_TAMPER_DETECTED`; Citizen proof fails inclusion | Does not prevent raw SQL writes if attacker has DB root; exposes them after the fact |
| **Compromised Server / Admin** | Deletes an inconvenient RTI reply or log leaf (`DELETE_LEAF`) | Monitor compares `tree_size` & `root_hash` against its isolated `MonitorStore` and flags `ROLLBACK_OR_DELETION` / `LOG_TREE_MISMATCH` | Requires at least one external Monitor/witness to have pinned an earlier STH |
| **Insider Backdating** | Sets `created_at` to an earlier date (`BACKDATE_RECORD`) | Monitor checks timestamp against `IssuerKey.created_at` and STH sequence, flagging `BACKDATE_DETECTED` | Cannot prove factual truth of data entered at the moment of *first* issuance |
| **Compromised Log Operator** | Split-view equivocation: serves `STH_A` to Citizen, `STH_B` to Bank | Consistency proof between pinned STH and observed STH fails (`SPLIT_VIEW_FORK`) | Requires comparing checkpoints across witnesses; offline verification alone cannot see a split-view |
| **Stolen Department Signing Key** | Forges a certificate after key compromise (`FORGED_POST_REVOKE`) | Key revocation sets `revoked_at`; records signed after revocation fail (`KEY_REVOKED`) while pre-compromise records remain `VALID` | Does not catch forgeries signed *before* the compromise is discovered and revoked |
| **Offline Verification Replay** | Citizen checks a `.btlproof.json` offline after record revocation | Offline WebCrypto + `@noble/ed25519` verifies integrity, signature, and inclusion against cached STH | **Cannot** detect post-checkpoint revocations or global consistency without syncing a newer STH |

## 2. Production Hardening Requirements
- **First-Issuance Honesty Gap:** Mitigated operationally by Maker-Checker separation (`maker_id != checker_id`), not solvable by cryptography alone.
- **Colluding Log + Monitor:** Production deployments require **multiple independent witnesses** (e.g., NIC, CAG, State Information Commissions, civil society mirrors) following the C2SP `tlog-witness` model.
- **Key Custody:** Prototype stores dev Ed25519 keys in SQLite/PostgreSQL; production requires **HSM / KMS** hardware custody.
