# Bharat Trust Log — 18-Table PostgreSQL Schema Design

The database is logically partitioned into two schemas to enforce **Zero-PII in the Public Transparency Log**:
- `vault` (**Department Private Vault**): Access-controlled storage for citizen PII, raw record payloads, `privacy_salt`, and maker-checker workflows.
- `public_log` (**Public Transparency Log**): Append-only cryptographic commitments, Merkle tree nodes, signed checkpoints (STHs), and key registry.

---

## 1. Department Private Vault (`vault` schema — 10 tables)

1. **`vault.departments`**
   - `id` (UUID PK), `code` (VARCHAR UNIQUE, e.g. `MH-REV`, `MH-EDU`), `name`, `jurisdiction`, `created_at`
2. **`vault.users`**
   - `id` (UUID PK), `department_id` (FK -> `departments.id`), `email` (UNIQUE), `full_name`, `role` (`ADMIN`, `MAKER`, `CHECKER`, `AUDITOR`), `password_hash`, `is_active`, `created_at`
3. **`vault.citizens`**
   - `id` (UUID PK), `citizen_ref` (VARCHAR UNIQUE, masked/tokenized ID), `full_name`, `phone`, `preferred_lang` (`en`, `hi`, `mr`), `created_at`
4. **`vault.record_templates`**
   - `id` (UUID PK), `department_id` (FK), `record_type` (e.g. `LAND_7_12`, `CASTE_CERT`, `INCOME_CERT`), `json_schema` (JSONB), `version`, `created_at`
5. **`vault.records`**
   - `id` (UUID PK), `record_uid` (VARCHAR UNIQUE, e.g. `BTL-2026-0001`), `department_id` (FK), `citizen_id` (FK), `record_type`, `current_version` (INT), `status` (`DRAFT`, `PENDING_APPROVAL`, `ISSUED`, `SUPERSEDED`, `REVOKED`), `created_at`, `updated_at`
6. **`vault.record_versions`**
   - `id` (UUID PK), `record_id` (FK -> `records.id`), `version` (INT), `payload_json` (JSONB — contains PII), `privacy_salt` (BYTEA — 32 bytes / 256-bit), `canonical_digest` (BYTEA — 32 bytes SHA-256), `issuer_key_id` (UUID), `issuer_signature` (BYTEA — 64 bytes Ed25519), `supersedes_version_id` (UUID NULL), `revocation_reason` (TEXT NULL), `created_at`
   - `UNIQUE(record_id, version)`
7. **`vault.approval_requests`** (Maker-Checker workflow)
   - `id` (UUID PK), `record_version_id` (FK -> `record_versions.id`), `maker_id` (FK -> `users.id`), `checker_id` (FK -> `users.id` NULL), `action_type` (`ISSUE`, `AMEND`, `REVOKE`), `status` (`PENDING`, `APPROVED`, `REJECTED`), `notes`, `decided_at`, `created_at`
8. **`vault.qr_credentials`**
   - `id` (UUID PK), `record_version_id` (FK -> `record_versions.id`), `bundle_json` (JSONB — offline `.btlproof.json` payload), `qr_token` (VARCHAR UNIQUE), `expires_at`, `created_at`
9. **`vault.audit_logs`**
   - `id` (BIGSERIAL PK), `actor_user_id` (FK -> `users.id`), `action`, `target_table`, `target_id`, `metadata` (JSONB), `created_at`
10. **`vault.api_keys`**
    - `id` (UUID PK), `department_id` (FK), `key_hash` (VARCHAR UNIQUE), `label`, `scopes` (TEXT[]), `revoked_at`, `created_at`

---

## 2. Public Transparency Log (`public_log` schema — 8 tables)

11. **`public_log.issuer_keys`**
    - `id` (UUID PK), `department_id` (UUID — logical ref), `key_fingerprint` (VARCHAR UNIQUE), `public_key_hex` (CHAR(64)), `status` (`ACTIVE`, `ROTATED`, `REVOKED`), `valid_from`, `valid_until`, `revoked_at`, `created_at`
12. **`public_log.log_operator_keys`**
    - `id` (UUID PK), `log_id` (VARCHAR), `key_fingerprint` (VARCHAR UNIQUE), `public_key_hex` (CHAR(64)), `status` (`ACTIVE`, `ROTATED`, `REVOKED`), `valid_from`, `revoked_at`, `created_at`
13. **`public_log.log_leaves`**
    - `leaf_index` (BIGINT PK — 0-based sequential), `leaf_hash` (BYTEA UNIQUE — 32 bytes `SHA-256(0x00 || envelope_bytes)`), `envelope_json` (JSONB — **Zero PII**: `record_uid`, `version`, `department_code`, `record_type`, `version_status`, `commitment_digest`, `issuer_key_id`, `issuer_signature`), `record_uid` (VARCHAR), `version` (INT), `created_at`
14. **`public_log.merkle_nodes`**
    - `level` (INT — 0 = leaf, `H` = root), `node_index` (BIGINT), `node_hash` (BYTEA — 32 bytes `SHA-256(0x01 || left || right)`), `created_at`
    - `PRIMARY KEY (level, node_index)`
15. **`public_log.signed_checkpoints`** (Signed Tree Heads — STH)
    - `id` (UUID PK), `log_id` (VARCHAR), `tree_size` (BIGINT), `root_hash` (BYTEA — 32 bytes), `timestamp_iso` (VARCHAR), `operator_key_id` (FK -> `log_operator_keys.id`), `operator_signature` (BYTEA — 64 bytes Ed25519), `created_at`
16. **`public_log.consistency_snapshots`**
    - `id` (UUID PK), `from_tree_size` (BIGINT), `to_tree_size` (BIGINT), `proof_hashes` (BYTEA[]), `verified` (BOOLEAN), `created_at`
17. **`public_log.key_revocation_events`**
    - `id` (UUID PK), `key_type` (`ISSUER`, `OPERATOR`), `key_id` (UUID), `reason`, `revoked_by`, `revoked_at`
18. **`public_log.attack_simulation_events`** (For Round 2 Live Insider Attack Simulator)
    - `id` (UUID PK), `attack_type` (`MODIFY_LEAF`, `DELETE_LEAF`, `REORDER_LEAVES`, `SPLIT_VIEW_FORK`), `target_leaf_index` (BIGINT NULL), `details` (JSONB), `detected_by_monitor` (BOOLEAN), `executed_at`

---

## 3. Isolated Monitor Store (Separate SQLite DB)
- `monitor_checkpoints`: Stores independently pinned `(tree_size, root_hash, operator_signature, fetched_at)` to detect split-view forks and rollback/deletion attacks.
- `monitor_audit_runs`: Stores periodic verification results (`PASS` / `TAMPER_DETECTED`, mismatch details, latency ms).
