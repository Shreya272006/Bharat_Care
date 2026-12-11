# Bharat Trust Log — OpenAPI & Service Contracts

Base URL: `/api/v1`

## 1. Authentication & RBAC (`/auth`)
- `POST /auth/login` — Issue JWT for Department `MAKER`, `CHECKER`, `ADMIN`, or `AUDITOR`.
- `GET /auth/me` — Current user profile and department context.

## 2. Department Vault & Maker-Checker Issuance (`/vault`)
- `POST /vault/records` (`MAKER`) — Create draft record (`payload_json`, `citizen_ref`, `record_type`). Generates 256-bit `privacy_salt`, computes `canonical_digest`, submits `approval_request`.
- `POST /vault/records/{record_uid}/amend` (`MAKER`) — Propose `v2` (or `vN`) superseding current version.
- `POST /vault/records/{record_uid}/revoke` (`MAKER`) — Propose revocation of current record.
- `GET /vault/approvals/pending` (`CHECKER`) — List pending Maker-Checker requests.
- `POST /vault/approvals/{approval_id}/decide` (`CHECKER`) — Approve or reject:
  - On `APPROVED`: signs digest with Department Ed25519 `issuer_key`, appends zero-PII envelope to `public_log.log_leaves`, updates `merkle_nodes`, issues new `signed_checkpoint` (STH), and generates `.btlproof.json` QR credential.

## 3. Public Transparency Log (`/log`) — Zero PII
- `GET /log/checkpoint/latest` — Returns latest Signed Tree Head (`log_id`, `tree_size`, `root_hash`, `timestamp_iso`, `operator_key_id`, `operator_signature`).
- `GET /log/leaves` — Paginated list of public zero-PII leaf envelopes (`leaf_index`, `leaf_hash`, `record_uid`, `version`, `department_code`, `record_type`, `version_status`).
- `GET /log/proof/inclusion/{leaf_index}?tree_size={N}` — Returns RFC 6962/9162 `O(log2 N)` inclusion proof (`leaf_index`, `tree_size`, `leaf_hash`, `root_hash`, `audit_path[]`).
- `GET /log/proof/consistency?first={M}&second={N}` — Returns RFC 6962/9162 `O(log2 N)` consistency proof between `STH(M)` and `STH(N)`.
- `GET /log/keys` — Public registry of active/rotated/revoked `issuer_keys` and `log_operator_keys`.

## 4. Citizen Verification (`/verify`)
- `POST /verify/bundle` — Verifies a `.btlproof.json` bundle (or QR token) against the current/pinned STH:
  1. Re-canonicalizes `payload_json` + `privacy_salt` -> `SHA-256` commitment.
  2. Verifies Ed25519 `issuer_signature` against `issuer_keys`.
  3. Verifies RFC 6962/9162 Merkle inclusion proof against `root_hash`.
  4. Verifies Ed25519 `operator_signature` on the STH.
  5. Returns structured verification report (`VALID`, `TAMPERED`, `REVOKED`, `KEY_REVOKED`, `SUPERSEDED`).

## 5. Independent Monitor & Attack Simulator (`/monitor`, `/simulate`)
- `GET /monitor/status` — Latest audit run status, pinned `tree_size`, `root_hash`, and any detected anomalies.
- `POST /monitor/run` — Trigger an immediate independent audit cycle.
- `POST /simulate/attack` (`ADMIN`) — Execute controlled insider attack (`MODIFY_LEAF`, `DELETE_LEAF`, `REORDER_LEAVES`, `SPLIT_VIEW_FORK`) for live demo.
- `POST /simulate/reset` (`ADMIN`) — Restore clean state after demo.
