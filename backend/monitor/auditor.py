"""Independent Security Monitor: detects DB tampering, deletions, and split-view forks."""

from datetime import timezone
import json
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from crypto import (
    MerkleTree,
    verify_consistency_proof,
    verify_sth,
)
from app.models import IssuerKey, LogLeaf, LogOperatorKey, RecordVersion, SignedCheckpoint
from app.service import compute_commitment_digest
from .store import MonitorStore


def run_audit(db: Session, store: MonitorStore) -> Dict[str, Any]:
    """Run a full cryptographic audit of the department DB and public log."""
    findings: List[Dict[str, Any]] = []

    leaves = db.query(LogLeaf).order_by(LogLeaf.leaf_index.asc()).all()
    tree = MerkleTree([bytes.fromhex(l.leaf_hash_hex) for l in leaves])
    sth = db.query(SignedCheckpoint).order_by(SignedCheckpoint.created_at.desc()).first()

    # 1. Verify STH signature & root hash match
    if sth:
        op_key = db.query(LogOperatorKey).filter_by(id=sth.operator_key_id).first()
        sth_ok = bool(
            op_key
            and verify_sth(
                op_key.public_key_hex,
                sth.log_id,
                sth.tree_size,
                bytes.fromhex(sth.root_hash_hex),
                sth.timestamp_iso,
                bytes.fromhex(sth.operator_signature_hex),
            )
        )
        if not sth_ok:
            findings.append({"type": "INVALID_STH_SIGNATURE", "detail": "STH signature failed"})

        if sth.tree_size != tree.size or sth.root_hash_hex != tree.root().hex():
            findings.append(
                {
                    "type": "LOG_TREE_MISMATCH",
                    "detail": f"STH({sth.tree_size}, {sth.root_hash_hex[:12]}) != observed({tree.size}, {tree.root().hex()[:12]})",
                }
            )

        # 2. Check consistency against Monitor's pinned checkpoint
        pinned = store.get_latest_checkpoint()
        if pinned:
            if sth.tree_size < pinned["tree_size"]:
                findings.append(
                    {
                        "type": "ROLLBACK_OR_DELETION",
                        "detail": f"Tree shrank from {pinned['tree_size']} to {sth.tree_size}",
                    }
                )
            elif sth.tree_size == pinned["tree_size"] and sth.root_hash_hex != pinned["root_hash_hex"]:
                findings.append(
                    {
                        "type": "SPLIT_VIEW_FORK",
                        "detail": f"Same tree_size={sth.tree_size} but diverging roots: pinned={pinned['root_hash_hex'][:12]} vs observed={sth.root_hash_hex[:12]}",
                    }
                )
            elif sth.tree_size > pinned["tree_size"]:
                proof = tree.consistency_proof(pinned["tree_size"], sth.tree_size)
                ok = verify_consistency_proof(
                    pinned["tree_size"],
                    sth.tree_size,
                    proof,
                    bytes.fromhex(pinned["root_hash_hex"]),
                    bytes.fromhex(sth.root_hash_hex),
                )
                if not ok:
                    findings.append(
                        {
                            "type": "SPLIT_VIEW_FORK",
                            "detail": "Consistency proof failed between pinned and latest STH",
                        }
                    )

        if not findings:
            store.pin_checkpoint(
                sth.log_id, sth.tree_size, sth.root_hash_hex, sth.operator_signature_hex
            )

    # 3. Re-hash every issued RecordVersion & check for backdating vs issuer_key.created_at
    versions = db.query(RecordVersion).filter(RecordVersion.leaf_index.isnot(None)).all()
    for v in versions:
        payload = json.loads(v.payload_json)
        recomputed = compute_commitment_digest(payload, v.privacy_salt_hex).hex()
        if recomputed != v.canonical_digest_hex:
            findings.append(
                {
                    "type": "SQL_TAMPER_DETECTED",
                    "record_id": v.record_id,
                    "version": v.version,
                    "expected_digest": v.canonical_digest_hex,
                    "observed_digest": recomputed,
                }
            )
        if v.issuer_key_id and v.created_at:
            ik = db.query(IssuerKey).filter_by(id=v.issuer_key_id).first()
            if ik and ik.created_at:
                v_dt = v.created_at.replace(tzinfo=timezone.utc) if v.created_at.tzinfo is None else v.created_at
                k_dt = ik.created_at.replace(tzinfo=timezone.utc) if ik.created_at.tzinfo is None else ik.created_at
                if v_dt < k_dt:
                    findings.append(
                        {
                            "type": "BACKDATE_DETECTED",
                            "record_id": v.record_id,
                            "version": v.version,
                            "record_created_at": v_dt.isoformat(),
                            "issuer_key_created_at": k_dt.isoformat(),
                            "detail": "Record timestamp predates the Ed25519 issuer key and Merkle checkpoint.",
                        }
                    )

    status = "TAMPER_DETECTED" if findings else "PASS"
    store.record_audit_run(status, tree.size, findings)
    return {"status": status, "tree_size": tree.size, "findings": findings}
