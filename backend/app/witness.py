"""C2SP tlog-witness style Multi-Witness Quorum & High-Throughput Batch Sealing."""

from datetime import datetime, timezone
import json
import os
import time
import uuid
from typing import Any, Dict, List, Tuple
from sqlalchemy.orm import Session

from crypto import (
    MerkleTree,
    canonicalize_json,
    generate_ed25519_keypair,
    hash_leaf,
    sign_bytes,
    sign_sth,
    verify_consistency_proof,
    verify_signature,
    verify_sth,
)
from .models import (
    ApprovalRequest,
    AuditEvent,
    LogLeaf,
    LogOperatorKey,
    Record,
    RecordVersion,
    SignedCheckpoint,
    WitnessCosignature,
    WitnessNode,
)

LOG_ID = "btl-incursion-2027"
QUORUM_REQUIRED = 2

WITNESS_REGISTRY: List[Tuple[str, str]] = [
    ("NIC-CENTRAL-WITNESS", "NIC National Transparency Witness"),
    ("CAG-AUDIT-WITNESS", "CAG Independent Audit Witness"),
    ("KA-STATE-WITNESS", "Karnataka State Federation Witness"),
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def witness_cosign_payload_bytes(
    witness_id: str,
    log_id: str,
    tree_size: int,
    root_hash_hex: str,
    cosigned_at_iso: str,
) -> bytes:
    """Construct canonical C2SP-style witness cosignature message."""
    return f"WITNESS|{witness_id}|{log_id}|{tree_size}|{root_hash_hex}|{cosigned_at_iso}".encode("utf-8")


def ensure_witness_nodes(db: Session) -> List[WitnessNode]:
    """Ensure all independent witness nodes exist with persistent Ed25519 keys."""
    nodes: List[WitnessNode] = []
    created = False
    for witness_id, display_name in WITNESS_REGISTRY:
        node = db.query(WitnessNode).filter_by(witness_id=witness_id).first()
        if not node:
            kp = generate_ed25519_keypair()
            node = WitnessNode(
                witness_id=witness_id,
                display_name=display_name,
                public_key_hex=kp.public_key_hex,
                private_key_hex=kp.private_key_hex,
                last_tree_size=0,
                last_root_hash_hex="",
                status="ACTIVE",
            )
            db.add(node)
            created = True
        nodes.append(node)
    if created:
        db.flush()
    return nodes


def _load_tree(db: Session) -> MerkleTree:
    leaves = db.query(LogLeaf).order_by(LogLeaf.leaf_index.asc()).all()
    return MerkleTree([bytes.fromhex(l.leaf_hash_hex) for l in leaves])


def get_cosignatures_for_checkpoint(db: Session, checkpoint_id: str) -> List[Dict[str, Any]]:
    """Return zero-PII witness cosignatures attached to a checkpoint."""
    rows = db.query(WitnessCosignature).filter_by(checkpoint_id=checkpoint_id).all()
    if not rows:
        return []
    nodes_by_id = {w.witness_id: w for w in db.query(WitnessNode).all()}
    out: List[Dict[str, Any]] = []
    for r in rows:
        w = nodes_by_id.get(r.witness_id)
        out.append(
            {
                "witness_id": r.witness_id,
                "display_name": w.display_name if w else r.witness_id,
                "witness_public_key_hex": w.public_key_hex if w else "",
                "tree_size": r.tree_size,
                "root_hash_hex": r.root_hash_hex,
                "cosigned_at_iso": r.cosigned_at_iso,
                "signature_hex": r.signature_hex,
            }
        )
    return out


def verify_witness_cosignatures(
    db: Session,
    log_id: str,
    tree_size: int,
    root_hash_hex: str,
    cosignatures: List[Dict[str, Any]],
) -> Tuple[bool, int]:
    """Verify distinct witness Ed25519 cosignatures meet the quorum threshold."""
    nodes_by_id = {w.witness_id: w for w in db.query(WitnessNode).all()}
    verified_witnesses = set()
    for cs in cosignatures:
        wid = cs.get("witness_id", "")
        if not wid or wid in verified_witnesses:
            continue
        if int(cs.get("tree_size", -1)) != int(tree_size) or cs.get("root_hash_hex") != root_hash_hex:
            continue
        node = nodes_by_id.get(wid)
        pub_hex = node.public_key_hex if node else cs.get("witness_public_key_hex", "")
        sig_hex = cs.get("signature_hex", "")
        ts = cs.get("cosigned_at_iso", "")
        if not pub_hex or not sig_hex or not ts:
            continue
        try:
            payload = witness_cosign_payload_bytes(wid, log_id, tree_size, root_hash_hex, ts)
            if verify_signature(pub_hex, payload, bytes.fromhex(sig_hex)):
                verified_witnesses.add(wid)
        except ValueError:
            continue
    return len(verified_witnesses) >= QUORUM_REQUIRED, len(verified_witnesses)


def cosign_latest_checkpoint(db: Session) -> Dict[str, Any]:
    """Each independent witness verifies STH + RFC 6962 consistency before cosigning."""
    nodes = ensure_witness_nodes(db)
    sth = db.query(SignedCheckpoint).order_by(SignedCheckpoint.created_at.desc()).first()
    if not sth:
        raise ValueError("No checkpoint available to cosign")

    tree = _load_tree(db)
    op_key = db.query(LogOperatorKey).filter_by(id=sth.operator_key_id).first()
    sth_sig_ok = bool(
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
    tree_match = sth.tree_size == tree.size and sth.root_hash_hex == tree.root().hex()

    if not (sth_sig_ok and tree_match):
        refusals = [
            {
                "witness_id": w.witness_id,
                "reason": "STH_SIGNATURE_OR_TREE_MISMATCH",
                "observed_tree_size": tree.size,
                "sth_tree_size": sth.tree_size,
            }
            for w in nodes
        ]
        for w in nodes:
            w.status = "ALERT_SPLIT_VIEW"
        db.commit()
        return {
            "status": "QUORUM_REJECTED_SPLIT_VIEW",
            "quorum_required": QUORUM_REQUIRED,
            "valid_cosignatures": 0,
            "total_witnesses": len(nodes),
            "quorum_met": False,
            "tree_size": sth.tree_size,
            "root_hash_hex": sth.root_hash_hex,
            "cosignatures": [],
            "refusals": refusals,
        }

    refusals: List[Dict[str, Any]] = []
    for w in nodes:
        existing = db.query(WitnessCosignature).filter_by(checkpoint_id=sth.id, witness_id=w.witness_id).first()
        if existing:
            continue

        # Check append-only consistency against this witness's last seen STH
        refusal_reason = None
        if w.last_tree_size > 0:
            if sth.tree_size < w.last_tree_size:
                refusal_reason = f"ROLLBACK_DETECTED ({w.last_tree_size} -> {sth.tree_size})"
            elif sth.tree_size == w.last_tree_size and w.last_root_hash_hex != sth.root_hash_hex:
                refusal_reason = f"SPLIT_VIEW_FORK_DETECTED at tree_size={sth.tree_size}"
            elif sth.tree_size > w.last_tree_size:
                proof = tree.consistency_proof(w.last_tree_size, sth.tree_size)
                ok = verify_consistency_proof(
                    w.last_tree_size,
                    sth.tree_size,
                    proof,
                    bytes.fromhex(w.last_root_hash_hex),
                    bytes.fromhex(sth.root_hash_hex),
                )
                if not ok:
                    refusal_reason = f"CONSISTENCY_PROOF_FAILED ({w.last_tree_size} -> {sth.tree_size})"

        if refusal_reason:
            w.status = "ALERT_SPLIT_VIEW"
            refusals.append({"witness_id": w.witness_id, "reason": refusal_reason})
            continue

        ts = _now_iso()
        msg = witness_cosign_payload_bytes(w.witness_id, sth.log_id, sth.tree_size, sth.root_hash_hex, ts)
        sig_hex = sign_bytes(w.private_key_hex, msg).hex()
        db.add(
            WitnessCosignature(
                checkpoint_id=sth.id,
                witness_id=w.witness_id,
                tree_size=sth.tree_size,
                root_hash_hex=sth.root_hash_hex,
                cosigned_at_iso=ts,
                signature_hex=sig_hex,
            )
        )
        w.last_tree_size = sth.tree_size
        w.last_root_hash_hex = sth.root_hash_hex
        w.status = "ACTIVE"

    db.flush()
    cosigs = get_cosignatures_for_checkpoint(db, sth.id)
    quorum_met = len(cosigs) >= QUORUM_REQUIRED and len(refusals) == 0
    db.commit()
    return {
        "status": "QUORUM_REACHED" if quorum_met else "QUORUM_REJECTED_SPLIT_VIEW",
        "quorum_required": QUORUM_REQUIRED,
        "valid_cosignatures": len(cosigs),
        "total_witnesses": len(nodes),
        "quorum_met": quorum_met,
        "tree_size": sth.tree_size,
        "root_hash_hex": sth.root_hash_hex,
        "cosignatures": cosigs,
        "refusals": refusals,
    }


def get_witness_network_status(db: Session) -> Dict[str, Any]:
    """Return current witness quorum state and latest checkpoint cosignatures (Zero PII)."""
    nodes = ensure_witness_nodes(db)
    db.commit()
    sth = db.query(SignedCheckpoint).order_by(SignedCheckpoint.created_at.desc()).first()
    cosigs = get_cosignatures_for_checkpoint(db, sth.id) if sth else []
    return {
        "quorum_required": QUORUM_REQUIRED,
        "total_witnesses": len(nodes),
        "latest_tree_size": sth.tree_size if sth else 0,
        "latest_root_hash_hex": sth.root_hash_hex if sth else "",
        "latest_cosignature_count": len(cosigs),
        "quorum_met": len(cosigs) >= QUORUM_REQUIRED,
        "witnesses": [
            {
                "witness_id": w.witness_id,
                "display_name": w.display_name,
                "public_key_hex": w.public_key_hex,
                "last_tree_size": w.last_tree_size,
                "last_root_hash_hex": w.last_root_hash_hex,
                "status": w.status,
            }
            for w in nodes
        ],
        "cosignatures": cosigs,
    }


def batch_issue_records(
    db: Session,
    department_code: str,
    maker_id: str,
    checker_id: str,
    items: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Seal N government records in 1 atomic Merkle update, 1 STH, and 1 Witness Quorum."""
    from .service import build_public_envelope, compute_commitment_digest, ensure_bootstrap_keys

    if not items or len(items) > 500:
        raise ValueError("Batch size must be between 1 and 500 records")
    if maker_id == checker_id:
        raise ValueError("Maker and Checker must be different users")

    t0 = time.perf_counter()
    issuer_key, op_key = ensure_bootstrap_keys(db, department_code)
    tree = _load_tree(db)
    now_dt = datetime.now(timezone.utc)
    record_uids: List[str] = []

    for item in items:
        uid = f"BTL-2026-{uuid.uuid4().hex[:8].upper()}"
        salt_hex = os.urandom(32).hex()
        payload = item["payload"]
        digest = compute_commitment_digest(payload, salt_hex)
        digest_hex = digest.hex()
        sig_hex = sign_bytes(issuer_key.private_key_hex, digest).hex()

        rec = Record(
            record_uid=uid,
            department_code=department_code,
            citizen_ref=item["citizen_ref"],
            record_type=item["record_type"],
            current_version=1,
            status="ISSUED",
            created_at=now_dt,
        )
        db.add(rec)
        db.flush()

        envelope = build_public_envelope(
            record_uid=uid,
            version=1,
            department_code=department_code,
            record_type=item["record_type"],
            version_status="ISSUED",
            commitment_digest_hex=digest_hex,
            issuer_key_id=issuer_key.id,
            issuer_signature_hex=sig_hex,
        )
        env_bytes = canonicalize_json(envelope)
        leaf_h = hash_leaf(env_bytes)
        leaf_index = tree.append_leaf_hash(leaf_h)

        ver = RecordVersion(
            record_id=rec.id,
            version=1,
            payload_json=json.dumps(payload, ensure_ascii=False),
            privacy_salt_hex=salt_hex,
            canonical_digest_hex=digest_hex,
            issuer_key_id=issuer_key.id,
            issuer_signature_hex=sig_hex,
            leaf_index=leaf_index,
            status="ISSUED",
            created_at=now_dt,
        )
        db.add(ver)
        db.flush()

        db.add(
            ApprovalRequest(
                record_version_id=ver.id,
                maker_id=maker_id,
                checker_id=checker_id,
                action_type="ISSUE",
                status="APPROVED",
                notes="Batch-sealed under single Witness Quorum STH",
                decided_at=now_dt,
            )
        )
        db.add(
            LogLeaf(
                leaf_index=leaf_index,
                leaf_hash_hex=leaf_h.hex(),
                envelope_json=env_bytes.decode("utf-8"),
                record_uid=uid,
                version=1,
            )
        )
        record_uids.append(uid)

    root_hash = tree.root()
    ts = _now_iso()
    sth_sig = sign_sth(op_key.private_key_hex, LOG_ID, tree.size, root_hash, ts)
    db.add(
        SignedCheckpoint(
            log_id=LOG_ID,
            tree_size=tree.size,
            root_hash_hex=root_hash.hex(),
            timestamp_iso=ts,
            operator_key_id=op_key.id,
            operator_signature_hex=sth_sig.hex(),
        )
    )
    db.add(
        AuditEvent(
            actor_id=checker_id,
            actor_role="CHECKER",
            action="BATCH_ISSUE_AND_SEAL",
            target_uid=f"{department_code}-BATCH-{len(items)}",
            details_json=json.dumps({"batch_size": len(items), "tree_size": tree.size}),
        )
    )
    db.commit()

    quorum = cosign_latest_checkpoint(db)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    rps = round(len(items) / max(elapsed_ms / 1000.0, 0.0001), 1)
    return {
        "batch_size": len(items),
        "department_code": department_code,
        "record_uids": record_uids,
        "tree_size": tree.size,
        "root_hash_hex": root_hash.hex(),
        "elapsed_ms": elapsed_ms,
        "records_per_sec": rps,
        "witness_quorum": {
            "status": quorum["status"],
            "valid_cosignatures": quorum["valid_cosignatures"],
            "total_witnesses": quorum["total_witnesses"],
            "quorum_met": quorum["quorum_met"],
        },
    }
