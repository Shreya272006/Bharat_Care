"""Core service layer for Maker-Checker issuance, Merkle logging, and verification."""

from datetime import datetime, timezone
import hashlib
import json
import os
import uuid
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from crypto import (
    MerkleTree,
    canonicalize_json,
    generate_ed25519_keypair,
    hash_leaf,
    sign_bytes,
    sign_sth,
    verify_inclusion_proof,
    verify_signature,
    verify_sth,
)
from .models import (
    ApprovalRequest,
    AuditEvent,
    Department,
    IssuerKey,
    LogLeaf,
    LogOperatorKey,
    Record,
    RecordVersion,
    SignedCheckpoint,
)


def log_audit(db: Session, actor_id: str, actor_role: str, action: str, target_uid: str, details: Dict[str, Any]) -> None:
    db.add(
        AuditEvent(
            actor_id=actor_id,
            actor_role=actor_role,
            action=action,
            target_uid=target_uid,
            details_json=json.dumps(details, ensure_ascii=False),
        )
    )

LOG_ID = "btl-incursion-2027"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_commitment_digest(payload: Dict[str, Any], privacy_salt_hex: str) -> bytes:
    """Compute SHA-256(canonical_json(payload) || salt_bytes)."""
    canon = canonicalize_json(payload)
    salt = bytes.fromhex(privacy_salt_hex)
    return hashlib.sha256(canon + salt).digest()


def build_public_envelope(
    record_uid: str,
    version: int,
    department_code: str,
    record_type: str,
    version_status: str,
    commitment_digest_hex: str,
    issuer_key_id: str,
    issuer_signature_hex: str,
) -> Dict[str, Any]:
    """Build zero-PII public log envelope."""
    return {
        "record_uid": record_uid,
        "version": version,
        "department_code": department_code,
        "record_type": record_type,
        "version_status": version_status,
        "commitment_digest_hex": commitment_digest_hex,
        "issuer_key_id": issuer_key_id,
        "issuer_signature_hex": issuer_signature_hex,
    }


def ensure_bootstrap_keys(db: Session, department_code: str) -> Tuple[IssuerKey, LogOperatorKey]:
    """Ensure active Department IssuerKey and LogOperatorKey exist."""
    dept = db.query(Department).filter_by(code=department_code).first()
    if not dept:
        db.add(Department(code=department_code, name=f"Department {department_code}"))

    issuer_key = (
        db.query(IssuerKey)
        .filter_by(department_code=department_code, status="ACTIVE")
        .first()
    )
    if not issuer_key:
        kp = generate_ed25519_keypair()
        issuer_key = IssuerKey(
            department_code=department_code,
            public_key_hex=kp.public_key_hex,
            private_key_hex=kp.private_key_hex,
            status="ACTIVE",
        )
        db.add(issuer_key)

    op_key = db.query(LogOperatorKey).filter_by(log_id=LOG_ID, status="ACTIVE").first()
    if not op_key:
        kp = generate_ed25519_keypair()
        op_key = LogOperatorKey(
            log_id=LOG_ID,
            public_key_hex=kp.public_key_hex,
            private_key_hex=kp.private_key_hex,
            status="ACTIVE",
        )
        db.add(op_key)

    db.flush()
    return issuer_key, op_key


def _load_merkle_tree(db: Session) -> MerkleTree:
    leaves = db.query(LogLeaf).order_by(LogLeaf.leaf_index.asc()).all()
    return MerkleTree([bytes.fromhex(l.leaf_hash_hex) for l in leaves])


def create_draft_record(
    db: Session,
    department_code: str,
    citizen_ref: str,
    record_type: str,
    payload: Dict[str, Any],
    maker_id: str,
) -> Tuple[Record, RecordVersion, ApprovalRequest]:
    record_uid = f"BTL-2026-{uuid.uuid4().hex[:8].upper()}"
    salt_hex = os.urandom(32).hex()
    digest_hex = compute_commitment_digest(payload, salt_hex).hex()

    rec = Record(
        record_uid=record_uid,
        department_code=department_code,
        citizen_ref=citizen_ref,
        record_type=record_type,
        current_version=1,
        status="PENDING_APPROVAL",
    )
    db.add(rec)
    db.flush()

    ver = RecordVersion(
        record_id=rec.id,
        version=1,
        payload_json=json.dumps(payload, ensure_ascii=False),
        privacy_salt_hex=salt_hex,
        canonical_digest_hex=digest_hex,
        status="PENDING_APPROVAL",
    )
    db.add(ver)
    db.flush()

    req = ApprovalRequest(
        record_version_id=ver.id,
        maker_id=maker_id,
        action_type="ISSUE",
        status="PENDING",
    )
    db.add(req)
    log_audit(db, maker_id, "MAKER", "CREATE_DRAFT", record_uid, {"department": department_code, "record_type": record_type, "version": 1})
    db.commit()
    db.refresh(rec)
    db.refresh(ver)
    db.refresh(req)
    return rec, ver, req


def propose_amendment(
    db: Session,
    record_uid: str,
    payload: Dict[str, Any],
    maker_id: str,
    notes: Optional[str] = None,
) -> Tuple[Record, RecordVersion, ApprovalRequest]:
    rec = db.query(Record).filter_by(record_uid=record_uid).first()
    if not rec:
        raise ValueError(f"Record {record_uid} not found")
    if rec.status == "REVOKED":
        raise ValueError("Cannot amend a REVOKED record")

    new_version = rec.current_version + 1
    salt_hex = os.urandom(32).hex()
    digest_hex = compute_commitment_digest(payload, salt_hex).hex()

    ver = RecordVersion(
        record_id=rec.id,
        version=new_version,
        payload_json=json.dumps(payload, ensure_ascii=False),
        privacy_salt_hex=salt_hex,
        canonical_digest_hex=digest_hex,
        status="PENDING_APPROVAL",
    )
    db.add(ver)
    db.flush()

    req = ApprovalRequest(
        record_version_id=ver.id,
        maker_id=maker_id,
        action_type="AMEND",
        status="PENDING",
        notes=notes,
    )
    db.add(req)
    log_audit(db, maker_id, "MAKER", "PROPOSE_AMEND", record_uid, {"version": new_version, "notes": notes})
    db.commit()
    return rec, ver, req


def propose_revocation(
    db: Session,
    record_uid: str,
    maker_id: str,
    reason: str,
) -> Tuple[Record, RecordVersion, ApprovalRequest]:
    rec = db.query(Record).filter_by(record_uid=record_uid).first()
    if not rec:
        raise ValueError(f"Record {record_uid} not found")

    new_version = rec.current_version + 1
    salt_hex = os.urandom(32).hex()
    rev_payload = {"record_uid": record_uid, "revoked": True, "reason": reason}
    digest_hex = compute_commitment_digest(rev_payload, salt_hex).hex()

    ver = RecordVersion(
        record_id=rec.id,
        version=new_version,
        payload_json=json.dumps(rev_payload, ensure_ascii=False),
        privacy_salt_hex=salt_hex,
        canonical_digest_hex=digest_hex,
        status="PENDING_APPROVAL",
        revocation_reason=reason,
    )
    db.add(ver)
    db.flush()

    req = ApprovalRequest(
        record_version_id=ver.id,
        maker_id=maker_id,
        action_type="REVOKE",
        status="PENDING",
        notes=reason,
    )
    db.add(req)
    log_audit(db, maker_id, "MAKER", "PROPOSE_REVOKE", record_uid, {"version": new_version, "reason": reason})
    db.commit()
    return rec, ver, req


def decide_approval(
    db: Session,
    approval_id: str,
    checker_id: str,
    approve: bool,
    notes: Optional[str] = None,
) -> Dict[str, Any]:
    req = db.query(ApprovalRequest).filter_by(id=approval_id).first()
    if not req:
        raise ValueError("Approval request not found")
    if req.status != "PENDING":
        raise ValueError(f"Approval already {req.status}")
    if req.maker_id == checker_id:
        raise ValueError("Maker and Checker must be different users")

    ver = db.query(RecordVersion).filter_by(id=req.record_version_id).first()
    rec = db.query(Record).filter_by(id=ver.record_id).first()

    req.checker_id = checker_id
    req.decided_at = datetime.now(timezone.utc)
    if notes:
        req.notes = notes

    if not approve:
        req.status = "REJECTED"
        ver.status = "REJECTED"
        db.commit()
        return {
            "approval_id": req.id,
            "record_uid": rec.record_uid,
            "version": ver.version,
            "action_type": req.action_type,
            "status": "REJECTED",
        }

    req.status = "APPROVED"
    issuer_key, op_key = ensure_bootstrap_keys(db, rec.department_code)
    ver.created_at = datetime.now(timezone.utc)

    # Mark previous versions as SUPERSEDED
    for prev in rec.versions:
        if prev.version < ver.version and prev.status == "ISSUED":
            prev.status = "SUPERSEDED"

    new_status = "REVOKED" if req.action_type == "REVOKE" else "ISSUED"
    ver.status = new_status
    rec.current_version = ver.version
    rec.status = new_status

    digest_bytes = bytes.fromhex(ver.canonical_digest_hex)
    sig_hex = sign_bytes(issuer_key.private_key_hex, digest_bytes).hex()
    ver.issuer_key_id = issuer_key.id
    ver.issuer_signature_hex = sig_hex

    envelope = build_public_envelope(
        record_uid=rec.record_uid,
        version=ver.version,
        department_code=rec.department_code,
        record_type=rec.record_type,
        version_status=new_status,
        commitment_digest_hex=ver.canonical_digest_hex,
        issuer_key_id=issuer_key.id,
        issuer_signature_hex=sig_hex,
    )
    envelope_bytes = canonicalize_json(envelope)
    leaf_h = hash_leaf(envelope_bytes)

    tree = _load_merkle_tree(db)
    leaf_index = tree.append_leaf_hash(leaf_h)
    ver.leaf_index = leaf_index

    db.add(
        LogLeaf(
            leaf_index=leaf_index,
            leaf_hash_hex=leaf_h.hex(),
            envelope_json=envelope_bytes.decode("utf-8"),
            record_uid=rec.record_uid,
            version=ver.version,
        )
    )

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
    log_audit(db, checker_id, "CHECKER", f"APPROVE_{req.action_type}", rec.record_uid, {"version": ver.version, "leaf_index": leaf_index, "tree_size": tree.size})
    db.commit()

    from .witness import cosign_latest_checkpoint
    cosign_latest_checkpoint(db)

    return {
        "approval_id": req.id,
        "record_uid": rec.record_uid,
        "version": ver.version,
        "action_type": req.action_type,
        "status": "APPROVED",
        "leaf_index": leaf_index,
        "tree_size": tree.size,
        "root_hash_hex": root_hash.hex(),
    }


def export_bundle(db: Session, record_uid: str, version: Optional[int] = None) -> Dict[str, Any]:
    rec = db.query(Record).filter_by(record_uid=record_uid).first()
    if not rec:
        raise ValueError("Record not found")
    target_v = version if version is not None else rec.current_version
    ver = next((v for v in rec.versions if v.version == target_v), None)
    if not ver or ver.leaf_index is None:
        raise ValueError("Issued version not found")

    tree = _load_merkle_tree(db)
    sth = db.query(SignedCheckpoint).order_by(SignedCheckpoint.tree_size.desc()).first()
    proof = tree.inclusion_proof(ver.leaf_index, sth.tree_size)
    issuer_key = db.query(IssuerKey).filter_by(id=ver.issuer_key_id).first()
    op_key = db.query(LogOperatorKey).filter_by(id=sth.operator_key_id).first()

    from .witness import get_cosignatures_for_checkpoint
    cosignatures = get_cosignatures_for_checkpoint(db, sth.id)

    return {
        "record_uid": rec.record_uid,
        "version": ver.version,
        "department_code": rec.department_code,
        "record_type": rec.record_type,
        "payload": json.loads(ver.payload_json),
        "privacy_salt_hex": ver.privacy_salt_hex,
        "issuer_key_id": ver.issuer_key_id,
        "issuer_public_key_hex": issuer_key.public_key_hex if issuer_key else "",
        "issuer_signature_hex": ver.issuer_signature_hex,
        "issued_at_iso": ver.created_at.isoformat() if ver.created_at else _now_iso(),
        "leaf_index": ver.leaf_index,
        "tree_size": sth.tree_size,
        "root_hash_hex": sth.root_hash_hex,
        "audit_path_hex": [p.hex() for p in proof],
        "checkpoint": {
            "log_id": sth.log_id,
            "tree_size": sth.tree_size,
            "root_hash_hex": sth.root_hash_hex,
            "timestamp_iso": sth.timestamp_iso,
            "operator_key_id": sth.operator_key_id,
            "operator_public_key_hex": op_key.public_key_hex if op_key else "",
            "operator_signature_hex": sth.operator_signature_hex,
        },
        "witness_cosignatures": cosignatures,
    }


def verify_bundle(db: Session, bundle: Dict[str, Any]) -> Dict[str, Any]:
    issuer_key = db.query(IssuerKey).filter_by(id=bundle["issuer_key_id"]).first()
    op_key = db.query(LogOperatorKey).filter_by(id=bundle["checkpoint"]["operator_key_id"]).first()

    digest = compute_commitment_digest(bundle["payload"], bundle["privacy_salt_hex"])
    sig_ok = bool(
        issuer_key
        and verify_signature(
            issuer_key.public_key_hex,
            digest,
            bytes.fromhex(bundle["issuer_signature_hex"]),
        )
    )

    sth = bundle["checkpoint"]
    sth_ok = bool(
        op_key
        and verify_sth(
            op_key.public_key_hex,
            sth["log_id"],
            sth["tree_size"],
            bytes.fromhex(sth["root_hash_hex"]),
            sth["timestamp_iso"],
            bytes.fromhex(sth["operator_signature_hex"]),
        )
    )

    rec = db.query(Record).filter_by(record_uid=bundle["record_uid"]).first()
    ver = (
        db.query(RecordVersion)
        .filter_by(record_id=rec.id, version=bundle["version"])
        .first()
        if rec
        else None
    )
    envelope = build_public_envelope(
        record_uid=bundle["record_uid"],
        version=bundle["version"],
        department_code=bundle["department_code"],
        record_type=bundle["record_type"],
        version_status="ISSUED",
        commitment_digest_hex=digest.hex(),
        issuer_key_id=bundle["issuer_key_id"],
        issuer_signature_hex=bundle["issuer_signature_hex"],
    )
    leaf_h = hash_leaf(canonicalize_json(envelope))
    inclusion_ok = verify_inclusion_proof(
        leaf_h,
        bundle["leaf_index"],
        bundle["tree_size"],
        [bytes.fromhex(p) for p in bundle["audit_path_hex"]],
        bytes.fromhex(bundle["root_hash_hex"]),
    )

    # Check key lifecycle: ROTATED keys remain valid for past records; REVOKED keys fail post-revocation forgeries
    key_trusted = False
    post_revocation_forgery = False
    if issuer_key:
        if issuer_key.status in ("ACTIVE", "ROTATED"):
            key_trusted = True
        elif issuer_key.status == "REVOKED":
            if issuer_key.revoked_at and ver and ver.created_at:
                ver_dt = ver.created_at.replace(tzinfo=timezone.utc) if ver.created_at.tzinfo is None else ver.created_at
                rev_dt = issuer_key.revoked_at.replace(tzinfo=timezone.utc) if issuer_key.revoked_at.tzinfo is None else issuer_key.revoked_at
                if ver_dt <= rev_dt:
                    key_trusted = True  # Legitimate historical record signed before key compromise
                else:
                    post_revocation_forgery = True
            else:
                post_revocation_forgery = True

    checks = {
        "issuer_signature": sig_ok,
        "sth_signature": sth_ok,
        "merkle_inclusion": inclusion_ok,
        "key_active": bool(issuer_key and issuer_key.status in ("ACTIVE", "ROTATED")),
        "key_historical_valid": key_trusted,
    }

    cosigs = bundle.get("witness_cosignatures")
    witness_ok = True
    if cosigs:
        from .witness import verify_witness_cosignatures
        witness_ok, _ = verify_witness_cosignatures(
            db,
            sth["log_id"],
            bundle["tree_size"],
            bundle["root_hash_hex"],
            cosigs,
        )
        checks["witness_quorum"] = witness_ok
    else:
        checks["witness_quorum"] = False

    if not (sig_ok and sth_ok and inclusion_ok and witness_ok):
        verdict = "TAMPERED"
        msg = "Cryptographic verification failed: record or proof was altered."
    elif post_revocation_forgery:
        verdict = "KEY_REVOKED"
        msg = "Post-revocation forgery detected: signed by a revoked issuer key."
    elif rec and rec.status == "REVOKED":
        verdict = "REVOKED"
        msg = f"Record {bundle['record_uid']} has been revoked."
    elif rec and bundle["version"] < rec.current_version:
        verdict = "SUPERSEDED"
        msg = f"Version {bundle['version']} is superseded by v{rec.current_version}."
    elif issuer_key and issuer_key.status == "REVOKED":
        verdict = "VALID"
        msg = "Verified (Historical): issued before issuer key was revoked; signature & Merkle inclusion valid."
    elif issuer_key and issuer_key.status == "ROTATED":
        verdict = "VALID"
        msg = "Verified (Rotated Key): issued under a rotated key; historical validity preserved."
    else:
        verdict = "VALID"
        msg = "Record verified against RFC 6962 Transparency Log."

    return {"verdict": verdict, "checks": checks, "message": msg}
