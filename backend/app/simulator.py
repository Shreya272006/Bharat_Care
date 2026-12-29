"""Controlled Insider Attack Simulator for Round 2 live demo."""

from datetime import datetime, timezone
import json
from typing import Any, Dict
from sqlalchemy.orm import Session

from crypto import hash_leaf, sign_sth
from .models import IssuerKey, LogLeaf, LogOperatorKey, Record, RecordVersion, SignedCheckpoint
from .service import log_audit


def simulate_modify_record(db: Session, record_uid: str, field: str, new_value: Any) -> Dict[str, Any]:
    """Simulate an insider DBA silently altering a record's payload_json in SQL."""
    rec = db.query(Record).filter_by(record_uid=record_uid).first()
    if not rec:
        raise ValueError("Record not found")
    ver = (
        db.query(RecordVersion)
        .filter_by(record_id=rec.id, version=rec.current_version)
        .first()
    )
    payload = json.loads(ver.payload_json)
    old_value = payload.get(field)
    payload[field] = new_value
    ver.payload_json = json.dumps(payload, ensure_ascii=False)
    db.commit()
    return {"attack": "MODIFY_RECORD", "record_uid": record_uid, "field": field, "old": old_value, "new": new_value}


def simulate_delete_leaf(db: Session, leaf_index: int) -> Dict[str, Any]:
    """Simulate an insider deleting a row from the public log_leaves table."""
    leaf = db.query(LogLeaf).filter_by(leaf_index=leaf_index).first()
    if not leaf:
        raise ValueError("Leaf not found")
    db.delete(leaf)
    db.commit()
    return {"attack": "DELETE_LEAF", "deleted_leaf_index": leaf_index}


def simulate_split_view_fork(db: Session) -> Dict[str, Any]:
    """Simulate a compromised log operator serving a diverging STH at the same tree_size."""
    sth = db.query(SignedCheckpoint).order_by(SignedCheckpoint.created_at.desc()).first()
    if not sth:
        raise ValueError("No checkpoint to fork")
    op_key = db.query(LogOperatorKey).filter_by(id=sth.operator_key_id).first()
    fake_root = hash_leaf(b"split-view-evil-fork")
    fake_sig = sign_sth(op_key.private_key_hex, sth.log_id, sth.tree_size, fake_root, sth.timestamp_iso)
    db.add(
        SignedCheckpoint(
            log_id=sth.log_id,
            tree_size=sth.tree_size,
            root_hash_hex=fake_root.hex(),
            timestamp_iso=sth.timestamp_iso,
            operator_key_id=op_key.id,
            operator_signature_hex=fake_sig.hex(),
        )
    )
    db.commit()
    return {"attack": "SPLIT_VIEW_FORK", "tree_size": sth.tree_size, "forked_root_hex": fake_root.hex()}


def simulate_backdate_record(db: Session, record_uid: str) -> Dict[str, Any]:
    """Simulate an insider DBA backdating a record's created_at timestamp before the issuer key even existed."""
    rec = db.query(Record).filter_by(record_uid=record_uid).first()
    if not rec:
        raise ValueError("Record not found")
    ver = (
        db.query(RecordVersion)
        .filter_by(record_id=rec.id, version=rec.current_version)
        .first()
    )
    old_ts = ver.created_at.isoformat() if ver.created_at else ""
    backdated = datetime(2024, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    ver.created_at = backdated
    log_audit(db, "insider_dba", "ATTACK_SIM", "BACKDATE_RECORD", record_uid, {"old_ts": old_ts, "new_ts": backdated.isoformat()})
    db.commit()
    return {"attack": "BACKDATE_RECORD", "record_uid": record_uid, "old_created_at": old_ts, "backdated_to": backdated.isoformat()}


def simulate_forged_post_revocation(db: Session, department_code: str = "MH-REV") -> Dict[str, Any]:
    """Simulate an attacker signing a forged record using a REVOKED key after revocation."""
    from datetime import timedelta
    from crypto import canonicalize_json, sign_bytes, sign_sth
    from .service import LOG_ID, _load_merkle_tree, _now_iso, build_public_envelope, compute_commitment_digest, ensure_bootstrap_keys
    import os
    import uuid

    revoked_key = (
        db.query(IssuerKey)
        .filter_by(department_code=department_code, status="REVOKED")
        .first()
    )
    if not revoked_key:
        # Revoke the current active key first so the demo works in 1 click
        ik, _ = ensure_bootstrap_keys(db, department_code)
        ik.status = "REVOKED"
        ik.revoked_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        db.flush()
        revoked_key = ik
        # Also spin up a new active key for future legitimate records
        from crypto import generate_ed25519_keypair
        kp = generate_ed25519_keypair()
        db.add(IssuerKey(department_code=department_code, public_key_hex=kp.public_key_hex, private_key_hex=kp.private_key_hex, status="ACTIVE"))
        db.flush()

    _, op_key = ensure_bootstrap_keys(db, department_code)
    uid = f"BTL-FORGE-{uuid.uuid4().hex[:6].upper()}"
    payload = {"survey_no": "999/F", "area_acres": 50.0, "owner": "Forged Attacker"}
    salt_hex = os.urandom(32).hex()
    digest = compute_commitment_digest(payload, salt_hex)
    sig_hex = sign_bytes(revoked_key.private_key_hex, digest).hex()

    rec = Record(record_uid=uid, department_code=department_code, citizen_ref="CIT-FORGE", record_type="LAND_7_12", current_version=1, status="ISSUED")
    db.add(rec)
    db.flush()
    post_ts = datetime.now(timezone.utc) + timedelta(seconds=1)
    ver = RecordVersion(
        record_id=rec.id,
        version=1,
        payload_json=json.dumps(payload),
        privacy_salt_hex=salt_hex,
        canonical_digest_hex=digest.hex(),
        issuer_key_id=revoked_key.id,
        issuer_signature_hex=sig_hex,
        status="ISSUED",
        created_at=post_ts,
    )
    db.add(ver)
    db.flush()

    env = build_public_envelope(uid, 1, department_code, "LAND_7_12", "ISSUED", digest.hex(), revoked_key.id, sig_hex)
    env_bytes = canonicalize_json(env)
    lh = hash_leaf(env_bytes)
    tree = _load_merkle_tree(db)
    idx = tree.append_leaf_hash(lh)
    ver.leaf_index = idx
    db.add(LogLeaf(leaf_index=idx, leaf_hash_hex=lh.hex(), envelope_json=env_bytes.decode("utf-8"), record_uid=uid, version=1))
    root = tree.root()
    ts = _now_iso()
    sth_sig = sign_sth(op_key.private_key_hex, LOG_ID, tree.size, root, ts)
    db.add(SignedCheckpoint(log_id=LOG_ID, tree_size=tree.size, root_hash_hex=root.hex(), timestamp_iso=ts, operator_key_id=op_key.id, operator_signature_hex=sth_sig.hex()))
    log_audit(db, "compromised_key", "ATTACK_SIM", "FORGED_POST_REVOKE", uid, {"revoked_key_id": revoked_key.id})
    db.commit()
    return {"attack": "FORGED_POST_REVOKE", "forged_record_uid": uid, "revoked_key_id": revoked_key.id}
