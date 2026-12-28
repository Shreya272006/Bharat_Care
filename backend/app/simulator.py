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
    sth = db.query(SignedCheckpoint).order_by(SignedCheckpoint.id.desc()).first()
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
