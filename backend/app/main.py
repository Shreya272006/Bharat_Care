"""FastAPI application for Bharat Trust Log."""

import os
from typing import Optional
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from .models import Base, IssuerKey, LogLeaf, LogOperatorKey, SignedCheckpoint
from .schemas import (
    AmendRecordRequest,
    ApprovalResponse,
    CreateRecordRequest,
    DecideApprovalRequest,
    RevokeRecordRequest,
    VerifyBundleRequest,
    VerifyBundleResponse,
)
from .service import (
    _load_merkle_tree,
    create_draft_record,
    decide_approval,
    ensure_bootstrap_keys,
    export_bundle,
    propose_amendment,
    propose_revocation,
    verify_bundle,
)
from crypto import generate_ed25519_keypair
from .simulator import (
    simulate_delete_leaf,
    simulate_modify_record,
    simulate_split_view_fork,
)
from monitor import MonitorStore, run_audit

monitor_store = MonitorStore(os.getenv("BTL_MONITOR_DB", "monitor_isolated.db"))

DATABASE_URL = os.getenv("BTL_DATABASE_URL", "sqlite:///./bharat_trust_log.db")
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base.metadata.create_all(bind=engine)

app = FastAPI(title="Bharat Trust Log API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/v1/vault/records")
def api_create_record(req: CreateRecordRequest, db: Session = Depends(get_db)):
    rec, ver, app_req = create_draft_record(
        db, req.department_code, req.citizen_ref, req.record_type, req.payload, req.maker_id
    )
    return {
        "record_uid": rec.record_uid,
        "version": ver.version,
        "approval_id": app_req.id,
        "status": rec.status,
    }


@app.post("/api/v1/vault/records/{record_uid}/amend")
def api_amend_record(record_uid: str, req: AmendRecordRequest, db: Session = Depends(get_db)):
    try:
        rec, ver, app_req = propose_amendment(db, record_uid, req.payload, req.maker_id, req.notes)
        return {"record_uid": rec.record_uid, "version": ver.version, "approval_id": app_req.id}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/v1/vault/records/{record_uid}/revoke")
def api_revoke_record(record_uid: str, req: RevokeRecordRequest, db: Session = Depends(get_db)):
    try:
        rec, ver, app_req = propose_revocation(db, record_uid, req.maker_id, req.reason)
        return {"record_uid": rec.record_uid, "version": ver.version, "approval_id": app_req.id}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/v1/vault/approvals/{approval_id}/decide", response_model=ApprovalResponse)
def api_decide_approval(
    approval_id: str, req: DecideApprovalRequest, db: Session = Depends(get_db)
):
    try:
        return decide_approval(db, approval_id, req.checker_id, req.approve, req.notes)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/v1/vault/records/{record_uid}/bundle")
def api_get_bundle(record_uid: str, version: Optional[int] = None, db: Session = Depends(get_db)):
    try:
        return export_bundle(db, record_uid, version)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.get("/api/v1/log/checkpoint/latest")
def api_latest_checkpoint(db: Session = Depends(get_db)):
    sth = db.query(SignedCheckpoint).order_by(SignedCheckpoint.tree_size.desc()).first()
    if not sth:
        raise HTTPException(status_code=404, detail="No checkpoints yet")
    return {
        "log_id": sth.log_id,
        "tree_size": sth.tree_size,
        "root_hash_hex": sth.root_hash_hex,
        "timestamp_iso": sth.timestamp_iso,
        "operator_key_id": sth.operator_key_id,
        "operator_signature_hex": sth.operator_signature_hex,
    }


@app.get("/api/v1/log/proof/consistency")
def api_consistency_proof(first: int, second: int, db: Session = Depends(get_db)):
    tree = _load_merkle_tree(db)
    try:
        proof = tree.consistency_proof(first, second)
        return {
            "first": first,
            "second": second,
            "proof_hashes_hex": [p.hex() for p in proof],
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/v1/verify/bundle", response_model=VerifyBundleResponse)
def api_verify_bundle(req: VerifyBundleRequest, db: Session = Depends(get_db)):
    return verify_bundle(db, req.model_dump())


@app.post("/api/v1/monitor/run")
def api_monitor_run(db: Session = Depends(get_db)):
    return run_audit(db, monitor_store)


@app.get("/api/v1/monitor/status")
def api_monitor_status():
    latest = monitor_store.get_latest_audit_run()
    return latest or {"status": "NO_RUNS_YET", "findings": []}


@app.post("/api/v1/simulate/attack")
def api_simulate_attack(
    attack_type: str,
    record_uid: Optional[str] = None,
    field: Optional[str] = None,
    new_value: Optional[str] = None,
    leaf_index: Optional[int] = None,
    db: Session = Depends(get_db),
):
    try:
        if attack_type == "MODIFY_RECORD":
            return simulate_modify_record(db, record_uid or "", field or "", new_value)
        if attack_type == "DELETE_LEAF":
            return simulate_delete_leaf(db, leaf_index if leaf_index is not None else 0)
        if attack_type == "SPLIT_VIEW_FORK":
            return simulate_split_view_fork(db)
        raise ValueError(f"Unknown attack_type: {attack_type}")
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/v1/log/leaves")
def api_list_leaves(limit: int = 50, db: Session = Depends(get_db)):
    leaves = db.query(LogLeaf).order_by(LogLeaf.leaf_index.desc()).limit(limit).all()
    return [
        {
            "leaf_index": l.leaf_index,
            "leaf_hash_hex": l.leaf_hash_hex,
            "record_uid": l.record_uid,
            "version": l.version,
            "envelope_json": l.envelope_json,
        }
        for l in leaves
    ]


@app.get("/api/v1/keys")
def api_list_keys(db: Session = Depends(get_db)):
    keys = db.query(IssuerKey).order_by(IssuerKey.created_at.desc()).all()
    return [
        {
            "id": k.id,
            "department_code": k.department_code,
            "public_key_hex": k.public_key_hex,
            "status": k.status,
        }
        for k in keys
    ]


@app.post("/api/v1/keys/rotate")
def api_rotate_key(department_code: str = "MH-REV", db: Session = Depends(get_db)):
    active = db.query(IssuerKey).filter_by(department_code=department_code, status="ACTIVE").all()
    for k in active:
        k.status = "ROTATED"
    kp = generate_ed25519_keypair()
    new_k = IssuerKey(
        department_code=department_code,
        public_key_hex=kp.public_key_hex,
        private_key_hex=kp.private_key_hex,
        status="ACTIVE",
    )
    db.add(new_k)
    db.commit()
    return {"id": new_k.id, "department_code": department_code, "status": "ACTIVE", "public_key_hex": new_k.public_key_hex}


@app.post("/api/v1/keys/{key_id}/revoke")
def api_revoke_key(key_id: str, db: Session = Depends(get_db)):
    k = db.query(IssuerKey).filter_by(id=key_id).first()
    if not k:
        raise HTTPException(status_code=404, detail="Key not found")
    k.status = "REVOKED"
    db.commit()
    return {"id": k.id, "status": "REVOKED"}


@app.post("/api/v1/demo/seed")
def api_demo_seed(db: Session = Depends(get_db)):
    samples = [
        ("MH-REV", "CIT-101", "LAND_7_12", {"survey_no": "42/1", "area_acres": 2.0, "owner": "Ramesh Patil"}),
        ("MH-MUN", "CIT-102", "BIRTH_CERT", {"reg_no": "PUN-2026-881", "ward": "Shivajinagar"}),
        ("MH-RTI", "CIT-103", "RTI_REPLY", {"rti_id": "RTI-MH-904", "status": "DISCLOSED"}),
        ("MH-EDU", "CIT-104", "DEGREE_CERT", {"roll_no": "TE-COMP-44", "university": "SPPU Pune"}),
        ("MH-TRP", "CIT-105", "DRIVING_LIC", {"dl_no": "MH14-2026-7712", "class": "LMV"}),
        ("MH-LIC", "CIT-106", "TRADE_LIC", {"shop_id": "TRD-2026-310", "zone": "Pimpri"}),
    ]
    created = []
    for dept, cit, rtype, payload in samples:
        rec, ver, app_req = create_draft_record(db, dept, cit, rtype, payload, f"maker@{dept.lower()}.gov.in")
        decide_approval(db, app_req.id, f"checker@{dept.lower()}.gov.in", True)
        created.append(rec.record_uid)
    return {"seeded": created}
