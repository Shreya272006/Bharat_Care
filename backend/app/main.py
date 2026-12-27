"""FastAPI application for Bharat Trust Log."""

import os
from typing import Optional
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from .models import Base, LogLeaf, SignedCheckpoint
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
    export_bundle,
    propose_amendment,
    propose_revocation,
    verify_bundle,
)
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
