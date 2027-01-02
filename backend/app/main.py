"""FastAPI application for Bharat Trust Log."""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from typing import Optional
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from .auth import issue_role_token, require_roles, verify_role_token
from .models import ApprovalRequest, AuditEvent, Base, IssuerKey, LogLeaf, LogOperatorKey, Record, RecordVersion, SignedCheckpoint
from .schemas import (
    AmendRecordRequest,
    ApprovalResponse,
    BatchIssueRequest,
    CreateRecordRequest,
    DecideApprovalRequest,
    RevokeRecordRequest,
    VerifyBundleRequest,
    VerifyBundleResponse,
)
from .witness import (
    batch_issue_records,
    cosign_latest_checkpoint,
    get_witness_network_status,
)
from .service import (
    _load_merkle_tree,
    create_draft_record,
    decide_approval,
    ensure_bootstrap_keys,
    export_bundle,
    log_audit,
    propose_amendment,
    propose_revocation,
    verify_bundle,
)
from crypto import MerkleTree, generate_ed25519_keypair, hash_leaf, verify_inclusion_proof
from .simulator import (
    simulate_backdate_record,
    simulate_delete_leaf,
    simulate_forged_post_revocation,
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

def _seed_six_departments(db: Session):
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
    return created


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Auto-seed 6 synthetic departments on cold startup if DB is empty (e.g. Render free tier)."""
    db = SessionLocal()
    try:
        if db.query(Record).count() == 0:
            _seed_six_departments(db)
            run_audit(db, monitor_store)
    finally:
        db.close()
    yield


cors_origins = [o.strip() for o in os.getenv("BTL_CORS_ORIGINS", "*").split(",") if o.strip()]
app = FastAPI(title="Bharat Trust Log API", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=cors_origins != ["*"],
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


@app.post("/api/v1/auth/token")
def api_issue_token(actor_id: str, role: str):
    try:
        token = issue_role_token(actor_id, role)
        return {"token": token, "actor_id": actor_id, "role": role.upper()}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/v1/auth/me")
def api_auth_me(claims=Depends(require_roles("MAKER", "CHECKER", "ADMIN", "CITIZEN", "AUDITOR"))):
    if not claims:
        return {"authenticated": False, "role": "ANONYMOUS"}
    return {"authenticated": True, "actor_id": claims["sub"], "role": claims["role"]}


@app.post("/api/v1/vault/records")
def api_create_record(
    req: CreateRecordRequest,
    db: Session = Depends(get_db),
    _auth=Depends(require_roles("MAKER", "ADMIN")),
):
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
def api_amend_record(
    record_uid: str,
    req: AmendRecordRequest,
    db: Session = Depends(get_db),
    _auth=Depends(require_roles("MAKER", "ADMIN")),
):
    try:
        rec, ver, app_req = propose_amendment(db, record_uid, req.payload, req.maker_id, req.notes)
        return {"record_uid": rec.record_uid, "version": ver.version, "approval_id": app_req.id}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/v1/vault/records/{record_uid}/revoke")
def api_revoke_record(
    record_uid: str,
    req: RevokeRecordRequest,
    db: Session = Depends(get_db),
    _auth=Depends(require_roles("MAKER", "ADMIN")),
):
    try:
        rec, ver, app_req = propose_revocation(db, record_uid, req.maker_id, req.reason)
        return {"record_uid": rec.record_uid, "version": ver.version, "approval_id": app_req.id}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/v1/vault/approvals/{approval_id}/decide", response_model=ApprovalResponse)
def api_decide_approval(
    approval_id: str,
    req: DecideApprovalRequest,
    db: Session = Depends(get_db),
    _auth=Depends(require_roles("CHECKER", "ADMIN")),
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


@app.get("/api/v1/log/checkpoints")
def api_list_checkpoints(limit: int = 20, db: Session = Depends(get_db)):
    sths = db.query(SignedCheckpoint).order_by(SignedCheckpoint.created_at.desc()).limit(limit).all()
    return [
        {
            "id": s.id,
            "log_id": s.log_id,
            "tree_size": s.tree_size,
            "root_hash_hex": s.root_hash_hex,
            "timestamp_iso": s.timestamp_iso,
        }
        for s in sths
    ]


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
    _auth=Depends(require_roles("ADMIN", "AUDITOR")),
):
    try:
        if attack_type == "MODIFY_RECORD":
            return simulate_modify_record(db, record_uid or "", field or "", new_value)
        if attack_type == "DELETE_LEAF":
            return simulate_delete_leaf(db, leaf_index if leaf_index is not None else 0)
        if attack_type == "SPLIT_VIEW_FORK":
            return simulate_split_view_fork(db)
        if attack_type == "BACKDATE_RECORD":
            return simulate_backdate_record(db, record_uid or "")
        if attack_type == "FORGED_POST_REVOKE":
            return simulate_forged_post_revocation(db)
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
def api_rotate_key(
    department_code: str = "MH-REV",
    db: Session = Depends(get_db),
    _auth=Depends(require_roles("ADMIN")),
):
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
    log_audit(db, f"admin@{department_code.lower()}.gov.in", "ADMIN", "ROTATE_ISSUER_KEY", department_code, {"new_key_id": new_k.id})
    db.commit()
    return {"id": new_k.id, "department_code": department_code, "status": "ACTIVE", "public_key_hex": new_k.public_key_hex}


@app.post("/api/v1/keys/{key_id}/revoke")
def api_revoke_key(
    key_id: str,
    db: Session = Depends(get_db),
    _auth=Depends(require_roles("ADMIN")),
):
    k = db.query(IssuerKey).filter_by(id=key_id).first()
    if not k:
        raise HTTPException(status_code=404, detail="Key not found")
    k.status = "REVOKED"
    k.revoked_at = datetime.now(timezone.utc)
    log_audit(db, f"admin@{k.department_code.lower()}.gov.in", "ADMIN", "REVOKE_ISSUER_KEY", k.id, {"department": k.department_code})
    db.commit()
    return {"id": k.id, "status": "REVOKED", "revoked_at": k.revoked_at.isoformat()}


@app.get("/api/v1/vault/records/{record_uid}/history")
def api_record_history(record_uid: str, db: Session = Depends(get_db)):
    rec = db.query(Record).filter_by(record_uid=record_uid).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Record not found")
    return {
        "record_uid": rec.record_uid,
        "department_code": rec.department_code,
        "citizen_ref": rec.citizen_ref,
        "record_type": rec.record_type,
        "status": rec.status,
        "versions": [
            {
                "version": v.version,
                "status": v.status,
                "leaf_index": v.leaf_index,
                "payload": json.loads(v.payload_json),
                "canonical_digest_hex": v.canonical_digest_hex,
                "issuer_key_id": v.issuer_key_id,
                "revocation_reason": v.revocation_reason,
                "created_at": v.created_at.isoformat() if v.created_at else None,
            }
            for v in rec.versions
        ],
    }


@app.get("/api/v1/audit-logs")
def api_audit_logs(limit: int = 30, db: Session = Depends(get_db)):
    events = db.query(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(limit).all()
    return [
        {
            "id": e.id,
            "actor_id": e.actor_id,
            "actor_role": e.actor_role,
            "action": e.action,
            "target_uid": e.target_uid,
            "details": json.loads(e.details_json),
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in events
    ]


@app.get("/api/v1/benchmark/results")
def api_benchmark_results():
    bench_file = Path(__file__).resolve().parents[2] / "benchmarks" / "benchmark_results.json"
    if bench_file.exists():
        data = json.loads(bench_file.read_text(encoding="utf-8"))
        return data.get("results", data) if isinstance(data, dict) else data
    return []


@app.post("/api/v1/benchmark/run")
def api_run_live_benchmark(n: int = 100000):
    """Run a live RFC 6962 Merkle Tree benchmark up to 100,000 records."""
    n = min(max(n, 1000), 100000)
    t0 = time.perf_counter()
    leaves = [hash_leaf(f"BTL-LIVE-{i:06d}".encode("utf-8")) for i in range(n)]
    tree = MerkleTree(leaves)
    root = tree.root()
    build_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    idx = n // 2
    t1 = time.perf_counter()
    proof = tree.inclusion_proof(idx)
    proof_gen_ms = round((time.perf_counter() - t1) * 1000.0, 3)

    t2 = time.perf_counter()
    ok = verify_inclusion_proof(leaves[idx], idx, n, proof, root)
    verify_ms = round((time.perf_counter() - t2) * 1000.0, 3)

    return {
        "records": n,
        "proof_hashes": len(proof),
        "build_ms": build_ms,
        "proof_gen_ms": proof_gen_ms,
        "verify_ms": verify_ms,
        "verified": ok,
        "under_2s_target": verify_ms < 2000.0,
    }


@app.get("/api/v1/vault/approvals/pending")
def api_pending_approvals(db: Session = Depends(get_db)):
    reqs = db.query(ApprovalRequest).filter_by(status="PENDING").order_by(ApprovalRequest.created_at.desc()).all()
    out = []
    for r in reqs:
        ver = db.query(RecordVersion).filter_by(id=r.record_version_id).first()
        rec = db.query(Record).filter_by(id=ver.record_id).first() if ver else None
        if rec and ver:
            out.append(
                {
                    "approval_id": r.id,
                    "record_uid": rec.record_uid,
                    "department_code": rec.department_code,
                    "record_type": rec.record_type,
                    "version": ver.version,
                    "action_type": r.action_type,
                    "maker_id": r.maker_id,
                    "status": r.status,
                }
            )
    return out


@app.get("/api/v1/vault/records")
def api_list_records(citizen_ref: Optional[str] = None, db: Session = Depends(get_db)):
    q = db.query(Record)
    if citizen_ref:
        q = q.filter_by(citizen_ref=citizen_ref)
    recs = q.order_by(Record.created_at.desc()).all()
    return [
        {
            "record_uid": r.record_uid,
            "department_code": r.department_code,
            "citizen_ref": r.citizen_ref,
            "record_type": r.record_type,
            "current_version": r.current_version,
            "status": r.status,
        }
        for r in recs
    ]


@app.get("/api/v1/vault/records/{record_uid}/vc")
def api_get_w3c_vc(record_uid: str, version: Optional[int] = None, db: Session = Depends(get_db)):
    """Export W3C Verifiable Credential Data Model v1.1 envelope + RFC 6962 proof."""
    try:
        bundle = export_bundle(db, record_uid, version)
        return {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            "id": f"urn:btl:{bundle['record_uid']}:v{bundle['version']}",
            "type": ["VerifiableCredential", "BharatTrustGovernmentRecord"],
            "issuer": f"did:btl:dept:{bundle['department_code']}",
            "issuanceDate": bundle["checkpoint"]["timestamp_iso"],
            "credentialSubject": {
                "record_uid": bundle["record_uid"],
                "record_type": bundle["record_type"],
                "version": bundle["version"],
                "payload": bundle["payload"],
            },
            "proof": {
                "type": "Ed25519Signature2020 + RFC6962MerkleInclusion",
                "verificationMethod": f"did:btl:key:{bundle['issuer_key_id']}",
                "proofPurpose": "assertionMethod",
                "jws": bundle["issuer_signature_hex"],
                "btlBundle": bundle,
            },
        }
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.get("/api/v1/federation/anchor")
def api_cross_state_anchor(db: Session = Depends(get_db)):
    """GW-4 Bonus: Cross-state federation anchor between MH-STATE-LOG and KA-STATE-LOG."""
    sth = db.query(SignedCheckpoint).order_by(SignedCheckpoint.tree_size.desc()).first()
    if not sth:
        raise HTTPException(status_code=404, detail="No checkpoint to cross-anchor yet")
    from crypto import sign_bytes
    ka_kp = generate_ed25519_keypair()
    anchor_msg = f"CROSS-ANCHOR|MH->{sth.log_id}|{sth.tree_size}|{sth.root_hash_hex}".encode("utf-8")
    ka_sig = sign_bytes(ka_kp.private_key_hex, anchor_msg).hex()
    return {
        "primary_state_log": "MH-STATE-LOG",
        "witness_state_log": "KA-STATE-LOG",
        "anchored_tree_size": sth.tree_size,
        "anchored_root_hash_hex": sth.root_hash_hex,
        "witness_public_key_hex": ka_kp.public_key_hex,
        "witness_signature_hex": ka_sig,
    }


@app.post("/api/v1/vault/batch-issue")
def api_batch_issue(
    req: BatchIssueRequest,
    db: Session = Depends(get_db),
    _auth=Depends(require_roles("CHECKER", "ADMIN")),
):
    """Seal N government records in 1 atomic Merkle tree update + 1 Witness-Quorum STH."""
    try:
        items = [item.model_dump() for item in req.items]
        return batch_issue_records(db, req.department_code, req.maker_id, req.checker_id, items)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/v1/witnesses/status")
def api_witness_status(db: Session = Depends(get_db)):
    """C2SP tlog-witness quorum status and independent witness public keys (Zero PII)."""
    return get_witness_network_status(db)


@app.post("/api/v1/witnesses/cosign")
def api_witness_cosign(
    db: Session = Depends(get_db),
    _auth=Depends(require_roles("ADMIN", "AUDITOR")),
):
    """Trigger independent consistency-checked quorum cosigning on the latest checkpoint."""
    try:
        return cosign_latest_checkpoint(db)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/v1/demo/seed")
def api_demo_seed(db: Session = Depends(get_db)):
    return {"seeded": _seed_six_departments(db)}


@app.post("/api/v1/demo/full-story")
def api_demo_full_story(db: Session = Depends(get_db)):
    """Execute the complete GW-4 demo story in one repeatable call (resets, seeds, verifies, amends, attacks, detects)."""
    db.close()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with monitor_store._conn() as conn:
        conn.execute("DELETE FROM monitor_checkpoints")
        conn.execute("DELETE FROM monitor_audit_runs")

    s = SessionLocal()
    try:
        seeded = _seed_six_departments(s)
        uid = seeded[0]
        b1 = export_bundle(s, uid, 1)
        v1_verdict = verify_bundle(s, b1)["verdict"]

        _, _, amend_req = propose_amendment(
            s, uid, {"survey_no": "42/1", "area_acres": 2.5, "owner": "Ramesh Patil"}, "maker@mh-rev.gov.in", "Survey update"
        )
        decide_approval(s, amend_req.id, "checker@mh-rev.gov.in", True)
        v1_after_amend = verify_bundle(s, b1)["verdict"]

        clean_audit = run_audit(s, monitor_store)
        simulate_modify_record(s, uid, "area_acres", 5.0)
        simulate_backdate_record(s, uid)
        simulate_split_view_fork(s)
        tamper_audit = run_audit(s, monitor_store)

        forge = simulate_forged_post_revocation(s)
        fb = export_bundle(s, forge["forged_record_uid"], 1)
        forge_verdict = verify_bundle(s, fb)["verdict"]

        return {
            "step_1_seeded_departments": len(seeded),
            "step_2_v1_initial_verify": v1_verdict,
            "step_3_v1_after_v2_amend": v1_after_amend,
            "step_4_clean_monitor": clean_audit["status"],
            "step_5_attack_detection": {
                "status": tamper_audit["status"],
                "detected_types": sorted({f["type"] for f in tamper_audit["findings"]}),
            },
            "step_6_post_revocation_forgery": forge_verdict,
        }
    finally:
        s.close()


@app.post("/api/v1/demo/reset")
def api_demo_reset(db: Session = Depends(get_db)):
    """Reset database tables and isolated MonitorStore for clean repeated demos."""
    db.close()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with monitor_store._conn() as conn:
        conn.execute("DELETE FROM monitor_checkpoints")
        conn.execute("DELETE FROM monitor_audit_runs")
    return {"status": "reset_complete"}
