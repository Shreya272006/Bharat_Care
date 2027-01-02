"""Pydantic v2 schemas for Bharat Trust Log API."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class CreateRecordRequest(BaseModel):
    department_code: str = Field(..., examples=["MH-REV"])
    citizen_ref: str = Field(..., examples=["CIT-2026-0001"])
    record_type: str = Field(..., examples=["LAND_7_12"])
    payload: Dict[str, Any]
    maker_id: str = Field(..., examples=["maker@mh-rev.gov.in"])


class AmendRecordRequest(BaseModel):
    payload: Dict[str, Any]
    maker_id: str
    notes: Optional[str] = None


class RevokeRecordRequest(BaseModel):
    maker_id: str
    reason: str


class DecideApprovalRequest(BaseModel):
    checker_id: str
    approve: bool
    notes: Optional[str] = None


class ApprovalResponse(BaseModel):
    approval_id: str
    record_uid: str
    version: int
    action_type: str
    status: str
    leaf_index: Optional[int] = None
    tree_size: Optional[int] = None
    root_hash_hex: Optional[str] = None


class VerifyBundleRequest(BaseModel):
    record_uid: str
    version: int
    department_code: str
    record_type: str
    payload: Dict[str, Any]
    privacy_salt_hex: str
    issuer_key_id: str
    issuer_signature_hex: str
    leaf_index: int
    tree_size: int
    root_hash_hex: str
    audit_path_hex: List[str]
    checkpoint: Dict[str, Any]
    witness_cosignatures: Optional[List[Dict[str, Any]]] = None


class VerifyBundleResponse(BaseModel):
    verdict: str  # VALID, SUPERSEDED, REVOKED, TAMPERED, KEY_REVOKED
    checks: Dict[str, bool]
    message: str


class BatchRecordItem(BaseModel):
    citizen_ref: str = Field(..., examples=["CIT-2026-0001"])
    record_type: str = Field(..., examples=["LAND_7_12"])
    payload: Dict[str, Any]


class BatchIssueRequest(BaseModel):
    department_code: str = Field(..., examples=["MH-REV"])
    maker_id: str = Field(..., examples=["maker@mh-rev.gov.in"])
    checker_id: str = Field(..., examples=["checker@mh-rev.gov.in"])
    items: List[BatchRecordItem]
