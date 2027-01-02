"""SQLAlchemy 2.x models for Department Private Vault and Public Transparency Log."""

from datetime import datetime, timezone
import uuid
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, relationship


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


# --- Department Private Vault ---

class Department(Base):
    __tablename__ = "departments"
    id = Column(String(36), primary_key=True, default=_uuid)
    code = Column(String(32), unique=True, nullable=False)
    name = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class Record(Base):
    __tablename__ = "records"
    id = Column(String(36), primary_key=True, default=_uuid)
    record_uid = Column(String(64), unique=True, nullable=False, index=True)
    department_code = Column(String(32), nullable=False)
    citizen_ref = Column(String(64), nullable=False)
    record_type = Column(String(64), nullable=False)
    current_version = Column(Integer, default=1, nullable=False)
    status = Column(String(32), default="PENDING_APPROVAL", nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow)
    versions = relationship("RecordVersion", back_populates="record", order_by="RecordVersion.version")


class RecordVersion(Base):
    __tablename__ = "record_versions"
    __table_args__ = (UniqueConstraint("record_id", "version", name="uq_record_version"),)

    id = Column(String(36), primary_key=True, default=_uuid)
    record_id = Column(String(36), ForeignKey("records.id"), nullable=False)
    version = Column(Integer, nullable=False)
    payload_json = Column(Text, nullable=False)
    privacy_salt_hex = Column(String(64), nullable=False)
    canonical_digest_hex = Column(String(64), nullable=False)
    issuer_key_id = Column(String(36), nullable=True)
    issuer_signature_hex = Column(String(128), nullable=True)
    leaf_index = Column(Integer, nullable=True)
    status = Column(String(32), default="PENDING_APPROVAL", nullable=False)
    revocation_reason = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)
    record = relationship("Record", back_populates="versions")


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"
    id = Column(String(36), primary_key=True, default=_uuid)
    record_version_id = Column(String(36), ForeignKey("record_versions.id"), nullable=False)
    maker_id = Column(String(64), nullable=False)
    checker_id = Column(String(64), nullable=True)
    action_type = Column(String(32), nullable=False)  # ISSUE, AMEND, REVOKE
    status = Column(String(32), default="PENDING", nullable=False)  # PENDING, APPROVED, REJECTED
    notes = Column(Text, nullable=True)
    decided_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


# --- Public Transparency Log (Zero PII) ---

class IssuerKey(Base):
    __tablename__ = "issuer_keys"
    id = Column(String(36), primary_key=True, default=_uuid)
    department_code = Column(String(32), nullable=False)
    public_key_hex = Column(String(64), unique=True, nullable=False)
    private_key_hex = Column(String(64), nullable=False)  # Dev/demo custody
    status = Column(String(32), default="ACTIVE", nullable=False)  # ACTIVE, ROTATED, REVOKED
    created_at = Column(DateTime(timezone=True), default=_utcnow)
    revoked_at = Column(DateTime(timezone=True), nullable=True)


class LogOperatorKey(Base):
    __tablename__ = "log_operator_keys"
    id = Column(String(36), primary_key=True, default=_uuid)
    log_id = Column(String(64), nullable=False)
    public_key_hex = Column(String(64), unique=True, nullable=False)
    private_key_hex = Column(String(64), nullable=False)
    status = Column(String(32), default="ACTIVE", nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class LogLeaf(Base):
    __tablename__ = "log_leaves"
    leaf_index = Column(Integer, primary_key=True, autoincrement=False)
    leaf_hash_hex = Column(String(64), unique=True, nullable=False)
    envelope_json = Column(Text, nullable=False)  # Zero PII
    record_uid = Column(String(64), nullable=False, index=True)
    version = Column(Integer, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class SignedCheckpoint(Base):
    __tablename__ = "signed_checkpoints"
    id = Column(String(36), primary_key=True, default=_uuid)
    log_id = Column(String(64), nullable=False)
    tree_size = Column(Integer, nullable=False)
    root_hash_hex = Column(String(64), nullable=False)
    timestamp_iso = Column(String(64), nullable=False)
    operator_key_id = Column(String(36), ForeignKey("log_operator_keys.id"), nullable=False)
    operator_signature_hex = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id = Column(String(36), primary_key=True, default=_uuid)
    actor_id = Column(String(64), nullable=False)
    actor_role = Column(String(32), nullable=False)
    action = Column(String(64), nullable=False)
    target_uid = Column(String(64), nullable=False)
    details_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


# --- Independent Multi-Witness Quorum (C2SP tlog-witness style) ---

class WitnessNode(Base):
    __tablename__ = "witness_nodes"
    witness_id = Column(String(64), primary_key=True)
    display_name = Column(String(128), nullable=False)
    public_key_hex = Column(String(64), unique=True, nullable=False)
    private_key_hex = Column(String(64), nullable=False)  # Dev/demo custody
    last_tree_size = Column(Integer, default=0, nullable=False)
    last_root_hash_hex = Column(String(64), default="", nullable=False)
    status = Column(String(32), default="ACTIVE", nullable=False)  # ACTIVE, ALERT_SPLIT_VIEW
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class WitnessCosignature(Base):
    __tablename__ = "witness_cosignatures"
    __table_args__ = (UniqueConstraint("checkpoint_id", "witness_id", name="uq_checkpoint_witness"),)

    id = Column(String(36), primary_key=True, default=_uuid)
    checkpoint_id = Column(String(36), ForeignKey("signed_checkpoints.id"), nullable=False, index=True)
    witness_id = Column(String(64), ForeignKey("witness_nodes.witness_id"), nullable=False)
    tree_size = Column(Integer, nullable=False)
    root_hash_hex = Column(String(64), nullable=False)
    cosigned_at_iso = Column(String(64), nullable=False)
    signature_hex = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), default=_utcnow)
