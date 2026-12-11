"""Ed25519 signing, verification, and Signed Tree Head (STH) helpers."""

from dataclasses import dataclass
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization


@dataclass(frozen=True)
class KeyPair:
    private_key_hex: str
    public_key_hex: str


def generate_ed25519_keypair() -> KeyPair:
    """Generate a new Ed25519 keypair and return hex-encoded raw 32-byte keys."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return KeyPair(private_key_hex=priv_bytes.hex(), public_key_hex=pub_bytes.hex())


def sign_bytes(private_key_hex: str, message: bytes) -> bytes:
    """Sign raw bytes with a hex-encoded Ed25519 private key."""
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    return priv.sign(message)


def verify_signature(public_key_hex: str, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature; returns False on any mismatch or invalid key."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def sth_payload_bytes(log_id: str, tree_size: int, root_hash: bytes, timestamp_iso: str) -> bytes:
    """Construct canonical STH signing payload: log_id || tree_size || root_hash || timestamp."""
    return f"{log_id}|{tree_size}|{root_hash.hex()}|{timestamp_iso}".encode("utf-8")


def sign_sth(
    private_key_hex: str,
    log_id: str,
    tree_size: int,
    root_hash: bytes,
    timestamp_iso: str,
) -> bytes:
    """Sign a Signed Tree Head (STH)."""
    payload = sth_payload_bytes(log_id, tree_size, root_hash, timestamp_iso)
    return sign_bytes(private_key_hex, payload)


def verify_sth(
    public_key_hex: str,
    log_id: str,
    tree_size: int,
    root_hash: bytes,
    timestamp_iso: str,
    signature: bytes,
) -> bool:
    """Verify a Signed Tree Head (STH) signature."""
    payload = sth_payload_bytes(log_id, tree_size, root_hash, timestamp_iso)
    return verify_signature(public_key_hex, payload, signature)
