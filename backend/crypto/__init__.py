"""Bharat Trust Log — Pure Python Cryptographic Engine (RFC 8785 + RFC 6962 + Ed25519)."""

from .jcs import canonicalize_json
from .merkle import (
    EMPTY_ROOT,
    MerkleTree,
    hash_children,
    hash_leaf,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from .signing import (
    KeyPair,
    generate_ed25519_keypair,
    sign_bytes,
    sign_sth,
    verify_signature,
    verify_sth,
)

__all__ = [
    "EMPTY_ROOT",
    "KeyPair",
    "MerkleTree",
    "canonicalize_json",
    "generate_ed25519_keypair",
    "hash_children",
    "hash_leaf",
    "sign_bytes",
    "sign_sth",
    "verify_consistency_proof",
    "verify_inclusion_proof",
    "verify_signature",
    "verify_sth",
]
