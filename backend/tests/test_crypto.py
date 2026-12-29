"""Unit and adversarial tests for the Bharat Trust Log cryptographic engine."""

import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from crypto import (
    EMPTY_ROOT,
    MerkleTree,
    canonicalize_json,
    generate_ed25519_keypair,
    hash_children,
    hash_leaf,
    sign_bytes,
    sign_sth,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_signature,
    verify_sth,
)


def test_jcs_determinism_and_unicode():
    obj1 = {"b": 2, "a": {"z": "महाराष्ट्र", "y": [3, 1, 2]}}
    obj2 = {"a": {"y": [3, 1, 2], "z": "महाराष्ट्र"}, "b": 2}
    assert canonicalize_json(obj1) == canonicalize_json(obj2)
    assert canonicalize_json(obj1) == b'{"a":{"y":[3,1,2],"z":"\xe0\xa4\xae\xe0\xa4\xb9\xe0\xa4\xbe\xe0\xa4\xb0\xe0\xa4\xbe\xe0\xa4\xb7\xe0\xa5\x8d\xe0\xa4\x9f\xe0\xa5\x8d\xe0\xa4\xb0"},"b":2}'


def test_jcs_rejects_nan():
    with pytest.raises(ValueError):
        canonicalize_json({"val": float("nan")})


def test_ed25519_and_sth_signing():
    kp = generate_ed25519_keypair()
    msg = b"bharat-trust-log-record-v1"
    sig = sign_bytes(kp.private_key_hex, msg)
    assert verify_signature(kp.public_key_hex, msg, sig)
    assert not verify_signature(kp.public_key_hex, msg + b"x", sig)

    root = hash_leaf(msg)
    sth_sig = sign_sth(kp.private_key_hex, "btl-prod-1", 42, root, "2026-12-11T10:00:00Z")
    assert verify_sth(kp.public_key_hex, "btl-prod-1", 42, root, "2026-12-11T10:00:00Z", sth_sig)
    assert not verify_sth(kp.public_key_hex, "btl-prod-1", 43, root, "2026-12-11T10:00:00Z", sth_sig)


def test_domain_separation():
    data = b"hello"
    lh = hash_leaf(data)
    ch = hash_children(lh, lh)
    assert lh != ch
    assert MerkleTree().root() == EMPTY_ROOT


def test_inclusion_proof_all_sizes():
    tree = MerkleTree()
    for n in range(1, 33):
        tree.append_leaf(f"record-{n}".encode("utf-8"))
        root = tree.root()
        for idx in range(n):
            leaf_h = hash_leaf(f"record-{idx + 1}".encode("utf-8"))
            proof = tree.inclusion_proof(idx)
            assert verify_inclusion_proof(leaf_h, idx, n, proof, root)
            # Negative: tampered leaf must fail
            assert not verify_inclusion_proof(hash_leaf(b"tampered"), idx, n, proof, root)
            # Negative: wrong index or mismatched tree_size/root must fail
            if n > 1:
                wrong_idx = (idx + 1) % n
                assert not verify_inclusion_proof(leaf_h, wrong_idx, n, proof, root)
            assert not verify_inclusion_proof(leaf_h, idx, n * 2 + 1, proof, root)


def test_consistency_proof_all_pairs():
    tree = MerkleTree()
    roots = {}
    for n in range(1, 33):
        tree.append_leaf(f"leaf-{n}".encode("utf-8"))
        roots[n] = tree.root()

    for m in range(1, 33):
        for n in range(m, 33):
            proof = tree.consistency_proof(m, n)
            assert verify_consistency_proof(m, n, proof, roots[m], roots[n])
            if m < n:
                # Negative: wrong root or swapped roots must fail
                assert not verify_consistency_proof(m, n, proof, roots[n], roots[n])
                assert not verify_consistency_proof(m, n, proof, roots[m], roots[m])


def test_negative_domain_separation_and_flipped_bit():
    # RFC 6962 second-preimage resistance: leaf hash presented as interior node must differ
    a = hash_leaf(b"alpha")
    b = hash_leaf(b"beta")
    interior = hash_children(a, b)
    leaf_of_concat = hash_leaf(a + b)
    assert interior != leaf_of_concat

    # Flipped single bit in inclusion proof must fail verification
    tree = MerkleTree([a, b, hash_leaf(b"gamma"), hash_leaf(b"delta")])
    root = tree.root()
    proof = tree.inclusion_proof(0)
    bad_proof = [bytes([proof[0][0] ^ 0x01]) + proof[0][1:]] + proof[1:]
    assert not verify_inclusion_proof(a, 0, 4, bad_proof, root)

    # Flipped bit in root hash must fail
    bad_root = bytes([root[0] ^ 0x01]) + root[1:]
    assert not verify_inclusion_proof(a, 0, 4, proof, bad_root)
