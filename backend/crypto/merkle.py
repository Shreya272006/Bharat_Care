"""RFC 6962 / RFC 9162 Domain-Separated Merkle Tree with Inclusion & Consistency Proofs."""

import hashlib
from typing import List


EMPTY_ROOT = hashlib.sha256(b"").digest()


def hash_leaf(data: bytes) -> bytes:
    """RFC 6962 leaf hash: SHA-256(0x00 || data)."""
    return hashlib.sha256(b"\x00" + data).digest()


def hash_children(left: bytes, right: bytes) -> bytes:
    """RFC 6962 interior node hash: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    """Return k = 2^p such that k < n <= 2*k (for n > 1)."""
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


class MerkleTree:
    """In-memory RFC 6962 Merkle Tree supporting inclusion and consistency proofs."""

    def __init__(self, leaves: List[bytes] | None = None) -> None:
        self._leaves: List[bytes] = list(leaves) if leaves else []

    @property
    def size(self) -> int:
        return len(self._leaves)

    def append_leaf(self, leaf_data: bytes) -> int:
        """Hash and append raw leaf data; returns the 0-based leaf index."""
        self._leaves.append(hash_leaf(leaf_data))
        return len(self._leaves) - 1

    def append_leaf_hash(self, leaf_hash: bytes) -> int:
        """Append a pre-hashed 32-byte leaf; returns the 0-based leaf index."""
        if len(leaf_hash) != 32:
            raise ValueError("leaf_hash must be 32 bytes")
        self._leaves.append(leaf_hash)
        return len(self._leaves) - 1

    def root(self, tree_size: int | None = None) -> bytes:
        """Compute the Merkle Tree Head (MTH) for the first `tree_size` leaves."""
        n = self.size if tree_size is None else tree_size
        if n < 0 or n > self.size:
            raise ValueError(f"Invalid tree_size {n} for tree of size {self.size}")
        if n == 0:
            return EMPTY_ROOT
        return self._mth(0, n)

    def _mth(self, start: int, end: int) -> bytes:
        n = end - start
        if n == 1:
            return self._leaves[start]
        k = _largest_power_of_two_less_than(n)
        left = self._mth(start, start + k)
        right = self._mth(start + k, end)
        return hash_children(left, right)

    def inclusion_proof(self, leaf_index: int, tree_size: int | None = None) -> List[bytes]:
        """Generate RFC 6962 inclusion proof (audit path) for `leaf_index` in `tree_size`."""
        n = self.size if tree_size is None else tree_size
        if n <= 0 or n > self.size:
            raise ValueError(f"Invalid tree_size {n}")
        if leaf_index < 0 or leaf_index >= n:
            raise ValueError(f"leaf_index {leaf_index} out of range [0, {n})")
        return self._path(leaf_index, 0, n)

    def _path(self, m: int, start: int, end: int) -> List[bytes]:
        n = end - start
        if n == 1:
            return []
        k = _largest_power_of_two_less_than(n)
        if m < k:
            return self._path(m, start, start + k) + [self._mth(start + k, end)]
        return self._path(m - k, start + k, end) + [self._mth(start, start + k)]

    def consistency_proof(self, first: int, second: int) -> List[bytes]:
        """Generate RFC 6962 consistency proof between `first` (M) and `second` (N) leaves."""
        if not (0 < first <= second <= self.size):
            raise ValueError(f"Invalid consistency range: first={first}, second={second}, size={self.size}")
        if first == second:
            return []
        return self._subproof(first, 0, second, True)

    def _subproof(self, m: int, start: int, end: int, complete_subtree: bool) -> List[bytes]:
        n = end - start
        if m == n:
            return [] if complete_subtree else [self._mth(start, end)]
        k = _largest_power_of_two_less_than(n)
        if m <= k:
            return self._subproof(m, start, start + k, complete_subtree) + [
                self._mth(start + k, end)
            ]
        return self._subproof(m - k, start + k, end, False) + [
            self._mth(start, start + k)
        ]


def verify_inclusion_proof(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    proof: List[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an RFC 6962 inclusion proof against `expected_root`."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    if tree_size == 1:
        return len(proof) == 0 and leaf_hash == expected_root

    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash

    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = hash_children(p, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_children(r, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and r == expected_root


def verify_consistency_proof(
    first: int,
    second: int,
    proof: List[bytes],
    first_root: bytes,
    second_root: bytes,
) -> bool:
    """Verify an RFC 6962 consistency proof between `first_root` (M) and `second_root` (N)."""
    if first <= 0 or second < first:
        return False
    if first == second:
        return len(proof) == 0 and first_root == second_root
    if not proof:
        return False

    idx = 0
    fn = first - 1
    sn = second - 1

    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    if fn == 0:
        fr = first_root
        sr = first_root
    else:
        fr = proof[idx]
        sr = proof[idx]
        idx += 1

    for p in proof[idx:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = hash_children(p, fr)
            sr = hash_children(p, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = hash_children(sr, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and fr == first_root and sr == second_root
