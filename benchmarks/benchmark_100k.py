"""Reproducible 1k / 10k / 50k / 100k RFC 6962 Merkle Tree verification benchmark."""

from datetime import datetime, timezone
import json
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from crypto import MerkleTree, hash_leaf, verify_inclusion_proof


def run_benchmark(sizes=(1_000, 10_000, 50_000, 100_000), verify_trials: int = 50):
    results = []
    for n in sizes:
        t0 = time.perf_counter()
        leaves = [hash_leaf(f"BTL-2026-{i:06d}".encode("utf-8")) for i in range(n)]
        tree = MerkleTree(leaves)
        root = tree.root()
        build_ms = (time.perf_counter() - t0) * 1000.0

        target_idx = n // 2
        t1 = time.perf_counter()
        proof = tree.inclusion_proof(target_idx)
        proof_gen_ms = (time.perf_counter() - t1) * 1000.0

        verify_samples = []
        for _ in range(verify_trials):
            t2 = time.perf_counter()
            ok = verify_inclusion_proof(leaves[target_idx], target_idx, n, proof, root)
            verify_samples.append((time.perf_counter() - t2) * 1000.0)
            assert ok, f"Verification failed at N={n}"

        verify_samples.sort()
        p50_ms = statistics.median(verify_samples)
        p95_ms = verify_samples[int(0.95 * (len(verify_samples) - 1))]

        results.append(
            {
                "records": n,
                "proof_hashes": len(proof),
                "build_ms": round(build_ms, 2),
                "proof_gen_ms": round(proof_gen_ms, 3),
                "verify_ms": round(p50_ms, 3),
                "verify_p50_ms": round(p50_ms, 3),
                "verify_p95_ms": round(p95_ms, 3),
                "under_2s_target": p95_ms < 2000.0,
            }
        )
        print(
            f"N={n:>7,} | hashes={len(proof):>2} | build={build_ms:>8.2f} ms | "
            f"proof_gen={proof_gen_ms:>6.3f} ms | p50={p50_ms:>6.3f} ms | p95={p95_ms:>6.3f} ms | PASS"
        )

    report = {
        "metadata": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor() or "x86_64",
            "run_at_utc": datetime.now(timezone.utc).isoformat(),
            "scope_note": "Times pure-Python in-memory RFC 6962 Merkle tree build, single inclusion proof generation, and single inclusion proof verification (excludes DB I/O and HTTP network latency).",
        },
        "results": results,
    }
    out_path = Path(__file__).resolve().parent / "benchmark_results.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nSaved results + hardware metadata to {out_path}")


if __name__ == "__main__":
    run_benchmark()
