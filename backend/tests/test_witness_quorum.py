"""Tests for C2SP tlog-witness Quorum Cosigning and High-Throughput Batch Sealing."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_witness_quorum_cosigning_and_split_view_refusal():
    seed = client.post("/api/v1/demo/seed")
    assert seed.status_code == 200
    uid = seed.json()["seeded"][0]

    ws = client.get("/api/v1/witnesses/status")
    assert ws.status_code == 200
    ws_data = ws.json()
    assert ws_data["quorum_met"] is True
    assert ws_data["total_witnesses"] == 3
    assert ws_data["latest_cosignature_count"] == 3
    assert "private_key" not in ws.text

    bundle = client.get(f"/api/v1/vault/records/{uid}/bundle").json()
    assert len(bundle["witness_cosignatures"]) == 3
    ver = client.post("/api/v1/verify/bundle", json=bundle).json()
    assert ver["verdict"] == "VALID"
    assert ver["checks"]["witness_quorum"] is True

    # Negative: forge 2 of 3 witness cosignatures so valid quorum drops below 2
    forged_bundle = dict(bundle)
    bad_cosigs = [dict(c) for c in bundle["witness_cosignatures"]]
    bad_cosigs[0]["signature_hex"] = "00" * 64
    bad_cosigs[1]["signature_hex"] = "ff" * 64
    forged_bundle["witness_cosignatures"] = bad_cosigs
    ver_bad = client.post("/api/v1/verify/bundle", json=forged_bundle).json()
    assert ver_bad["verdict"] == "TAMPERED"
    assert ver_bad["checks"]["witness_quorum"] is False

    # Split-view attack: witnesses must refuse to cosign the forked checkpoint
    assert client.post("/api/v1/simulate/attack", params={"attack_type": "SPLIT_VIEW_FORK"}).status_code == 200
    cosign_after_fork = client.post("/api/v1/witnesses/cosign")
    assert cosign_after_fork.status_code == 200
    caf = cosign_after_fork.json()
    assert caf["status"] == "QUORUM_REJECTED_SPLIT_VIEW"
    assert caf["quorum_met"] is False
    assert len(caf["refusals"]) == 3


def test_scalable_batch_issue_single_quorum_checkpoint():
    items = [
        {
            "citizen_ref": f"CIT-BATCH-{i:03d}",
            "record_type": "LAND_7_12",
            "payload": {"survey_no": f"S-{i+1}", "area_acres": round(1.0 + i * 0.1, 2), "owner": f"Citizen {i}"},
        }
        for i in range(50)
    ]

    # Same maker and checker must fail
    bad = client.post(
        "/api/v1/vault/batch-issue",
        json={
            "department_code": "MH-REV",
            "maker_id": "maker@mh-rev.gov.in",
            "checker_id": "maker@mh-rev.gov.in",
            "items": items[:2],
        },
    )
    assert bad.status_code == 400

    res = client.post(
        "/api/v1/vault/batch-issue",
        json={
            "department_code": "MH-REV",
            "maker_id": "maker@mh-rev.gov.in",
            "checker_id": "checker@mh-rev.gov.in",
            "items": items,
        },
    )
    assert res.status_code == 200
    d = res.json()
    assert d["batch_size"] == 50
    assert d["tree_size"] == 50
    assert d["records_per_sec"] > 0
    assert d["witness_quorum"]["quorum_met"] is True
    assert d["witness_quorum"]["valid_cosignatures"] == 3

    # Verify first and last record both verify VALID under the single batch checkpoint
    for uid in (d["record_uids"][0], d["record_uids"][-1]):
        b = client.get(f"/api/v1/vault/records/{uid}/bundle").json()
        assert b["tree_size"] == 50
        v = client.post("/api/v1/verify/bundle", json=b).json()
        assert v["verdict"] == "VALID"
        assert v["checks"]["witness_quorum"] is True

    # RBAC check: CITIZEN cannot batch-issue or cosign checkpoints
    cit_tok = client.post("/api/v1/auth/token", params={"actor_id": "cit-1", "role": "CITIZEN"}).json()["token"]
    assert (
        client.post(
            "/api/v1/vault/batch-issue",
            headers={"X-BTL-Token": cit_tok},
            json={
                "department_code": "MH-REV",
                "maker_id": "maker@mh-rev.gov.in",
                "checker_id": "checker@mh-rev.gov.in",
                "items": items[:1],
            },
        ).status_code
        == 403
    )
    assert client.post("/api/v1/witnesses/cosign", headers={"X-BTL-Token": cit_tok}).status_code == 403
