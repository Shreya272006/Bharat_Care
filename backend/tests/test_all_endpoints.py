"""End-to-end smoke test verifying every FastAPI endpoint works cleanly."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_every_api_endpoint_works():
    assert client.get("/health").status_code == 200

    # Seed 6 departments
    seed = client.post("/api/v1/demo/seed")
    assert seed.status_code == 200
    uids = seed.json()["seeded"]
    assert len(uids) == 6
    uid = uids[0]

    # List records & pending queue
    assert len(client.get("/api/v1/vault/records").json()) == 6
    assert client.get("/api/v1/vault/approvals/pending").json() == []

    # W3C Verifiable Credential export
    vc = client.get(f"/api/v1/vault/records/{uid}/vc")
    assert vc.status_code == 200
    assert "VerifiableCredential" in vc.json()["type"]

    # Public log, STH checkpoints, cross-state federation, audit logs & benchmarks
    assert len(client.get("/api/v1/log/leaves").json()) == 6
    assert client.get("/api/v1/log/checkpoint/latest").status_code == 200
    assert len(client.get("/api/v1/log/checkpoints").json()) >= 6
    assert client.get("/api/v1/federation/anchor").status_code == 200
    assert len(client.get("/api/v1/audit-logs").json()) >= 6
    assert client.get("/api/v1/benchmark/results").status_code == 200

    # Live benchmark endpoint (1k fast smoke)
    bench = client.post("/api/v1/benchmark/run?n=1000")
    assert bench.status_code == 200
    assert bench.json()["verified"] is True

    # Monitor status & run
    assert client.post("/api/v1/monitor/run").json()["status"] == "PASS"
    assert client.get("/api/v1/monitor/status").json()["status"] == "PASS"

    # Demo reset clears records cleanly
    assert client.post("/api/v1/demo/reset").json()["status"] == "reset_complete"
    assert client.get("/api/v1/vault/records").json() == []


def test_lifespan_autoseeds_empty_db():
    with TestClient(app) as live_client:
        recs = live_client.get("/api/v1/vault/records").json()
        assert len(recs) == 6
        assert live_client.get("/api/v1/monitor/status").json()["status"] == "PASS"


def test_full_demo_story_endpoint():
    res = client.post("/api/v1/demo/full-story")
    assert res.status_code == 200
    d = res.json()
    assert d["step_1_seeded_departments"] == 6
    assert d["step_2_v1_initial_verify"] == "VALID"
    assert d["step_3_v1_after_v2_amend"] == "SUPERSEDED"
    assert d["step_4_clean_monitor"] == "PASS"
    assert d["step_5_attack_detection"]["status"] == "TAMPER_DETECTED"
    assert "SQL_TAMPER_DETECTED" in d["step_5_attack_detection"]["detected_types"]
    assert "BACKDATE_DETECTED" in d["step_5_attack_detection"]["detected_types"]
    assert "SPLIT_VIEW_FORK" in d["step_5_attack_detection"]["detected_types"]
    assert d["step_6_post_revocation_forgery"] == "KEY_REVOKED"
