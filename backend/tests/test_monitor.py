"""Adversarial tests for the Independent Security Monitor and Attack Simulator."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def _issue_record(area: float) -> str:
    res = client.post(
        "/api/v1/vault/records",
        json={
            "department_code": "MH-REV",
            "citizen_ref": "CIT-99",
            "record_type": "LAND_7_12",
            "payload": {"survey_no": "101", "area_acres": area},
            "maker_id": "maker@mh-rev.gov.in",
        },
    ).json()
    client.post(
        f"/api/v1/vault/approvals/{res['approval_id']}/decide",
        json={"checker_id": "checker@mh-rev.gov.in", "approve": True},
    )
    return res["record_uid"]


def test_monitor_detects_modify_delete_and_split_view():
    uid = _issue_record(2.0)

    # Clean audit -> PASS
    clean = client.post("/api/v1/monitor/run").json()
    assert clean["status"] == "PASS"
    assert clean["findings"] == []

    # Attack 1: Insider modifies SQL payload (2.0 -> 5.0 acres)
    client.post(
        "/api/v1/simulate/attack",
        params={"attack_type": "MODIFY_RECORD", "record_uid": uid, "field": "area_acres", "new_value": "5.0"},
    )
    res1 = client.post("/api/v1/monitor/run").json()
    assert res1["status"] == "TAMPER_DETECTED"
    assert any(f["type"] == "SQL_TAMPER_DETECTED" for f in res1["findings"])

    # Attack 2: Split-view fork at same tree_size
    client.post("/api/v1/simulate/attack", params={"attack_type": "SPLIT_VIEW_FORK"})
    res2 = client.post("/api/v1/monitor/run").json()
    assert res2["status"] == "TAMPER_DETECTED"
    assert any(f["type"] == "SPLIT_VIEW_FORK" for f in res2["findings"])

    # Attack 3: Backdate record timestamp before issuer key existed
    client.post(
        "/api/v1/simulate/attack",
        params={"attack_type": "BACKDATE_RECORD", "record_uid": uid},
    )
    res_backdate = client.post("/api/v1/monitor/run").json()
    assert res_backdate["status"] == "TAMPER_DETECTED"
    assert any(f["type"] == "BACKDATE_DETECTED" for f in res_backdate["findings"])

    # Attack 4: Delete leaf from public log
    client.post("/api/v1/simulate/attack", params={"attack_type": "DELETE_LEAF", "leaf_index": 0})
    res3 = client.post("/api/v1/monitor/run").json()
    assert res3["status"] == "TAMPER_DETECTED"
    assert any(f["type"] in ("ROLLBACK_OR_DELETION", "LOG_TREE_MISMATCH") for f in res3["findings"])
