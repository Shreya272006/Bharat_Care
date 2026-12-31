"""RBAC & signed HMAC role-token enforcement tests."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def _get_token(actor_id: str, role: str) -> str:
    res = client.post("/api/v1/auth/token", params={"actor_id": actor_id, "role": role})
    assert res.status_code == 200
    return res.json()["token"]


def test_role_tokens_enforced_across_maker_checker_admin():
    maker_tok = _get_token("clerk@mh-rev.gov.in", "MAKER")
    checker_tok = _get_token("officer@mh-rev.gov.in", "CHECKER")
    admin_tok = _get_token("admin@mh-rev.gov.in", "ADMIN")
    citizen_tok = _get_token("cit-1", "CITIZEN")

    # 1. Tampered token rejected with 401
    bad = client.post(
        "/api/v1/vault/records",
        headers={"X-BTL-Token": maker_tok + "tamper"},
        json={
            "department_code": "MH-REV",
            "citizen_ref": "CIT-1",
            "record_type": "LAND_7_12",
            "payload": {"area": 1.0},
            "maker_id": "clerk@mh-rev.gov.in",
        },
    )
    assert bad.status_code == 401

    # 2. Citizen cannot create draft (403)
    cit_create = client.post(
        "/api/v1/vault/records",
        headers={"X-BTL-Token": citizen_tok},
        json={
            "department_code": "MH-REV",
            "citizen_ref": "CIT-1",
            "record_type": "LAND_7_12",
            "payload": {"area": 1.0},
            "maker_id": "clerk@mh-rev.gov.in",
        },
    )
    assert cit_create.status_code == 403

    # 3. Maker creates draft (200)
    ok_create = client.post(
        "/api/v1/vault/records",
        headers={"X-BTL-Token": maker_tok},
        json={
            "department_code": "MH-REV",
            "citizen_ref": "CIT-1",
            "record_type": "LAND_7_12",
            "payload": {"area": 1.0},
            "maker_id": "clerk@mh-rev.gov.in",
        },
    )
    assert ok_create.status_code == 200
    app_id = ok_create.json()["approval_id"]

    # 4. Maker cannot approve (403)
    maker_approve = client.post(
        f"/api/v1/vault/approvals/{app_id}/decide",
        headers={"X-BTL-Token": maker_tok},
        json={"checker_id": "officer@mh-rev.gov.in", "approve": True},
    )
    assert maker_approve.status_code == 403

    # 5. Checker approves (200)
    checker_approve = client.post(
        f"/api/v1/vault/approvals/{app_id}/decide",
        headers={"X-BTL-Token": checker_tok},
        json={"checker_id": "officer@mh-rev.gov.in", "approve": True},
    )
    assert checker_approve.status_code == 200

    # 6. Checker cannot rotate keys (403), Admin can (200)
    assert client.post("/api/v1/keys/rotate", headers={"X-BTL-Token": checker_tok}).status_code == 403
    assert client.post("/api/v1/keys/rotate", headers={"X-BTL-Token": admin_tok}).status_code == 200
