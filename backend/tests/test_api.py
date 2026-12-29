"""End-to-end API tests for Maker-Checker issuance, v1 -> v2 -> revoked, and verification."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_full_lifecycle_issue_amend_revoke_and_tamper():
    # 1. Maker creates draft land record v1
    res = client.post(
        "/api/v1/vault/records",
        json={
            "department_code": "MH-REV",
            "citizen_ref": "CIT-001",
            "record_type": "LAND_7_12",
            "payload": {"survey_no": "42/1", "area_acres": 2.0, "owner": "Ramesh Patil"},
            "maker_id": "maker@mh-rev.gov.in",
        },
    )
    assert res.status_code == 200
    data = res.json()
    uid = data["record_uid"]
    app_v1 = data["approval_id"]

    # Maker cannot self-approve
    bad = client.post(
        f"/api/v1/vault/approvals/{app_v1}/decide",
        json={"checker_id": "maker@mh-rev.gov.in", "approve": True},
    )
    assert bad.status_code == 400

    # 2. Checker approves v1
    ok = client.post(
        f"/api/v1/vault/approvals/{app_v1}/decide",
        json={"checker_id": "checker@mh-rev.gov.in", "approve": True},
    )
    assert ok.status_code == 200
    assert ok.json()["tree_size"] == 1

    # 3. Export v1 bundle and verify -> VALID
    bundle_v1 = client.get(f"/api/v1/vault/records/{uid}/bundle?version=1").json()
    ver_v1 = client.post("/api/v1/verify/bundle", json=bundle_v1).json()
    assert ver_v1["verdict"] == "VALID"

    # 4. Tamper with payload (2.0 -> 5.0 acres) -> TAMPERED
    tampered = dict(bundle_v1)
    tampered["payload"] = {"survey_no": "42/1", "area_acres": 5.0, "owner": "Ramesh Patil"}
    ver_tamper = client.post("/api/v1/verify/bundle", json=tampered).json()
    assert ver_tamper["verdict"] == "TAMPERED"

    # 5. Amend to v2 -> v1 becomes SUPERSEDED
    amend = client.post(
        f"/api/v1/vault/records/{uid}/amend",
        json={
            "payload": {"survey_no": "42/1", "area_acres": 2.5, "owner": "Ramesh Patil"},
            "maker_id": "maker@mh-rev.gov.in",
            "notes": "Survey correction",
        },
    ).json()
    client.post(
        f"/api/v1/vault/approvals/{amend['approval_id']}/decide",
        json={"checker_id": "checker@mh-rev.gov.in", "approve": True},
    )

    ver_v1_after = client.post("/api/v1/verify/bundle", json=bundle_v1).json()
    assert ver_v1_after["verdict"] == "SUPERSEDED"

    bundle_v2 = client.get(f"/api/v1/vault/records/{uid}/bundle?version=2").json()
    assert client.post("/api/v1/verify/bundle", json=bundle_v2).json()["verdict"] == "VALID"

    # 6. Consistency proof between tree_size 1 and 2
    cons = client.get("/api/v1/log/proof/consistency?first=1&second=2")
    assert cons.status_code == 200

    # 7. Check full linked version history & audit logs
    hist = client.get(f"/api/v1/vault/records/{uid}/history").json()
    assert len(hist["versions"]) == 2
    assert hist["versions"][0]["status"] == "SUPERSEDED"
    assert hist["versions"][1]["status"] == "ISSUED"

    logs = client.get("/api/v1/audit-logs").json()
    assert len(logs) >= 4

    # 8. Rotate key -> historical v2 bundle still verifies VALID
    rot = client.post("/api/v1/keys/rotate?department_code=MH-REV")
    assert rot.status_code == 200
    assert client.post("/api/v1/verify/bundle", json=bundle_v2).json()["verdict"] == "VALID"

    # 9. Revoke old key -> historical v2 issued BEFORE revocation still verifies VALID
    old_key_id = bundle_v2["issuer_key_id"]
    client.post(f"/api/v1/keys/{old_key_id}/revoke")
    assert client.post("/api/v1/verify/bundle", json=bundle_v2).json()["verdict"] == "VALID"

    # 9b. Post-revocation forgery signed with revoked key -> fails with KEY_REVOKED
    forge_res = client.post("/api/v1/simulate/attack", params={"attack_type": "FORGED_POST_REVOKE"}).json()
    forged_bundle = client.get(f"/api/v1/vault/records/{forge_res['forged_record_uid']}/bundle").json()
    assert client.post("/api/v1/verify/bundle", json=forged_bundle).json()["verdict"] == "KEY_REVOKED"

    # 10. Revoke record -> v2 becomes REVOKED
    rev = client.post(
        f"/api/v1/vault/records/{uid}/revoke",
        json={"maker_id": "maker@mh-rev.gov.in", "reason": "Duplicate entry"},
    ).json()
    client.post(
        f"/api/v1/vault/approvals/{rev['approval_id']}/decide",
        json={"checker_id": "checker@mh-rev.gov.in", "approve": True},
    )
    assert client.post("/api/v1/verify/bundle", json=bundle_v2).json()["verdict"] == "REVOKED"


def test_public_endpoints_contain_zero_pii_or_private_keys():
    res = client.post(
        "/api/v1/vault/records",
        json={
            "department_code": "MH-REV",
            "citizen_ref": "CIT-SECRET-99",
            "record_type": "LAND_7_12",
            "payload": {"owner": "Aarav Deshmukh", "phone": "9876543210", "area_acres": 3.2},
            "maker_id": "maker@mh-rev.gov.in",
        },
    ).json()
    client.post(
        f"/api/v1/vault/approvals/{res['approval_id']}/decide",
        json={"checker_id": "checker@mh-rev.gov.in", "approve": True},
    )

    for endpoint in ("/api/v1/log/leaves", "/api/v1/log/checkpoint/latest", "/api/v1/keys"):
        body = client.get(endpoint).text
        assert "Aarav Deshmukh" not in body
        assert "9876543210" not in body
        assert "private_key" not in body
        assert "privacy_salt" not in body
