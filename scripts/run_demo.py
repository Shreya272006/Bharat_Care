"""One-command repeatable GW-4 end-to-end demo script (Issue -> Verify -> Amend -> Attacks -> Monitor)."""

import os
import sys
import tempfile
from pathlib import Path
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

tmp = Path(tempfile.mkdtemp(prefix="btl_demo_"))
os.environ["BTL_DATABASE_URL"] = f"sqlite:///{(tmp / 'demo.db').as_posix()}"
os.environ["BTL_MONITOR_DB"] = str(tmp / "demo_monitor.db")

from app.main import app  # noqa: E402

client = TestClient(app)


def main():
    print("=== Bharat Trust Log (GW-4) Full Demo Story ===")
    seed = client.post("/api/v1/demo/seed").json()
    print(f"1. Seeded 6 departments: {seed['seeded']}")

    uid = seed["seeded"][0]
    b1 = client.get(f"/api/v1/vault/records/{uid}/bundle").json()
    v1 = client.post("/api/v1/verify/bundle", json=b1).json()
    print(f"2. Citizen verified {uid} v1: {v1['verdict']} ({v1['message']})")

    # Amend v1 -> v2
    amend = client.post(
        f"/api/v1/vault/records/{uid}/amend",
        json={"payload": {"survey_no": "42/1", "area_acres": 2.5, "owner": "Ramesh Patil"}, "maker_id": "maker@mh-rev.gov.in"},
    ).json()
    client.post(f"/api/v1/vault/approvals/{amend['approval_id']}/decide", json={"checker_id": "checker@mh-rev.gov.in", "approve": True})
    v1_after = client.post("/api/v1/verify/bundle", json=b1).json()
    print(f"3. After v2 amendment, old v1 bundle returns: {v1_after['verdict']}")

    # Clean monitor audit
    clean = client.post("/api/v1/monitor/run").json()
    print(f"4. Independent Monitor clean audit: {clean['status']} (tree_size={clean['tree_size']})")

    # Insider SQL tamper + Backdate + Split-View
    client.post("/api/v1/simulate/attack", params={"attack_type": "MODIFY_RECORD", "record_uid": uid, "field": "area_acres", "new_value": "5.0"})
    client.post("/api/v1/simulate/attack", params={"attack_type": "BACKDATE_RECORD", "record_uid": uid})
    client.post("/api/v1/simulate/attack", params={"attack_type": "SPLIT_VIEW_FORK"})

    alert = client.post("/api/v1/monitor/run").json()
    finding_types = [f["type"] for f in alert["findings"]]
    print(f"5. Monitor after insider attacks: {alert['status']} -> detected {finding_types}")

    # Post-revocation forgery
    forge = client.post("/api/v1/simulate/attack", params={"attack_type": "FORGED_POST_REVOKE"}).json()
    fb = client.get(f"/api/v1/vault/records/{forge['forged_record_uid']}/bundle").json()
    f_ver = client.post("/api/v1/verify/bundle", json=fb).json()
    print(f"6. Post-revocation forged record verdict: {f_ver['verdict']}")
    print("=== Demo Complete ===")


if __name__ == "__main__":
    main()
