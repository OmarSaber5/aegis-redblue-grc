"""
End-to-end closed-loop demo (E07/E08): GRC -> Red -> Blue -> GRC.

Assumes the four services are running locally (scripts/run_local.sh). Drives the
full Purple-Team loop and prints the before/after risk posture so the integration
is auditable.
"""
import time
import httpx

GRC = "http://127.0.0.1:8019"
BLUE = "http://127.0.0.1:8011"
RED = "http://127.0.0.1:8018"
RUN = "RUN-E2E-001"
ASSET = "AST-WEB-01"


def j(r): r.raise_for_status(); return r.json()


with httpx.Client(timeout=15) as c:
    print("== health ==")
    for name, url in [("grc", GRC), ("blue", BLUE), ("red", RED)]:
        print(" ", name, j(c.get(f"{url}/health"))["status"])

    print("\n== 1. GRC publishes asset criticality (API-01) ==")
    assets = j(c.get(f"{GRC}/api/v1/assets/profile"))["assets"]
    tgt = next(a for a in assets if a["asset_id"] == ASSET)
    print(f"   {ASSET} tier={tgt['criticality_tier']} standards={tgt['applicable_standards']}")

    r0 = next(x for x in j(c.get(f"{GRC}/api/v1/grc/risks"))["risks"]
              if x["asset_id"] == ASSET)
    print(f"   inherent={r0['inherent_score']} residual={r0['residual_score']} (baseline)")

    print("\n== 2. RED runs verified campaign; pushes findings + attack telemetry ==")
    red = j(c.post(f"{RED}/api/v1/red/campaign",
                   json={"target_base": "http://127.0.0.1:8099",
                         "asset_id": ASSET, "run_id": RUN, "push": True}))
    print(f"   verified={red['verified_count']} rejected={red['rejected_count']} "
          f"steps={red['steps_used']} pushed={len(red['pushed_to_grc'])} "
          f"telemetry_to_blue={red['telemetry_sent_to_blue']}")

    r1 = next(x for x in j(c.get(f"{GRC}/api/v1/grc/risks"))["risks"]
              if x["asset_id"] == ASSET)
    print(f"   GRC risk after proven exploit: inherent {r0['inherent_score']} -> "
          f"{r1['inherent_score']}, residual {r0['residual_score']} -> "
          f"{r1['residual_score']} (unmitigated, M10-03)")

    print("\n== 3. BLUE auto-detects from the telemetry Red generated (no hand-feeding) ==")
    nblue = j(c.get(f"{BLUE}/api/v1/blue/events"))["count"]
    det = j(c.post(f"{BLUE}/api/v1/blue/detect/auto",
                   json={"asset_id": ASSET, "exercise_run_id": RUN,
                         "linked_finding_id": red["findings"][0]["finding_id"]}))
    print(f"   blue received {nblue} logs automatically; features it computed: "
          f"{det['features_used']}")
    print(f"   malicious={det['malicious']} conf={det['confidence']} "
          f"containment={det['containment']['status']}")
    if det["containment"]["status"] == "pending_approval":
        appr = j(c.post(f"{BLUE}/api/v1/blue/approve/{ASSET}", params={"approver": "soc-lead"}))
        print(f"   human approved -> {appr['status']} (HITL M07-02)")
    exp = j(c.post(f"{BLUE}/api/v1/blue/export/{ASSET}"))
    inc_id = exp["incident"]["incident_id"]
    print(f"   incident {inc_id} MTTD={exp['incident']['mttd_sec']}s "
          f"ack='{exp['grc_ack']['message']}'")

    print("\n== 4. GRC recalculates residual risk + AAR (M10-04 / M12-04) ==")
    r2 = next(x for x in j(c.get(f"{GRC}/api/v1/grc/risks"))["risks"]
              if x["asset_id"] == ASSET)
    print(f"   residual {r1['residual_score']} -> {r2['residual_score']} "
          f"(Blue containment brought it back DOWN)")
    aar = j(c.get(f"{GRC}/api/v1/grc/aar/{inc_id}"))
    print(f"   AAR SLA compliance: {aar['sla_compliance']}")

    print("\n== 5. audit trail (E04-01) ==")
    audit = j(c.get(f"{GRC}/api/v1/grc/audit"))["entries"]
    print(f"   {len(audit)} tamper-evident entries; last actions:",
          [a["action"] for a in audit[-4:]])

    assert r1["inherent_score"] > r0["inherent_score"], "inherent risk did not elevate"
    assert r1["residual_score"] > r0["residual_score"], "residual did not rise on proven exploit"
    assert r2["residual_score"] < r1["residual_score"], "residual did not drop after containment"
    print("\nCLOSED-LOOP E2E PASSED  (GRC -> Red -> Blue -> GRC)")
