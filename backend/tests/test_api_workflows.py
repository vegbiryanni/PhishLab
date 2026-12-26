"""Workflow-level API tests: campaigns, reports, settings, search, audit, retention, users."""

from __future__ import annotations

import json
from datetime import timedelta

from conftest import ADMIN_PASSWORD, SAMPLES_DIR, login_client
from fastapi.testclient import TestClient

from app.core.time import utcnow
from app.models.investigation import Investigation


def _raw(filename: str) -> bytes:
    return (SAMPLES_DIR / "eml" / filename).read_bytes()


def _upload(client: TestClient, filename: str, *, duplicate_action: str = "reject"):
    raw = _raw(filename)
    return client.post(
        "/api/v1/analysis/upload",
        files={"file": (filename, raw, "message/rfc822")},
        data={"duplicate_action": duplicate_action},
    )


def _analyzed(client: TestClient, filename: str, *, duplicate_action: str = "reject") -> dict:
    response = _upload(client, filename, duplicate_action=duplicate_action)
    assert response.status_code == 201, response.text
    investigation = response.json()["investigation"]
    assert investigation["analysis_status"] in {"completed", "completed_with_warnings"}
    return investigation


def _find_campaign(campaigns: list[dict], member_count: int) -> dict | None:
    return next((c for c in campaigns if c["member_count"] == member_count), None)


# ---------------------------------------------------------------------------
# Campaign correlation and graph
# ---------------------------------------------------------------------------


def test_cluster_samples_correlate_into_one_campaign_with_graph(analyst_client: TestClient, admin_client: TestClient) -> None:
    a = _analyzed(analyst_client, "17-campaign-cluster-a.eml")
    b = _analyzed(analyst_client, "17-campaign-cluster-b.eml")
    c = _analyzed(analyst_client, "18-campaign-cluster-b.eml")
    unrelated = _analyzed(analyst_client, "04-microsoft-credential-phish.eml")
    cluster_ids = {a["id"], b["id"], c["id"]}
    for inv in (a, b, c):
        assert inv["severity"] == "medium" and inv["risk_score"] == 43

    listing = analyst_client.get("/api/v1/campaigns?page_size=100").json()
    assert listing["note"]
    assert listing["total"] >= 1
    cluster = _find_campaign(listing["items"], 3)
    assert cluster is not None, listing["items"]
    assert unrelated["id"] not in cluster_ids
    campaign_id = cluster["id"]

    detail = analyst_client.get(f"/api/v1/campaigns/{campaign_id}").json()
    member_ids = {m["investigation_id"] for m in detail["members"]}
    assert member_ids == cluster_ids
    assert all(m["correlation_reason"] for m in detail["members"])
    assert all(0 < m["confidence"] <= 1 for m in detail["members"])
    assert detail["shared_indicators"], "cluster members share URL and attachment indicators"
    shared = {(i["indicator_type"], i["indicator_value"]) for i in detail["shared_indicators"]}
    assert any(t == "url" and "login-verify.secure-portal.example/session/verify" in v for t, v in shared)
    assert any(t == "sha256" for t, _ in shared)
    counts = [i["member_count"] for i in detail["shared_indicators"]]
    assert all(count >= 2 for count in counts)
    assert 3 in counts  # the shared URL and statement.pdf hash appear in all three members
    assert any(i["indicator_type"] == "sha256" and i["member_count"] == 3 for i in detail["shared_indicators"])
    assert detail["risk_summary"]["max_risk_score"] == 43
    assert "not prove" not in detail["grouping_notice"] or "does not prove" in detail["grouping_notice"]

    graph = analyst_client.get(f"/api/v1/campaigns/{campaign_id}/graph").json()
    nodes = {node["id"]: node for node in graph["nodes"]}
    assert nodes[f"campaign:{campaign_id}"]["type"] == "campaign"
    for inv_id in cluster_ids:
        assert f"investigation:{inv_id}" in nodes
        assert nodes[f"investigation:{inv_id}"]["type"] == "investigation"
    assert any(node["type"] == "ioc" for node in graph["nodes"])
    assert sum(1 for e in graph["edges"] if e["data"]["kind"] == "membership") == 3
    assert any(e["data"]["kind"] == "shared_ioc" for e in graph["edges"])

    # Analysts can curate titles/status; viewers cannot mutate.
    renamed = analyst_client.patch(
        f"/api/v1/campaigns/{campaign_id}", json={"campaign_name": "Payroll portal lure", "status": "confirmed"}
    )
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["campaign_name"] == "Payroll portal lure"
    assert renamed.json()["status"] == "confirmed"
    viewer, _ = login_client("phishviewer", "Cedar-Lantern!2026#Zp9")
    assert viewer.patch(f"/api/v1/campaigns/{campaign_id}", json={"status": "closed"}).status_code == 403
    assert viewer.get(f"/api/v1/campaigns/{campaign_id}/graph").status_code == 200

    # The unrelated investigation has its own single-member cluster; it cannot be double-grouped.
    other = _find_campaign(listing["items"], 1)
    assert other is not None and other["id"] != campaign_id
    conflict = analyst_client.post(
        f"/api/v1/campaigns/{campaign_id}/members", json={"investigation_id": unrelated["id"]}
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "already_grouped"

    # Delete the unrelated campaign, manually add the investigation, then remove it again.
    assert analyst_client.delete(f"/api/v1/campaigns/{other['id']}").status_code == 200
    assert analyst_client.get(f"/api/v1/investigations/{unrelated['id']}").json()["campaign"] is None
    added = analyst_client.post(
        f"/api/v1/campaigns/{campaign_id}/members",
        json={"investigation_id": unrelated["id"], "reason": "Shared lure branding noted by analyst."},
    )
    assert added.status_code == 201, added.text
    assert added.json()["campaign"]["member_count"] == 4
    duplicate_add = analyst_client.post(
        f"/api/v1/campaigns/{campaign_id}/members", json={"investigation_id": unrelated["id"]}
    )
    assert duplicate_add.status_code == 409
    assert duplicate_add.json()["error"]["code"] == "already_member"
    removed = analyst_client.delete(f"/api/v1/campaigns/{campaign_id}/members/{unrelated['id']}")
    assert removed.status_code == 200
    assert analyst_client.get(f"/api/v1/investigations/{unrelated['id']}").json()["campaign"] is None

    # Rebuild is admin-only, recreates groupings from analysis output and resets manual metadata.
    assert analyst_client.post("/api/v1/campaigns/rebuild", json={}).status_code == 403
    rebuilt = admin_client.post("/api/v1/campaigns/rebuild", json={})
    assert rebuilt.status_code == 200, rebuilt.text
    payload = rebuilt.json()
    assert payload["campaigns"] == 1
    assert payload["single_member_campaigns"] == 1
    assert payload["investigations_considered"] == 4
    assert "reset" in payload["message"]

    after = admin_client.get("/api/v1/campaigns?page_size=100").json()
    assert after["total"] == 2  # one three-member cluster plus the single high-risk investigator awaiting a peer
    rebuilt_cluster = _find_campaign(after["items"], 3)
    assert rebuilt_cluster is not None
    assert _find_campaign(after["items"], 1) is not None
    assert rebuilt_cluster["id"] != campaign_id  # recreated rows
    assert rebuilt_cluster["campaign_name"] != "Payroll portal lure"
    assert rebuilt_cluster["status"] == "potential"
    cluster_ids_after = {
        m["investigation_id"]
        for m in admin_client.get(f"/api/v1/campaigns/{rebuilt_cluster['id']}").json()["members"]
    }
    assert cluster_ids_after == cluster_ids


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


def test_report_generation_download_formats_and_cleanup(analyst_client: TestClient, viewer_client: TestClient, admin_client: TestClient) -> None:
    inv = _analyzed(analyst_client, "03-payroll-bec.eml")
    inv_id = inv["id"]

    generated = analyst_client.post(
        "/api/v1/reports/generate", json={"investigation_id": inv_id, "formats": ["pdf", "json", "csv", "stix"]}
    )
    assert generated.status_code == 201, generated.text
    reports = generated.json()["reports"]
    assert {r["report_type"] for r in reports} == {"pdf", "json", "csv", "stix"}
    by_type = {r["report_type"]: r for r in reports}
    for report in reports:
        assert report["investigation_id"] == inv_id
        assert report["investigation_number"] == inv["investigation_number"]
        assert report["download_url"] == f"/api/v1/reports/{report['id']}/download"
        assert "storage_reference" not in report
    report_ids = [r["id"] for r in reports]

    # Duplicate formats are collapsed.
    deduped = analyst_client.post(
        "/api/v1/reports/generate", json={"investigation_id": inv_id, "formats": ["json", "json"]}
    )
    assert deduped.status_code == 201
    assert len(deduped.json()["reports"]) == 1
    report_ids.append(deduped.json()["reports"][0]["id"])

    listing = analyst_client.get(f"/api/v1/reports?investigation_id={inv_id}&page_size=100").json()
    assert listing["total"] == 5
    assert {f["format"] for f in listing["formats"]} == {"pdf", "json", "csv", "stix"}

    # Download endpoints are readable by any authenticated role and set safe headers.
    downloads = {}
    for rtype in ("pdf", "json", "csv", "stix"):
        response = viewer_client.get(f"/api/v1/reports/{by_type[rtype]['id']}/download")
        assert response.status_code == 200, (rtype, response.text[:200])
        assert "attachment" in response.headers["content-disposition"]
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["cache-control"] == "no-store"
        downloads[rtype] = (response.headers["content-type"], response.content)

    pdf_ct, pdf_bytes = downloads["pdf"]
    assert pdf_ct.startswith("application/pdf")
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 2000

    json_ct, json_bytes = downloads["json"]
    assert json_ct.startswith("application/json")
    package = json.loads(json_bytes)
    serialized = json.dumps(package)
    assert "Payroll" in serialized or inv["investigation_number"] in serialized
    # Reports contain analysis output only: never the raw email bytes or internal paths.
    raw_text = _raw("03-payroll-bec.eml").decode("utf-8", errors="ignore")
    assert raw_text not in serialized
    assert "storage_reference" not in serialized

    csv_ct, csv_bytes = downloads["csv"]
    assert csv_ct.startswith("text/csv")
    csv_text = csv_bytes.decode("utf-8")
    assert "," in csv_text.splitlines()[0]
    assert "payroll" in csv_text.lower() or "url" in csv_text.lower()

    stix_ct, stix_bytes = downloads["stix"]
    assert stix_ct.startswith("application/stix+json")
    bundle = json.loads(stix_bytes)
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    object_types = {obj["type"] for obj in bundle["objects"]}
    assert "report" in object_types
    assert "indicator" in object_types
    assert "identity" in object_types
    assert "relationship" in object_types
    for obj in bundle["objects"]:
        if obj["type"] == "indicator":
            assert obj["pattern_type"] == "stix"
            assert obj["pattern"].startswith("[")
            assert obj["valid_from"]

    detail = analyst_client.get(f"/api/v1/reports/{by_type['json']['id']}").json()
    assert detail["report"]["report_type"] == "json"
    assert detail["metadata"]

    audit = admin_client.get("/api/v1/audit-logs?action=report_generated").json()
    assert audit["total"] >= 1
    audit_dl = admin_client.get("/api/v1/audit-logs?action=report_downloaded").json()
    assert audit_dl["total"] >= 4
    for entry in audit["items"]:
        assert "storage_reference" not in json.dumps(entry)

    # Viewers cannot generate or delete reports.
    assert viewer_client.post("/api/v1/reports/generate", json={"investigation_id": inv_id, "formats": ["json"]}).status_code == 403
    assert viewer_client.delete(f"/api/v1/reports/{by_type['csv']['id']}").status_code == 403

    deleted = analyst_client.delete(f"/api/v1/reports/{by_type['csv']['id']}")
    assert deleted.status_code == 200
    assert analyst_client.get(f"/api/v1/reports/{by_type['csv']['id']}/download").status_code == 404
    assert analyst_client.get(f"/api/v1/reports?investigation_id={inv_id}").json()["total"] == 4

    bad_format = analyst_client.post(
        "/api/v1/reports/generate", json={"investigation_id": inv_id, "formats": ["docx"]}
    )
    assert bad_format.status_code == 422
    empty_formats = analyst_client.post("/api/v1/reports/generate", json={"investigation_id": inv_id, "formats": []})
    assert empty_formats.status_code == 422
    missing = analyst_client.post(
        "/api/v1/reports/generate", json={"investigation_id": "00000000-0000-0000-0000-000000000000", "formats": ["json"]}
    )
    assert missing.status_code == 404


# ---------------------------------------------------------------------------
# Settings and risk recalculation
# ---------------------------------------------------------------------------


def test_settings_validation_recalculation_and_reset(admin_client: TestClient, analyst_client: TestClient) -> None:
    settings_payload = admin_client.get("/api/v1/settings").json()
    assert set(settings_payload) >= {"settings", "defaults", "limits", "catalog", "upload_limit_bytes", "secrets_note"}
    for secret_key in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "SECRET_KEY", "DATABASE_URL", "REDIS_URL"):
        assert secret_key not in json.dumps(settings_payload)
    assert settings_payload["settings"]["score_cap"] == 100
    assert settings_payload["settings"]["risk_weights"]["DOM_BRAND_IMPERSONATION"] == 20
    rules = {r["rule_id"]: r for r in settings_payload["catalog"]["rules"]}
    assert rules["URL_SHORTENER"]["default_weight"] == 8
    assert rules["URL_SHORTENER"]["current_weight"] == 8
    assert {b["severity"] for b in settings_payload["catalog"]["severity_bands"]} == {
        "informational",
        "low",
        "medium",
        "high",
        "critical",
    }

    reset = admin_client.post("/api/v1/settings/reset")
    assert reset.status_code == 200

    # Sample 07 baseline is 50 (medium) using the default weights.
    inv = _analyzed(analyst_client, "07-dhl-shortener.eml")
    assert inv["risk_score"] == 50 and inv["severity"] == "medium"
    inv_id = inv["id"]

    unknown = admin_client.put("/api/v1/settings", json={"risk_weights": {"NOT_A_RULE": 10}})
    assert unknown.status_code == 422
    negative = admin_client.put("/api/v1/settings", json={"risk_weights": {"URL_SHORTENER": -1}})
    assert negative.status_code in {400, 422}
    too_large = admin_client.put("/api/v1/settings", json={"risk_weights": {"URL_SHORTENER": 101}})
    assert too_large.status_code in {400, 422}
    bad_cap = admin_client.put("/api/v1/settings", json={"score_cap": 1000})
    assert bad_cap.status_code == 422
    bad_threshold = admin_client.put("/api/v1/settings", json={"correlation_threshold": 0.1})
    assert bad_threshold.status_code == 422

    updated = admin_client.put(
        "/api/v1/settings",
        json={"risk_weights": {"URL_SHORTENER": 30}, "retention_days": 120, "correlation_threshold": 0.6},
    )
    assert updated.status_code == 200, updated.text
    new_settings = updated.json()["settings"]
    assert new_settings["risk_weights"]["URL_SHORTENER"] == 30
    assert new_settings["retention_days"] == 120
    assert new_settings["correlation_threshold"] == 0.6
    assert new_settings["risk_weights"]["DOM_BRAND_IMPERSONATION"] == 20  # untouched defaults preserved
    catalog = {r["rule_id"]: r for r in updated.json()["catalog"]["rules"]}
    assert catalog["URL_SHORTENER"]["current_weight"] == 30

    # Stored investigation keeps its previous score until recalculation.
    assert analyst_client.get(f"/api/v1/investigations/{inv_id}").json()["investigation"]["risk_score"] == 50
    recalculated = admin_client.post("/api/v1/settings/recalculate-risk")
    assert recalculated.status_code == 200, recalculated.text
    assert recalculated.json()["investigations_updated"] == 1
    assert recalculated.json()["scores_changed"] == 1
    after = analyst_client.get(f"/api/v1/investigations/{inv_id}").json()
    assert after["investigation"]["risk_score"] == 72  # +22 from URL_SHORTENER 8 -> 30
    assert after["investigation"]["severity"] == "high"
    assert after["risk"]["score"] == 72

    # New uploads immediately use the updated weights.
    second = _analyzed(analyst_client, "07-dhl-shortener.eml", duplicate_action="new")
    assert second["id"] != inv_id
    assert second["risk_score"] == 72

    # Reset restores defaults (both stored investigations keep 72 until recalculated again).
    reset_again = admin_client.post("/api/v1/settings/reset")
    assert reset_again.status_code == 200
    assert reset_again.json()["settings"]["risk_weights"]["URL_SHORTENER"] == 8
    recalculated_again = admin_client.post("/api/v1/settings/recalculate-risk")
    assert recalculated_again.status_code == 200
    assert recalculated_again.json()["investigations_updated"] == 2
    assert recalculated_again.json()["scores_changed"] == 2
    restored = analyst_client.get(f"/api/v1/investigations/{inv_id}").json()["investigation"]
    assert restored["risk_score"] == 50 and restored["severity"] == "medium"

    audit = admin_client.get("/api/v1/audit-logs?action=settings_updated").json()
    assert audit["total"] >= 1
    assert any("risk_weights" in json.dumps(e["details"]) for e in audit["items"])


# ---------------------------------------------------------------------------
# Search, audit trail and retention
# ---------------------------------------------------------------------------


def test_global_search_respects_visibility_and_never_searches_bodies(analyst_client: TestClient, viewer_client: TestClient, admin_client: TestClient) -> None:
    inv = _analyzed(analyst_client, "03-payroll-bec.eml")
    inv_id = inv["id"]
    note = analyst_client.post(
        f"/api/v1/investigations/{inv_id}/notes", json={"content": "Lookup keyword zephyr-needle for cross-check."}
    )
    assert note.status_code == 201
    analyst_client.post("/api/v1/reports/generate", json={"investigation_id": inv_id, "formats": ["json"]})

    admin_results = admin_client.get("/api/v1/search?q=payroll").json()
    groups = admin_results["groups"]
    assert groups["investigations"]["total"] >= 1
    assert groups["reports"]["total"] >= 1
    assert "query" in admin_results and "groups" in admin_results and admin_results["note"]

    notes_results = analyst_client.get("/api/v1/search?q=zephyr-needle").json()["groups"]
    assert notes_results["notes"]["total"] == 1
    assert notes_results["notes"]["items"][0]["investigation_id"] == inv_id
    # Analysts see report matches but never user-account matches.
    assert notes_results["users"] == {"items": [], "total": 0}
    assert "reports" in notes_results

    viewer_results = viewer_client.get("/api/v1/search?q=payroll").json()["groups"]
    assert viewer_results["reports"] == {"items": [], "total": 0}
    assert viewer_results["users"] == {"items": [], "total": 0}

    admin_users = admin_client.get("/api/v1/search?q=phishadmin").json()["groups"]["users"]
    assert admin_users["total"] >= 1
    assert admin_users["items"][0]["username"] == "phishadmin"
    assert "password_hash" not in json.dumps(admin_users)

    # Words that only exist in the email body are not searchable.
    body_only = analyst_client.get("/api/v1/search?q=outstanding").json()
    assert body_only["total"] == 0
    # LIKE wildcards supplied by users are escaped rather than acting as wildcards.
    wildcard = analyst_client.get("/api/v1/search?q=%25%25").json()
    assert wildcard["total"] == 0

    too_short = analyst_client.get("/api/v1/search?q=a")
    assert too_short.status_code == 422


def test_audit_logs_filters_and_admin_only(analyst_client: TestClient, admin_client: TestClient) -> None:
    inv = _analyzed(analyst_client, "01-legitimate-newsletter.eml")
    _ = inv
    assert analyst_client.get("/api/v1/audit-logs").status_code == 403

    all_logs = admin_client.get("/api/v1/audit-logs?page_size=200").json()
    assert all_logs["total"] >= 3
    actions = {entry["action"] for entry in all_logs["items"]}
    assert {"email_uploaded", "analysis_completed", "login"} <= actions
    login_entry = next(entry for entry in all_logs["items"] if entry["action"] == "login")
    assert login_entry["user_id"] == inv["submitted_by"]["id"] or login_entry["user"]
    assert any(facet["action"] == "email_uploaded" for facet in all_logs["actions"])
    serialized = json.dumps(all_logs)
    for forbidden in ("password_hash", "csrf", "session_token", ADMIN_PASSWORD):
        assert forbidden.lower() not in serialized.lower()
    for entry in all_logs["items"]:
        assert entry["description"]

    filtered = admin_client.get("/api/v1/audit-logs?action=analysis_completed").json()
    assert filtered["total"] >= 1
    assert all(entry["action"] == "analysis_completed" for entry in filtered["items"])

    searched = admin_client.get("/api/v1/audit-logs?q=completed").json()
    assert searched["total"] >= 1
    assert all("completed" in entry["description"].lower() or "completed" in entry["action"] for entry in searched["items"])

    future = (utcnow() + timedelta(days=2)).strftime("%Y-%m-%d")
    future_logs = admin_client.get(f"/api/v1/audit-logs?date_from={future}").json()
    assert future_logs["total"] == 0
    past = (utcnow() - timedelta(days=2)).strftime("%Y-%m-%d")
    past_logs = admin_client.get(f"/api/v1/audit-logs?date_from={past}").json()
    assert past_logs["total"] >= 3

    bad_date = admin_client.get("/api/v1/audit-logs?date_from=not-a-date")
    assert bad_date.status_code == 422
    bad_uuid = admin_client.get("/api/v1/audit-logs?investigation_id=nope")
    assert bad_uuid.status_code == 422


def test_retention_preview_cleanup_and_cascade(admin_client: TestClient, analyst_client: TestClient, db) -> None:
    old = _analyzed(analyst_client, "02-invoice-pdf.eml")
    fresh = _analyzed(analyst_client, "01-legitimate-newsletter.eml")
    report = analyst_client.post("/api/v1/reports/generate", json={"investigation_id": old["id"], "formats": ["json", "csv"]})
    assert report.status_code == 201

    # Age one investigation beyond the 90-day default retention window.
    aged = utcnow() - timedelta(days=120)
    db.query(Investigation).filter(Investigation.id == __import__("uuid").UUID(old["id"])).update(
        {Investigation.created_at: aged}
    )
    db.commit()

    preview = admin_client.get("/api/v1/system/retention").json()
    assert preview["investigations_to_delete"] == 1
    assert preview["reports_to_delete"] == 2
    assert preview["artifacts_to_delete"] == 1
    assert preview["note"]

    cleanup = admin_client.post("/api/v1/system/retention/cleanup")
    assert cleanup.status_code == 200, cleanup.text
    result = cleanup.json()
    assert result["investigations_deleted"] == 1
    assert result["reports_deleted"] == 2
    assert result["indicators_pruned"] >= 1
    assert result["audit_entries_deleted"] == 0
    from app.models.investigation import AnalysisJob

    remaining_jobs = db.query(AnalysisJob).count()
    assert remaining_jobs == 1  # only the fresh investigation's job remains

    assert analyst_client.get(f"/api/v1/investigations/{old['id']}").status_code == 404
    assert analyst_client.get(f"/api/v1/investigations/{fresh['id']}").status_code == 200
    assert analyst_client.get("/api/v1/reports?page_size=100").json()["total"] == 0

    # Audit history for the deleted investigation is preserved but detached.
    detached = admin_client.get("/api/v1/audit-logs?action=email_uploaded&page_size=50").json()
    assert any(entry["investigation_id"] is None for entry in detached["items"])

    second_preview = admin_client.get("/api/v1/system/retention").json()
    assert second_preview["investigations_to_delete"] == 0

    assert analyst_client.get("/api/v1/system/retention").status_code == 403
    assert analyst_client.post("/api/v1/system/retention/cleanup").status_code == 403


# ---------------------------------------------------------------------------
# Users, profile and password management
# ---------------------------------------------------------------------------


def test_user_management_validation_and_password_change(admin_client: TestClient, users) -> None:
    listing = admin_client.get("/api/v1/users").json()
    assert listing["total"] == 3
    assert {u["username"] for u in listing["users"]} == {"phishadmin", "phishanalyst", "phishviewer"}
    for user in listing["users"]:
        assert "password_hash" not in user

    weak = admin_client.post(
        "/api/v1/users",
        json={"username": "newanalyst", "email": "newanalyst@phishlab.example", "password": "password1234", "role": "analyst"},
    )
    assert weak.status_code in {400, 422}

    created = admin_client.post(
        "/api/v1/users",
        json={
            "username": "newanalyst",
            "email": "newanalyst@phishlab.example",
            "password": "Cobalt-Meadow!2026#Rk5",
            "role": "analyst",
        },
    )
    assert created.status_code == 201, created.text
    new_user = created.json()
    assert new_user["role"] == "analyst" and new_user["is_active"] is True
    assert "password_hash" not in new_user

    duplicate = admin_client.post(
        "/api/v1/users",
        json={
            "username": "newanalyst",
            "email": "other@phishlab.example",
            "password": "Cobalt-Meadow!2026#Rk5",
            "role": "viewer",
        },
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "username_taken"

    # The new account can sign in and change its own password with CSRF protection.
    new_client, data = login_client("newanalyst", "Cobalt-Meadow!2026#Rk5")
    me = new_client.get("/api/v1/auth/me").json()
    assert me["username"] == "newanalyst"

    no_csrf_client, _ = login_client("newanalyst", "Cobalt-Meadow!2026#Rk5", with_csrf=False)
    blocked = no_csrf_client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "Cobalt-Meadow!2026#Rk5", "new_password": "Quartz-Harbor!2026#Vn8"},
    )
    assert blocked.status_code == 403

    wrong_current = new_client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "Wrong-Password!123", "new_password": "Quartz-Harbor!2026#Vn8"},
    )
    assert wrong_current.status_code == 401

    changed = new_client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "Cobalt-Meadow!2026#Rk5", "new_password": "Quartz-Harbor!2026#Vn8"},
    )
    assert changed.status_code == 200, changed.text
    assert "Quartz-Harbor" not in json.dumps(changed.json())

    # The password change rotates the session; the old password no longer works.
    from app.main import app

    fresh = TestClient(app)
    assert fresh.post("/api/v1/auth/login", json={"username": "newanalyst", "password": "Cobalt-Meadow!2026#Rk5"}).status_code == 401
    login_again = fresh.post("/api/v1/auth/login", json={"username": "newanalyst", "password": "Quartz-Harbor!2026#Vn8"})
    assert login_again.status_code == 200

    # Role change and deactivation.
    demoted = admin_client.patch(f"/api/v1/users/{new_user['id']}", json={"role": "viewer"})
    assert demoted.status_code == 200
    assert demoted.json()["role"] == "viewer"
    admin_id = admin_client.get("/api/v1/auth/me").json()["id"]
    self_demote = admin_client.patch(f"/api/v1/users/{admin_id}", json={"role": "analyst"})
    assert self_demote.status_code == 409
    assert self_demote.json()["error"]["code"] == "self_demotion"
    self_deactivate = admin_client.patch(f"/api/v1/users/{admin_id}", json={"is_active": False})
    assert self_deactivate.status_code == 409

    deleted = admin_client.delete(f"/api/v1/users/{new_user['id']}")
    assert deleted.status_code == 200
    assert admin_client.get(f"/api/v1/users/{new_user['id']}").status_code == 404
