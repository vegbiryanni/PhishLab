"""End-to-end API tests against a real SQLite database with eager task execution."""

from __future__ import annotations

import json

from conftest import SAMPLES_DIR, login_client
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app


def _upload(client: TestClient, filename: str, *, duplicate_action: str = "reject"):
    raw = (SAMPLES_DIR / "eml" / filename).read_bytes()
    return client.post(
        "/api/v1/analysis/upload",
        files={"file": (filename, raw, "message/rfc822")},
        data={"duplicate_action": duplicate_action},
    )


def _error_code(response) -> str:
    payload = response.json()
    assert "error" in payload and "code" in payload["error"], payload
    return payload["error"]["code"]


def _ok_upload(client: TestClient, filename: str) -> dict:
    response = _upload(client, filename)
    assert response.status_code == 201, response.text
    data = response.json()
    assert data["analysis_ran_synchronously"] is True
    investigation = data["investigation"]
    assert investigation["analysis_status"] in {"completed", "completed_with_warnings"}, investigation
    return investigation


# ---------------------------------------------------------------------------
# Authentication, CSRF and RBAC
# ---------------------------------------------------------------------------


def test_health_is_public_and_contains_no_secrets(users) -> None:
    client = TestClient(app)
    response = client.get("/api/v1/system/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["database"] == "ok"
    assert set(data) >= {"status", "database", "version", "timestamp"}
    assert "secret" not in json.dumps(data).lower()


def test_unauthenticated_requests_return_401_envelope(users) -> None:
    client = TestClient(app)
    for path in ("/api/v1/investigations", "/api/v1/dashboard", "/api/v1/auth/me", "/api/v1/search?q=test"):
        response = client.get(path)
        assert response.status_code == 401, (path, response.text)
        assert _error_code(response) == "unauthorized"


def test_login_sets_httponly_cookies_and_bad_password_is_rejected(users) -> None:
    client = TestClient(app)
    bad = client.post("/api/v1/auth/login", json={"username": "phishanalyst", "password": "Wrong-Password!123"})
    assert bad.status_code == 401
    assert _error_code(bad) == "unauthorized"

    # Failed sign-ins must not disclose whether a username exists.
    unknown = client.post("/api/v1/auth/login", json={"username": "nobody-here", "password": "Wrong-Password!123"})
    assert unknown.status_code == bad.status_code
    assert _error_code(unknown) == _error_code(bad)
    assert unknown.json()["error"]["message"] == bad.json()["error"]["message"]

    response = client.post(
        "/api/v1/auth/login", json={"username": "phishanalyst", "password": "River-Cipher!2026#Qw4"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["user"]["username"] == "phishanalyst"
    assert body["user"]["role"] == "analyst"
    assert "password_hash" not in json.dumps(body)
    assert body["csrf_token"]
    set_cookies = response.headers.get_list("set-cookie")
    session_cookie = next(c for c in set_cookies if c.startswith(f"{settings.session_cookie_name}="))
    assert "HttpOnly" in session_cookie
    assert "SameSite=lax" in session_cookie or "samesite=lax" in session_cookie.lower()
    csrf_cookie = next(c for c in set_cookies if c.startswith(f"{settings.csrf_cookie_name}="))
    assert "HttpOnly" not in csrf_cookie

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["username"] == "phishanalyst"
    assert "permissions" in me.json()

    logout = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": body["csrf_token"]})
    assert logout.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_csrf_is_required_on_unsafe_methods(users) -> None:
    client, data = login_client("phishanalyst", "River-Cipher!2026#Qw4", with_csrf=False)

    raw = (SAMPLES_DIR / "eml" / "02-invoice-pdf.eml").read_bytes()
    payload = {"duplicate_action": "reject"}

    missing = client.post("/api/v1/analysis/upload", files={"file": ("a.eml", raw, "message/rfc822")}, data=payload)
    assert missing.status_code == 403, missing.text
    assert _error_code(missing) == "csrf_failed"

    mismatched = client.post(
        "/api/v1/analysis/upload",
        files={"file": ("a.eml", raw, "message/rfc822")},
        data=payload,
        headers={"X-CSRF-Token": "not-the-csrf-token"},
    )
    assert mismatched.status_code == 403

    # Matching the cookie but not the JWT-bound claim is also rejected.
    forged = "A" * len(data["csrf_token"])
    client.cookies.set(settings.csrf_cookie_name, forged)
    forged_response = client.post(
        "/api/v1/analysis/upload",
        files={"file": ("a.eml", raw, "message/rfc822")},
        data=payload,
        headers={"X-CSRF-Token": forged},
    )
    assert forged_response.status_code == 403

    # Restore the real token and confirm the request now succeeds.
    client.cookies.set(settings.csrf_cookie_name, data["csrf_token"])
    success = client.post(
        "/api/v1/analysis/upload",
        files={"file": ("a.eml", raw, "message/rfc822")},
        data=payload,
        headers={"X-CSRF-Token": data["csrf_token"]},
    )
    assert success.status_code == 201, success.text

    # Safe methods do not require the header.
    assert client.get("/api/v1/investigations").status_code == 200


def test_viewer_cannot_mutate_and_cannot_read_admin_areas(viewer_client: TestClient, admin_client: TestClient) -> None:
    some_id = "00000000-0000-0000-0000-000000000001"
    raw = (SAMPLES_DIR / "eml" / "01-legitimate-newsletter.eml").read_bytes()
    forbidden_calls = [
        viewer_client.post(
            "/api/v1/analysis/upload", files={"file": ("x.eml", raw, "message/rfc822")}, data={"duplicate_action": "reject"}
        ),
        viewer_client.post(f"/api/v1/investigations/{some_id}/notes", json={"content": "hello"}),
        viewer_client.patch(f"/api/v1/investigations/{some_id}", json={"status": "triage"}),
        viewer_client.post("/api/v1/reports/generate", json={"investigation_id": some_id, "formats": ["json"]}),
        viewer_client.post(f"/api/v1/indicators/{some_id}/enrich", json={"consent": True}),
        viewer_client.post("/api/v1/indicators/lookup", json={"indicator_type": "domain", "value": "example.com"}),
        viewer_client.post("/api/v1/campaigns/rebuild", json={}),
        viewer_client.get("/api/v1/settings"),
        viewer_client.get("/api/v1/audit-logs"),
        viewer_client.get("/api/v1/users"),
        viewer_client.get("/api/v1/system/retention"),
        viewer_client.post("/api/v1/system/retention/cleanup"),
    ]
    for response in forbidden_calls:
        assert response.status_code == 403, (response.request.url, response.status_code, response.text)
        assert _error_code(response) == "insufficient_role"

    # Viewers retain read access to analysis views.
    for path in (
        "/api/v1/dashboard",
        "/api/v1/investigations",
        "/api/v1/indicators",
        "/api/v1/campaigns",
        "/api/v1/reports",
        "/api/v1/intelligence/providers",
        "/api/v1/search?q=phishlab",
        "/api/v1/system/info",
    ):
        assert viewer_client.get(path).status_code == 200, path

    # Analysts may write analysis data but not administer users/settings/audit.
    analyst, _ = login_client("phishanalyst", "River-Cipher!2026#Qw4")
    for path in ("/api/v1/settings", "/api/v1/audit-logs", "/api/v1/users", "/api/v1/system/retention"):
        response = analyst.get(path)
        assert response.status_code == 403, path
    assert analyst.post("/api/v1/campaigns/rebuild", json={}).status_code == 403
    assert analyst.post("/api/v1/users", json={"username": "newuser", "email": "n@example.org", "password": "Valid-Pass!2026#Zq9", "role": "viewer"}).status_code == 403
    assert admin_client.get("/api/v1/settings").status_code == 200
    assert admin_client.get("/api/v1/audit-logs").status_code == 200


# ---------------------------------------------------------------------------
# Upload, analysis and investigation tabs
# ---------------------------------------------------------------------------


def test_upload_runs_analysis_and_all_investigation_tabs(analyst_client: TestClient) -> None:
    investigation = _ok_upload(analyst_client, "04-microsoft-credential-phish.eml")
    inv_id = investigation["id"]
    assert investigation["risk_score"] == 72
    assert investigation["severity"] == "high"
    assert investigation["investigation_number"].startswith("PHL-")

    detail = analyst_client.get(f"/api/v1/investigations/{inv_id}").json()
    assert detail["investigation"]["id"] == inv_id
    assert detail["risk"]["score"] == 72
    assert detail["findings"]
    import hashlib

    expected_hash = hashlib.sha256((SAMPLES_DIR / "eml" / "04-microsoft-credential-phish.eml").read_bytes()).hexdigest()
    assert detail["artifact"]["artifact_hash"] == expected_hash
    assert "storage_reference" not in detail["artifact"]
    assert detail["artifact"]["original_filename"] == "04-microsoft-credential-phish.eml"
    assert detail["latest_job"]["status"] == "completed"
    finding_ids = {f["id"] for f in detail["findings"]}
    assert len(finding_ids) == len(detail["findings"])

    overview = analyst_client.get(f"/api/v1/investigations/{inv_id}/overview").json()
    assert overview["investigation"]["id"] == inv_id
    assert overview["risk"]["score"] == 72
    assert overview["module_summaries"]["urls"]
    assert set(overview["module_summaries"]) == {"headers", "authentication", "urls", "domains", "attachments", "content", "iocs"}

    email = analyst_client.get(f"/api/v1/investigations/{inv_id}/email").json()
    assert email["available"] is True
    assert email["artifact"]["artifact_hash"] == expected_hash
    # The email tab must not expose the raw message bytes or storage paths.
    serialized_email = json.dumps(email).lower()
    assert "raw_email" not in serialized_email and "storage_reference" not in serialized_email

    auth = analyst_client.get(f"/api/v1/investigations/{inv_id}/authentication").json()
    assert auth["available"] is True
    auth_rules = {f["rule_id"] for f in auth["findings"]}
    assert {"AUTH_SPF_FAIL", "AUTH_DMARC_FAIL"} <= auth_rules
    for f in auth["findings"]:
        assert f["evidence_json"]["verification_status"] == "unverified_header_claim"

    urls = analyst_client.get(f"/api/v1/investigations/{inv_id}/urls").json()
    assert urls["available"] is True and urls["urls"]
    ip_urls = [u for u in urls["urls"] if u["is_ip_based"] is True]
    assert ip_urls
    assert any("URL_IP_BASED" in {f["rule_id"] for f in u["findings"]} for u in ip_urls)
    assert "never visits" in urls["note"]

    domains = analyst_client.get(f"/api/v1/investigations/{inv_id}/domains").json()
    assert domains["available"] is True and domains["domains"]

    attachments = analyst_client.get(f"/api/v1/investigations/{inv_id}/attachments").json()
    assert attachments["available"] is True
    assert attachments["attachments"] == []
    assert "never executed" in attachments["note"]

    content = analyst_client.get(f"/api/v1/investigations/{inv_id}/content").json()
    assert content["available"] is True
    content_rules = {f["rule_id"] for f in content["findings"]}
    assert "CONTENT_CREDENTIAL_HARVESTING" in content_rules
    # Content findings expose bounded quoted evidence and an explicit method, never the full body.
    assert content["findings"]
    for finding in content["findings"]:
        assert len(finding["evidence"]) <= 1200
        assert finding["evidence_json"]["analysis_method"] == "deterministic_regex_rule"
    assert "Your Microsoft account password expires today.\nConfirm your password" not in json.dumps(content)

    iocs = analyst_client.get(f"/api/v1/investigations/{inv_id}/iocs").json()
    assert iocs["available"] is True and iocs["items"]
    indicator_types = {item["indicator"]["indicator_type"] for item in iocs["items"]}
    assert {"url", "domain", "ipv4"} <= indicator_types
    for item in iocs["items"]:
        assert item["indicator"]["id"]
        assert item["indicator"]["indicator_value"]
        assert "value_hash" not in item["indicator"]
        assert item["links"]

    timeline = analyst_client.get(f"/api/v1/investigations/{inv_id}/timeline").json()
    actions = [event["action"] for event in timeline["events"]]
    assert "email_uploaded" in actions
    assert "analysis_completed" in actions

    notes = analyst_client.get(f"/api/v1/investigations/{inv_id}/notes").json()
    assert notes["items"] == [] and notes["total"] == 0

    # Error envelope for unknown IDs.
    missing = analyst_client.get("/api/v1/investigations/00000000-0000-0000-0000-000000000000/overview")
    assert missing.status_code == 404
    assert _error_code(missing) == "not_found"


def test_attachment_sample_tabs_and_raw_html_not_persisted(analyst_client: TestClient) -> None:
    investigation = _ok_upload(analyst_client, "13-html-credential-form.eml")
    inv_id = investigation["id"]
    attachments = analyst_client.get(f"/api/v1/investigations/{inv_id}/attachments").json()
    assert [a["filename"] for a in attachments["attachments"]] == ["Mailbox_Validation.html"]
    assert attachments["records"] and attachments["records"][0]["sha256"]
    assert "download" not in json.dumps(attachments["records"]).lower()
    stored = json.dumps(attachments)
    assert "<form" not in stored


def test_duplicate_upload_is_rejected_then_allowed_with_duplicate_action_new(analyst_client: TestClient, db) -> None:
    first_response = _upload(analyst_client, "05-paypal-punycode-phish.eml")
    assert first_response.status_code == 201, first_response.text
    first_data = first_response.json()
    first = first_data["investigation"]
    first_hash = first_data["artifact_sha256"]

    duplicate = _upload(analyst_client, "05-paypal-punycode-phish.eml")
    assert duplicate.status_code == 409, duplicate.text
    payload = duplicate.json()["error"]
    assert payload["code"] == "duplicate_email"
    assert payload["details"]["existing_investigation_id"] == first["id"]
    assert payload["details"]["duplicate_action"] == "new"
    assert payload["details"]["existing_investigation_number"] == first["investigation_number"]

    second = _upload(analyst_client, "05-paypal-punycode-phish.eml", duplicate_action="new")
    assert second.status_code == 201, second.text
    assert second.json()["investigation"]["id"] != first["id"]
    assert second.json()["artifact_sha256"] == first_hash

    from app.models.investigation import EmailArtifact

    artifacts = db.query(EmailArtifact).all()
    assert len(artifacts) == 2
    # The physical artifact file is stored once and referenced by both records.
    assert len({a.storage_reference for a in artifacts}) == 1
    assert [a.id for a in artifacts] == sorted((a.id for a in artifacts), key=str) or len(artifacts) == 2

    bad_action = _upload(analyst_client, "05-paypal-punycode-phish.eml", duplicate_action="overwrite")
    assert bad_action.status_code == 422
    assert _error_code(bad_action) == "validation_error"

    empty = analyst_client.post(
        "/api/v1/analysis/upload", files={"file": ("empty.eml", b"", "message/rfc822")}, data={"duplicate_action": "reject"}
    )
    assert empty.status_code == 422


def test_upload_jobs_and_status_endpoints(analyst_client: TestClient) -> None:
    investigation = _ok_upload(analyst_client, "03-payroll-bec.eml")
    inv_id = investigation["id"]

    status = analyst_client.get(f"/api/v1/analysis/{inv_id}/status").json()
    assert status["investigation_id"] == inv_id
    assert status["analysis_status"] == "completed"
    assert status["job"]["status"] == "completed"
    assert status["synchronous_mode"] is True

    jobs = analyst_client.get("/api/v1/analysis/jobs").json()
    assert jobs["total"] >= 1
    assert any(job["id"] == investigation["id"] or job["investigation_id"] == inv_id for job in jobs["items"])
    assert len(jobs["items"]) >= 1

    # Re-analysis can be requested on demand and is idempotent in eager mode.
    rerun = analyst_client.post(f"/api/v1/analysis/{inv_id}/analyze")
    assert rerun.status_code == 202, rerun.text
    refreshed = analyst_client.get(f"/api/v1/investigations/{inv_id}").json()
    assert refreshed["investigation"]["risk_score"] == 73
    assert len(refreshed["findings"]) == len({f["rule_id"] for f in refreshed["findings"]})


# ---------------------------------------------------------------------------
# Dashboard truthfulness
# ---------------------------------------------------------------------------


def test_dashboard_counts_come_from_stored_analysis(analyst_client: TestClient) -> None:
    empty = analyst_client.get("/api/v1/dashboard").json()
    assert empty["stats"]["total_investigations"] == 0
    assert empty["stats"]["total_emails_analyzed"] == 0

    _ok_upload(analyst_client, "04-microsoft-credential-phish.eml")  # 72 high, IP-literal URL
    _ok_upload(analyst_client, "10-double-extension.eml")  # 74 high, executable attachment
    _ok_upload(analyst_client, "01-legitimate-newsletter.eml")  # 4 informational

    dashboard = analyst_client.get("/api/v1/dashboard?days=30").json()
    stats = dashboard["stats"]
    assert stats["total_investigations"] == 3
    assert stats["total_emails_analyzed"] == 3
    assert stats["high_risk_emails"] == 2
    assert stats["critical_threats"] == 0
    assert stats["open_investigations"] == 3
    assert stats["resolved_investigations"] == 0
    assert stats["flagged_attachments"] >= 1
    assert stats["suspicious_urls"] >= 1
    assert stats["total_indicators"] >= 1
    assert stats["pending_jobs"] == 0 and stats["failed_jobs"] == 0
    # Both high-risk uploads (72 and 74) start as single-member "awaiting correlation" clusters;
    # the informational newsletter (score 4) is below the correlation threshold and is not grouped.
    assert stats["potential_campaigns"] == 2
    assert stats["confirmed_campaigns"] == 0

    # Mark one investigation resolved and confirm dashboard counters follow the database.
    inv_id = dashboard["recent_investigations"][0]["id"]
    resolved = analyst_client.patch(
        f"/api/v1/investigations/{inv_id}",
        json={"status": "resolved", "closure_reason": "Confirmed phishing; blocked at gateway."},
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "resolved"

    updated = analyst_client.get("/api/v1/dashboard").json()["stats"]
    assert updated["resolved_investigations"] == 1
    assert updated["open_investigations"] == 2
    assert updated["total_emails_analyzed"] == 3

    overview = analyst_client.get("/api/v1/dashboard/overview").json()
    assert overview["stats"] == updated
    assert {row["severity"] for row in overview["severity_distribution"]} >= {
        "critical",
        "high",
        "medium",
        "low",
        "informational",
    }
    assert sum(row["count"] for row in overview["status_distribution"]) == 3
    assert overview["threat_categories"]
    assert overview["definitions"]["total_emails_analyzed"]


# ---------------------------------------------------------------------------
# Investigation workflow: notes, updates, comparison, deletion
# ---------------------------------------------------------------------------


def test_notes_update_resolve_and_delete_permissions(analyst_client: TestClient, admin_client: TestClient, viewer_client: TestClient) -> None:
    inv_a = _ok_upload(analyst_client, "14-fake-security-alert.eml")
    inv_b = _ok_upload(analyst_client, "19-lottery-scam.eml")
    inv_id = inv_a["id"]

    created = analyst_client.post(f"/api/v1/investigations/{inv_id}/notes", json={"content": "Reviewed headers; confirmed lure."})
    assert created.status_code == 201, created.text
    note = created.json()
    assert note["content"].startswith("Reviewed headers")
    note_id = note["id"]

    listed = analyst_client.get(f"/api/v1/investigations/{inv_id}/notes").json()
    assert listed["total"] == 1
    assert listed["items"][0]["author"]["username"] == "phishanalyst" or listed["items"][0].get("author_username") == "phishanalyst"

    # Other analysts cannot edit someone else's note; admins can.
    edited = admin_client.patch(f"/api/v1/notes/{note_id}", json={"content": "Admin-reviewed closure summary."})
    assert edited.status_code == 200, edited.text
    assert edited.json()["content"] == "Admin-reviewed closure summary."

    # Resolving requires a closure reason.
    missing_reason = analyst_client.patch(f"/api/v1/investigations/{inv_id}", json={"status": "resolved"})
    assert missing_reason.status_code == 422
    resolved = analyst_client.patch(
        f"/api/v1/investigations/{inv_id}",
        json={"status": "resolved", "closure_reason": "False alarm after gateway review.", "tags": ["reviewed", "low-risk"], "priority": "low"},
    )
    assert resolved.status_code == 200, resolved.text
    body = resolved.json()
    assert body["status"] == "resolved"
    assert body["priority"] == "low"
    assert body["tags"] == ["reviewed", "low-risk"]
    assert body.get("closure_reason") == "False alarm after gateway review."

    reopened = analyst_client.patch(f"/api/v1/investigations/{inv_id}", json={"status": "investigating"})
    assert reopened.status_code == 200
    assert reopened.json()["status"] == "investigating"

    # Comparison between two analyzed investigations.
    compared = analyst_client.get(f"/api/v1/investigations/compare?left_id={inv_a['id']}&right_id={inv_b['id']}")
    assert compared.status_code == 200, compared.text
    comparison = compared.json()
    assert comparison["left"]["id"] == inv_a["id"] and comparison["right"]["id"] == inv_b["id"]
    assert "shared_indicators" in comparison or "shared" in json.dumps(comparison)

    # Only admins can delete an investigation.
    assert analyst_client.delete(f"/api/v1/investigations/{inv_id}").status_code == 403
    deleted = admin_client.delete(f"/api/v1/investigations/{inv_id}")
    assert deleted.status_code == 200, deleted.text
    assert analyst_client.get(f"/api/v1/investigations/{inv_id}").status_code == 404
    assert analyst_client.get(f"/api/v1/investigations/{inv_b['id']}").status_code == 200

    # The note on inv_a was removed with the investigation. Author a new note on inv_b, then
    # confirm deleting the note author is refused and deactivation is the supported path.
    second_note = analyst_client.post(f"/api/v1/investigations/{inv_b['id']}/notes", json={"content": "Escalated to fraud team."})
    assert second_note.status_code == 201, second_note.text

    # Deleting the note author requires deactivation instead of deletion.
    admin_id = admin_client.get("/api/v1/auth/me").json()["id"]
    analyst_id = analyst_client.get("/api/v1/auth/me").json()["id"]
    blocked = admin_client.delete(f"/api/v1/users/{analyst_id}")
    assert blocked.status_code == 409, blocked.text
    assert _error_code(blocked) == "user_has_notes"
    self_delete = admin_client.delete(f"/api/v1/users/{admin_id}")
    assert self_delete.status_code == 409
    assert _error_code(self_delete) == "self_delete"
    deactivated = admin_client.patch(f"/api/v1/users/{analyst_id}", json={"is_active": False})
    assert deactivated.status_code == 200
    assert deactivated.json()["is_active"] is False

    # A deactivated account can no longer sign in.
    relogin = TestClient(app).post("/api/v1/auth/login", json={"username": "phishanalyst", "password": "River-Cipher!2026#Qw4"})
    assert relogin.status_code == 401
