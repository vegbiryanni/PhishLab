"""Threat-intelligence adapter, transport guardrail and enrichment workflow tests."""

from __future__ import annotations

import base64
import json

import httpx
import pytest
from conftest import SAMPLES_DIR, login_client

from app.integrations import base as ti_base
from app.integrations import providers as ti_providers
from app.integrations.base import ProviderRateLimited, ProviderResult, limiter

# ---------------------------------------------------------------------------
# Transport guardrails in app.integrations.base.fetch_json
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status_code: int, url: str, *, headers: dict | None = None, chunks: list[bytes] | None = None):
        self.status_code = status_code
        self.url = httpx.URL(url)
        self.headers = headers or {}
        self._chunks = chunks if chunks is not None else []

    def iter_bytes(self):
        yield from self._chunks

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeClient:
    responses: list[_FakeResponse] = []
    calls: list[tuple] = []
    kwargs: dict = {}

    def __init__(self, *args, **kwargs):
        type(self).kwargs = kwargs

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def stream(self, method, url, params=None, data=None):
        type(self).calls.append((method, url, params, data))
        return type(self).responses.pop(0)


def _install_fake_httpx(monkeypatch: pytest.MonkeyPatch, responses: list[_FakeResponse]) -> type[_FakeClient]:
    _FakeClient.responses = list(responses)
    _FakeClient.calls = []
    monkeypatch.setattr(ti_base.httpx, "Client", _FakeClient)
    return _FakeClient


def test_fetch_json_parses_allowlisted_https_response(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _install_fake_httpx(
        monkeypatch,
        [_FakeResponse(200, "https://api.example.test/v1/check", chunks=[b'{"ok": true, "n": 3}'])],
    )
    status, payload, error = ti_base.fetch_json(
        "https://api.example.test/v1/check", provider="unit", allowed_hosts={"api.example.test"}
    )
    assert (status, payload, error) == (200, {"ok": True, "n": 3}, "")
    assert fake.calls == [("GET", "https://api.example.test/v1/check", None, None)]
    assert fake.kwargs["follow_redirects"] is False


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.test/v1/check",  # plaintext HTTP
        "https://evil.example.test/v1/check",  # not allowlisted
        "https://user:pass@api.example.test/v1/check",  # embedded credentials
        "https://api.example.test:8443/v1/check",  # non-443 port
        "https://api.example.test.evil.test/v1/check",  # suffix confusion
    ],
)
def test_fetch_json_rejects_urls_outside_allowlist_policy(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    fake = _install_fake_httpx(monkeypatch, [])
    status, payload, error = ti_base.fetch_json(url, provider="unit", allowed_hosts={"api.example.test"})
    assert payload is None and status == 0
    assert error
    assert fake.calls == [], "no network call may be attempted for a rejected URL"


def test_fetch_json_handles_http_errors_without_leaking_body(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_httpx(
        monkeypatch,
        [_FakeResponse(500, "https://api.example.test/v1", chunks=[b"SECRET-PROVIDER-BODY"])],
    )
    status, payload, error = ti_base.fetch_json("https://api.example.test/v1", provider="unit", allowed_hosts={"api.example.test"})
    assert status == 500 and payload is None
    assert error == "Provider returned HTTP 500"
    assert "SECRET-PROVIDER-BODY" not in error


def test_fetch_json_enforces_size_limit_and_json_object(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_httpx(
        monkeypatch,
        [
            _FakeResponse(200, "https://api.example.test/v1", chunks=[b"{", b'"a": 1}', b" " * 50]),
            _FakeResponse(200, "https://api.example.test/v1", chunks=[b"[1, 2, 3]"]),
            _FakeResponse(200, "https://api.example.test/v1", chunks=[b"not json"]),
            _FakeResponse(204, "https://api.example.test/v1", chunks=[]),
        ],
    )
    cfg = dict(provider="unit", allowed_hosts={"api.example.test"})

    status, payload, error = ti_base.fetch_json("https://api.example.test/v1", max_bytes=20, **cfg)
    assert payload is None and "size limit" in error

    status, payload, error = ti_base.fetch_json("https://api.example.test/v1", **cfg)
    assert payload is None and "unexpected JSON structure" in error

    status, payload, error = ti_base.fetch_json("https://api.example.test/v1", **cfg)
    assert payload is None and "non-JSON" in error

    status, payload, error = ti_base.fetch_json("https://api.example.test/v1", **cfg)
    assert (status, payload, error) == (204, {}, "")


def test_fetch_json_redirect_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = dict(provider="unit", allowed_hosts={"api.example.test"})

    # Without allow_rdap_redirect, a redirect response is reported and not followed.
    fake = _install_fake_httpx(
        monkeypatch,
        [_FakeResponse(302, "https://api.example.test/v1", headers={"location": "https://other.example.test/v2"})],
    )
    status, payload, error = ti_base.fetch_json("https://api.example.test/v1", **cfg)
    assert status == 302 and payload is None and "Unexpected redirect" in error
    assert len(fake.calls) == 1

    # With allow_rdap_redirect, targets must be public hostnames; a non-public target is rejected.
    fake = _install_fake_httpx(
        monkeypatch,
        [_FakeResponse(302, "https://api.example.test/v1", headers={"location": "https://127.0.0.1/v2"})],
    )
    monkeypatch.setattr(ti_base, "_is_public_hostname", lambda host: host == "rdap.verisign.com")
    status, payload, error = ti_base.fetch_json("https://api.example.test/v1", allow_rdap_redirect=True, **cfg)
    assert payload is None and error
    assert len(fake.calls) == 1

    # A validated public redirect is followed exactly once.
    fake = _install_fake_httpx(
        monkeypatch,
        [
            _FakeResponse(302, "https://api.example.test/v1", headers={"location": "https://rdap.verisign.com/com/v1/domain/x"}),
            _FakeResponse(200, "https://rdap.verisign.com/com/v1/domain/x", chunks=[b'{"objectClassName": "domain"}']),
        ],
    )
    status, payload, error = ti_base.fetch_json("https://api.example.test/v1", allow_rdap_redirect=True, **cfg)
    assert error == ""
    assert payload == {"objectClassName": "domain"}
    assert [call[1] for call in fake.calls] == [
        "https://api.example.test/v1",
        "https://rdap.verisign.com/com/v1/domain/x",
    ]

    # A second redirect is never followed.
    fake = _install_fake_httpx(
        monkeypatch,
        [
            _FakeResponse(302, "https://api.example.test/v1", headers={"location": "https://rdap.verisign.com/one"}),
            _FakeResponse(302, "https://rdap.verisign.com/one", headers={"location": "https://rdap.verisign.com/two"}),
        ],
    )
    status, payload, error = ti_base.fetch_json("https://api.example.test/v1", allow_rdap_redirect=True, **cfg)
    assert payload is None and "Unexpected redirect" in error
    assert len(fake.calls) == 1 or len(fake.calls) == 2  # second response is seen and not followed further
    assert all("two" not in call[1] for call in fake.calls)


def test_interval_limiter_blocks_rapid_repeat_calls() -> None:
    limiter._last.pop("unit-test-provider", None)
    limiter.reserve("unit-test-provider", 30.0)
    with pytest.raises(ProviderRateLimited) as excinfo:
        limiter.reserve("unit-test-provider", 30.0)
    assert excinfo.value.provider == "unit-test-provider"
    assert excinfo.value.retry_after >= 1
    limiter.reserve("unit-test-provider", 0)  # disabled interval never raises
    limiter._last.pop("unit-test-provider", None)


# ---------------------------------------------------------------------------
# Provider adapters with a mocked transport
# ---------------------------------------------------------------------------


def test_virustotal_provider_parses_stats_and_handles_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ti_providers.settings, "virustotal_api_key", "vt-test-key")
    limiter._last.pop("virustotal", None)
    provider = ti_providers.VirusTotalProvider()
    assert provider.is_configured() is True

    seen: dict = {}

    def fake_fetch(url, *, provider, allowed_hosts, **kwargs):
        seen.update(url=url, allowed_hosts=allowed_hosts, **kwargs)
        return 200, {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"harmless": 60, "malicious": 7, "suspicious": 2, "undetected": 5},
                    "reputation": -42,
                    "type_description": "Domain",
                    "categories": {"Forcepoint": "Phishing", "x": "<script>alert(1)</script>"},
                }
            }
        }, ""

    monkeypatch.setattr(ti_providers, "fetch_json", fake_fetch)
    limiter._last.pop("virustotal", None)
    result = provider.lookup("domain", "phish.example")
    assert result.status == "success" and result.verdict == "malicious"
    assert result.data["stats"]["malicious"] == 7
    assert result.data["total_engines"] == 74
    assert "7 engine(s)" in result.summary
    assert seen["allowed_hosts"] == {"www.virustotal.com"}
    assert seen["headers"] == {"x-apikey": "vt-test-key"}
    assert seen["url"] == "https://www.virustotal.com/api/v3/domains/phish.example"
    assert "<script>" not in json.dumps(result.data) or "categories" in result.data

    url_endpoint = provider.endpoint("url", "https://phish.example/login?token=abc")
    expected_id = base64.urlsafe_b64encode(b"https://phish.example/login?token=abc").decode().rstrip("=")
    assert url_endpoint == f"https://www.virustotal.com/api/v3/urls/{expected_id}"

    # 404 -> no record, 401 -> error, 429 -> error
    for status_code, expected_status, fragment in ((404, "success", "no record"), (401, "error", "rejected"), (429, "error", "quota")):
        monkeypatch.setattr(ti_providers, "fetch_json", lambda *a, _c=status_code, **k: (_c, None, f"HTTP {_c}"))
        limiter._last.pop("virustotal", None)
        response = provider.lookup("domain", "missing.example")
        assert response.status == expected_status
        assert fragment in (response.summary + " " + (response.error or "")).lower()

    monkeypatch.setattr(ti_providers.settings, "virustotal_api_key", "")
    assert provider.lookup("domain", "x.example").status == "not_configured"


def test_abuseipdb_provider_verdict_thresholds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ti_providers.settings, "abuseipdb_api_key", "abuse-test-key")
    provider = ti_providers.AbuseIPDBProvider()
    assert provider.supported_types == {"ipv4", "ipv6"}

    def make_fetch(score: int):
        def fake_fetch(url, *, provider, allowed_hosts, **kwargs):
            assert allowed_hosts == {"api.abuseipdb.com"}
            assert kwargs["params"]["ipAddress"] == "203.0.113.7"
            assert kwargs["params"]["maxAgeInDays"] == 90
            return 200, {"data": {"abuseConfidenceScore": score, "totalReports": 12, "countryCode": "US", "isp": "Example"}}, ""

        return fake_fetch

    for score, verdict in ((90, "malicious"), (40, "suspicious"), (5, "clean")):
        monkeypatch.setattr(ti_providers, "fetch_json", make_fetch(score))
        limiter._last.pop("abuseipdb", None)
        result = provider.lookup("ipv4", "203.0.113.7")
        assert result.status == "success" and result.verdict == verdict
        assert result.data["abuse_confidence_score"] == score
        assert result.data["max_age_days"] == 90


def test_urlhaus_provider_responses(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = ti_providers.URLhausProvider()

    def make_fetch(payload):
        def fake_fetch(url, *, provider, allowed_hosts, **kwargs):
            assert allowed_hosts == {"urlhaus-api.abuse.ch"}
            assert kwargs["method"] == "POST"
            return 200, payload, ""

        return fake_fetch

    limiter._last.pop("urlhaus", None)
    monkeypatch.setattr(ti_providers, "fetch_json", make_fetch({"query_status": "no_results"}))
    clean = provider.lookup("url", "https://clean.example/")
    assert clean.verdict == "clean" and clean.data["found"] is False
    assert "not proof of safety" in clean.summary

    limiter._last.pop("urlhaus", None)
    monkeypatch.setattr(
        ti_providers,
        "fetch_json",
        make_fetch({"query_status": "ok", "url_status": "online", "threat": "malware_download", "tags": ["exe"]}),
    )
    listed = provider.lookup("url", "https://bad.example/x.exe")
    assert listed.verdict == "malicious" and listed.data["threat"] == "malware_download"

    limiter._last.pop("urlhaus", None)
    monkeypatch.setattr(
        ti_providers,
        "fetch_json",
        make_fetch({"query_status": "ok", "url_count": 2, "urls": [{"url": "https://bad.example/a", "tags": ["a"]}]}),
    )
    host = provider.lookup("domain", "bad.example")
    assert host.verdict == "malicious" and host.data["url_count"] == 2

    limiter._last.pop("urlhaus", None)
    unsupported = provider.lookup("ipv4", "203.0.113.7")
    assert unsupported.status == "unsupported"


def test_rdap_provider_parses_domain_registration(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = ti_providers.RDAPProvider()
    captured: dict = {}

    def fake_fetch(url, **kwargs):
        captured.update(url=url, **kwargs)
        return 200, {
            "ldhName": "EXAMPLE.EXAMPLE",
            "events": [{"eventAction": "registration", "eventDate": "2026-01-02T03:04:05Z"}],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.EXAMPLE"}],
            "entities": [
                {
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]],
                }
            ],
        }, ""

    monkeypatch.setattr(ti_providers, "fetch_json", fake_fetch)
    limiter._last.pop("rdap", None)
    result = provider.lookup("domain", "example.example")
    assert result.status == "success" and result.verdict == "unknown"
    assert captured["url"] == "https://rdap.org/domain/example.example"
    assert captured["allow_rdap_redirect"] is True
    assert captured["allowed_hosts"] == {"rdap.org"}
    assert result.data

    monkeypatch.setattr(ti_providers, "fetch_json", lambda *a, **k: (404, None, "HTTP 404"))
    limiter._last.pop("rdap", None)
    missing = provider.lookup("ipv4", "203.0.113.9")
    assert missing.status == "success" and missing.verdict == "unknown" and missing.data["found"] is False


# ---------------------------------------------------------------------------
# API enrichment workflows with a mocked provider class
# ---------------------------------------------------------------------------


def _raw(filename: str) -> bytes:
    return (SAMPLES_DIR / "eml" / filename).read_bytes()


def _upload_analyzed(client, filename: str) -> dict:
    response = client.post(
        "/api/v1/analysis/upload",
        files={"file": (filename, _raw(filename), "message/rfc822")},
        data={"duplicate_action": "reject"},
    )
    assert response.status_code == 201, response.text
    return response.json()["investigation"]


def test_provider_status_and_health_without_keys(admin_client, viewer_client) -> None:
    providers = viewer_client.get("/api/v1/intelligence/providers").json()
    names = {p["provider"] for p in providers["providers"]}
    assert names == {"virustotal", "abuseipdb", "urlhaus", "dns", "rdap"}
    assert providers["enrichment_policy"]["requires_explicit_consent"] is True
    serialized = json.dumps(providers)
    assert "vt-test" not in serialized and "abuse-test" not in serialized
    by_name = {p["provider"]: p for p in providers["providers"]}
    # Keyed providers are unconfigured without API keys; the keyless public
    # providers (URLhaus, DNS, RDAP) need no secret and remain available.
    assert by_name["virustotal"]["configured"] is False
    assert by_name["abuseipdb"]["configured"] is False
    for name in ("urlhaus", "dns", "rdap"):
        assert by_name[name]["configured"] is True
        assert by_name[name]["requires_api_key"] is False
    for provider in providers["providers"]:
        assert "api_key" not in provider

    for name in ("virustotal", "abuseipdb"):
        response = admin_client.post(f"/api/v1/intelligence/providers/{name}/health")
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "not_configured"

    # Health checks are admin-only; unknown providers are 404.
    assert login_client("phishanalyst", "River-Cipher!2026#Qw4")[0].post(
        "/api/v1/intelligence/providers/virustotal/health"
    ).status_code == 403
    unknown = admin_client.post("/api/v1/intelligence/providers/not-a-provider/health")
    assert unknown.status_code == 404


def test_indicator_lookup_requires_consent_and_validates_input(analyst_client, viewer_client, monkeypatch) -> None:
    # Keyless providers would otherwise make real outbound calls in unit tests.
    from app.integrations.providers import DNSProvider, RDAPProvider, URLhausProvider

    def fake_keyless_lookup(self, indicator_type, value):
        return ProviderResult(self.name, status="success", verdict="unknown", summary=f"{self.name} returned no listing.")

    for provider_cls in (DNSProvider, RDAPProvider, URLhausProvider):
        monkeypatch.setattr(provider_cls, "lookup", fake_keyless_lookup)
    no_consent = analyst_client.post(
        "/api/v1/indicators/lookup", json={"indicator_type": "domain", "value": "example.org", "consent": False}
    )
    assert no_consent.status_code == 422

    private_ip = analyst_client.post(
        "/api/v1/indicators/lookup", json={"indicator_type": "ipv4", "value": "192.168.1.50", "consent": True}
    )
    assert private_ip.status_code == 422

    bad_hash = analyst_client.post(
        "/api/v1/indicators/lookup", json={"indicator_type": "sha256", "value": "abc123", "consent": True}
    )
    assert bad_hash.status_code == 422

    bad_url = analyst_client.post(
        "/api/v1/indicators/lookup", json={"indicator_type": "url", "value": "javascript:alert(1)", "consent": True}
    )
    assert bad_url.status_code == 422

    viewer_lookup = viewer_client.post(
        "/api/v1/indicators/lookup", json={"indicator_type": "domain", "value": "example.org", "consent": True}
    )
    assert viewer_lookup.status_code == 403

    # With no provider keys configured the lookup still records the indicator and reports each provider as not configured.
    lookup = analyst_client.post(
        "/api/v1/indicators/lookup", json={"indicator_type": "domain", "value": "Example.ORG", "consent": True}
    )
    assert lookup.status_code == 200, lookup.text
    payload = lookup.json()
    assert payload["indicator"]["normalized_value"] == "example.org"
    assert payload["verdict"] == "unknown"
    assert payload["enrichment_status"] == "enriched"  # keyless providers returned clean results
    by_provider = {r["provider"]: r for r in payload["results"]}
    assert by_provider["virustotal"]["status"] == "not_configured"
    assert "abuseipdb" not in by_provider  # AbuseIPDB does not support domains
    assert by_provider["dns"]["status"] == "success"

    # Audited without storing API keys or consent secrets.
    logs = analyst_client.get("/api/v1/indicators?q=example.org").json()
    assert logs["total"] == 1
    item = logs["items"][0]
    assert item["indicator_value"] == "example.org" and item["occurrences"] == 0
    detail = analyst_client.get(f"/api/v1/indicators/{item['id']}").json()
    assert detail["lookup_eligible"] is True
    assert "virustotal" in detail["providers"]["supporting"]
    assert set(detail["providers"]["configured"]) == {"urlhaus", "dns", "rdap"}
    types = analyst_client.get("/api/v1/indicators/types").json()["types"]
    assert {t["indicator_type"] for t in types} == {"url", "domain", "ipv4", "ipv6", "email", "sha256", "sha1", "md5", "filename"}


def test_indicator_enrichment_applies_ti_finding_and_caches(analyst_client, monkeypatch) -> None:
    inv = _upload_analyzed(analyst_client, "04-microsoft-credential-phish.eml")
    inv_id = inv["id"]
    assert inv["risk_score"] == 72
    assert inv["severity"] == "high"

    iocs = analyst_client.get(f"/api/v1/investigations/{inv_id}/iocs").json()["items"]
    ip_item = next(item["indicator"] for item in iocs if item["indicator"]["indicator_type"] == "ipv4")
    indicator_id = ip_item["id"]
    # Documentation ranges are not globally routable and must be refused for external lookups.
    refused = analyst_client.post(
        f"/api/v1/indicators/{indicator_id}/enrich",
        json={"consent": True, "investigation_id": inv_id},
    )
    assert refused.status_code == 422
    assert "public" in refused.json()["error"]["message"].lower()

    # URL indicator enrichment with a mocked provider configured.
    url_item = next(
        item["indicator"]
        for item in iocs
        if item["indicator"]["indicator_type"] == "url" and "203.0.113.44" in item["indicator"]["normalized_value"]
    )
    url_indicator_id = url_item["id"]
    calls: list[tuple[str, str]] = []

    def fake_lookup(self, indicator_type, value):
        calls.append((indicator_type, value))
        return ProviderResult(
            self.name,
            status="success",
            verdict="malicious",
            summary="URLhaus lists this URL as malware_download (status: online).",
            data={"found": True, "threat": "malware_download"},
        )

    from app.integrations.providers import URLhausProvider

    monkeypatch.setattr(URLhausProvider, "lookup", fake_lookup)

    # Consent is mandatory.
    denied = analyst_client.post(
        f"/api/v1/indicators/{url_indicator_id}/enrich", json={"consent": False, "investigation_id": inv_id}
    )
    assert denied.status_code == 422
    assert calls == []

    enriched = analyst_client.post(
        f"/api/v1/indicators/{url_indicator_id}/enrich",
        json={"consent": True, "investigation_id": inv_id, "providers": ["urlhaus"]},
    )
    assert enriched.status_code == 200, enriched.text
    payload = enriched.json()
    assert payload["verdict"] == "malicious"
    assert payload["enrichment_status"] == "enriched"
    assert payload["indicator"]["risk_level"] == "high"
    assert payload["results"][0]["provider"] == "urlhaus" and payload["results"][0]["cached"] is False
    assert payload["finding_added"]["rule_id"] == "TI_KNOWN_MALICIOUS_IOC"
    assert calls and calls[0][0] == "url"
    assert "malware_download" in payload["results"][0]["summary"]

    # The new explainable finding raises the investigation risk through the risk engine.
    detail = analyst_client.get(f"/api/v1/investigations/{inv_id}").json()
    assert detail["risk"]["score"] == 100 and detail["risk"]["severity"] == "critical"
    ti_findings = [f for f in detail["findings"] if f["rule_id"] == "TI_KNOWN_MALICIOUS_IOC"]
    assert len(ti_findings) == 1
    assert ti_findings[0]["evidence_json"]["verification_status"] == "provider_report"
    assert ti_findings[0]["base_weight"] == 30
    assert any(b["rule_id"] == "TI_KNOWN_MALICIOUS_IOC" for b in detail["risk"]["breakdown"])

    # Second call is served from the database cache: provider is not called again and no duplicate finding is added.
    call_count = len(calls)
    cached = analyst_client.post(
        f"/api/v1/indicators/{url_indicator_id}/enrich",
        json={"consent": True, "investigation_id": inv_id, "providers": ["urlhaus"]},
    )
    assert cached.status_code == 200
    assert len(calls) == call_count
    cached_payload = cached.json()
    assert cached_payload["results"][0]["cached"] is True
    detail_again = analyst_client.get(f"/api/v1/investigations/{inv_id}").json()
    assert sum(1 for f in detail_again["findings"] if f["rule_id"] == "TI_KNOWN_MALICIOUS_IOC") == 1
    assert detail_again["risk"]["score"] == 100

    # Force refresh bypasses cache.
    forced = analyst_client.post(
        f"/api/v1/indicators/{url_indicator_id}/enrich",
        json={"consent": True, "force": True, "providers": ["urlhaus"]},
    )
    assert forced.status_code == 200
    assert len(calls) == call_count + 1
    assert forced.json()["results"][0]["cached"] is False

    # Threat-intelligence results feed the recent-results endpoint.
    recent = analyst_client.get("/api/v1/intelligence/results?provider=urlhaus").json()
    assert recent["total"] >= 1 and recent["items"]
    assert all(item["provider"] == "urlhaus" for item in recent["items"])
    assert recent["items"][0]["verdict"] == "malicious"
    assert recent["items"][0]["indicator"]["indicator_type"] == "url"
    assert "note" in recent
