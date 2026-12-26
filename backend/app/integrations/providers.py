"""Real threat-intelligence provider adapters.

Each adapter calls a fixed allowlisted HTTPS host, parses a bounded subset of
the response into a normalized verdict, and never raises for network errors.
API keys come from environment-backed settings only and are never persisted.
"""

from __future__ import annotations

import base64
from typing import Any
from urllib.parse import quote

from app.core.config import settings
from app.integrations.base import (
    ProviderResult,
    ThreatIntelProvider,
    fetch_json,
    limiter,
    sanitize_provider_text,
)


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


class VirusTotalProvider(ThreatIntelProvider):
    name = "virustotal"
    supported_types = {"url", "domain", "ipv4", "ipv6", "sha256", "sha1", "md5"}
    cache_ttl_seconds = 86_400

    def is_configured(self) -> bool:
        return bool(settings.virustotal_api_key)

    def endpoint(self, indicator_type: str, value: str) -> str:
        if indicator_type == "url":
            url_id = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
            path = f"urls/{url_id}"
        elif indicator_type in {"ipv4", "ipv6"}:
            path = f"ip_addresses/{quote(value, safe=':')}"
        elif indicator_type in {"sha256", "sha1", "md5"}:
            path = f"files/{quote(value, safe='')}"
        else:
            path = f"domains/{quote(value, safe='')}"
        return f"https://www.virustotal.com/api/v3/{path}"

    def lookup(self, indicator_type: str, value: str) -> ProviderResult:
        if not self.is_configured():
            return ProviderResult(self.name, status="not_configured", summary="VirusTotal API key is not configured.")
        limiter.reserve(self.name, float(settings.virustotal_min_interval))
        status_code, payload, error = fetch_json(
            self.endpoint(indicator_type, value),
            provider=self.name,
            allowed_hosts={"www.virustotal.com"},
            headers={"x-apikey": settings.virustotal_api_key},
        )
        if error or payload is None:
            if status_code == 404:
                return ProviderResult(
                    self.name,
                    status="success",
                    verdict="unknown",
                    summary="VirusTotal has no record for this indicator.",
                    data={"found": False},
                )
            if status_code == 401:
                return ProviderResult(
                    self.name,
                    status="error",
                    error="VirusTotal rejected the configured API key",
                    summary="VirusTotal lookup failed",
                )
            if status_code == 429:
                return ProviderResult(
                    self.name,
                    status="error",
                    error="VirusTotal quota or rate limit exceeded",
                    summary="VirusTotal lookup failed",
                )
            return ProviderResult(
                self.name, status="error", error=error or "Empty response", summary="VirusTotal lookup failed"
            )

        attributes = ((payload.get("data") or {}).get("attributes")) if isinstance(payload.get("data"), dict) else {}
        attributes = attributes if isinstance(attributes, dict) else {}
        stats_raw = (
            attributes.get("last_analysis_stats") if isinstance(attributes.get("last_analysis_stats"), dict) else {}
        )
        stats = {
            key: _int(val)
            for key, val in stats_raw.items()
            if key in {"harmless", "malicious", "suspicious", "undetected", "timeout", "failure"}
        }
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.get(key, 0) for key in ("harmless", "malicious", "suspicious", "undetected"))
        if malicious > 0:
            verdict = "malicious"
        elif suspicious > 0:
            verdict = "suspicious"
        elif total > 0:
            verdict = "clean"
        else:
            verdict = "unknown"
        categories_raw = attributes.get("categories") if isinstance(attributes.get("categories"), dict) else {}
        categories = {
            sanitize_provider_text(k, 60): sanitize_provider_text(v, 80) for k, v in list(categories_raw.items())[:10]
        }
        data: dict[str, Any] = {
            "found": True,
            "stats": stats,
            "total_engines": total,
            "reputation": attributes.get("reputation") if isinstance(attributes.get("reputation"), int) else None,
            "categories": categories,
            "last_analysis_date": attributes.get("last_analysis_date"),
            "last_modification_date": attributes.get("last_modification_date"),
            "type_description": sanitize_provider_text(attributes.get("type_description"), 80) or None,
            "meaningful_name": sanitize_provider_text(attributes.get("meaningful_name"), 120) or None,
        }
        if total == 0:
            summary = "VirusTotal returned a record without analysis statistics."
        else:
            summary = (
                f"{malicious} engine(s) flagged this indicator as malicious and {suspicious} as suspicious "
                f"out of {total} reporting engines."
            )
        return ProviderResult(self.name, status="success", verdict=verdict, summary=summary, data=data)


class AbuseIPDBProvider(ThreatIntelProvider):
    name = "abuseipdb"
    supported_types = {"ipv4", "ipv6"}
    cache_ttl_seconds = 43_200

    def is_configured(self) -> bool:
        return bool(settings.abuseipdb_api_key)

    def lookup(self, indicator_type: str, value: str) -> ProviderResult:
        if not self.is_configured():
            return ProviderResult(self.name, status="not_configured", summary="AbuseIPDB API key is not configured.")
        limiter.reserve(self.name, float(settings.abuseipdb_min_interval))
        status_code, payload, error = fetch_json(
            "https://api.abuseipdb.com/api/v2/check",
            provider=self.name,
            allowed_hosts={"api.abuseipdb.com"},
            headers={"Key": settings.abuseipdb_api_key},
            params={"ipAddress": value, "maxAgeInDays": 90},
        )
        if error or payload is None:
            if status_code == 401 or status_code == 403:
                return ProviderResult(
                    self.name,
                    status="error",
                    error="AbuseIPDB rejected the configured API key",
                    summary="AbuseIPDB lookup failed",
                )
            if status_code == 429:
                return ProviderResult(
                    self.name,
                    status="error",
                    error="AbuseIPDB quota or rate limit exceeded",
                    summary="AbuseIPDB lookup failed",
                )
            return ProviderResult(
                self.name, status="error", error=error or "Empty response", summary="AbuseIPDB lookup failed"
            )
        record = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        score = _int(record.get("abuseConfidenceScore"))
        reports = _int(record.get("totalReports"))
        if score >= 75:
            verdict = "malicious"
        elif score >= 25:
            verdict = "suspicious"
        else:
            verdict = "clean"
        data = {
            "abuse_confidence_score": score,
            "total_reports": reports,
            "distinct_user_count": _int(record.get("numDistinctUsers")),
            "country_code": sanitize_provider_text(record.get("countryCode"), 8) or None,
            "isp": sanitize_provider_text(record.get("isp"), 120) or None,
            "usage_type": sanitize_provider_text(record.get("usageType"), 80) or None,
            "domain": sanitize_provider_text(record.get("domain"), 120) or None,
            "is_whitelisted": bool(record.get("isWhitelisted")),
            "is_tor": bool(record.get("isTor")),
            "last_reported_at": record.get("lastReportedAt"),
            "max_age_days": 90,
        }
        summary = f"AbuseIPDB confidence of abuse is {score}% with {reports} report(s) in the last 90 days."
        return ProviderResult(self.name, status="success", verdict=verdict, summary=summary, data=data)


class URLhausProvider(ThreatIntelProvider):
    name = "urlhaus"
    supported_types = {"url", "domain", "sha256"}
    cache_ttl_seconds = 3_600

    def lookup(self, indicator_type: str, value: str) -> ProviderResult:
        limiter.reserve(self.name, float(settings.urlhaus_min_interval))
        if indicator_type == "domain":
            endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
            form = {"host": value}
        elif indicator_type == "url":
            endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
            form = {"url": value}
        elif indicator_type == "sha256":
            endpoint = "https://urlhaus-api.abuse.ch/v1/payload/"
            form = {"sha256_hash": value}
        else:
            return ProviderResult(
                self.name, status="unsupported", summary="URLhaus does not support this indicator type."
            )
        _, payload, error = fetch_json(
            endpoint,
            provider=self.name,
            allowed_hosts={"urlhaus-api.abuse.ch"},
            method="POST",
            data=form,
        )
        if error or payload is None:
            return ProviderResult(
                self.name, status="error", error=error or "Empty response", summary="URLhaus lookup failed"
            )
        query_status = str(payload.get("query_status") or "").lower()
        if query_status in {"no_results", "not_found"}:
            return ProviderResult(
                self.name,
                status="success",
                verdict="clean",
                summary="Not listed in URLhaus as of this lookup (absence of a listing is not proof of safety).",
                data={"found": False},
            )
        if query_status != "ok":
            return ProviderResult(
                self.name,
                status="error",
                error=f"URLhaus returned query_status '{sanitize_provider_text(query_status, 40) or 'unknown'}'",
                summary="URLhaus lookup failed",
            )
        if indicator_type == "domain":
            urls = payload.get("urls") if isinstance(payload.get("urls"), list) else []
            url_count = _int(payload.get("url_count")) or len(urls)
            blacklists = payload.get("blacklists") if isinstance(payload.get("blacklists"), dict) else {}
            samples = [
                {
                    "url": sanitize_provider_text(entry.get("url"), 300),
                    "url_status": sanitize_provider_text(entry.get("url_status"), 20),
                    "threat": sanitize_provider_text(entry.get("threat"), 40),
                    "tags": [sanitize_provider_text(t, 30) for t in (entry.get("tags") or [])[:6]],
                    "date_added": entry.get("date_added"),
                }
                for entry in urls[:5]
                if isinstance(entry, dict)
            ]
            listed = url_count > 0
            data = {
                "found": listed,
                "url_count": url_count,
                "blacklists": {k: bool(v) for k, v in list(blacklists.items())[:8]},
                "urls": samples,
            }
            summary = (
                f"URLhaus lists {url_count} malware URL(s) for this host."
                if listed
                else "URLhaus has no active malware URLs for this host."
            )
            return ProviderResult(
                self.name, status="success", verdict="malicious" if listed else "clean", summary=summary, data=data
            )
        if indicator_type == "url":
            listed = str(payload.get("url_status") or "").lower() not in {"", "offline"}
            data = {
                "found": True,
                "url_status": sanitize_provider_text(payload.get("url_status"), 20) or None,
                "threat": sanitize_provider_text(payload.get("threat"), 40) or None,
                "tags": [sanitize_provider_text(t, 30) for t in (payload.get("tags") or [])[:8] if t],
                "date_added": payload.get("date_added"),
                "urlhaus_reference": sanitize_provider_text(payload.get("urlhaus_reference"), 300) or None,
            }
            summary = (
                f"URLhaus lists this URL as {data['threat'] or 'malware'} (status: {data['url_status'] or 'unknown'})."
            )
            return ProviderResult(self.name, status="success", verdict="malicious", summary=summary, data=data)
        data = {
            "found": True,
            "signature": sanitize_provider_text(payload.get("signature"), 120) or None,
            "file_type": sanitize_provider_text(payload.get("file_type"), 60) or None,
            "file_size": payload.get("file_size"),
            "first_seen": payload.get("firstseen"),
            "last_seen": payload.get("lastseen"),
            "urlhaus_reference": sanitize_provider_text(payload.get("urlhaus_reference"), 300) or None,
        }
        summary = "URLhaus lists this SHA-256 as a known malware payload."
        return ProviderResult(self.name, status="success", verdict="malicious", summary=summary, data=data)


class DNSProvider(ThreatIntelProvider):
    name = "dns"
    supported_types = {"domain"}
    cache_ttl_seconds = 3_600

    def lookup(self, indicator_type: str, value: str) -> ProviderResult:
        limiter.reserve(self.name, 0.5)
        try:
            import dns.exception
            import dns.resolver
        except ImportError:  # pragma: no cover - dependency is pinned
            return ProviderResult(
                self.name, status="error", error="dnspython is not installed", summary="DNS lookup unavailable"
            )
        try:
            resolver = dns.resolver.Resolver(configure=True)
            resolver.timeout = 4.0
            resolver.lifetime = 7.0
        except Exception as exc:  # noqa: BLE001
            return ProviderResult(
                self.name,
                status="error",
                error=f"Resolver configuration failed ({type(exc).__name__})",
                summary="DNS lookup unavailable",
            )
        records: dict[str, list[str]] = {}
        errors: dict[str, str] = {}
        nxdomain = False
        for rdtype in ("A", "AAAA", "MX", "NS", "TXT"):
            try:
                answer = resolver.resolve(value, rdtype, raise_on_no_answer=False)
                if answer.rrset is None:
                    records[rdtype] = []
                    continue
                values: list[str] = []
                for rr in list(answer)[:25]:
                    text = rr.to_text().strip('"')
                    values.append(sanitize_provider_text(text, 300))
                records[rdtype] = values
            except dns.resolver.NXDOMAIN:
                nxdomain = True
                records[rdtype] = []
            except dns.resolver.NoNameservers:
                errors[rdtype] = "no nameservers available"
            except dns.exception.DNSException as exc:
                errors[rdtype] = type(exc).__name__
        non_empty = {k: v for k, v in records.items() if v}
        if not non_empty and errors and len(errors) >= 4:
            return ProviderResult(
                self.name,
                status="error",
                error="DNS resolution failed for all record types (resolver unreachable or timed out)",
                summary="DNS lookup failed",
            )
        data: dict[str, Any] = {"records": records, "nxdomain": nxdomain, "resolved": bool(non_empty)}
        if "A" in records and records["A"]:
            data["a_records"] = records["A"]
        if nxdomain:
            summary = "The domain does not exist according to DNS (NXDOMAIN). Newly registered or taken-down phishing domains often show this."
        elif non_empty:
            summary = "Resolved DNS records: " + ", ".join(f"{k}={len(v)}" for k, v in non_empty.items()) + "."
        else:
            summary = "The domain exists in DNS but returned no A, AAAA, MX, NS or TXT records."
        if errors:
            data["record_errors"] = errors
        return ProviderResult(self.name, status="success", verdict="unknown", summary=summary, data=data)


RDAP_REDIRECT_HOST_BLOCKLIST = {"rdap.org", "www.rdap.org"}


class RDAPProvider(ThreatIntelProvider):
    name = "rdap"
    supported_types = {"domain", "ipv4", "ipv6"}
    cache_ttl_seconds = 86_400

    def lookup(self, indicator_type: str, value: str) -> ProviderResult:
        limiter.reserve(self.name, float(settings.rdap_min_interval))
        path = f"domain/{quote(value, safe='')}" if indicator_type == "domain" else f"ip/{quote(value, safe=':')}"
        status_code, payload, error = fetch_json(
            f"https://rdap.org/{path}",
            provider=self.name,
            allowed_hosts={"rdap.org"},
            allow_rdap_redirect=True,
            timeout=10.0,
        )
        if status_code == 404:
            return ProviderResult(
                self.name,
                status="success",
                verdict="unknown",
                summary="No RDAP registration record found for this indicator.",
                data={"found": False},
            )
        if error or payload is None:
            return ProviderResult(
                self.name, status="error", error=error or "Empty response", summary="RDAP lookup failed"
            )
        if indicator_type == "domain":
            events: dict[str, str] = {}
            for event in payload.get("events") or []:
                if isinstance(event, dict) and event.get("eventAction") and event.get("eventDate"):
                    events[sanitize_provider_text(event["eventAction"], 40)] = sanitize_provider_text(
                        event["eventDate"], 40
                    )
            nameservers = [
                sanitize_provider_text(ns.get("ldhName"), 120)
                for ns in (payload.get("nameservers") or [])
                if isinstance(ns, dict) and ns.get("ldhName")
            ][:10]
            registrar = None
            entity_names: list[str] = []
            for entity in (payload.get("entities") or [])[:20]:
                if not isinstance(entity, dict):
                    continue
                name = _vcard_fn(entity.get("vcardArray"))
                if name:
                    entity_names.append(name)
                roles = [str(role).lower() for role in (entity.get("roles") or [])]
                if name and "registrar" in roles and registrar is None:
                    registrar = name
            statuses = [sanitize_provider_text(s, 60) for s in (payload.get("status") or [])[:10] if s]
            data = {
                "found": True,
                "handle": sanitize_provider_text(payload.get("handle"), 80) or None,
                "ldh_name": sanitize_provider_text(payload.get("ldhName"), 200) or None,
                "statuses": statuses,
                "events": events,
                "registrar": registrar,
                "nameservers": nameservers,
                "entities": entity_names[:10],
            }
            parts = []
            if events.get("registration"):
                parts.append(f"registered {events['registration'][:10]}")
            if events.get("expiration"):
                parts.append(f"expires {events['expiration'][:10]}")
            if registrar:
                parts.append(f"registrar {registrar}")
            summary = "RDAP domain record: " + (
                ", ".join(parts) if parts else "registration details are redacted or unavailable"
            )
            return ProviderResult(self.name, status="success", verdict="unknown", summary=summary + ".", data=data)
        entities = []
        for entity in (payload.get("entities") or [])[:15]:
            if isinstance(entity, dict):
                name = _vcard_fn(entity.get("vcardArray"))
                if name:
                    entities.append(name)
        data = {
            "found": True,
            "handle": sanitize_provider_text(payload.get("handle"), 80) or None,
            "name": sanitize_provider_text(payload.get("name"), 160) or None,
            "type": sanitize_provider_text(payload.get("type"), 60) or None,
            "country": sanitize_provider_text(payload.get("country"), 8) or None,
            "start_address": sanitize_provider_text(payload.get("startAddress"), 64) or None,
            "end_address": sanitize_provider_text(payload.get("endAddress"), 64) or None,
            "entities": entities[:10],
        }
        label = data["name"] or data["handle"] or "allocation"
        summary = f"RDAP network record found: {label}"
        if data["country"]:
            summary += f" ({data['country']})"
        return ProviderResult(self.name, status="success", verdict="unknown", summary=summary + ".", data=data)


def _vcard_fn(vcard: Any) -> str | None:
    """Extract the formatted name ('fn') from a jCard structure."""
    try:
        if not isinstance(vcard, list) or len(vcard) < 2:
            return None
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                return sanitize_provider_text(prop[3], 160) or None
    except (IndexError, TypeError):
        return None
    return None
