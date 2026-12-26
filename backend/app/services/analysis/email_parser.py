"""Best-effort email parsing built on Python's standard ``email`` package.

The parser never renders HTML, resolves URLs, executes attachments, or trusts
header content. It produces an in-memory ``ParsedEmail`` used by analysis
modules inside the worker process.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any

from app.services.analysis.helpers import normalize_email, sanitize_filename, truncate

MAX_TEXT_CHARS = 300_000
MAX_HEADER_VALUE = 8_000
MAX_HTML_RAW = 400_000


@dataclass
class ParsedEmail:
    metadata: dict[str, Any] = field(default_factory=dict)
    headers: list[dict[str, str]] = field(default_factory=list)
    received_headers: list[str] = field(default_factory=list)
    auth_results_headers: list[str] = field(default_factory=list)
    received_spf_headers: list[str] = field(default_factory=list)
    dkim_signatures: list[dict[str, Any]] = field(default_factory=list)
    plain_text: str = ""
    html_text: str = ""
    html_raw: str = ""
    html_links: list[dict[str, str]] = field(default_factory=list)
    mime_structure: dict[str, Any] = field(default_factory=dict)
    attachments: list[dict[str, Any]] = field(default_factory=list)
    parser_warnings: list[str] = field(default_factory=list)

    @property
    def content_text(self) -> str:
        parts = []
        if self.plain_text.strip():
            parts.append(self.plain_text)
        if self.html_text.strip() and self.html_text.strip() != self.plain_text.strip():
            parts.append(self.html_text)
        return "\n".join(parts)[: MAX_TEXT_CHARS * 2]

    def artifact_metadata(self) -> dict[str, Any]:
        """Metadata safe to persist alongside the artifact (no body, no attachment bytes)."""
        attachments = [
            {
                "filename": a["filename"],
                "mime_type": a["mime_type"],
                "size": a["size"],
                "sha256": a["sha256"],
                "part_index": a["part_index"],
            }
            for a in self.attachments
        ]
        return {
            "metadata": self.metadata,
            "headers": self.headers,
            "received_headers": self.received_headers,
            "auth_results_headers": self.auth_results_headers,
            "received_spf_headers": self.received_spf_headers,
            "dkim_signatures": self.dkim_signatures,
            "mime_structure": self.mime_structure,
            "attachments": attachments,
            "body": {
                "plain_text_chars": len(self.plain_text),
                "html_text_chars": len(self.html_text),
                "html_present": bool(self.html_raw),
                "link_count": len(self.html_links),
            },
            "parser_warnings": self.parser_warnings,
        }


class _BodyHTMLParser(HTMLParser):
    """Extract readable text and embedded links without executing or fetching anything."""

    SKIP_TAGS = {"script", "style", "head", "noscript", "template"}
    BLOCK_TAGS = {
        "p",
        "div",
        "br",
        "li",
        "tr",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "table",
        "section",
        "article",
        "blockquote",
    }
    LINK_ATTRS = {"href", "src", "action", "background", "data"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._text: list[str] = []
        self.links: list[dict[str, str]] = []
        self._anchor: dict[str, str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if tag in self.BLOCK_TAGS and not self._skip_depth:
            self._text.append("\n")
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self._anchor = {"href": href[:4000], "text": "", "tag": "a", "attribute": "href"}
        elif tag in {"img", "form", "link", "area", "iframe", "input"} and not self._skip_depth:
            for attr in ("href", "src", "action", "formaction"):
                if attr in attr_map and attr_map[attr].strip():
                    self.links.append(
                        {"href": attr_map[attr].strip()[:4000], "text": "", "tag": tag, "attribute": attr}
                    )
                    break

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self.SKIP_TAGS and self._skip_depth:
            self._skip_depth -= 1
            return
        if tag == "a" and self._anchor is not None:
            self._anchor["text"] = re.sub(r"\s+", " ", self._anchor["text"]).strip()[:500]
            self.links.append(self._anchor)
            self._anchor = None
        if tag in self.BLOCK_TAGS and not self._skip_depth:
            self._text.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._anchor is not None:
            self._anchor["text"] = (self._anchor["text"] + " " + data)[:600]
        if sum(len(chunk) for chunk in self._text) < MAX_TEXT_CHARS:
            self._text.append(data)

    def text(self) -> str:
        raw = "".join(self._text)
        raw = re.sub(r"[ \t\r\f\v]+", " ", raw)
        raw = re.sub(r" *\n *", "\n", raw)
        raw = re.sub(r"\n{3,}", "\n\n", raw)
        return raw.strip()[:MAX_TEXT_CHARS]


def _decode_bytes(data: bytes, charset: str | None = None) -> str:
    for encoding in (charset, "utf-8", "windows-1252", "latin-1"):
        if not encoding:
            continue
        try:
            return data.decode(encoding, errors="replace")
        except (LookupError, UnicodeError):
            continue
    return data.decode("utf-8", errors="replace")


def _header_str(msg: Message, name: str) -> str:
    try:
        values = msg.get_all(name) or []
        return ", ".join(str(v) for v in values if v is not None)
    except Exception:  # noqa: BLE001 - malformed headers should never abort parsing
        return ""


def _parse_addresses(msg: Message, name: str) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    try:
        raw_values = [str(v) for v in (msg.get_all(name) or []) if v is not None]
    except Exception:  # noqa: BLE001
        return result
    for display, address in getaddresses(raw_values):
        cleaned = normalize_email(address)
        if cleaned:
            result.append({"name": display.strip()[:200], "address": cleaned})
    return result


def _parse_date(value: str) -> str | None:
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def _parse_dkim_signature(value: str) -> dict[str, Any]:
    tags: dict[str, str] = {}
    for part in re.split(r";\s*", re.sub(r"\s+", " ", value).strip()):
        if "=" not in part:
            continue
        key, val = part.split("=", 1)
        tags[key.strip().lower()] = val.strip()
    header_names = [h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()]
    return {
        "domain": tags.get("d", "").lower(),
        "selector": tags.get("s", ""),
        "algorithm": tags.get("a", ""),
        "canonicalization": tags.get("c", ""),
        "signed_headers": header_names,
        "body_hash_present": bool(tags.get("bh")),
        "signature_present": bool(tags.get("b")),
        "created": tags.get("t"),
        "expires": tags.get("x"),
        "identity": tags.get("i", ""),
        "raw_excerpt": truncate(re.sub(r"\s+", " ", value), 800),
    }


def _structure(part: Message, depth: int = 0) -> dict[str, Any]:
    filename = None
    try:
        filename = sanitize_filename(part.get_filename(), "") or None
    except Exception:  # noqa: BLE001
        filename = None
    node: dict[str, Any] = {
        "content_type": part.get_content_type(),
        "disposition": (part.get_content_disposition() or ""),
        "filename": filename,
        "charset": part.get_content_charset(),
    }
    if part.is_multipart():
        node["children"] = [
            _structure(child, depth + 1) for child in part.get_payload() or [] if isinstance(child, Message)
        ]
    elif depth > 0:
        payload = part.get_payload(decode=True)
        node["decoded_size"] = len(payload) if isinstance(payload, bytes | bytearray) else 0
    return node


def _part_text(part: Message) -> str:
    try:
        payload = part.get_payload(decode=True)
    except Exception:  # noqa: BLE001
        payload = None
    if isinstance(payload, bytes | bytearray):
        return _decode_bytes(bytes(payload), part.get_content_charset())
    raw = part.get_payload()
    if isinstance(raw, str):
        return raw
    return ""


def parse_email(raw: bytes) -> ParsedEmail:
    parsed = ParsedEmail()
    msg: Message
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as exc:  # noqa: BLE001
        parsed.parser_warnings.append(f"Strict MIME parsing failed ({type(exc).__name__}); used compatibility parser")
        try:
            msg = BytesParser(policy=policy.compat32).parsebytes(raw)
        except Exception as exc2:  # noqa: BLE001
            parsed.parser_warnings.append(
                f"Fallback parser failed ({type(exc2).__name__}); treating message as plain text"
            )
            parsed.plain_text = _decode_bytes(raw)[:MAX_TEXT_CHARS]
            parsed.metadata = _empty_metadata(raw, parsed.parser_warnings)
            return parsed

    # Raw headers (order and duplicates preserved).
    try:
        raw_items = list(msg.raw_items())
    except Exception:  # noqa: BLE001
        raw_items = []
    for name, value in raw_items:
        try:
            text_value = re.sub(r"\r?\n[ \t]+", " ", str(value)).strip()
        except Exception:  # noqa: BLE001
            text_value = ""
        parsed.headers.append({"name": str(name)[:100], "value": truncate(text_value, MAX_HEADER_VALUE)})

    for header in parsed.headers:
        lower = header["name"].lower()
        if lower == "received":
            parsed.received_headers.append(header["value"])
        elif lower == "authentication-results":
            parsed.auth_results_headers.append(header["value"])
        elif lower == "received-spf":
            parsed.received_spf_headers.append(header["value"])
        elif lower == "dkim-signature":
            parsed.dkim_signatures.append(_parse_dkim_signature(header["value"]))

    from_addresses = _parse_addresses(msg, "From")
    to_addresses = _parse_addresses(msg, "To")
    cc_addresses = _parse_addresses(msg, "Cc")
    bcc_addresses = _parse_addresses(msg, "Bcc")
    reply_to_addresses = _parse_addresses(msg, "Reply-To")
    return_path_addresses = _parse_addresses(msg, "Return-Path")
    sender_addresses = _parse_addresses(msg, "Sender")

    subject = re.sub(r"\s+", " ", _header_str(msg, "Subject")).strip()[:1000]
    message_id = _header_str(msg, "Message-ID").strip()[:1000]
    date_raw = _header_str(msg, "Date").strip()[:200]
    from_single = from_addresses[0] if from_addresses else {"name": "", "address": ""}

    parsed.metadata = {
        "subject": subject or "(no subject)",
        "from": from_single,
        "from_raw": truncate(_header_str(msg, "From"), 1000),
        "to": to_addresses,
        "cc": cc_addresses,
        "bcc": bcc_addresses,
        "reply_to": reply_to_addresses,
        "return_path": return_path_addresses[0]["address"] if return_path_addresses else "",
        "return_path_raw": truncate(_header_str(msg, "Return-Path"), 500),
        "sender": sender_addresses,
        "date_raw": date_raw,
        "date_iso": _parse_date(date_raw),
        "message_id": message_id,
        "mime_version": _header_str(msg, "MIME-Version").strip()[:50],
        "content_type": _header_str(msg, "Content-Type").strip()[:300],
        "list_unsubscribe": truncate(_header_str(msg, "List-Unsubscribe"), 500),
        "x_mailer": truncate(_header_str(msg, "X-Mailer"), 300),
        "user_agent": truncate(_header_str(msg, "User-Agent"), 300),
    }

    try:
        parsed.mime_structure = _structure(msg)
    except Exception as exc:  # noqa: BLE001
        parsed.parser_warnings.append(f"MIME structure inspection failed ({type(exc).__name__})")
        parsed.mime_structure = {"content_type": msg.get_content_type(), "children": []}

    plain_chunks: list[str] = []
    html_chunks: list[str] = []
    attachment_index = 0

    for part in msg.walk():
        if part.is_multipart():
            continue
        try:
            disposition = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            content_type = part.get_content_type()
        except Exception as exc:  # noqa: BLE001
            parsed.parser_warnings.append(f"Part inspection failed ({type(exc).__name__})")
            continue
        is_body_text = disposition != "attachment" and not filename and content_type in {"text/plain", "text/html"}
        if is_body_text:
            text = _part_text(part)
            if content_type == "text/plain":
                if sum(len(c) for c in plain_chunks) < MAX_TEXT_CHARS:
                    plain_chunks.append(text[:MAX_TEXT_CHARS])
            else:
                if not parsed.html_raw:
                    parsed.html_raw = text[:MAX_HTML_RAW]
                if sum(len(c) for c in html_chunks) < MAX_TEXT_CHARS:
                    html_chunks.append(text[:MAX_TEXT_CHARS])
            continue

        if disposition == "attachment" or filename or content_type not in {"text/plain", "text/html"}:
            try:
                payload = part.get_payload(decode=True)
            except Exception as exc:  # noqa: BLE001
                parsed.parser_warnings.append(f"Attachment payload decode failed ({type(exc).__name__})")
                payload = None
            if not isinstance(payload, bytes | bytearray):
                if part.get_content_maintype() == "message":
                    try:
                        payload = part.as_bytes()
                    except Exception:  # noqa: BLE001
                        payload = b""
                else:
                    raw_payload = part.get_payload()
                    payload = raw_payload.encode("utf-8", errors="replace") if isinstance(raw_payload, str) else b""
            data = bytes(payload)
            original = filename or f"attachment_{attachment_index + 1}.bin"
            parsed.attachments.append(
                {
                    "filename": sanitize_filename(original),
                    "original_filename": truncate(original, 300),
                    "mime_type": (content_type or "application/octet-stream")[:255],
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
                    "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
                    "part_index": attachment_index,
                    "content_disposition": disposition,
                    "data": data[: 25 * 1024 * 1024],
                    "truncated_for_inspection": len(data) > 25 * 1024 * 1024,
                }
            )
            attachment_index += 1

    parsed.plain_text = "\n".join(plain_chunks)[:MAX_TEXT_CHARS]
    if html_chunks:
        html_parser = _BodyHTMLParser()
        try:
            html_parser.feed("\n".join(html_chunks))
            html_parser.close()
            parsed.html_text = html_parser.text()
            parsed.html_links = html_parser.links[:2000]
        except Exception as exc:  # noqa: BLE001
            parsed.parser_warnings.append(f"HTML text extraction failed ({type(exc).__name__})")
            parsed.html_text = re.sub(r"<[^>]+>", " ", "\n".join(html_chunks))[:MAX_TEXT_CHARS]
    return parsed


def _empty_metadata(raw: bytes, warnings: list[str]) -> dict[str, Any]:
    return {
        "metadata": {
            "subject": "(unparseable message)",
            "from": {"name": "", "address": ""},
            "to": [],
            "cc": [],
            "bcc": [],
            "reply_to": [],
            "return_path": "",
            "message_id": "",
            "date_raw": "",
            "date_iso": None,
            "content_type": "text/plain",
        },
        "headers": [],
        "received_headers": [],
        "auth_results_headers": [],
        "received_spf_headers": [],
        "dkim_signatures": [],
        "mime_structure": {"content_type": "text/plain", "children": []},
        "attachments": [],
        "body": {"plain_text_chars": min(len(raw), MAX_TEXT_CHARS), "html_text_chars": 0, "html_present": False},
        "parser_warnings": warnings,
    }


def parse_auth_results_excerpt(value: str) -> str:
    """Return only the authentication portion of a header for evidence display."""
    return truncate(re.sub(r"\s+", " ", value).strip(), 500)


def attachment_metadata_only(attachment: dict[str, Any]) -> dict[str, Any]:
    return {key: val for key, val in attachment.items() if key != "data"}


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")
