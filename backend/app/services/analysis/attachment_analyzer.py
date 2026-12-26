"""Safe, metadata-only attachment inspection.

Attachments are never executed, opened through the OS, or extracted from
archives. ZIP central directories are listed in memory only to identify OOXML
types, encryption and archive-bomb indicators. RAR/7z and encrypted containers
are reported as not inspectable rather than parsed.
"""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any

from app.services.analysis.email_parser import ParsedEmail
from app.services.analysis.finding_utils import make_finding
from app.services.analysis.risk_engine import calculate_risk
from app.services.analysis.risk_rules import SEVERITY_RANK

EXECUTABLE_EXTS = {
    "exe",
    "dll",
    "com",
    "scr",
    "pif",
    "cpl",
    "msi",
    "msp",
    "jar",
    "lnk",
    "reg",
    "scf",
    "msc",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "gadget",
    "application",
    "appref-ms",
}
SCRIPT_EXTS = {"js", "jse", "vbs", "vbe", "ps1", "psm1", "bat", "cmd", "wsf", "wsh", "hta"}
MACRO_EXTS = {"docm", "xlsm", "pptm", "dotm", "xltm", "potm", "ppam", "xlam"}
DOCUMENT_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "odt", "ods", "odp", "txt", "csv"}
ARCHIVE_EXTS = {"zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab"}
IMAGE_EXTS = {"jpg", "jpeg", "png", "gif", "bmp", "webp", "tif", "tiff", "svg"}
HTML_EXTS = {"html", "htm", "xhtml", "svg", "mht", "mhtml"}
OOXML_TYPES = {"ooxml_docx", "ooxml_docm", "ooxml_xlsx", "ooxml_xlsm", "ooxml_pptx", "ooxml_pptm"}
ARCHIVE_TYPES = {
    "zip_archive",
    "rar_archive",
    "7z_archive",
    "cab_archive",
    "gzip_archive",
    "bzip2_archive",
    "xz_archive",
    "tar_archive",
}
MACRO_TYPES = {"ooxml_docm", "ooxml_xlsm", "ooxml_pptm"}

EXPECTED_TYPES: dict[str, set[str]] = {
    "pdf": {"pdf"},
    "docx": {"ooxml_docx"},
    "docm": {"ooxml_docm", "ole_document"},
    "xlsx": {"ooxml_xlsx"},
    "xlsm": {"ooxml_xlsm", "ole_document"},
    "pptx": {"ooxml_pptx"},
    "pptm": {"ooxml_pptm", "ole_document"},
    "doc": {"ole_document"},
    "xls": {"ole_document"},
    "ppt": {"ole_document"},
    "rtf": {"rtf"},
    "zip": {"zip_archive", *OOXML_TYPES},
    "rar": {"rar_archive"},
    "7z": {"7z_archive"},
    "cab": {"cab_archive"},
    "gz": {"gzip_archive"},
    "tgz": {"gzip_archive"},
    "bz2": {"bzip2_archive"},
    "xz": {"xz_archive"},
    "tar": {"tar_archive", "binary_unknown"},
    "html": {"html", "text", "script"},
    "htm": {"html", "text"},
    "xhtml": {"html", "text"},
    "svg": {"svg", "html", "text"},
    "mht": {"html", "text", "binary_unknown"},
    "mhtml": {"html", "text", "binary_unknown"},
    "txt": {"text", "script"},
    "csv": {"text"},
    "log": {"text"},
    "jpg": {"image_jpeg"},
    "jpeg": {"image_jpeg"},
    "png": {"image_png"},
    "gif": {"image_gif"},
    "bmp": {"image_bmp"},
    "webp": {"image_webp"},
    "tif": {"image_tiff"},
    "tiff": {"image_tiff"},
    "exe": {"pe_executable"},
    "dll": {"pe_executable"},
    "scr": {"pe_executable"},
    "com": {"pe_executable"},
    "sys": {"pe_executable"},
    "cpl": {"pe_executable"},
    "msi": {"ole_document", "binary_unknown"},
    "js": {"script", "text", "html"},
    "jse": {"script", "text"},
    "vbs": {"script", "text", "html"},
    "vbe": {"script", "text"},
    "ps1": {"script", "text"},
    "psm1": {"script", "text"},
    "bat": {"script", "text"},
    "cmd": {"script", "text"},
    "wsf": {"script", "text"},
    "wsh": {"script", "text"},
    "hta": {"script", "html", "text"},
    "jar": {"zip_archive"},
    "apk": {"zip_archive"},
    "lnk": {"windows_shortcut", "binary_unknown"},
    "iso": {"iso_image", "binary_unknown"},
    "img": {"iso_image", "binary_unknown"},
    "eml": {"email_message", "text"},
}

DECLARED_MIME_EXPECTED: dict[str, set[str]] = {
    "application/pdf": {"pdf"},
    "application/zip": {"zip_archive", *OOXML_TYPES, "jar_archive"},
    "application/x-zip-compressed": {"zip_archive", *OOXML_TYPES},
    "application/x-rar-compressed": {"rar_archive"},
    "application/vnd.rar": {"rar_archive"},
    "application/x-7z-compressed": {"7z_archive"},
    "application/msword": {"ole_document"},
    "application/vnd.ms-word.document.macroenabled.12": {"ooxml_docm", "ole_document"},
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": {"ooxml_docx"},
    "application/vnd.ms-excel": {"ole_document"},
    "application/vnd.ms-excel.sheet.macroenabled.12": {"ooxml_xlsm", "ole_document"},
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": {"ooxml_xlsx"},
    "application/vnd.ms-powerpoint": {"ole_document"},
    "application/vnd.ms-powerpoint.presentation.macroenabled.12": {"ooxml_pptm", "ole_document"},
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": {"ooxml_pptx"},
    "application/rtf": {"rtf"},
    "text/rtf": {"rtf"},
    "application/x-msdownload": {"pe_executable"},
    "application/x-dosexec": {"pe_executable"},
    "application/vnd.microsoft.portable-executable": {"pe_executable"},
    "application/x-msdos-program": {"pe_executable"},
    "application/x-executable": {"elf_executable"},
    "application/x-elf": {"elf_executable"},
    "application/java-archive": {"zip_archive"},
    "text/html": {"html", "text"},
    "image/svg+xml": {"svg", "text"},
    "image/jpeg": {"image_jpeg"},
    "image/png": {"image_png"},
    "image/gif": {"image_gif"},
    "image/bmp": {"image_bmp"},
    "image/webp": {"image_webp"},
    "text/plain": {"text", "script"},
    "text/csv": {"text"},
    "application/javascript": {"script", "text"},
    "text/javascript": {"script", "text"},
    "application/x-javascript": {"script", "text"},
    "application/hta": {"html", "script", "text"},
    "application/x-ms-shortcut": {"windows_shortcut"},
}


def _zip_details(data: bytes) -> dict[str, Any]:
    details: dict[str, Any] = {
        "inspectable": True,
        "entries": 0,
        "encrypted_entries": 0,
        "encrypted": False,
        "ooxml_kind": None,
        "macro_present": False,
        "archive_bomb_suspected": False,
        "total_uncompressed": 0,
        "entry_names_sample": [],
    }
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
        details["inspectable"] = False
        return details
    details["entries"] = len(infos)
    names: list[str] = []
    total_uncompressed = 0
    encrypted_entries = 0
    for info in infos[:2000]:
        name = info.filename.replace("\\", "/")[:300]
        names.append(name)
        total_uncompressed += max(0, int(info.file_size or 0))
        if info.flag_bits & 0x1:
            encrypted_entries += 1
    details["entry_names_sample"] = names[:40]
    details["encrypted_entries"] = encrypted_entries
    details["encrypted"] = encrypted_entries > 0
    details["total_uncompressed"] = total_uncompressed
    details["archive_bomb_suspected"] = (
        len(infos) > 2000
        or total_uncompressed > 500 * 1024 * 1024
        or (len(data) > 0 and total_uncompressed / len(data) > 200)
    )
    lowered = [n.lower() for n in names]
    if "[content_types].xml" in lowered:
        if any(n.startswith("word/") for n in lowered):
            details["ooxml_kind"] = "docx"
        elif any(n.startswith("xl/") for n in lowered):
            details["ooxml_kind"] = "xlsx"
        elif any(n.startswith("ppt/") for n in lowered):
            details["ooxml_kind"] = "pptx"
        if any(n.endswith("vbaproject.bin") for n in lowered):
            details["macro_present"] = True
            if details["ooxml_kind"]:
                details["ooxml_kind"] = details["ooxml_kind"][:-1] + "m"
    return details


def detect_file_type(data: bytes, filename: str) -> dict[str, Any]:
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    head = data[:4096]
    signature_hex = data[:16].hex()
    detected = "binary_unknown"
    details: dict[str, Any] = {"macros_present": False, "encrypted": None, "zip": None, "notes": []}
    text_sample = ""
    try:
        text_sample = data[:16384].decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        text_sample = data[:16384].decode("latin-1", errors="replace")
    lowered = text_sample.lstrip("\ufeff \t\r\n").lower()

    if head.startswith(b"%PDF-"):
        detected = "pdf"
    elif head[:4] in {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}:
        zip_info = _zip_details(data)
        details["zip"] = zip_info
        details["encrypted"] = zip_info["encrypted"]
        details["macros_present"] = zip_info["macro_present"]
        ooxml = zip_info.get("ooxml_kind")
        if ooxml == "docx":
            detected = "ooxml_docm" if zip_info["macro_present"] else "ooxml_docx"
        elif ooxml == "xlsx":
            detected = "ooxml_xlsm" if zip_info["macro_present"] else "ooxml_xlsx"
        elif ooxml == "pptx":
            detected = "ooxml_pptm" if zip_info["macro_present"] else "ooxml_pptx"
        else:
            detected = "zip_archive"
        if not zip_info["inspectable"]:
            details["notes"].append("ZIP structure could not be listed; treated as a generic archive.")
    elif head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        detected = "ole_document"
        details["encrypted"] = (
            b"E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e" in data[:2_000_000]
        )
        if ext in MACRO_EXTS or ext == "doc":
            details["notes"].append(
                "Legacy OLE compound document: macro and encryption contents are not parsed by PhishLab."
            )
    elif head.startswith(b"{\\rtf"):
        detected = "rtf"
    elif head.startswith(b"MZ"):
        detected = "pe_executable"
    elif head.startswith(b"\x7fELF"):
        detected = "elf_executable"
    elif head[:4] in {
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    }:
        if head[:4] == b"\xca\xfe\xba\xbe":
            detected = "macho_executable" if ext not in {"class"} else "java_class"
        else:
            detected = "macho_executable"
    elif head[:4] in {b"Rar!\x1a\x07"}:
        detected = "rar_archive"
        details["notes"].append("RAR archive: not extracted or inspected for encryption by PhishLab.")
    elif head.startswith(b"7z\xbc\xaf\x27\x1c"):
        detected = "7z_archive"
        details["notes"].append("7-Zip archive: not extracted or inspected for encryption by PhishLab.")
    elif head.startswith(b"MSCF"):
        detected = "cab_archive"
    elif head.startswith(b"\x1f\x8b"):
        detected = "gzip_archive"
    elif head.startswith(b"BZh"):
        detected = "bzip2_archive"
    elif head.startswith(b"\xfd7zXZ\x00"):
        detected = "xz_archive"
    elif len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        detected = "iso_image"
    elif head.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        detected = "windows_shortcut"
    elif head.startswith(b"\xff\xd8\xff"):
        detected = "image_jpeg"
    elif head.startswith(b"\x89PNG\r\n\x1a\n"):
        detected = "image_png"
    elif head.startswith((b"GIF87a", b"GIF89a")):
        detected = "image_gif"
    elif head.startswith(b"BM"):
        detected = "image_bmp"
    elif head[:4] == b"RIFF" and data[8:12] == b"WEBP":
        detected = "image_webp"
    elif head[:4] in {b"II*\x00", b"MM\x00*"}:
        detected = "image_tiff"
    elif lowered.startswith("<?xml") and "<svg" in lowered[:2048]:
        detected = "svg"
    elif lowered.startswith(("<!doctype html", "<html", "<head", "<body", "<script", "<!doctype html")):
        detected = "html"
    elif lowered.startswith("begin:vcard") or lowered.startswith("from:") and "received:" in lowered[:2048]:
        detected = "email_message"
    elif head.startswith(b"#!"):
        detected = "script"
    elif re.search(r"(?is)<html[\s>]|<script[\s>]|<svg[\s>]", text_sample[:2048]) and not data[:1] == b"\x00":
        detected = "html" if "<svg" not in text_sample[:1024].lower() else "svg"
    elif re.search(
        r"(?is)(powershell(\.exe)?\s+-|\binvoke-expression\b|\biex\s*\(|frombase64string|downloadstring\(|wscript\.shell|createobject\s*\(|cscript(\.exe)?\b)",
        text_sample[:8192],
    ):
        detected = "script"
    elif ext in SCRIPT_EXTS and _looks_like_text(data):
        detected = "script"
    elif _looks_like_text(data):
        detected = "text"
    else:
        detected = "binary_unknown"

    # Refine script detection for JS/VBS-like text files with innocuous declarations.
    if detected in {"text", "html"} and ext in {"js", "jse", "vbs", "vbe", "ps1", "psm1", "bat", "cmd", "wsf", "wsh"}:
        detected = "script"

    descriptions = {
        "pdf": "PDF document (%PDF- signature)",
        "zip_archive": "ZIP archive (PK signature, no OOXML structure)",
        "ooxml_docx": "Office Open XML Word document",
        "ooxml_docm": "Macro-enabled Office Open XML Word document",
        "ooxml_xlsx": "Office Open XML Excel workbook",
        "ooxml_xlsm": "Macro-enabled Office Open XML Excel workbook",
        "ooxml_pptx": "Office Open XML PowerPoint presentation",
        "ooxml_pptm": "Macro-enabled Office Open XML PowerPoint presentation",
        "ole_document": "OLE compound document (legacy Office or container)",
        "rtf": "Rich Text Format document",
        "pe_executable": "Windows PE executable (MZ signature)",
        "elf_executable": "ELF executable",
        "macho_executable": "Mach-O executable",
        "java_class": "Java class file",
        "rar_archive": "RAR archive",
        "7z_archive": "7-Zip archive",
        "cab_archive": "Microsoft Cabinet archive",
        "gzip_archive": "Gzip compressed stream",
        "bzip2_archive": "Bzip2 compressed stream",
        "xz_archive": "XZ compressed stream",
        "iso_image": "ISO 9660 disk image",
        "windows_shortcut": "Windows shortcut (LNK)",
        "html": "HTML content",
        "svg": "SVG image/XML content",
        "image_jpeg": "JPEG image",
        "image_png": "PNG image",
        "image_gif": "GIF image",
        "image_bmp": "BMP image",
        "image_webp": "WebP image",
        "image_tiff": "TIFF image",
        "script": "Script or shell content",
        "text": "Plain text",
        "email_message": "Embedded email message",
        "binary_unknown": "Unrecognized binary",
    }
    return {
        "detected_file_type": detected,
        "detected_description": descriptions.get(detected, detected),
        "signature_hex": signature_hex,
        "extra": details,
    }


def _looks_like_text(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:8192]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in sample:
        return False
    printable = sum(1 for byte in sample if byte in (9, 10, 13) or 32 <= byte <= 126 or byte >= 160)
    return printable / len(sample) >= 0.85


def _double_extension(filename: str) -> tuple[bool, str, str]:
    parts = [p for p in filename.lower().split(".") if p]
    if len(parts) < 3:
        return False, "", ""
    final_ext = parts[-1]
    apparent_ext = parts[-2]
    dangerous_final = EXECUTABLE_EXTS | SCRIPT_EXTS
    apparent_safe = DOCUMENT_EXTS | IMAGE_EXTS | ARCHIVE_EXTS | {"html", "htm", "svg"}
    if final_ext in dangerous_final and apparent_ext in apparent_safe:
        return True, apparent_ext, final_ext
    return False, apparent_ext, final_ext


def _risk_level(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "unknown"
    best = min(findings, key=lambda f: SEVERITY_RANK.get(f["severity"], 99))
    return best["severity"]


def analyze_attachments(parsed: ParsedEmail, total_email_size: int = 0) -> dict[str, Any]:
    result_records: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []

    for attachment in parsed.attachments:
        filename = attachment["filename"]
        data: bytes = attachment["data"]
        declared_mime = (attachment["mime_type"] or "application/octet-stream").lower().split(";")[0].strip()
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        info = detect_file_type(data, filename)
        detected = info["detected_file_type"]
        extra = info["extra"]
        evidence_base = {
            "attachment_filename": filename,
            "extension": ext,
            "declared_mime_type": declared_mime,
            "detected_file_type": detected,
            "signature_hex": info["signature_hex"],
            "file_size": attachment["size"],
            "sha256": attachment["sha256"],
            "sha1": attachment["sha1"],
            "md5": attachment["md5"],
        }
        findings: list[dict[str, Any]] = []
        notes: list[str] = list(extra.get("notes", []))

        def add(
            rule_id: str,
            title: str,
            description: str,
            evidence: str,
            severity: str,
            confidence: float,
            weight: int,
            action: str,
            details: dict[str, Any] | None = None,
            *,
            _findings: list[dict[str, Any]] = findings,
            _attachment: dict[str, Any] = attachment,
            _evidence_base: dict[str, Any] = evidence_base,
        ) -> None:
            _findings.append(
                make_finding(
                    rule_id=rule_id,
                    category="malicious_attachment"
                    if rule_id.startswith(
                        (
                            "ATT_EXECUTABLE",
                            "ATT_SCRIPT",
                            "ATT_MACRO",
                            "ATT_DOUBLE",
                            "ATT_ARCHIVE",
                            "ATT_PASSWORD",
                            "ATT_HTML",
                        )
                    )
                    else "attachment_anomaly",
                    title=title,
                    description=description,
                    evidence=evidence,
                    severity=severity,
                    confidence=confidence,
                    base_weight=weight,
                    source_module="attachment_analyzer",
                    recommended_action=action,
                    dedupe_key=f"{rule_id}:{_attachment['sha256']}",
                    evidence_json={**_evidence_base, **(details or {})},
                )
            )

        double_ext, apparent_ext, final_ext = _double_extension(filename)
        if double_ext:
            add(
                "ATT_DOUBLE_EXTENSION",
                "Double-Extension Attachment Filename",
                "The attachment filename has two extensions, ending in an executable or script type while appearing to be a document, image or archive. Windows hides known extensions by default, so 'invoice.pdf.exe' can be displayed as 'invoice.pdf'. This is a strong lure technique.",
                f"Attachment '{filename}' appears to be '.{apparent_ext}' but ends in '.{final_ext}' (double extension).",
                "high",
                0.95,
                15,
                f"Quarantine the message. Do not open '{filename}'. Determine whether the recipient ran it and isolate the endpoint if execution is suspected.",
                {
                    "apparent_extension": apparent_ext,
                    "final_extension": final_ext,
                    "reason": "Executable/script final extension after a document-like extension",
                    "reason_code": "double_extension",
                },
            )

        if ext in EXECUTABLE_EXTS or detected in {
            "pe_executable",
            "elf_executable",
            "macho_executable",
            "java_class",
            "windows_shortcut",
            "iso_image",
        }:
            add(
                "ATT_EXECUTABLE",
                "Executable Attachment Detected",
                "The attachment is an executable program, installer, shortcut, disk image or executable archive by extension or file signature. PhishLab did not execute or open it. Legitimate software distribution rarely arrives as an unexpected email attachment, but authorized IT deployments can.",
                f"Attachment '{filename}' has extension '.{ext or '(none)'}' and detected file type '{detected}' ({info['detected_description']}); SHA-256 {attachment['sha256']}.",
                "critical",
                0.92,
                25,
                "Quarantine the message and block the attachment hash. Verify with the purported sender through an independent channel and check endpoint telemetry for execution.",
                {"reason": "Executable or installer attachment present", "reason_code": "executable_attachment"},
            )

        if (ext in SCRIPT_EXTS and not (ext == "hta" and detected in {"html"})) or (
            detected == "script" and ext not in EXECUTABLE_EXTS
        ):
            add(
                "ATT_SCRIPT",
                "Script Attachment Detected",
                "The attachment is a script or script-like container (for example JavaScript, VBScript, PowerShell, batch, WSF or HTA). These files are commonly used to download or launch malware when opened. The content was not executed.",
                f"Attachment '{filename}' is a script attachment (extension '.{ext or '(none)'}', detected type '{detected}'); SHA-256 {attachment['sha256']}.",
                "high",
                0.88,
                15,
                "Quarantine the attachment and inspect its content only in an isolated analysis environment. Check whether the recipient opened it.",
                {"reason": "Script file extension or script content detected", "reason_code": "script_attachment"},
            )

        macro_indicator = ext in MACRO_EXTS or detected in MACRO_TYPES or bool(extra.get("macros_present"))
        if macro_indicator:
            add(
                "ATT_MACRO_ENABLED",
                "Macro-Enabled or Macro-Capable Document",
                "The attachment is a macro-enabled Office document type or contains a VBA project. Macro-enabled documents are widely used to deliver malware through malicious macros, though organizations also exchange legitimate macro-enabled files. PhishLab does not parse the macros.",
                f"Attachment '{filename}' has extension '.{ext or '(none)'}', detected type '{detected}', macro indicator: {'VBA project found in OOXML listing' if extra.get('macros_present') else 'macro-enabled extension/type'}.",
                "high",
                0.85,
                18,
                "Quarantine and verify whether the sender legitimately uses macro-enabled documents. Inspect macros only in a sandbox; never enable content on a workstation.",
                {
                    "reason": "Macro-enabled extension or VBA project present",
                    "reason_code": "macro_enabled",
                    "macros_present": bool(extra.get("macros_present")),
                },
            )

        expected = EXPECTED_TYPES.get(ext)
        if expected is not None and detected not in expected and detected != "binary_unknown":
            add(
                "ATT_SIGNATURE_MISMATCH",
                "File Signature Does Not Match Extension",
                f"The file content signature identifies '{info['detected_description']}', which does not match the claimed '.{ext}' extension. Attackers rename files to bypass extension-based filters. Some legitimate renamed files exist, so confirm with the sender.",
                f"Attachment '{filename}' claims extension '.{ext}' but its signature/content indicates '{detected}' ({info['detected_description']}; first bytes {info['signature_hex'][:32]}).",
                "medium",
                0.85,
                12,
                "Trust the detected type over the filename. Inspect in a sandbox if business need is confirmed and consider blocking the hash if unexpected.",
                {
                    "expected_types": sorted(expected),
                    "detected_file_type": detected,
                    "signature_hex": info["signature_hex"],
                    "reason": "Detected content type is incompatible with extension",
                    "reason_code": "signature_mismatch",
                },
            )

        expected_mime = DECLARED_MIME_EXPECTED.get(declared_mime)
        if expected_mime is not None and detected not in expected_mime and detected != "binary_unknown":
            # Treat all OOXML variants as compatible with generic OOXML MIME families where appropriate.
            add(
                "ATT_MIME_MISMATCH",
                "Declared MIME Type Does Not Match File Content",
                f"The email part declares MIME type '{declared_mime}', but the decoded bytes are '{detected}' ({info['detected_description']}). MIME types are supplied by the sender and cannot be trusted. This mismatch can be used to bypass content filters that rely on declared types.",
                f"Attachment '{filename}' declares '{declared_mime}' but content signature indicates '{detected}' (first bytes {info['signature_hex'][:32]}).",
                "high",
                0.85,
                15,
                "Rely on the detected file type, quarantine the attachment, and investigate whether the sending infrastructure routinely mislabels attachments.",
                {
                    "declared_mime_type": declared_mime,
                    "expected_detected_types": sorted(expected_mime),
                    "detected_file_type": detected,
                    "reason": "Declared MIME type is inconsistent with file content",
                    "reason_code": "mime_mismatch",
                },
            )

        archive_like = (ext in ARCHIVE_EXTS or detected in ARCHIVE_TYPES) and detected not in OOXML_TYPES
        if archive_like and ext not in EXECUTABLE_EXTS:
            add(
                "ATT_ARCHIVE",
                "Archive Attachment Present (Not Extracted)",
                "The attachment is an archive or compressed container. PhishLab lists metadata where safe but never extracts archives automatically, to prevent archive bombs and path traversal. The contents are unknown and should be handled in a sandbox.",
                f"Attachment '{filename}' is an archive (detected type '{detected}', extension '.{ext or '(none)'}'); archive entries were not extracted. SHA-256 {attachment['sha256']}.",
                "medium",
                0.7,
                6,
                "If the archive is unexpected, quarantine it. Inspect contents only in an isolated sandbox with resource limits.",
                {
                    "reason": "Archive container received as attachment",
                    "inspection": "not_extracted",
                    "reason_code": "archive_attachment",
                },
            )

        encrypted = extra.get("encrypted")
        if encrypted is True:
            add(
                "ATT_PASSWORD_PROTECTED_ARCHIVE",
                "Password-Protected or Encrypted Container",
                "The attachment appears to be encrypted or password-protected. Attackers use password-protected archives to prevent security gateways from inspecting the contents, then send the password in a separate message or in the email body. PhishLab did not attempt decryption.",
                f"Attachment '{filename}' contains encrypted content indicators (detected type '{detected}'). Encrypted contents were not inspected.",
                "medium",
                0.85,
                12,
                "Do not attempt to open the file on a workstation. Verify with the sender out-of-band and inspect only in a sandbox if the password is known and the business need is confirmed.",
                {"reason": "Encrypted content or archive entries detected", "reason_code": "encrypted_container"},
            )

        if ext in HTML_EXTS or detected in {"html", "svg"}:
            add(
                "ATT_HTML_ATTACHMENT",
                "HTML or SVG Attachment Could Host a Credential Phishing Page",
                "The attachment contains HTML or SVG markup. These files can render fake login forms, run script in a browser, or redirect to external sites when opened locally. PhishLab never renders attachments.",
                f"Attachment '{filename}' has type '{detected}' (HTML/SVG markup) and was not rendered.",
                "medium",
                0.82,
                10,
                "Do not open the attachment in a browser. Inspect its source as plain text in an isolated environment and block it if unexpected.",
                {"reason": "HTML/SVG attachment", "reason_code": "html_attachment"},
            )

        size_ratio = (attachment["size"] / total_email_size) if total_email_size > 0 else 0
        if attachment["size"] > 5 * 1024 * 1024 or (attachment["size"] > 1_000_000 and size_ratio > 0.75):
            add(
                "ATT_UNUSUAL_SIZE",
                "Unusually Large Attachment",
                "The attachment is large in absolute terms or makes up most of the message. Large unexpected attachments are sometimes used to overwhelm inspection or hide payloads, though normal business files can also be large.",
                f"Attachment '{filename}' is {attachment['size']} bytes ({size_ratio * 100:.1f}% of the {total_email_size}-byte message).",
                "low",
                0.85,
                3,
                "Confirm whether the recipient expected a file of this size from the sender before retrieving or opening it.",
                {
                    "file_size": attachment["size"],
                    "message_size": total_email_size,
                    "size_ratio": round(size_ratio, 2),
                    "reason": "Large attachment",
                    "reason_code": "large_attachment",
                },
            )

        if (extra.get("zip") or {}).get("archive_bomb_suspected"):
            notes.append(
                "Archive-bomb indicators present (entry count or uncompressed size ratio); contents were not extracted."
            )
            # Fold into archive finding evidence; do not create a separate inflated rule.
            for finding in findings:
                if finding["rule_id"] == "ATT_ARCHIVE":
                    finding["description"] += (
                        " The archive also shows archive-bomb indicators (many entries or a very high compression ratio)."
                    )
                    finding["evidence_json"]["archive_bomb_suspected"] = True

        risk_result = calculate_risk(findings)
        contributions = {b["ref"]: b["contribution"] for b in risk_result["breakdown"]}
        for index, finding in enumerate(findings):
            finding["risk_contribution"] = contributions.get(str(index), 0)
        risk_level = _risk_level(findings)
        record = {
            "filename": filename,
            "extension": ext,
            "mime_type": declared_mime,
            "detected_file_type": detected,
            "detected_description": info["detected_description"],
            "signature_hex": info["signature_hex"],
            "file_size": attachment["size"],
            "sha256": attachment["sha256"],
            "sha1": attachment["sha1"],
            "md5": attachment["md5"],
            "risk_level": risk_level,
            "risk_score": risk_result["score"],
            "macro_enabled": macro_indicator,
            "encrypted": encrypted,
            "double_extension": double_ext,
            "findings": findings,
            "finding_rule_ids": [f["rule_id"] for f in findings],
            "archive_entries": (extra.get("zip") or {}).get("entries"),
            "archive_encrypted": (extra.get("zip") or {}).get("encrypted"),
            "archive_bomb_suspected": bool((extra.get("zip") or {}).get("archive_bomb_suspected")),
            "entry_names_sample": (extra.get("zip") or {}).get("entry_names_sample", [])[:15],
            "inspection_notes": notes,
            "analysis_note": "Static metadata inspection only. The attachment was not executed, opened through the operating system, or automatically extracted.",
        }
        result_records.append(record)
        all_findings.extend(findings)

    return {
        "attachments": result_records,
        "findings": all_findings,
        "summary": {
            "total_attachments": len(result_records),
            "flagged_attachments": sum(1 for r in result_records if r["risk_level"] in {"medium", "high", "critical"}),
            "executables": sum(1 for r in result_records if "ATT_EXECUTABLE" in r["finding_rule_ids"]),
            "macros": sum(1 for r in result_records if r["macro_enabled"]),
        },
    }
