"""Restricted filesystem storage for uploaded artifacts and generated reports.

Files live outside any static web root and are addressed by opaque references
stored in the database. All references are validated to stay inside the
configured storage roots. Uploaded artifacts are never served as static files.
"""

from __future__ import annotations

import os
import re
import uuid
from pathlib import Path

from app.core.config import settings


class ArtifactStorage:
    def __init__(self, artifact_root: Path | None = None, report_root: Path | None = None):
        self.artifact_root = Path(artifact_root or settings.artifact_dir).resolve()
        self.report_root = Path(report_root or settings.report_dir).resolve()
        self.artifact_root.mkdir(parents=True, exist_ok=True)
        self.report_root.mkdir(parents=True, exist_ok=True)
        for directory in (self.artifact_root, self.report_root):
            try:
                os.chmod(directory, 0o700)
            except OSError:  # pragma: no cover - Windows ACLs may not map to POSIX modes
                pass

    def _resolve(self, root: Path, reference: str) -> Path:
        if not reference or "\x00" in reference:
            raise ValueError("Invalid storage reference")
        candidate = (root / reference).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            raise ValueError("Storage reference escapes storage root") from exc
        return candidate

    def save_email(self, data: bytes, sha256_hex: str) -> str:
        reference = f"{sha256_hex[:2]}/{sha256_hex}.eml"
        target = self._resolve(self.artifact_root, reference)
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(target.parent, 0o700)
        except OSError:  # pragma: no cover
            pass
        if not target.exists():
            temp = target.with_name(target.name + f".{uuid.uuid4().hex}.tmp")
            temp.write_bytes(data)
            try:
                os.chmod(temp, 0o600)
            except OSError:  # pragma: no cover
                pass
            os.replace(temp, target)
        return reference

    def read_email(self, reference: str) -> bytes:
        target = self._resolve(self.artifact_root, reference)
        if not target.is_file():
            raise FileNotFoundError("Stored email artifact is missing")
        return target.read_bytes()

    def delete_email(self, reference: str) -> None:
        try:
            target = self._resolve(self.artifact_root, reference)
        except ValueError:
            return
        if target.is_file():
            try:
                target.unlink()
            except OSError:  # pragma: no cover
                pass

    def save_report(self, report_id: uuid.UUID, data: bytes, extension: str = "pdf") -> str:
        extension = re.sub(r"[^a-z0-9]", "", extension.lower()) or "bin"
        reference = f"{report_id}.{extension}"
        target = self._resolve(self.report_root, reference)
        target.write_bytes(data)
        try:
            os.chmod(target, 0o600)
        except OSError:  # pragma: no cover
            pass
        return reference

    def read_report(self, reference: str) -> bytes:
        target = self._resolve(self.report_root, reference)
        if not target.is_file():
            raise FileNotFoundError("Generated report file is missing")
        return target.read_bytes()

    def delete_report(self, reference: str) -> None:
        try:
            target = self._resolve(self.report_root, reference)
        except ValueError:
            return
        if target.is_file():
            try:
                target.unlink()
            except OSError:  # pragma: no cover
                pass


_storage: ArtifactStorage | None = None


def get_storage() -> ArtifactStorage:
    global _storage
    if _storage is None:
        _storage = ArtifactStorage()
    return _storage


def reset_storage() -> None:
    """Test helper to rebuild storage after changing configured directories."""
    global _storage
    _storage = None
