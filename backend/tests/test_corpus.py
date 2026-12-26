"""The synthetic corpus must satisfy the expectations declared in manifest.json."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.services.analysis.orchestrator import analyze_email_raw

BAND_ORDER = ["informational", "low", "medium", "high", "critical"]


def _manifest(samples_dir: Path) -> dict:
    return json.loads((samples_dir / "manifest.json").read_text(encoding="utf-8"))


def test_corpus_has_at_least_fifteen_synthetic_samples(samples_dir: Path) -> None:
    manifest = _manifest(samples_dir)
    assert manifest["count"] >= 15
    assert len(manifest["samples"]) == manifest["count"]
    for entry in manifest["samples"]:
        assert entry["synthetic"] is True
        assert (samples_dir / "eml" / entry["file"]).is_file()


@pytest.mark.parametrize(
    ("index", "entry"),
    list(enumerate(_manifest(Path(__file__).resolve().parents[2] / "samples")["samples"])),
    ids=lambda value: value["file"] if isinstance(value, dict) else f"case-{value}",
)
def test_sample_matches_manifest_expectations(samples_dir: Path, index: int, entry: dict) -> None:
    raw = (samples_dir / "eml" / entry["file"]).read_bytes()
    analysis = analyze_email_raw(raw)
    expected = entry["expected"]
    score = analysis["risk"]["score"]
    severity = analysis["risk"]["severity"]
    assert 0 <= score <= 100
    assert BAND_ORDER.index(expected["min_band"]) <= BAND_ORDER.index(severity) <= BAND_ORDER.index(
        expected["max_band"]
    ), f"{entry['file']}: score {score} ({severity}) not in [{expected['min_band']}, {expected['max_band']}]"
    rule_ids = {finding["rule_id"] for finding in analysis["findings"]}
    assert set(expected.get("must_include", [])) <= rule_ids, f"{entry['file']}: missing {expected['must_include']} - {rule_ids}"
    # Every finding must be explainable and each rule may contribute at most once.
    counted_rules = [entry_["rule_id"] for entry_ in analysis["risk"]["breakdown"]]
    assert len(counted_rules) == len(set(counted_rules))
    for finding in analysis["findings"]:
        assert finding["description"]
        assert finding["evidence"]
        assert finding["recommended_action"]
        assert finding["confidence"] >= 0
        assert finding["rule_id"] != ""


def test_sample_scores_are_deterministic(samples_dir: Path) -> None:
    raw = (samples_dir / "eml" / "04-microsoft-credential-phish.eml").read_bytes()
    first = analyze_email_raw(raw)
    second = analyze_email_raw(raw)
    assert first["risk"]["score"] == second["risk"]["score"]
    assert [f["rule_id"] for f in first["findings"]] == [f["rule_id"] for f in second["findings"]]
