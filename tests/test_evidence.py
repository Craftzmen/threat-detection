"""Tests for forensic evidence collection and integrity verification."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from modules.evidence import collect_evidence, process_all_alerts, verify_evidence, verify_evidence_directory
from utils.hashing import generate_sha256


def _mock_alerts_df() -> pd.DataFrame:
    """Build a minimal alerts DataFrame for evidence tests."""
    return pd.DataFrame(
        [
            {
                "alert_id": "alert-001",
                "user_id": "U001",
                "final_risk_score": 92.5,
                "final_risk_level": "high",
                "violation_summary": "after_hours_login; usb_spike",
                "date": "2026-04-01",
            }
        ]
    )


def _mock_full_df() -> pd.DataFrame:
    """Build a minimal full activity DataFrame for snapshot extraction."""
    return pd.DataFrame(
        [
            {"user_id": "U001", "date": "2026-04-01", "event": "logon", "device": "PC-1"},
            {"user_id": "U001", "date": "2026-04-01", "event": "usb", "device": "PC-1"},
            {"user_id": "U001", "date": "2026-04-02", "event": "email", "device": "PC-2"},
            {"user_id": "U002", "date": "2026-04-01", "event": "http", "device": "PC-3"},
        ]
    )


def test_collect_evidence_contains_hash_and_snapshot() -> None:
    """Collected evidence should include stable hash and activity snapshot."""
    alerts_df = _mock_alerts_df()
    full_df = _mock_full_df()

    evidence = collect_evidence(alerts_df.iloc[0], full_df)

    assert evidence["alert_id"] == "alert-001"
    assert evidence["user_id"] == "U001"
    assert evidence["risk_score"] == 92.5
    assert evidence["risk_level"] == "high"
    assert "hash" in evidence

    snapshot = evidence["activity_snapshot"]
    assert snapshot["user_id"] == "U001"
    assert snapshot["date"] == "2026-04-01"
    assert snapshot["row_count"] == 2
    assert len(snapshot["rows"]) == 2

    expected_hash = generate_sha256({key: value for key, value in evidence.items() if key != "hash"})
    assert evidence["hash"] == expected_hash


def test_process_all_alerts_creates_json_with_hash(tmp_path) -> None:
    """Processing alerts should create evidence JSON files with valid hashes."""
    alerts_df = _mock_alerts_df()
    full_df = _mock_full_df()

    report = process_all_alerts(alerts_df, full_df, str(tmp_path))
    evidence_path = Path(tmp_path) / "evidence_alert-001.json"

    assert report["saved"] == 1
    assert report["processed"] == 1
    assert evidence_path.exists()
    assert verify_evidence(str(evidence_path)) is True

    payload = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert "hash" in payload
    assert payload["alert_id"] == "alert-001"


def test_process_all_alerts_handles_empty_dataframe(tmp_path) -> None:
    """Empty alerts DataFrame should produce no evidence files."""
    alerts_df = pd.DataFrame(columns=_mock_alerts_df().columns)
    report = process_all_alerts(alerts_df, _mock_full_df(), str(tmp_path))

    assert report == {"saved": 0, "skipped": 0, "processed": 0}
    assert list(Path(tmp_path).glob("*.json")) == []


def test_verify_evidence_directory_detects_tampering(tmp_path) -> None:
    """Tampered evidence files should be reported as invalid."""
    alerts_df = _mock_alerts_df()
    full_df = _mock_full_df()
    process_all_alerts(alerts_df, full_df, str(tmp_path))

    evidence_path = Path(tmp_path) / "evidence_alert-001.json"
    payload = json.loads(evidence_path.read_text(encoding="utf-8"))
    payload["risk_score"] = 1.0
    evidence_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    report = verify_evidence_directory(str(tmp_path))
    assert report["total_files"] == 1
    assert report["valid_files"] == 0
    assert report["invalid_files"] == 1
    assert report["is_clean"] is False


def test_verify_evidence_directory_handles_missing_directory() -> None:
    """Missing evidence directories should return a clean empty report."""
    report = verify_evidence_directory("/tmp/non-existent-evidence-dir-for-tests")

    assert report["total_files"] == 0
    assert report["valid_files"] == 0
    assert report["invalid_files"] == 0
    assert report["is_clean"] is True
