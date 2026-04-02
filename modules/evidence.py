"""Forensic evidence collection and tamper verification utilities."""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import pandas as pd

from utils.hashing import generate_sha256
from utils.logger import Logger


logger = Logger(__name__)
_SNAPSHOT_INDEX_ATTR = "_evidence_snapshot_index"
_SNAPSHOT_DATE_SERIES_ATTR = "_evidence_snapshot_date_series"



def _normalize_user_id(value: Any) -> str:
    """Normalize user identifiers to stable string keys."""
    if pd.isna(value):
        return ""
    return str(value).strip()



def _first_existing_column(df: pd.DataFrame, candidates: tuple[str, ...]) -> str | None:
    """Return the first existing column from a candidate list."""
    for column in candidates:
        if column in df.columns:
            return column
    return None



def _to_iso_timestamp(value: Any) -> str:
    """Convert supported date/time values into an ISO 8601 string."""
    if pd.isna(value):
        return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"

    if isinstance(value, pd.Timestamp):
        return value.to_pydatetime().replace(microsecond=0).isoformat()

    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            return str(value)

    text = str(value).strip()
    if not text:
        return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"

    parsed = pd.to_datetime(text, errors="coerce")
    if pd.notna(parsed):
        return parsed.to_pydatetime().replace(microsecond=0).isoformat()

    return text



def _to_date_key(value: Any) -> str:
    """Convert value into a YYYY-MM-DD key for daily snapshot filtering."""
    if pd.isna(value):
        return ""

    if isinstance(value, pd.Timestamp):
        return value.date().isoformat()

    if hasattr(value, "date"):
        try:
            return value.date().isoformat()
        except Exception:
            pass

    parsed = pd.to_datetime(value, errors="coerce")
    if pd.notna(parsed):
        return parsed.date().isoformat()

    return str(value)



def _sanitize_for_json(value: Any) -> Any:
    """Recursively sanitize values so JSON serialization is lossless and stable."""
    if isinstance(value, dict):
        return {str(key): _sanitize_for_json(item) for key, item in value.items()}

    if isinstance(value, list):
        return [_sanitize_for_json(item) for item in value]

    if hasattr(value, "item"):
        try:
            return value.item()
        except Exception:
            pass

    if pd.isna(value):
        return None

    if isinstance(value, pd.Timestamp):
        return value.to_pydatetime().isoformat()

    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            return str(value)

    return value


def _prepare_snapshot_index(full_df: pd.DataFrame) -> None:
    """Cache a user-day row index map in DataFrame attrs for fast lookups."""
    if "user_id" not in full_df.columns:
        full_df.attrs[_SNAPSHOT_INDEX_ATTR] = {}
        full_df.attrs[_SNAPSHOT_DATE_SERIES_ATTR] = pd.Series(dtype="string")
        return

    date_col = _first_existing_column(
        full_df,
        ("date", "timestamp", "datetime", "created_at", "updated_at", "time"),
    )
    if not date_col:
        full_df.attrs[_SNAPSHOT_INDEX_ATTR] = {}
        full_df.attrs[_SNAPSHOT_DATE_SERIES_ATTR] = pd.Series(dtype="string")
        return

    date_series = pd.to_datetime(full_df[date_col], errors="coerce").dt.date.astype("string")
    user_series = full_df["user_id"].map(_normalize_user_id)

    work = pd.DataFrame({"user_id": user_series, "date_key": date_series}, index=full_df.index)
    work = work[work["user_id"].notna() & work["date_key"].notna()]
    work = work[work["user_id"].astype("string").str.len().gt(0)]

    if work.empty:
        full_df.attrs[_SNAPSHOT_INDEX_ATTR] = {}
        full_df.attrs[_SNAPSHOT_DATE_SERIES_ATTR] = date_series
        return

    grouped = work.groupby(["user_id", "date_key"], observed=True, sort=False).groups
    snapshot_index = {key: list(indexes) for key, indexes in grouped.items()}

    full_df.attrs[_SNAPSHOT_INDEX_ATTR] = snapshot_index
    full_df.attrs[_SNAPSHOT_DATE_SERIES_ATTR] = date_series



def _build_activity_snapshot(alert_row: pd.Series, full_df: pd.DataFrame) -> dict[str, Any]:
    """Build user-day activity snapshot for forensic evidence."""
    user_id = _normalize_user_id(alert_row.get("user_id"))
    date_source = alert_row.get("date", alert_row.get("timestamp"))
    date_key = _to_date_key(date_source)

    if not user_id or not date_key:
        return {
            "user_id": user_id,
            "date": date_key,
            "row_count": 0,
            "rows": [],
        }

    if "user_id" not in full_df.columns:
        return {
            "user_id": user_id,
            "date": date_key,
            "row_count": 0,
            "rows": [],
        }

    cached_index = full_df.attrs.get(_SNAPSHOT_INDEX_ATTR)
    if isinstance(cached_index, dict):
        day_indexes = cached_index.get((user_id, date_key), [])
        day_rows = full_df.loc[day_indexes].copy() if day_indexes else full_df.head(0).copy()
    else:
        date_col = _first_existing_column(
            full_df,
            ("date", "timestamp", "datetime", "created_at", "updated_at", "time"),
        )

        if not date_col:
            user_series = full_df["user_id"].map(_normalize_user_id)
            day_rows = full_df.loc[user_series == user_id].copy()
        else:
            date_series = pd.to_datetime(full_df[date_col], errors="coerce").dt.date.astype("string")
            user_mask = full_df["user_id"].map(_normalize_user_id) == user_id
            date_mask = date_series == date_key
            day_rows = full_df.loc[user_mask & date_mask].copy()

    day_rows = day_rows.reset_index(drop=True)
    records = day_rows.to_dict(orient="records")

    return {
        "user_id": user_id,
        "date": date_key,
        "row_count": len(records),
        "rows": _sanitize_for_json(records),
    }



def collect_evidence(alert_row: pd.Series, full_df: pd.DataFrame) -> dict[str, Any]:
    """Collect forensic evidence for one alert and attach integrity hash."""
    alert_id = str(alert_row.get("alert_id", "")).strip() or str(uuid4())
    user_id = _normalize_user_id(alert_row.get("user_id")) or "unknown"

    timestamp_source = alert_row.get("timestamp", alert_row.get("date"))
    risk_score = pd.to_numeric(alert_row.get("final_risk_score"), errors="coerce")

    evidence: dict[str, Any] = {
        "alert_id": alert_id,
        "user_id": user_id,
        "timestamp": _to_iso_timestamp(timestamp_source),
        "risk_score": float(risk_score) if pd.notna(risk_score) else None,
        "risk_level": str(alert_row.get("final_risk_level", "unknown")),
        "violations": str(alert_row.get("violation_summary", "")),
        "activity_snapshot": _build_activity_snapshot(alert_row, full_df),
    }

    evidence_hash = generate_sha256(evidence)
    evidence["hash"] = evidence_hash
    return evidence



def save_evidence(evidence: dict, output_dir: str) -> None:
    """Persist one evidence record to disk without overwriting existing files."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    alert_id = str(evidence.get("alert_id", "")).strip()
    if not alert_id:
        raise ValueError("Evidence is missing alert_id")

    file_path = output_path / f"evidence_{alert_id}.json"
    if file_path.exists():
        raise FileExistsError(f"Evidence file already exists: {file_path}")

    with file_path.open("w", encoding="utf-8") as handle:
        json.dump(_sanitize_for_json(evidence), handle, indent=2, sort_keys=False, ensure_ascii=True)



def process_all_alerts(alerts_df: pd.DataFrame, full_df: pd.DataFrame, output_dir: str) -> dict[str, int]:
    """Generate and save forensic evidence for all alert rows.

    Returns:
        Dictionary with processing counters:
        - ``saved``: number of newly created evidence files
        - ``skipped``: number of alerts skipped because evidence file already exists
        - ``processed``: total number of alert rows attempted
    """
    if alerts_df.empty:
        logger.info("No alerts found. Evidence generation skipped.")
        return {"saved": 0, "skipped": 0, "processed": 0}

    required_cols = {"user_id", "final_risk_score", "final_risk_level", "violation_summary", "date"}
    missing = sorted(column for column in required_cols if column not in alerts_df.columns)
    if missing:
        logger.warning(f"Cannot process evidence. Missing alert columns: {', '.join(missing)}")
        return {"saved": 0, "skipped": 0, "processed": 0}

    _prepare_snapshot_index(full_df)

    processed = 0
    skipped = 0
    for alert_row in alerts_df.itertuples(index=False):
        alert_series = pd.Series(alert_row._asdict())
        evidence = collect_evidence(alert_series, full_df)
        try:
            save_evidence(evidence, output_dir)
            processed += 1
        except FileExistsError:
            skipped += 1
            logger.warning(f"Skipped existing evidence file for alert_id={evidence.get('alert_id')}")

    logger.info(f"Evidence processing complete. saved={processed}, skipped={skipped}")
    return {"saved": processed, "skipped": skipped, "processed": len(alerts_df)}



def verify_evidence(file_path: str) -> bool:
    """Verify if an evidence JSON file has not been tampered with."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return False

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False

    stored_hash = str(payload.get("hash", ""))
    if not stored_hash:
        return False

    evidence_without_hash = dict(payload)
    evidence_without_hash.pop("hash", None)

    computed_hash = generate_sha256(evidence_without_hash)
    return computed_hash == stored_hash


def verify_evidence_directory(evidence_dir: str) -> dict[str, Any]:
    """Verify all evidence JSON files in a directory and return an integrity report."""
    root = Path(evidence_dir)
    if not root.exists() or not root.is_dir():
        return {
            "directory": str(root),
            "total_files": 0,
            "valid_files": 0,
            "invalid_files": 0,
            "is_clean": True,
            "invalid_file_paths": [],
        }

    evidence_files = sorted(path for path in root.glob("evidence_*.json") if path.is_file())
    invalid_file_paths: list[str] = []

    for evidence_file in evidence_files:
        if not verify_evidence(str(evidence_file)):
            invalid_file_paths.append(str(evidence_file))

    total_files = len(evidence_files)
    invalid_files = len(invalid_file_paths)
    valid_files = total_files - invalid_files

    return {
        "directory": str(root),
        "total_files": total_files,
        "valid_files": valid_files,
        "invalid_files": invalid_files,
        "is_clean": invalid_files == 0,
        "invalid_file_paths": invalid_file_paths,
    }
