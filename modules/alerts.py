"""Alert generation and routing utilities for Insider Threat Detection (Phase 6)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from uuid import uuid4

import pandas as pd


_REQUIRED_ALERT_COLUMNS = [
    "user_id",
    "final_risk_score",
    "final_risk_level",
    "violation_summary",
    "date",
    "alert_id",
    "alert_level",
    "alert_message",
]


def generate_alerts(df: pd.DataFrame) -> pd.DataFrame:
    """Generate alerts for medium and high risk rows.

    Args:
        df: Input risk-scored DataFrame.

    Returns:
        DataFrame containing only medium/high risk records with alert metadata.
    """
    if df.empty:
        return pd.DataFrame(columns=_REQUIRED_ALERT_COLUMNS)

    required_input_columns = ["user_id", "final_risk_score", "final_risk_level"]
    missing_columns = [column for column in required_input_columns if column not in df.columns]
    if missing_columns:
        return pd.DataFrame(columns=_REQUIRED_ALERT_COLUMNS)

    alerts_df = df.copy()
    normalized_level = alerts_df["final_risk_level"].astype("string").str.strip().str.lower()
    alerts_df = alerts_df[normalized_level.isin(["medium", "high"])].copy()

    if alerts_df.empty:
        return pd.DataFrame(columns=_REQUIRED_ALERT_COLUMNS)

    alerts_df["alert_id"] = [str(uuid4()) for _ in range(len(alerts_df))]
    alerts_df["alert_level"] = alerts_df["final_risk_level"].astype("string").str.lower()
    alerts_df["alert_message"] = alerts_df.apply(_build_alert_message, axis=1)

    if "violation_summary" not in alerts_df.columns:
        alerts_df["violation_summary"] = ""
    if "date" not in alerts_df.columns:
        alerts_df["date"] = pd.NaT

    ordered_columns = [column for column in _REQUIRED_ALERT_COLUMNS if column in alerts_df.columns]
    remaining_columns = [column for column in alerts_df.columns if column not in ordered_columns]
    return alerts_df[ordered_columns + remaining_columns]


def save_alerts(df: pd.DataFrame, output_dir: str) -> None:
    """Persist alerts to timestamped CSV without overwriting existing files.

    Args:
        df: Alerts DataFrame.
        output_dir: Destination directory for saved alert files.
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"alerts_{timestamp}"
    file_path = output_path / f"{base_name}.csv"

    counter = 1
    while file_path.exists():
        file_path = output_path / f"{base_name}_{counter}.csv"
        counter += 1

    df_to_save = df.copy()
    if "date" in df_to_save.columns:
        df_to_save["date"] = df_to_save["date"].astype("string")

    df_to_save.to_csv(file_path, index=False)


def route_alert(alert_row: pd.Series) -> str:
    """Route alerts to a role based on risk severity.

    Args:
        alert_row: A single alert row.

    Returns:
        Assigned role name.
    """
    level = str(alert_row.get("alert_level", alert_row.get("final_risk_level", ""))).strip().lower()
    if level == "high":
        return "CISO"
    if level == "medium":
        return "Security Analyst"
    return "Unassigned"


def _build_alert_message(row: pd.Series) -> str:
    """Build a readable alert message for a single row."""
    user_id = row.get("user_id", "unknown")
    risk_level = str(row.get("final_risk_level", "unknown")).lower()
    risk_score = pd.to_numeric(row.get("final_risk_score"), errors="coerce")
    score_text = f"{risk_score:.2f}" if pd.notna(risk_score) else "N/A"
    return f"User {user_id} has {risk_level} risk with score {score_text}"
