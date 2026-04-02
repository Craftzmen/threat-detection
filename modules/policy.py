"""Rule-based policy engine utilities for violation detection (Phase 4)."""

from __future__ import annotations

from typing import Any

import pandas as pd


PolicyDict = dict[str, Any]


def get_default_policies() -> PolicyDict:
    """
    Return configurable default company policy thresholds.

    Returns:
        Dictionary containing policy thresholds and options.
    """
    return {
        "max_login_per_day": 25,
        "max_file_access_per_day": 200,
        "max_usb_usage_per_day": 5,
        "max_data_transfer_per_day": 51200.0,
        "allowed_work_hours": (9, 17),
        "restricted_departments_for_usb": [],
        "violation_weights": {
            "login_violation": 10,
            "file_access_violation": 15,
            "usb_violation": 20,
            "data_transfer_violation": 25,
            "after_hours_violation": 10,
            "department_violation": 20,
        },
    }


def evaluate_policy_violations(df: pd.DataFrame, policies: PolicyDict) -> pd.DataFrame:
    """
    Evaluate policy violations using vectorized operations.

    Rules checked per row:
    - Excessive logins, file access, USB usage, and data transfer
    - After-hours activity
    - Optional department USB restriction

    Args:
        df: Input activity DataFrame.
        policies: Policy configuration dictionary.

    Returns:
        DataFrame with boolean violation flags and violation summary.
    """
    df_out = df.copy()
    weights = _resolve_violation_weights(policies.get("violation_weights"))

    if df_out.empty:
        for column in _violation_columns():
            df_out[column] = pd.Series(dtype="boolean")
        df_out["violation_summary"] = pd.Series(dtype="string")
        df_out.attrs["policy_violation_weights"] = weights
        return df_out

    max_login = _to_float(policies.get("max_login_per_day"), default=25.0)
    max_file_access = _to_float(policies.get("max_file_access_per_day"), default=200.0)
    max_usb = _to_float(policies.get("max_usb_usage_per_day"), default=5.0)
    max_transfer = _to_float(policies.get("max_data_transfer_per_day"), default=51200.0)

    login_count = _numeric_column(df_out, "login_count")
    file_access_count = _numeric_column(df_out, "file_access_count")
    usb_usage_count = _numeric_column(df_out, "usb_usage_count")
    total_data_transfer = _numeric_column(df_out, "total_data_transfer")

    df_out["login_violation"] = login_count.gt(max_login)
    df_out["file_access_violation"] = file_access_count.gt(max_file_access)
    df_out["usb_violation"] = usb_usage_count.gt(max_usb)
    df_out["data_transfer_violation"] = total_data_transfer.gt(max_transfer)

    if "is_after_hours" in df_out.columns:
        after_hours = pd.to_numeric(df_out["is_after_hours"], errors="coerce").fillna(0).astype(int).eq(1)
    else:
        start_hour, end_hour = _allowed_hours(policies.get("allowed_work_hours"))
        hour = _numeric_column(df_out, "hour")
        after_hours = hour.lt(start_hour) | hour.gt(end_hour)
    df_out["after_hours_violation"] = after_hours

    restricted_departments = {
        str(department).strip().lower()
        for department in policies.get("restricted_departments_for_usb", [])
        if str(department).strip()
    }
    if restricted_departments and "department" in df_out.columns:
        department = df_out["department"].astype("string").str.strip().str.lower()
        is_restricted = department.isin(restricted_departments)
        df_out["department_violation"] = is_restricted & usb_usage_count.gt(0)
    else:
        df_out["department_violation"] = False

    for column in _violation_columns():
        df_out[column] = df_out[column].fillna(False).astype(bool)

    df_out["violation_summary"] = _build_violation_summary(df_out)
    df_out.attrs["policy_violation_weights"] = weights
    return df_out


def compute_policy_risk_score(df: pd.DataFrame) -> pd.DataFrame:
    """
    Compute weighted and normalized policy risk score from violation flags.

    The score is normalized to a 0-100 scale using the maximum possible
    weighted sum for available violation columns.

    Args:
        df: DataFrame containing violation columns.

    Returns:
        DataFrame with policy_risk_score column.
    """
    df_out = df.copy()

    if df_out.empty:
        df_out["policy_risk_score"] = pd.Series(dtype="float64")
        if "violation_summary" not in df_out.columns:
            df_out["violation_summary"] = pd.Series(dtype="string")
        return df_out

    default_weights = _resolve_violation_weights(df_out.attrs.get("policy_violation_weights"))

    available_flags = [column for column in default_weights if column in df_out.columns]
    if not available_flags:
        df_out["policy_risk_score"] = 0.0
        if "violation_summary" not in df_out.columns:
            df_out["violation_summary"] = ""
        return df_out

    weighted_sum = pd.Series(0.0, index=df_out.index, dtype="float64")
    max_possible_score = 0.0

    for column in available_flags:
        weight = float(default_weights[column])
        flag = df_out[column].fillna(False).astype(bool).astype(int)
        weighted_sum = weighted_sum.add(flag * weight, fill_value=0)
        max_possible_score += weight

    if max_possible_score <= 0:
        df_out["policy_risk_score"] = 0.0
    else:
        df_out["policy_risk_score"] = ((weighted_sum / max_possible_score) * 100.0).clip(0.0, 100.0).round(2)

    if "violation_summary" not in df_out.columns:
        df_out["violation_summary"] = _build_violation_summary(df_out)

    return df_out


def _violation_columns() -> list[str]:
    """Return the canonical policy violation column names."""
    return [
        "login_violation",
        "file_access_violation",
        "usb_violation",
        "data_transfer_violation",
        "after_hours_violation",
        "department_violation",
    ]


def _numeric_column(df: pd.DataFrame, column: str) -> pd.Series:
    """Return a numeric column as float, or a zero-filled fallback series."""
    if column not in df.columns:
        return pd.Series(0.0, index=df.index, dtype="float64")
    return pd.to_numeric(df[column], errors="coerce").fillna(0.0)


def _to_float(value: Any, default: float) -> float:
    """Safely parse a float value and fall back to default on failure."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _allowed_hours(value: Any) -> tuple[int, int]:
    """Parse allowed work hours tuple/list and return a safe fallback if invalid."""
    if isinstance(value, (tuple, list)) and len(value) == 2:
        try:
            start = int(value[0])
            end = int(value[1])
            return start, end
        except (TypeError, ValueError):
            return 9, 17
    return 9, 17


def _build_violation_summary(df: pd.DataFrame) -> pd.Series:
    """Build comma-separated summary text of triggered violation flags."""
    columns = [column for column in _violation_columns() if column in df.columns]
    if not columns:
        return pd.Series("", index=df.index, dtype="string")

    bool_frame = df[columns].fillna(False).astype(bool)
    summary = bool_frame.dot(pd.Index(columns) + ", ").str.rstrip(", ").astype("string")
    return summary.fillna("")


def _resolve_violation_weights(raw_weights: Any) -> dict[str, float]:
    """Return validated violation weights, overlaying optional custom values."""
    default_weights: dict[str, float] = {
        "login_violation": 10.0,
        "file_access_violation": 15.0,
        "usb_violation": 20.0,
        "data_transfer_violation": 25.0,
        "after_hours_violation": 10.0,
        "department_violation": 20.0,
    }

    if not isinstance(raw_weights, dict):
        return default_weights

    resolved = default_weights.copy()
    for key, value in raw_weights.items():
        if key in resolved:
            resolved[key] = _to_float(value, default=resolved[key])
    return resolved