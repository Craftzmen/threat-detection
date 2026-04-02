"""Baseline behavioral modeling and anomaly scoring utilities (Phase 3)."""

from __future__ import annotations

import numpy as np
import pandas as pd


BASELINE_METRICS: dict[str, str] = {
    "login_count": "login_baseline",
    "file_access_count": "file_access_baseline",
    "email_count": "email_baseline",
    "http_activity_count": "http_baseline",
    "usb_usage_count": "usb_baseline",
    "total_data_transfer": "data_transfer_baseline",
}

DEVIATION_COLUMNS: dict[str, str] = {
    "login_count": "login_dev",
    "file_access_count": "file_access_dev",
    "email_count": "email_dev",
    "http_activity_count": "http_dev",
    "usb_usage_count": "usb_dev",
    "total_data_transfer": "data_transfer_dev",
}

AFTER_HOURS_BOOST_WEIGHT = 0.20


def create_user_baseline(df: pd.DataFrame, user_col: str) -> pd.DataFrame:
    """
    Create per-user baseline behavioral metrics using simple means.

    Args:
        df: Input DataFrame containing user-day activity metrics.
        user_col: Name of the user identifier column.

    Returns:
        DataFrame with one row per user and baseline metric columns.
    """
    baseline_columns = [user_col, *BASELINE_METRICS.values()]
    if df.empty or user_col not in df.columns:
        return pd.DataFrame(columns=baseline_columns)

    available_metrics = [column for column in BASELINE_METRICS if column in df.columns]
    if not available_metrics:
        return pd.DataFrame(columns=baseline_columns)

    work_df = df[[user_col, *available_metrics]].copy()
    work_df[user_col] = work_df[user_col].astype("string")
    work_df = work_df[work_df[user_col].notna()].copy()
    if work_df.empty:
        return pd.DataFrame(columns=baseline_columns)

    for metric in available_metrics:
        work_df[metric] = pd.to_numeric(work_df[metric], errors="coerce").fillna(0.0)

    baseline_df = (
        work_df.groupby(user_col, observed=True, sort=False)[available_metrics]
        .mean()
        .reset_index()
        .rename(columns={metric: BASELINE_METRICS[metric] for metric in available_metrics})
    )

    for baseline_metric in BASELINE_METRICS.values():
        if baseline_metric not in baseline_df.columns:
            baseline_df[baseline_metric] = np.nan

    return baseline_df[baseline_columns]


def calculate_deviation(df: pd.DataFrame, baseline_df: pd.DataFrame, user_col: str) -> pd.DataFrame:
    """
    Merge user baselines and compute absolute deviations per metric.

    Args:
        df: Input user-day metrics DataFrame.
        baseline_df: Per-user baseline DataFrame from `create_user_baseline`.
        user_col: Name of the user identifier column.

    Returns:
        DataFrame with baseline and deviation columns appended.
    """
    df_out = df.copy()
    for deviation_col in DEVIATION_COLUMNS.values():
        if deviation_col not in df_out.columns:
            df_out[deviation_col] = 0.0

    if df_out.empty or user_col not in df_out.columns:
        return df_out

    if baseline_df.empty or user_col not in baseline_df.columns:
        return df_out

    df_out[user_col] = df_out[user_col].astype("string")
    baseline_work = baseline_df.copy()
    baseline_work[user_col] = baseline_work[user_col].astype("string")

    df_out = df_out.merge(baseline_work, on=user_col, how="left")

    for metric, deviation_col in DEVIATION_COLUMNS.items():
        baseline_col = BASELINE_METRICS[metric]
        current_values = pd.to_numeric(df_out.get(metric, 0.0), errors="coerce").fillna(0.0)
        baseline_values = pd.to_numeric(df_out.get(baseline_col, 0.0), errors="coerce").fillna(0.0)
        df_out[deviation_col] = (current_values - baseline_values).abs()

    return df_out


def compute_anomaly_score(df: pd.DataFrame) -> pd.DataFrame:
    """
    Compute normalized anomaly score, apply after-hours boost, and add risk flags.

    Steps:
    - Sum deviation columns into raw score.
    - Min-max normalize to 0-100.
    - Apply 20% score boost for after-hours activity.
    - Assign temporary risk flags: low, medium, high.

    Args:
        df: Input DataFrame containing deviation columns.

    Returns:
        DataFrame with `anomaly_score` and `risk_flag` columns.
    """
    df_out = df.copy()
    if df_out.empty:
        df_out["anomaly_score"] = pd.Series(dtype="float64")
        df_out["risk_flag"] = pd.Series(dtype="string")
        return df_out

    deviation_cols = [column for column in DEVIATION_COLUMNS.values() if column in df_out.columns]
    if not deviation_cols:
        df_out["anomaly_score"] = 0.0
        df_out["risk_flag"] = "low"
        return df_out

    deviation_frame = df_out[deviation_cols].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    raw_score = deviation_frame.sum(axis=1)

    raw_min = float(raw_score.min())
    raw_max = float(raw_score.max())
    if raw_max == raw_min:
        normalized_score = pd.Series(0.0, index=df_out.index, dtype="float64")
    else:
        normalized_score = ((raw_score - raw_min) / (raw_max - raw_min)) * 100.0

    is_after_hours = pd.Series(False, index=df_out.index)
    if "is_after_hours" in df_out.columns:
        is_after_hours = pd.to_numeric(df_out["is_after_hours"], errors="coerce").fillna(0).astype(int).eq(1)
    elif "after_hours_count" in df_out.columns:
        is_after_hours = pd.to_numeric(df_out["after_hours_count"], errors="coerce").fillna(0).gt(0)

    boosted_score = normalized_score.where(~is_after_hours, normalized_score * (1.0 + AFTER_HOURS_BOOST_WEIGHT))
    boosted_score = boosted_score.clip(lower=0.0, upper=100.0)

    df_out["anomaly_score"] = boosted_score.round(2)
    df_out["risk_flag"] = np.select(
        [
            df_out["anomaly_score"] < 30,
            df_out["anomaly_score"] <= 70,
        ],
        ["low", "medium"],
        default="high",
    )
    df_out["risk_flag"] = df_out["risk_flag"].astype("string")

    return df_out
