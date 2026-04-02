"""Tests for behavior modeling utilities."""

from __future__ import annotations

import pandas as pd

from modules.behavior import calculate_deviation, compute_anomaly_score, create_user_baseline


def test_create_user_baseline_handles_empty_dataframe() -> None:
    """`create_user_baseline` should return an empty baseline frame with expected columns."""
    baseline = create_user_baseline(pd.DataFrame(), user_col="user_id")

    assert baseline.empty
    assert "user_id" in baseline.columns


def test_calculate_deviation_and_anomaly_score_core_functionality() -> None:
    """Deviation and anomaly score should be generated and numeric."""
    df = pd.DataFrame(
        {
            "user_id": ["U001", "U001", "U002"],
            "login_count": [5, 8, 30],
            "file_access_count": [20, 25, 300],
            "email_count": [2, 3, 5],
            "http_activity_count": [10, 12, 100],
            "usb_usage_count": [0, 1, 6],
            "total_data_transfer": [100.0, 200.0, 90000.0],
            "is_after_hours": [0, 1, 1],
        }
    )

    baseline = create_user_baseline(df, user_col="user_id")
    with_dev = calculate_deviation(df, baseline, user_col="user_id")
    scored = compute_anomaly_score(with_dev)

    assert "anomaly_score" in scored.columns
    assert pd.api.types.is_numeric_dtype(scored["anomaly_score"])
    assert scored["anomaly_score"].between(0, 100).all()
    assert "risk_flag" in scored.columns


def test_compute_anomaly_score_handles_missing_deviation_columns() -> None:
    """`compute_anomaly_score` should safely fall back when deviation columns are absent."""
    df = pd.DataFrame({"user_id": ["U001"]})

    scored = compute_anomaly_score(df)

    assert "anomaly_score" in scored.columns
    assert float(scored.iloc[0]["anomaly_score"]) == 0.0
