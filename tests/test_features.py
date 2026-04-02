"""Tests for feature engineering utilities."""

from __future__ import annotations

import pandas as pd

from modules.features import compute_daily_user_metrics, compute_data_transfer, extract_time_features


def test_extract_time_features_handles_empty_dataframe() -> None:
    """`extract_time_features` should add expected columns on empty input."""
    df = pd.DataFrame(columns=["user_id", "timestamp"])

    result = extract_time_features(df, timestamp_col="timestamp")

    assert set(["hour", "weekday", "is_weekend", "is_after_hours"]).issubset(result.columns)
    assert result.empty


def test_extract_time_features_adds_hour_weekday_after_hours() -> None:
    """`extract_time_features` should derive hour, weekday, and after-hours flags."""
    df = pd.DataFrame(
        {
            "user_id": ["U001", "U001"],
            "timestamp": ["2026-04-01 08:00:00", "2026-04-01 14:00:00"],
        }
    )

    result = extract_time_features(df, timestamp_col="timestamp")

    assert set(["hour", "weekday", "is_after_hours"]).issubset(result.columns)
    assert int(result.iloc[0]["hour"]) == 8
    assert int(result.iloc[0]["is_after_hours"]) == 1
    assert int(result.iloc[1]["is_after_hours"]) == 0


def test_compute_daily_metrics_and_data_transfer_core_columns() -> None:
    """Daily metrics and transfer calculation should produce expected feature columns."""
    df = pd.DataFrame(
        {
            "user_id": ["U001", "U001", "U002"],
            "timestamp": ["2026-04-01 09:00:00", "2026-04-01 10:00:00", "2026-04-01 11:00:00"],
            "logon_type": ["interactive", "interactive", "remote"],
            "ip_address": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
            "device": ["PC-1", "PC-2", "PC-3"],
            "timestamp_4": ["2026-04-01 09:00:00", "2026-04-01 10:00:00", "2026-04-01 11:00:00"],
            "file_size_kb": [100, 250, 80],
            "is_after_hours": [0, 0, 0],
        }
    )
    df = extract_time_features(df, timestamp_col="timestamp")

    metrics = compute_daily_user_metrics(df, user_col="user_id", timestamp_col="timestamp")
    with_transfer = compute_data_transfer(metrics)

    assert set(["login_count", "after_hours_count"]).issubset(metrics.columns)
    assert "total_data_transfer" in with_transfer.columns
