"""Tests for preprocessing utilities."""

from __future__ import annotations

import pandas as pd
import pytest

from modules.preprocessing import clean_data, merge_datasets, sort_by_timestamp


def test_merge_datasets_empty_input_raises() -> None:
    """`merge_datasets` should reject empty input lists."""
    with pytest.raises(ValueError):
        merge_datasets([], key="user_id")


def test_clean_data_normalizes_columns_and_handles_missing_values() -> None:
    """`clean_data` should normalize names and fill missing values."""
    df = pd.DataFrame(
        {
            "User ID": ["U001", "U002"],
            "Timestamp": ["2026-04-01 09:00:00", "2026-04-01 10:00:00"],
            "Score": [1.0, None],
            "Department": [None, "IT"],
        }
    )

    cleaned = clean_data(df)

    assert set(["user_id", "timestamp", "score", "department"]).issubset(cleaned.columns)
    assert cleaned["score"].isna().sum() == 0
    assert cleaned["department"].isna().sum() == 0


def test_sort_by_timestamp_core_functionality() -> None:
    """`sort_by_timestamp` should order rows chronologically."""
    df = pd.DataFrame(
        {
            "user_id": ["U001", "U001"],
            "timestamp": ["2026-04-01 12:00:00", "2026-04-01 09:00:00"],
        }
    )

    sorted_df = sort_by_timestamp(df)

    assert pd.to_datetime(sorted_df.iloc[0]["timestamp"]).hour == 9
    assert pd.to_datetime(sorted_df.iloc[1]["timestamp"]).hour == 12
