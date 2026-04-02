"""Tests for data loading utilities."""

from __future__ import annotations

import pandas as pd

from modules.loader import load_all_logs, load_csv


def test_load_csv_handles_empty_dataframe(tmp_path) -> None:
    """`load_csv` should load header-only CSV files as empty DataFrames."""
    csv_path = tmp_path / "empty.csv"
    csv_path.write_text("user_id,timestamp\n", encoding="utf-8")

    df = load_csv(str(csv_path))

    assert df.empty
    assert list(df.columns) == ["user_id", "timestamp"]


def test_load_csv_expected_columns_exist(tmp_path) -> None:
    """`load_csv` should preserve expected CSV columns."""
    csv_path = tmp_path / "sample.csv"
    csv_path.write_text("user_id,timestamp,action\nU001,2026-04-01 10:00:00,logon\n", encoding="utf-8")

    df = load_csv(str(csv_path))

    assert set(["user_id", "timestamp", "action"]).issubset(df.columns)
    assert len(df) == 1


def test_load_all_logs_loads_csv_files_correctly(tmp_path) -> None:
    """`load_all_logs` should load all CSV files under the target directory."""
    (tmp_path / "logon.csv").write_text("user_id,timestamp\nU001,2026-04-01 09:00:00\n", encoding="utf-8")
    (tmp_path / "email.csv").write_text("user_id,timestamp,size_mb\nU001,2026-04-01 09:30:00,1.5\n", encoding="utf-8")

    logs = load_all_logs(str(tmp_path))

    assert "logon" in logs
    assert "email" in logs
    assert isinstance(logs["logon"], pd.DataFrame)
    assert logs["logon"].shape[0] == 1
