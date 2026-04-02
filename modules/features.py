"""Feature engineering utilities for Insider Threat Detection (Phase 2)."""

from __future__ import annotations

from typing import Iterable

import pandas as pd


def extract_time_features(df: pd.DataFrame, timestamp_col: str) -> pd.DataFrame:
    """
    Add time-based behavioral features from a timestamp column.

    Features added:
    - hour: integer hour (0-23)
    - weekday: integer day of week (0=Monday, 6=Sunday)
    - is_weekend: boolean flag for Saturday/Sunday
    - is_after_hours: 1 when hour < 9 or hour > 17, else 0

    Args:
        df: Input DataFrame.
        timestamp_col: Name of timestamp column to parse.

    Returns:
        DataFrame including added time features.
    """
    df_out = df.copy()

    if df_out.empty:
        if "hour" not in df_out.columns:
            df_out["hour"] = pd.Series(dtype="Int64")
        if "weekday" not in df_out.columns:
            df_out["weekday"] = pd.Series(dtype="Int64")
        if "is_weekend" not in df_out.columns:
            df_out["is_weekend"] = pd.Series(dtype="boolean")
        if "is_after_hours" not in df_out.columns:
            df_out["is_after_hours"] = pd.Series(dtype="int8")
        return df_out

    if timestamp_col not in df_out.columns:
        return df_out

    if not pd.api.types.is_datetime64_any_dtype(df_out[timestamp_col]):
        df_out[timestamp_col] = pd.to_datetime(df_out[timestamp_col], errors="coerce")

    hours = df_out[timestamp_col].dt.hour.astype("Int64")
    weekdays = df_out[timestamp_col].dt.weekday.astype("Int64")

    df_out["hour"] = hours
    df_out["weekday"] = weekdays
    df_out["is_weekend"] = weekdays.isin([5, 6]).astype("boolean")
    df_out["is_after_hours"] = ((hours < 9) | (hours > 17)).fillna(False).astype("int8")

    return df_out


def compute_daily_user_metrics(
    df: pd.DataFrame,
    user_col: str,
    timestamp_col: str,
) -> pd.DataFrame:
    """
    Aggregate daily user activity counts using vectorized operations.

    Metrics created per user and date:
    - login_count
    - file_access_count
    - email_count
    - http_activity_count
    - usb_usage_count
    - after_hours_count

    Args:
        df: Input DataFrame containing activity-level records.
        user_col: Name of user identifier column.
        timestamp_col: Name of timestamp column used to derive date.

    Returns:
        Aggregated DataFrame at user-day level.
    """
    output_columns = [
        user_col,
        "date",
        "login_count",
        "file_access_count",
        "email_count",
        "http_activity_count",
        "usb_usage_count",
        "after_hours_count",
    ]

    if df.empty or user_col not in df.columns or timestamp_col not in df.columns:
        return pd.DataFrame(columns=output_columns)

    df_work = df.copy()
    if not pd.api.types.is_datetime64_any_dtype(df_work[timestamp_col]):
        df_work[timestamp_col] = pd.to_datetime(df_work[timestamp_col], errors="coerce")

    df_work = df_work[df_work[user_col].notna() & df_work[timestamp_col].notna()].copy()
    if df_work.empty:
        return pd.DataFrame(columns=output_columns)

    df_work["date"] = df_work[timestamp_col].dt.date

    # Event signatures use source-specific fields and deduplication to avoid overcounting.
    event_columns: dict[str, tuple[str, ...]] = {
        "login_count": ("logon_type", "ip_address", "device", "timestamp_4"),
        "file_access_count": ("file_path", "file_size_kb", "action", "timestamp_2"),
        "email_count": ("recipients", "has_attachment", "size_mb", "timestamp"),
        "http_activity_count": ("url", "bytes_sent", "bytes_received", "timestamp_3"),
        "usb_usage_count": ("device_name", "files_transferred", "action_5", "timestamp_5"),
    }

    base = df_work[[user_col, "date"]].drop_duplicates().copy()

    for metric_name, candidates in event_columns.items():
        counts = _count_daily_events(df_work, user_col=user_col, candidates=candidates)
        base = base.merge(counts, on=[user_col, "date"], how="left")

    if "is_after_hours" in df_work.columns:
        unique_time_cols = [user_col, "date", timestamp_col, "is_after_hours"]
        unique_time_rows = df_work[unique_time_cols].drop_duplicates()
        after_hours_counts = (
            unique_time_rows.groupby([user_col, "date"], observed=True, sort=False)["is_after_hours"]
            .sum()
            .astype("int64")
            .reset_index(name="after_hours_count")
        )
        base = base.merge(after_hours_counts, on=[user_col, "date"], how="left")
    else:
        base["after_hours_count"] = 0

    metrics_to_fill = list(event_columns.keys()) + ["after_hours_count"]
    for column in metrics_to_fill:
        if column not in base.columns:
            base[column] = 0
        base[column] = base[column].fillna(0).astype("int64")

    return base[output_columns]


def compute_data_transfer(df: pd.DataFrame) -> pd.DataFrame:
    """
    Compute daily total data transfer per user, if transfer columns exist.

    If no transfer columns are found, a `total_data_transfer` column of zeros is added.

    Supported transfer-like columns:
    - file_size_kb
    - size_mb (converted to KB)
    - bytes_sent / bytes_received (converted to KB)
    - data_transfer_mb (converted to KB)
    - data_transfer_kb

    Args:
        df: Input DataFrame (raw activity-level or user-day aggregated).

    Returns:
        DataFrame with `total_data_transfer` feature.
    """
    df_out = df.copy()

    if df_out.empty:
        df_out["total_data_transfer"] = pd.Series(dtype="float64")
        return df_out

    if "date" not in df_out.columns:
        timestamp_col = _first_existing_column(
            df_out,
            ("timestamp", "timestamp_2", "timestamp_3", "timestamp_4", "timestamp_5", "datetime", "created_at", "updated_at"),
        )
        if timestamp_col is not None:
            if not pd.api.types.is_datetime64_any_dtype(df_out[timestamp_col]):
                df_out[timestamp_col] = pd.to_datetime(df_out[timestamp_col], errors="coerce")
            df_out["date"] = df_out[timestamp_col].dt.date

    transfer_in_kb = pd.Series(0.0, index=df_out.index, dtype="float64")
    transfer_columns: list[str] = []

    conversion_map: dict[str, float] = {
        "file_size_kb": 1.0,
        "data_transfer_kb": 1.0,
        "size_mb": 1024.0,
        "data_transfer_mb": 1024.0,
        "bytes_sent": 1.0 / 1024.0,
        "bytes_received": 1.0 / 1024.0,
    }

    for column, to_kb in conversion_map.items():
        if column in df_out.columns:
            transfer_columns.append(column)
            transfer_in_kb = transfer_in_kb.add(
                pd.to_numeric(df_out[column], errors="coerce").fillna(0) * to_kb,
                fill_value=0,
            )

    if not transfer_columns:
        df_out["total_data_transfer"] = 0.0
        return df_out

    if "user_id" in df_out.columns and "date" in df_out.columns:
        df_out = df_out.copy()
        df_out["__transfer_kb"] = transfer_in_kb

        dedupe_subset = ["user_id", "date", *transfer_columns]
        transfer_rows = df_out[dedupe_subset + ["__transfer_kb"]].drop_duplicates(subset=dedupe_subset)
        transfer_daily = (
            transfer_rows.groupby(["user_id", "date"], observed=True, sort=False)["__transfer_kb"]
            .sum()
            .reset_index()
            .rename(columns={"__transfer_kb": "total_data_transfer"})
        )
        # If df is already at user-date grain, merge computed totals without changing rows.
        df_out = df_out.drop(columns=["__transfer_kb"]).drop(columns=["total_data_transfer"], errors="ignore")
        return df_out.merge(transfer_daily, on=["user_id", "date"], how="left")

    df_out["total_data_transfer"] = transfer_in_kb
    return df_out


def normalize_features(df: pd.DataFrame, columns: list[str]) -> pd.DataFrame:
    """
    Apply min-max normalization to selected columns.

    Formula: (x - min) / (max - min)
    When max == min, the column is set to 0.0 to avoid division by zero.

    Args:
        df: Input DataFrame.
        columns: Numeric columns to normalize.

    Returns:
        DataFrame with normalized columns.
    """
    df_out = df.copy()

    if df_out.empty or not columns:
        return df_out

    for column in columns:
        if column not in df_out.columns:
            continue

        numeric = pd.to_numeric(df_out[column], errors="coerce")
        col_min = numeric.min(skipna=True)
        col_max = numeric.max(skipna=True)

        if pd.isna(col_min) or pd.isna(col_max) or col_max == col_min:
            df_out[column] = 0.0
            continue

        df_out[column] = (numeric - col_min) / (col_max - col_min)

    return df_out


def _count_daily_events(
    df: pd.DataFrame,
    user_col: str,
    candidates: Iterable[str],
) -> pd.DataFrame:
    """Count distinct daily events for candidate signature columns."""
    available_columns = [column for column in candidates if column in df.columns]
    if not available_columns:
        return pd.DataFrame(columns=[user_col, "date"])

    meaningful_mask = _rows_with_meaningful_values(df, available_columns)
    if not meaningful_mask.any():
        return pd.DataFrame(columns=[user_col, "date"])

    event_rows = df.loc[meaningful_mask, [user_col, "date", *available_columns]].drop_duplicates()
    return (
        event_rows.groupby([user_col, "date"], observed=True, sort=False)
        .size()
        .reset_index(name=_metric_name_for_candidates(candidates))
    )


def _rows_with_meaningful_values(df: pd.DataFrame, columns: list[str]) -> pd.Series:
    """Return mask where at least one column has a meaningful (non-default) value."""
    masks: list[pd.Series] = []

    for column in columns:
        series = df[column]
        if pd.api.types.is_numeric_dtype(series):
            mask = pd.to_numeric(series, errors="coerce").fillna(0) != 0
        elif pd.api.types.is_datetime64_any_dtype(series):
            mask = series.notna()
        else:
            normalized = series.astype(str).str.strip().str.lower()
            mask = series.notna() & (normalized != "") & (normalized != "unknown")
        masks.append(mask)

    if not masks:
        return pd.Series(False, index=df.index, dtype="bool")

    return pd.concat(masks, axis=1).any(axis=1)


def _metric_name_for_candidates(candidates: Iterable[str]) -> str:
    """Map candidate signature groups to their metric column name."""
    lookup = tuple(candidates)
    mapping: dict[tuple[str, ...], str] = {
        ("logon_type", "ip_address", "device", "timestamp_4"): "login_count",
        ("file_path", "file_size_kb", "action", "timestamp_2"): "file_access_count",
        ("recipients", "has_attachment", "size_mb", "timestamp"): "email_count",
        ("url", "bytes_sent", "bytes_received", "timestamp_3"): "http_activity_count",
        ("device_name", "files_transferred", "action_5", "timestamp_5"): "usb_usage_count",
    }
    return mapping.get(lookup, "event_count")


def _first_existing_column(df: pd.DataFrame, candidates: Iterable[str]) -> str | None:
    """Return the first existing column from a list of candidates."""
    for column in candidates:
        if column in df.columns:
            return column
    return None
