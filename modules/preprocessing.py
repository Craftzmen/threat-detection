"""Data preprocessing functions for Insider Threat datasets."""

from __future__ import annotations

from typing import Sequence

import numpy as np
import pandas as pd

from utils.logger import Logger


logger = Logger(__name__)

TIMESTAMP_COLUMNS: tuple[str, ...] = (
    "timestamp",
    "date",
    "time",
    "datetime",
    "created_at",
    "updated_at",
)


def merge_datasets(dfs: Sequence[pd.DataFrame], key: str) -> pd.DataFrame:
    """
    Merge multiple DataFrames using a common key column.
    
    Handles duplicate columns by keeping the first occurrence and
    appending merge index to subsequent columns.
    
    Args:
        dfs: List of DataFrames to merge.
        key: Column name to use as merge key.
        
    Returns:
        Merged DataFrame.
        
    Raises:
        ValueError: If key column not found in any DataFrame or list is empty.
    """
    if not dfs:
        raise ValueError("Cannot merge empty list of DataFrames")
    
    # Validate key exists in all DataFrames
    for i, df in enumerate(dfs):
        if key not in df.columns:
            logger.error(f"Column '{key}' not found in DataFrame {i}")
            raise ValueError(f"Column '{key}' not found in DataFrame {i}")
    
    logger.info(f"Merging {len(dfs)} datasets on key: '{key}'")
    
    # Merge incrementally with proper suffix handling
    merged_df = dfs[0].copy()
    
    for i, df in enumerate(dfs[1:], 1):
        # Rename duplicate columns from the incoming dataframe to avoid collisions.
        common_cols = set(merged_df.columns) & set(df.columns) - {key}
        
        # Rename duplicate columns in df before merging
        df_renamed = df.copy()
        for col in common_cols:
            df_renamed = df_renamed.rename(columns={col: f"{col}_{i}"})
        
        merged_df = pd.merge(merged_df, df_renamed, on=key, how="outer")
    
    logger.info(f"Merge complete. Result shape: {merged_df.shape}")
    return merged_df


def normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    """
    Normalize column names: lowercase and remove spaces.
    
    Args:
        df: DataFrame with columns to normalize.
        
    Returns:
        DataFrame with normalized column names.
    """
    df_normalized = df.copy()
    df_normalized.columns = [
        column.strip().lower().replace(" ", "_")
        for column in df_normalized.columns
    ]
    logger.info(f"Normalized column names: {list(df_normalized.columns)}")
    return df_normalized


def convert_timestamps(df: pd.DataFrame) -> pd.DataFrame:
    """
    Convert timestamp-like columns to datetime objects.
    
    Detects common timestamp column names and converts them.
    
    Args:
        df: DataFrame to process.
        
    Returns:
        DataFrame with converted datetime columns.
    """
    df_converted = df.copy()

    for col in TIMESTAMP_COLUMNS:
        if col in df_converted.columns:
            try:
                df_converted[col] = pd.to_datetime(df_converted[col], errors="coerce")
                logger.info(f"Converted '{col}' to datetime")
            except (ValueError, TypeError) as error:
                logger.warning(f"Could not convert '{col}' to datetime: {error}")
    
    return df_converted


def handle_missing_values(df: pd.DataFrame) -> pd.DataFrame:
    """
    Handle missing values intelligently:
    - Numeric columns: fill with 0
    - Categorical columns: fill with "unknown"
    
    Args:
        df: DataFrame with potential missing values.
        
    Returns:
        DataFrame with missing values handled.
    """
    df_filled = df.copy()
    
    initial_na = df_filled.isna().sum().sum()
    if initial_na == 0:
        logger.info("No missing values found")
        return df_filled
    
    logger.info(f"Found {initial_na} missing values. Handling...")
    
    # Separate numeric and non-numeric columns
    numeric_cols = df_filled.select_dtypes(include=[np.number]).columns
    categorical_cols = df_filled.select_dtypes(exclude=[np.number]).columns
    
    # Fill numeric with 0
    for col in numeric_cols:
        missing_count = df_filled[col].isna().sum()
        if missing_count > 0:
            df_filled[col] = df_filled[col].fillna(0)
            logger.info(f"  {col}: filled {missing_count} numeric missing values with 0")
    
    # Fill categorical with "unknown"
    for col in categorical_cols:
        missing_count = df_filled[col].isna().sum()
        if missing_count > 0:
            df_filled[col] = df_filled[col].fillna("unknown")
            logger.info(f"  {col}: filled {missing_count} categorical missing values with 'unknown'")
    
    return df_filled


def clean_data(df: pd.DataFrame) -> pd.DataFrame:
    """
    Clean and preprocess a DataFrame.
    
    Operations performed:
    - Normalize column names (lowercase, no spaces)
    - Convert timestamp columns to datetime
    - Handle missing values (numeric → 0, categorical → "unknown")
    - Remove duplicate rows
    
    Args:
        df: DataFrame to clean.
        
    Returns:
        Cleaned DataFrame.
    """
    logger.info(f"Starting data cleaning. Input shape: {df.shape}")
    
    # Step 1: Normalize columns
    df_clean = normalize_columns(df)
    
    # Step 2: Convert timestamps
    df_clean = convert_timestamps(df_clean)
    
    # Step 3: Handle missing values
    df_clean = handle_missing_values(df_clean)
    
    # Step 4: Remove duplicates
    initial_rows = len(df_clean)
    df_clean = df_clean.drop_duplicates()
    duplicates_removed = initial_rows - len(df_clean)
    if duplicates_removed > 0:
        logger.info(f"Removed {duplicates_removed} duplicate rows")
    
    logger.info(f"Data cleaning complete. Output shape: {df_clean.shape}")
    return df_clean


def sort_by_timestamp(df: pd.DataFrame) -> pd.DataFrame:
    """
    Sort DataFrame by timestamp column if it exists.
    
    Looks for common timestamp column names.
    
    Args:
        df: DataFrame to sort.
        
    Returns:
        DataFrame sorted by timestamp, or original if no timestamp found.
    """
    df_sorted = df.copy()
    timestamp_col = _get_first_timestamp_column(df_sorted)

    if timestamp_col:
        try:
            if not pd.api.types.is_datetime64_any_dtype(df_sorted[timestamp_col]):
                df_sorted[timestamp_col] = pd.to_datetime(df_sorted[timestamp_col], errors="coerce")

            df_sorted = df_sorted.sort_values(by=timestamp_col, na_position="last")
            logger.info(f"Sorted by '{timestamp_col}' column")
        except (ValueError, TypeError) as error:
            logger.error(f"Could not sort by '{timestamp_col}': {error}")
    else:
        logger.warning("No timestamp column found. Skipping sort.")

    return df_sorted


def _get_first_timestamp_column(df: pd.DataFrame) -> str | None:
    """Return the first matching timestamp-like column name, if any."""
    for column in TIMESTAMP_COLUMNS:
        if column in df.columns:
            return column
    return None
