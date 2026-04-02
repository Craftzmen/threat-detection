"""Utilities for loading Insider Threat CSV datasets."""

from __future__ import annotations

from pathlib import Path
from typing import Dict

import pandas as pd

from utils.logger import Logger

logger = Logger(__name__)

EXPECTED_LOG_FILES: tuple[str, ...] = (
    "logon.csv",
    "email.csv",
    "file.csv",
    "http.csv",
    "usb.csv",
    "employee.csv",
)


def load_csv(file_path: str) -> pd.DataFrame:
    """
    Load a CSV file and return as a pandas DataFrame.
    
    Args:
        file_path: Path to the CSV file to load.
        
    Returns:
        DataFrame containing the loaded CSV data.
        
    Raises:
        FileNotFoundError: If the specified file does not exist.
        pd.errors.ParserError: If the file cannot be parsed as CSV.
    """
    path = Path(file_path)
    _validate_csv_path(path)

    try:
        df = pd.read_csv(path)
    except pd.errors.ParserError as error:
        raise pd.errors.ParserError(f"Error parsing CSV file {path}: {error}") from error

    _print_data_info(df, path)
    return df


def load_all_logs(data_dir: str) -> Dict[str, pd.DataFrame]:
    """
    Load all CSV files from a directory into a dictionary.
    
    Args:
        data_dir: Path to the directory containing CSV files.
        
    Returns:
        Dictionary where keys are filenames (without .csv) and values are DataFrames.
        
    Raises:
        FileNotFoundError: If the directory does not exist.
    """
    data_path = Path(data_dir)
    if not data_path.exists() or not data_path.is_dir():
        raise FileNotFoundError(f"Data directory not found: {data_dir}")

    csv_files = sorted(data_path.glob("*.csv"))
    if not csv_files:
        logger.warning(f"No CSV files found in {data_dir}")
        return {}

    logs: Dict[str, pd.DataFrame] = {}

    for csv_file in csv_files:
        try:
            df = load_csv(str(csv_file))
            log_name = csv_file.stem
            logs[log_name] = df
            logger.info(f"Successfully loaded: {log_name} ({df.shape[0]} rows, {df.shape[1]} cols)")
        except (FileNotFoundError, ValueError, pd.errors.ParserError) as error:
            logger.error(f"Failed to load {csv_file.name}: {error}")
            continue

    missing_expected = sorted(
        file_name.removesuffix(".csv")
        for file_name in EXPECTED_LOG_FILES
        if file_name.removesuffix(".csv") not in logs
    )
    if missing_expected:
        logger.warning(f"Expected logs not found: {', '.join(missing_expected)}")

    logger.info(f"Loaded {len(logs)} log file(s): {', '.join(logs.keys())}")
    return logs


def _validate_csv_path(path: Path) -> None:
    """Validate the CSV path before reading."""
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    if path.suffix.lower() != ".csv":
        raise ValueError(f"Expected CSV file, got: {path.suffix}")


def _print_data_info(df: pd.DataFrame, file_path: Path) -> None:
    """
    Print basic information about the loaded dataset.
    
    Args:
        df: DataFrame to analyze.
        file_path: Path of the loaded file.
    """
    print(f"\n✓ Successfully loaded: {file_path}")
    print(f"  Shape: {df.shape[0]} rows × {df.shape[1]} columns")
    print(f"  Columns: {', '.join(df.columns.tolist())}")
