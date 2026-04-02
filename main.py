"""CLI entry point for the full Insider Threat Detection pipeline."""

from __future__ import annotations

import argparse
import sys
from typing import Dict

import pandas as pd

from modules import (
    load_all_logs,
    merge_datasets,
    clean_data,
    sort_by_timestamp,
    extract_time_features,
    compute_daily_user_metrics,
    compute_data_transfer,
    create_user_baseline,
    calculate_deviation,
    compute_anomaly_score,
    get_default_policies,
    evaluate_policy_violations,
    compute_policy_risk_score,
    generate_alerts,
    save_alerts,
    route_alert,
)
from modules.agents import (
    BehaviorMonitoringAgent,
    PolicyEvaluationAgent,
    ContextAnalysisAgent,
    RiskAggregatorAgent,
    classify_final_risk,
)
from cli.dashboard import show_summary, show_top_risks, show_alerts
from modules.evidence import process_all_alerts, verify_evidence_directory
from modules.rbac import login, has_permission, role_display_name
from utils.logger import Logger


logger = Logger(__name__)

DATA_DIR = "data"
MERGE_KEY = "user_id"


def _parse_args() -> argparse.Namespace:
    """Parse command-line arguments for admin and pipeline modes."""
    parser = argparse.ArgumentParser(description="Insider Threat Detection System")
    parser.add_argument(
        "--verify-evidence",
        action="store_true",
        help="Verify all evidence files in the evidence directory and print integrity report.",
    )
    parser.add_argument(
        "--evidence-dir",
        default="data/evidence",
        help="Directory containing evidence_*.json files (default: data/evidence).",
    )
    return parser.parse_args()


def format_section(title: str) -> None:
    """Print a formatted section header."""
    print(f"\n{'=' * 70}")
    print(f"  {title}")
    print(f"{'=' * 70}")


def format_subsection(title: str) -> None:
    """Print a formatted subsection header."""
    print(f"\n{title}")
    print("-" * 70)


def _print_dataset_summary(logs: Dict[str, pd.DataFrame]) -> None:
    """Print a compact summary of loaded datasets."""
    format_subsection("Loaded Log Files:")
    for log_name, df in logs.items():
        print(f"  ✓ {log_name:15} : {df.shape[0]:8} rows × {df.shape[1]:3} columns")


def _run_evidence_integrity_report(evidence_dir: str) -> int:
    """Run forensic evidence verification and print an integrity summary.
    
    Returns:
        0 if all evidence files are valid, 1 if any file is invalid or missing.
    """
    format_section("EVIDENCE INTEGRITY REPORT")
    report = verify_evidence_directory(evidence_dir)

    print(f"\nDirectory    : {report['directory']}")
    print(f"Total Files  : {report['total_files']}")
    print(f"Valid Files  : {report['valid_files']}")
    print(f"Invalid Files: {report['invalid_files']}")

    if report["invalid_file_paths"]:
        format_subsection("Tampered/Invalid Evidence Files")
        for file_path in report["invalid_file_paths"]:
            print(f"  - {file_path}")

    if report["is_clean"]:
        print("\n✓ Integrity check passed: no tampering detected.")
        return 0
    else:
        print("\n✗ Integrity check failed: one or more evidence files are invalid.")
        return 1


def _merge_loaded_logs(logs: Dict[str, pd.DataFrame], merge_key: str) -> pd.DataFrame:
    """Merge loaded logs on a common key using an outer join strategy."""
    if not logs:
        raise ValueError("No datasets to merge")

    if len(logs) == 1:
        only_name = next(iter(logs.keys()))
        print(f"\nOnly one dataset found. Using: {only_name}")
        return next(iter(logs.values())).copy()

    print(f"\nMerging {len(logs)} datasets on key: '{merge_key}'")
    print("Merge strategy: outer join (preserves all records)")
    print("-" * 70)

    merged_df = merge_datasets(list(logs.values()), key=merge_key)
    print("✓ Merge completed successfully")
    print(f"  Final shape: {merged_df.shape[0]} rows × {merged_df.shape[1]} columns")
    return merged_df


def _find_datetime_column(df: pd.DataFrame) -> str | None:
    """Return the first datetime-like column from common timestamp names."""
    for column in ("timestamp", "date", "time", "datetime", "created_at", "updated_at"):
        if column in df.columns and pd.api.types.is_datetime64_any_dtype(df[column]):
            return column
    return None


def _find_timestamp_column(df: pd.DataFrame) -> str | None:
    """Return the first timestamp-like column name if present."""
    for column in ("timestamp", "date", "time", "datetime", "created_at", "updated_at"):
        if column in df.columns:
            return column
    return None


def _print_final_stats(df: pd.DataFrame, merge_key: str) -> None:
    """Print final dataset statistics for CLI output."""
    format_section("STEP 5: FINAL DATASET STATISTICS")

    format_subsection("Dataset Dimensions:")
    print(f"  Total Records  : {df.shape[0]:,}")
    print(f"  Total Fields   : {df.shape[1]:,}")
    print(f"  Memory Usage   : {df.memory_usage(deep=True).sum() / 1024:.2f} KB")

    unique_users = 0
    if merge_key in df.columns:
        unique_users = int(df[merge_key].nunique())
        format_subsection(f"User Summary ({merge_key}):")
        print(f"  Total Users    : {unique_users:,}")

    format_subsection("Column Information:")
    print(f"  Columns ({df.shape[1]}) :")
    for index, column in enumerate(df.columns.tolist(), 1):
        print(f"    {index:2}. {column:30} : {df[column].dtype}")

    format_subsection("Data Quality:")
    total_missing = int(df.isna().sum().sum())
    denominator = max(df.shape[0] * df.shape[1], 1)
    missing_percentage = (total_missing / denominator) * 100
    print(f"  Total Missing Values : {total_missing:,} ({missing_percentage:.2f}%)")
    print("  Duplicate Rows       : 0 (removed during cleaning)")

    datetime_column = _find_datetime_column(df)
    if datetime_column:
        format_subsection("Time Range:")
        start_date = df[datetime_column].min()
        end_date = df[datetime_column].max()
        print(f"  Column         : {datetime_column}")
        print(f"  Start Date     : {start_date}")
        print(f"  End Date       : {end_date}")
        print(f"  Time Span      : {(end_date - start_date).days} days")

    format_section("PHASE 1 COMPLETE")
    print(f"\n  ✓ Successfully processed {df.shape[0]:,} records")
    if unique_users:
        print(f"  ✓ Dataset has {df.shape[1]} columns and {unique_users} unique users")
    else:
        print(f"  ✓ Dataset has {df.shape[1]} columns")
    print("  ✓ Ready for Phase 2: Feature Engineering & Analysis\n")


def _run_feature_engineering(df: pd.DataFrame, merge_key: str) -> pd.DataFrame:
    """Execute Phase 2 feature engineering and print concise results."""
    format_section("STEP 6: FEATURE ENGINEERING (PHASE 2)")

    timestamp_col = _find_timestamp_column(df)
    if not timestamp_col:
        logger.warning("No timestamp-like column found. Skipping feature engineering.")
        print("\n⚠️  No timestamp-like column found. Feature engineering skipped.")
        return pd.DataFrame()

    print(f"\nUsing columns: user='{merge_key}', timestamp='{timestamp_col}'")
    print("-" * 70)

    features_df = extract_time_features(df, timestamp_col=timestamp_col)
    daily_metrics_df = compute_daily_user_metrics(features_df, user_col=merge_key, timestamp_col=timestamp_col)

    transfer_df = compute_data_transfer(features_df)
    if {merge_key, "date", "total_data_transfer"}.issubset(transfer_df.columns):
        transfer_df = transfer_df[[merge_key, "date", "total_data_transfer"]].drop_duplicates()
        features_df = daily_metrics_df.merge(transfer_df, on=[merge_key, "date"], how="left")
    else:
        features_df = compute_data_transfer(daily_metrics_df)

    if "total_data_transfer" in features_df.columns:
        features_df["total_data_transfer"] = features_df["total_data_transfer"].fillna(0.0)

    new_features = [
        "hour",
        "weekday",
        "is_weekend",
        "is_after_hours",
        "date",
        "login_count",
        "file_access_count",
        "email_count",
        "http_activity_count",
        "usb_usage_count",
        "after_hours_count",
        "total_data_transfer",
    ]
    created_features = [column for column in new_features if column in features_df.columns]

    print("✓ Feature engineering completed")
    print(f"  Output shape: {features_df.shape[0]} rows × {features_df.shape[1]} columns")

    format_subsection("Sample Engineered Rows:")
    if features_df.empty:
        print("  No rows available after aggregation")
    else:
        print(features_df.head(10).to_string(index=False))

    format_subsection("New Features Created:")
    if not created_features:
        print("  None")
    else:
        for feature in created_features:
            print(f"  - {feature}")

    return features_df


def _run_behavior_modeling(df: pd.DataFrame, merge_key: str) -> pd.DataFrame:
    """Execute Phase 3 baseline modeling and anomaly detection."""
    format_section("STEP 7: BASELINE MODELING & ANOMALY DETECTION (PHASE 3)")

    if df.empty:
        print("\n⚠️  Feature dataset is empty. Skipping anomaly detection.")
        return df

    required_metrics = [
        "login_count",
        "file_access_count",
        "email_count",
        "http_activity_count",
        "usb_usage_count",
        "total_data_transfer",
    ]
    missing_metrics = [column for column in required_metrics if column not in df.columns]
    if missing_metrics:
        logger.warning(f"Missing required metrics for behavior modeling: {missing_metrics}")
        print("\n⚠️  Missing required metrics for behavior modeling:")
        for column in missing_metrics:
            print(f"  - {column}")
        return df

    baseline_df = create_user_baseline(df, merge_key)
    scored_df = calculate_deviation(df, baseline_df, merge_key)
    scored_df = compute_anomaly_score(scored_df)

    print("\n✓ Phase 3 behavior modeling completed")
    print(f"  Baselines created: {baseline_df.shape[0]:,} users")

    format_subsection("Sample Anomaly Scores:")
    sample_columns = [
        merge_key,
        "date",
        "anomaly_score",
        "risk_flag",
        "is_after_hours",
    ]
    available_sample_columns = [column for column in sample_columns if column in scored_df.columns]
    if not available_sample_columns:
        print("  No anomaly score columns available")
    else:
        print(
            scored_df[available_sample_columns]
            .sort_values(by="anomaly_score", ascending=False)
            .head(10)
            .to_string(index=False)
        )

    format_subsection("Top 10 Highest Risk Users:")
    if "anomaly_score" not in scored_df.columns:
        print("  No anomaly scores available")
    else:
        user_risk = (
            scored_df.groupby(merge_key, observed=True, sort=False)
            .agg(max_anomaly_score=("anomaly_score", "max"), mean_anomaly_score=("anomaly_score", "mean"))
            .reset_index()
            .sort_values(by="max_anomaly_score", ascending=False)
            .head(10)
        )
        print(user_risk.to_string(index=False))

    return scored_df


def _run_policy_engine(df: pd.DataFrame, merge_key: str) -> pd.DataFrame:
    """Execute Phase 4 rule-based policy engine and print policy risk outputs."""
    format_section("STEP 8: POLICY ENGINE & RULE-BASED VIOLATIONS (PHASE 4)")

    if df.empty:
        print("\n⚠️  Input dataset is empty. Skipping policy engine.")
        return df

    policies = get_default_policies()
    scored_df = evaluate_policy_violations(df, policies)
    scored_df = compute_policy_risk_score(scored_df)

    print("\n✓ Phase 4 policy engine completed")
    print(f"  Output shape: {scored_df.shape[0]} rows × {scored_df.shape[1]} columns")

    format_subsection("Sample Policy Violations:")
    violation_columns = [
        merge_key,
        "date",
        "policy_risk_score",
        "violation_summary",
    ]
    available_columns = [column for column in violation_columns if column in scored_df.columns]

    if "violation_summary" not in scored_df.columns:
        print("  No policy violations available")
    else:
        violation_rows = scored_df["violation_summary"].astype("string").str.len().fillna(0).gt(0)
        sample_violations = scored_df.loc[violation_rows, available_columns].head(10)
        if sample_violations.empty:
            print("  No policy violations detected")
        else:
            print(sample_violations.to_string(index=False))

    format_subsection("Top 10 Policy Risk Users:")
    if merge_key not in scored_df.columns or "policy_risk_score" not in scored_df.columns:
        print("  No policy risk columns available")
    else:
        top_users = (
            scored_df.groupby(merge_key, observed=True, sort=False)
            .agg(max_policy_risk_score=("policy_risk_score", "max"), mean_policy_risk_score=("policy_risk_score", "mean"))
            .reset_index()
            .sort_values(by="max_policy_risk_score", ascending=False)
            .head(10)
        )
        print(top_users.to_string(index=False))

    return scored_df


def _run_agentic_risk_layer(df: pd.DataFrame, merge_key: str) -> pd.DataFrame:
    """Execute Phase 5 multi-agent risk evaluation and risk classification."""
    format_section("STEP 9: AGENTIC AI LAYER (PHASE 5)")

    if df.empty:
        print("\n⚠️  Input dataset is empty. Skipping agentic AI layer.")
        return df

    # Instantiate agents
    behavior_agent = BehaviorMonitoringAgent()
    policy_agent = PolicyEvaluationAgent()
    context_agent = ContextAnalysisAgent()
    aggregator = RiskAggregatorAgent()

    scored_df = df.copy()

    # Compute agent outputs
    scored_df["behavior_risk"] = behavior_agent.compute_behavior_risk(scored_df)
    scored_df["policy_risk"] = policy_agent.compute_policy_risk(scored_df)
    scored_df["context_risk"] = context_agent.compute_context_risk(scored_df)

    # Compute final risk and risk level
    scored_df["final_risk_score"] = aggregator.compute_final_risk_score(scored_df)
    scored_df = classify_final_risk(scored_df)

    print("\n✓ Phase 5 agentic risk evaluation completed")
    print(f"  Output shape: {scored_df.shape[0]} rows × {scored_df.shape[1]} columns")

    format_subsection("Top 10 Risky Users (Final Risk):")
    output_columns = [merge_key, "final_risk_score", "final_risk_level"]
    available_output_columns = [column for column in output_columns if column in scored_df.columns]

    if len(available_output_columns) < 3:
        print("  Required final risk columns are unavailable")
    else:
        print(
            scored_df[available_output_columns]
            .sort_values(by="final_risk_score", ascending=False)
            .head(10)
            .to_string(index=False)
        )

    return scored_df


def _run_alert_generation_and_dashboard(df: pd.DataFrame, role: str) -> tuple[pd.DataFrame, dict[str, int]]:
    """Execute Phase 6 alert generation, routing, storage, and dashboard rendering."""
    format_section("STEP 10: ALERT GENERATION & CLI DASHBOARD (PHASE 6)")

    print(f"Logged in as: {role_display_name(role)}")
    print(
        "Permissions: "
        f"summary={has_permission(role, 'view_summary')}, "
        f"alerts={has_permission(role, 'view_alerts')}, "
        f"top_risks={has_permission(role, 'view_all')}"
    )
    print("-" * 70)

    if df.empty:
        print("\n⚠️  Input dataset is empty. Skipping alert generation.")
        show_summary(df, role)
        show_top_risks(df, role)
        show_alerts(pd.DataFrame(), role)
        return pd.DataFrame(), {"saved": 0, "skipped": 0, "processed": 0}

    print("\nGenerating alerts for medium/high risk users...")
    alerts_df = generate_alerts(df)

    if alerts_df.empty:
        print("✓ No medium/high risk alerts generated.")
    else:
        alerts_df["assigned_to"] = alerts_df.apply(route_alert, axis=1)
        print(f"✓ Generated {len(alerts_df):,} alert(s)")

    save_alerts(alerts_df, "data/alerts")
    print("✓ Alerts saved to data/alerts")

    evidence_report = process_all_alerts(
        alerts_df=alerts_df,
        full_df=df,
        output_dir="data/evidence",
    )
    print("✓ Forensic evidence saved to data/evidence")

    print("\nRendering CLI dashboard...")
    show_summary(df, role)
    show_top_risks(df, role)
    show_alerts(alerts_df, role)

    return alerts_df, evidence_report


def main() -> None:
    """
    Run the end-to-end Insider Threat Detection pipeline demo.

    Pipeline stages:
    1. Data loading and preprocessing
    2. Feature engineering
    3. Behavioral anomaly modeling
    4. Policy rule evaluation
    5. Agentic risk aggregation
    6. Alert generation, routing, and evidence collection
    7. RBAC-aware dashboard output
    """
    args = _parse_args()

    if args.verify_evidence:
        exit_code = _run_evidence_integrity_report(args.evidence_dir)
        sys.exit(exit_code)

    format_section("INSIDER THREAT DETECTION SYSTEM - PHASE 1")
    print("  Data Loading & Preprocessing Pipeline")
    role = login()
    
    # Step 1: Load all logs
    format_section("STEP 1: LOADING LOGS")
    try:
        logs = load_all_logs(DATA_DIR)
        if not logs:
            logger.warning(f"No CSV files found in {DATA_DIR}/")
            print("\n⚠️  No datasets loaded. Please add CSV files:")
            print("  - logon.csv")
            print("  - email.csv")
            print("  - file.csv")
            print("  - http.csv")
            print("  - usb.csv")
            print("  - employee.csv")
            return
    except FileNotFoundError as error:
        logger.error(str(error))
        print(f"\nError: {error}")
        return
    _print_dataset_summary(logs)
    
    # Step 2: Merge datasets
    format_section("STEP 2: MERGING DATASETS")
    
    try:
        merged_df = _merge_loaded_logs(logs, MERGE_KEY)
    except ValueError as error:
        logger.error(f"Merge failed: {error}")
        print(f"\nMerge error: {error}")
        return
    
    # Step 3: Clean data
    format_section("STEP 3: CLEANING & PREPROCESSING")
    print("\nApplying transformations:")
    print("  ✓ Normalizing column names (lowercase, no spaces)")
    print("  ✓ Converting timestamp columns to datetime")
    print("  ✓ Handling missing values (numeric → 0, categorical → 'unknown')")
    print("  ✓ Removing duplicate rows")
    print("-" * 70)
    
    try:
        cleaned_df = clean_data(merged_df)
    except Exception as error:
        logger.error(f"Data cleaning failed: {error}")
        print(f"\nCleaning error: {error}")
        return
    
    # Step 4: Sort by timestamp
    format_section("STEP 4: SORTING")
    print("\nAttempting to sort by timestamp column...")
    print("-" * 70)
    
    try:
        cleaned_df = sort_by_timestamp(cleaned_df)
    except Exception as error:
        logger.error(f"Sorting failed: {error}")
        print(f"Warning: Could not sort - {error}")

    _print_final_stats(cleaned_df, MERGE_KEY)

    try:
        features_df = _run_feature_engineering(cleaned_df, MERGE_KEY)
    except Exception as error:
        logger.error(f"Feature engineering failed: {error}")
        print(f"\nFeature engineering error: {error}")
        return

    try:
        behavior_df = _run_behavior_modeling(features_df, MERGE_KEY)
    except Exception as error:
        logger.error(f"Behavior modeling failed: {error}")
        print(f"\nBehavior modeling error: {error}")
        return

    try:
        policy_df = _run_policy_engine(behavior_df, MERGE_KEY)
    except Exception as error:
        logger.error(f"Policy engine failed: {error}")
        print(f"\nPolicy engine error: {error}")
        return

    try:
        final_df = _run_agentic_risk_layer(policy_df, MERGE_KEY)
    except Exception as error:
        logger.error(f"Agentic AI layer failed: {error}")
        print(f"\nAgentic AI layer error: {error}")
        return

    try:
        alerts_df, evidence_report = _run_alert_generation_and_dashboard(final_df, role)
    except Exception as error:
        logger.error(f"Alert generation/dashboard failed: {error}")
        print(f"\nAlert generation/dashboard error: {error}")
        return

    print("\n=== SYSTEM READY ===")
    print(f"Total Records Processed: {len(final_df)}")
    print(f"Total Alerts Generated: {len(alerts_df)}")
    print(f"Evidence Files Created: {evidence_report.get('saved', 0)}")


if __name__ == "__main__":
    main()
