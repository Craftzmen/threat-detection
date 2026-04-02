"""CLI dashboard utilities for alert and risk visibility (Phase 6)."""

from __future__ import annotations

import pandas as pd

from modules.rbac import has_permission, normalize_role


def _deny() -> None:
    """Print a shared denial message."""
    print("Access Denied")


def _filter_alerts_for_role(alerts_df: pd.DataFrame, role: str) -> pd.DataFrame:
    """Filter alerts based on role-specific visibility rules."""
    normalized_role = normalize_role(role)
    if alerts_df.empty:
        return alerts_df

    level_column = "alert_level" if "alert_level" in alerts_df.columns else "final_risk_level"
    if level_column not in alerts_df.columns:
        return alerts_df

    filtered = alerts_df.copy()
    normalized_level = filtered[level_column].astype("string").str.strip().str.lower()

    if normalized_role == "ciso":
        return filtered[normalized_level.eq("high")]

    if normalized_role == "security_analyst":
        return filtered[normalized_level.isin(["medium", "high"])]

    return filtered


def show_summary(df: pd.DataFrame, role: str) -> None:
    """Display an at-a-glance system summary."""
    if not has_permission(role, "view_summary"):
        _deny()
        return

    print("\n=== SYSTEM SUMMARY ===")

    if df.empty:
        print("No data available.")
        return

    total_users = int(df["user_id"].nunique()) if "user_id" in df.columns else 0

    if "final_risk_level" in df.columns:
        risk_counts = (
            df["final_risk_level"]
            .astype("string")
            .str.strip()
            .str.lower()
            .value_counts()
        )
    else:
        risk_counts = pd.Series(dtype="int64")

    low_count = int(risk_counts.get("low", 0))
    medium_count = int(risk_counts.get("medium", 0))
    high_count = int(risk_counts.get("high", 0))
    total_alerts = medium_count + high_count

    print(f"Total Users: {total_users}")
    print(f"Total Alerts: {total_alerts}")
    print(f"Low Risk: {low_count}")
    print(f"Medium Risk: {medium_count}")
    print(f"High Risk: {high_count}")
    print(f"Low vs High: {low_count} : {high_count}")


def show_top_risks(df: pd.DataFrame, role: str) -> None:
    """Display top 10 risky users by final risk score."""
    if not has_permission(role, "view_all"):
        _deny()
        return

    print("\n=== TOP RISKS ===")

    if df.empty:
        print("No data available.")
        return

    required_columns = ["user_id", "final_risk_score", "final_risk_level"]
    if not set(required_columns).issubset(df.columns):
        print("Required risk columns are missing.")
        return

    top_risks = (
        df[required_columns]
        .dropna(subset=["user_id", "final_risk_score"])
        .sort_values(by="final_risk_score", ascending=False)
        .head(10)
        .rename(
            columns={
                "final_risk_score": "risk_score",
                "final_risk_level": "level",
            }
        )
    )

    if top_risks.empty:
        print("No risk records available.")
        return

    print(top_risks.to_string(index=False))


def show_alerts(alerts_df: pd.DataFrame, role: str) -> None:
    """Display generated alerts and assigned ownership."""
    if not has_permission(role, "view_alerts"):
        _deny()
        return

    filtered_alerts_df = _filter_alerts_for_role(alerts_df, role)

    print("\n=== ALERTS ===")

    if filtered_alerts_df.empty:
        print("No alerts generated. All users are in low-risk state.")
        return

    level_column = "alert_level" if "alert_level" in filtered_alerts_df.columns else "final_risk_level"

    sorted_alerts = filtered_alerts_df.copy()
    if level_column in sorted_alerts.columns:
        severity_order = {"high": 0, "medium": 1}
        sorted_alerts["_severity_order"] = (
            sorted_alerts[level_column].astype("string").str.lower().map(severity_order).fillna(9)
        )
        sorted_alerts = sorted_alerts.sort_values(by=["_severity_order", "final_risk_score"], ascending=[True, False])

    for _, row in sorted_alerts.head(20).iterrows():
        level = str(row.get(level_column, "unknown")).upper()
        user_id = row.get("user_id", "unknown")
        assignee = row.get("assigned_to", "Unassigned")
        score = pd.to_numeric(row.get("final_risk_score"), errors="coerce")
        score_text = f"{score:.2f}" if pd.notna(score) else "N/A"
        print(f"[{level}] User {user_id} (score: {score_text}) -> Assigned to {assignee}")

    if len(sorted_alerts) > 20:
        remaining = len(sorted_alerts) - 20
        print(f"... and {remaining} more alert(s)")

    if "_severity_order" in sorted_alerts.columns:
        sorted_alerts.drop(columns=["_severity_order"], inplace=True, errors="ignore")
