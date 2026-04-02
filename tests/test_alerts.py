"""Tests for alert generation and routing utilities."""

from __future__ import annotations

import pandas as pd

from modules.alerts import generate_alerts, route_alert


def test_generate_alerts_handles_empty_dataframe() -> None:
    """`generate_alerts` should return an empty DataFrame with required columns."""
    alerts = generate_alerts(pd.DataFrame())

    assert alerts.empty
    assert "alert_id" in alerts.columns


def test_generate_alerts_only_medium_and_high() -> None:
    """Only medium/high risk records should produce alerts."""
    df = pd.DataFrame(
        {
            "user_id": ["U001", "U002", "U003"],
            "final_risk_score": [20.0, 60.0, 90.0],
            "final_risk_level": ["Low", "Medium", "High"],
            "violation_summary": ["", "after_hours", "usb_violation"],
            "date": ["2026-04-01", "2026-04-01", "2026-04-01"],
        }
    )

    alerts = generate_alerts(df)

    assert len(alerts) == 2
    assert alerts["alert_level"].isin(["medium", "high"]).all()


def test_route_alert_core_routing() -> None:
    """Alert routing should map high to CISO and medium to Security Analyst."""
    high = route_alert(pd.Series({"alert_level": "high"}))
    medium = route_alert(pd.Series({"alert_level": "medium"}))

    assert high == "CISO"
    assert medium == "Security Analyst"
