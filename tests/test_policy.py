"""Tests for policy engine utilities."""

from __future__ import annotations

import pandas as pd

from modules.policy import compute_policy_risk_score, evaluate_policy_violations, get_default_policies


def test_evaluate_policy_violations_handles_empty_dataframe() -> None:
    """`evaluate_policy_violations` should keep empty input stable with expected columns."""
    policies = get_default_policies()
    result = evaluate_policy_violations(pd.DataFrame(), policies)

    assert result.empty
    assert "login_violation" in result.columns
    assert "violation_summary" in result.columns


def test_evaluate_policy_violations_creates_flags() -> None:
    """Policy evaluation should create violation flags for threshold breaches."""
    policies = get_default_policies()
    df = pd.DataFrame(
        {
            "user_id": ["U001"],
            "login_count": [100],
            "file_access_count": [500],
            "usb_usage_count": [10],
            "total_data_transfer": [100000.0],
            "hour": [2],
        }
    )

    result = evaluate_policy_violations(df, policies)

    assert bool(result.iloc[0]["login_violation"]) is True
    assert bool(result.iloc[0]["file_access_violation"]) is True
    assert bool(result.iloc[0]["usb_violation"]) is True
    assert bool(result.iloc[0]["data_transfer_violation"]) is True


def test_compute_policy_risk_score_is_numeric_and_bounded() -> None:
    """`policy_risk_score` should be numeric and constrained to 0-100."""
    policies = get_default_policies()
    df = pd.DataFrame(
        {
            "user_id": ["U001", "U002"],
            "login_count": [100, 1],
            "file_access_count": [1, 1],
            "usb_usage_count": [1, 1],
            "total_data_transfer": [1, 1],
            "hour": [3, 12],
        }
    )

    flagged = evaluate_policy_violations(df, policies)
    scored = compute_policy_risk_score(flagged)

    assert "policy_risk_score" in scored.columns
    assert pd.api.types.is_numeric_dtype(scored["policy_risk_score"])
    assert scored["policy_risk_score"].between(0, 100).all()
