"""Tests for the agentic risk layer."""

from __future__ import annotations

import pandas as pd

from modules.agents import (
    BehaviorMonitoringAgent,
    ContextAnalysisAgent,
    PolicyEvaluationAgent,
    RiskAggregatorAgent,
    classify_final_risk,
)


def test_agents_handle_empty_dataframe() -> None:
    """Agents should return empty outputs for empty input."""
    empty = pd.DataFrame()

    behavior = BehaviorMonitoringAgent().compute_behavior_risk(empty)
    policy = PolicyEvaluationAgent().compute_policy_risk(empty)
    context = ContextAnalysisAgent().compute_context_risk(empty)

    assert behavior.empty
    assert policy.empty
    assert context.empty


def test_final_risk_score_is_between_0_and_100() -> None:
    """Risk aggregator should produce final scores in the 0-100 range."""
    df = pd.DataFrame(
        {
            "anomaly_score": [10.0, 90.0],
            "policy_risk_score": [20.0, 80.0],
            "role": ["employee", "admin"],
            "department": ["engineering", "finance"],
        }
    )

    df = df.copy()
    df["behavior_risk"] = BehaviorMonitoringAgent().compute_behavior_risk(df)
    df["policy_risk"] = PolicyEvaluationAgent().compute_policy_risk(df)
    df["context_risk"] = ContextAnalysisAgent().compute_context_risk(df)
    df["final_risk_score"] = RiskAggregatorAgent().compute_final_risk_score(df)

    assert df["final_risk_score"].between(0, 100).all()


def test_classify_final_risk_creates_expected_levels() -> None:
    """Final score classification should map to Low/Medium/High levels."""
    df = pd.DataFrame({"final_risk_score": [20.0, 55.0, 90.0]})

    classified = classify_final_risk(df)

    assert "final_risk_level" in classified.columns
    assert classified["final_risk_level"].tolist() == ["Low", "Medium", "High"]
