"""Agentic AI layer for explainable multi-agent risk evaluation (Phase 5)."""

from __future__ import annotations

from dataclasses import dataclass

import pandas as pd


def _to_numeric_series(df: pd.DataFrame, column: str, default: float = 0.0) -> pd.Series:
    """Return a numeric series for a column, or a default-filled fallback series."""
    if column not in df.columns:
        return pd.Series(default, index=df.index, dtype="float64")
    return pd.to_numeric(df[column], errors="coerce").fillna(default).astype("float64")


def _normalize_to_0_100(series: pd.Series, force: bool = False) -> pd.Series:
    """Normalize a numeric series to 0-100 using min-max scaling.

    If values are already in the 0-100 range, the function keeps the values as-is
    unless ``force`` is True.
    """
    values = pd.to_numeric(series, errors="coerce").fillna(0.0).astype("float64")
    if values.empty:
        return values

    if not force:
        value_min = float(values.min())
        value_max = float(values.max())
        if value_min >= 0.0 and value_max <= 100.0:
            return values.clip(0.0, 100.0).round(2)

    value_min = float(values.min())
    value_max = float(values.max())
    if value_max == value_min:
        normalized = pd.Series(0.0, index=values.index, dtype="float64")
    else:
        normalized = ((values - value_min) / (value_max - value_min)) * 100.0

    return normalized.clip(0.0, 100.0).round(2)


class BehaviorMonitoringAgent:
    """Agent responsible for converting anomaly scores into behavior risk."""

    def compute_behavior_risk(self, df: pd.DataFrame) -> pd.Series:
        """Compute normalized behavior risk from the anomaly score.

        Args:
            df: Input DataFrame containing an ``anomaly_score`` column.

        Returns:
            A ``pd.Series`` in the 0-100 range representing behavior risk.
        """
        anomaly_score = _to_numeric_series(df, "anomaly_score")
        return _normalize_to_0_100(anomaly_score)


class PolicyEvaluationAgent:
    """Agent responsible for converting policy risk signals into policy risk."""

    def compute_policy_risk(self, df: pd.DataFrame) -> pd.Series:
        """Compute normalized policy risk from ``policy_risk_score``.

        Args:
            df: Input DataFrame containing a ``policy_risk_score`` column.

        Returns:
            A ``pd.Series`` in the 0-100 range representing policy risk.
        """
        policy_risk_score = _to_numeric_series(df, "policy_risk_score")
        return _normalize_to_0_100(policy_risk_score)


@dataclass(frozen=True)
class ContextAnalysisAgent:
    """Agent responsible for contextual risk adjustments based on metadata."""

    high_risk_roles: tuple[str, ...] = (
        "admin",
        "it admin",
        "it_admin",
        "system admin",
        "system_admin",
        "security",
        "database admin",
        "database_admin",
        "privileged user",
        "privileged_user",
    )
    sensitive_departments: tuple[str, ...] = ("finance", "hr")

    def compute_context_risk(self, df: pd.DataFrame) -> pd.Series:
        """Compute explainable context risk using role and department metadata.

        Logic:
        - High-risk roles receive +10 risk.
        - Sensitive departments (finance/hr) receive +10 risk when anomalies exist.
        - Others receive 0 from contextual adjustments.

        Args:
            df: Input DataFrame with optional ``role`` and ``department`` columns.

        Returns:
            A ``pd.Series`` containing context risk values.
        """
        role = df.get("role", pd.Series("", index=df.index, dtype="string")).astype("string").str.strip().str.lower()
        department = (
            df.get("department", pd.Series("", index=df.index, dtype="string"))
            .astype("string")
            .str.strip()
            .str.lower()
        )
        anomaly_score = _to_numeric_series(df, "anomaly_score")
        behavior_risk = _to_numeric_series(df, "behavior_risk")

        high_role_mask = role.isin(self.high_risk_roles)
        anomaly_exists_mask = anomaly_score.gt(0.0) | behavior_risk.gt(0.0)
        sensitive_dept_mask = department.isin(self.sensitive_departments)

        context_risk = (high_role_mask.astype("int64") * 10) + ((sensitive_dept_mask & anomaly_exists_mask).astype("int64") * 10)
        return context_risk.astype("float64")


class RiskAggregatorAgent:
    """Agent that computes weighted final risk from all agent outputs."""

    DEFAULT_WEIGHTS: dict[str, float] = {"behavior": 0.4, "policy": 0.4, "context": 0.2}

    def compute_final_risk_score(
        self,
        df: pd.DataFrame,
        weights: dict[str, float] | None = None,
    ) -> pd.Series:
        """Compute normalized final risk score using configurable weights.

        Args:
            df: Input DataFrame with ``behavior_risk``, ``policy_risk``, and ``context_risk``.
            weights: Optional override for weights with keys:
                ``behavior``, ``policy``, ``context``.

        Returns:
            A normalized 0-100 ``pd.Series`` representing final risk score.
        """
        resolved_weights = self._resolve_weights(weights)

        behavior_risk = _normalize_to_0_100(_to_numeric_series(df, "behavior_risk"))
        policy_risk = _normalize_to_0_100(_to_numeric_series(df, "policy_risk"))
        context_risk = _normalize_to_0_100(_to_numeric_series(df, "context_risk"))

        final_risk = (
            behavior_risk * resolved_weights["behavior"]
            + policy_risk * resolved_weights["policy"]
            + context_risk * resolved_weights["context"]
        )

        return _normalize_to_0_100(final_risk, force=True)

    def _resolve_weights(self, weights: dict[str, float] | None) -> dict[str, float]:
        """Return validated weights with defaults for missing or invalid values."""
        resolved = self.DEFAULT_WEIGHTS.copy()
        if not isinstance(weights, dict):
            return resolved

        for key in resolved:
            try:
                if key in weights:
                    resolved[key] = float(weights[key])
            except (TypeError, ValueError):
                continue

        # Keep explainable weighted logic stable by renormalizing to sum=1.
        total = sum(resolved.values())
        if total <= 0:
            return self.DEFAULT_WEIGHTS.copy()
        return {key: value / total for key, value in resolved.items()}


def classify_final_risk(df: pd.DataFrame) -> pd.DataFrame:
    """Classify final risk score into Low/Medium/High buckets.

    Buckets:
    - Low: <= 40
    - Medium: > 40 and <= 70
    - High: > 70

    Args:
        df: Input DataFrame containing ``final_risk_score``.

    Returns:
        Updated DataFrame containing ``final_risk_level``.
    """
    df_out = df.copy()
    final_score = _to_numeric_series(df_out, "final_risk_score")

    df_out["final_risk_level"] = pd.Series("High", index=df_out.index, dtype="string")
    df_out.loc[final_score <= 70.0, "final_risk_level"] = "Medium"
    df_out.loc[final_score <= 40.0, "final_risk_level"] = "Low"
    return df_out