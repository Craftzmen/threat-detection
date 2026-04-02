"""Smoke tests for Phase 7 RBAC behavior."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout

import pandas as pd

from cli.dashboard import show_alerts, show_summary, show_top_risks
from modules.rbac import ROLE_PERMISSIONS, has_permission


class TestRBACSmoke(unittest.TestCase):
    """Validate role permissions and dashboard access restrictions."""

    def setUp(self) -> None:
        self.risk_df = pd.DataFrame(
            [
                {"user_id": "U001", "final_risk_score": 95.0, "final_risk_level": "High"},
                {"user_id": "U002", "final_risk_score": 65.0, "final_risk_level": "Medium"},
                {"user_id": "U003", "final_risk_score": 10.0, "final_risk_level": "Low"},
            ]
        )
        self.alerts_df = pd.DataFrame(
            [
                {"user_id": "U001", "alert_level": "high", "final_risk_score": 95.0, "assigned_to": "CISO"},
                {
                    "user_id": "U002",
                    "alert_level": "medium",
                    "final_risk_score": 65.0,
                    "assigned_to": "Security Analyst",
                },
            ]
        )

    def _capture(self, func, *args):
        stream = io.StringIO()
        with redirect_stdout(stream):
            func(*args)
        return stream.getvalue()

    def test_permission_matrix(self) -> None:
        self.assertEqual(ROLE_PERMISSIONS["admin"], ["view_all", "view_alerts", "view_summary"])
        self.assertTrue(has_permission("admin", "view_all"))
        self.assertTrue(has_permission("security_analyst", "view_alerts"))
        self.assertTrue(has_permission("security analyst", "view_summary"))
        self.assertTrue(has_permission("ciso", "view_alerts"))
        self.assertTrue(has_permission("hr", "view_summary"))
        self.assertFalse(has_permission("employee", "view_summary"))
        self.assertFalse(has_permission("unknown", "view_summary"))

    def test_employee_sees_access_denied_everywhere(self) -> None:
        summary_output = self._capture(show_summary, self.risk_df, "employee")
        alerts_output = self._capture(show_alerts, self.alerts_df, "employee")
        top_output = self._capture(show_top_risks, self.risk_df, "employee")

        self.assertIn("Access Denied", summary_output)
        self.assertIn("Access Denied", alerts_output)
        self.assertIn("Access Denied", top_output)

    def test_hr_only_sees_summary(self) -> None:
        summary_output = self._capture(show_summary, self.risk_df, "hr")
        alerts_output = self._capture(show_alerts, self.alerts_df, "hr")
        top_output = self._capture(show_top_risks, self.risk_df, "hr")

        self.assertIn("SYSTEM SUMMARY", summary_output)
        self.assertIn("Access Denied", alerts_output)
        self.assertIn("Access Denied", top_output)

    def test_security_analyst_sees_medium_and_high_alerts(self) -> None:
        output = self._capture(show_alerts, self.alerts_df, "security_analyst")

        self.assertIn("[HIGH] User U001", output)
        self.assertIn("[MEDIUM] User U002", output)

    def test_ciso_sees_only_high_alerts(self) -> None:
        output = self._capture(show_alerts, self.alerts_df, "ciso")

        self.assertIn("[HIGH] User U001", output)
        self.assertNotIn("[MEDIUM] User U002", output)


if __name__ == "__main__":
    unittest.main()
