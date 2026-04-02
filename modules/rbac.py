"""Role-based access control helpers for CLI dashboard views."""

from __future__ import annotations

from typing import Dict, List


ROLE_PERMISSIONS: Dict[str, List[str]] = {
    "admin": ["view_all", "view_alerts", "view_summary"],
    "security_analyst": ["view_alerts", "view_summary"],
    "ciso": ["view_alerts", "view_summary"],
    "hr": ["view_summary"],
    "employee": [],
}


ROLE_LABELS: Dict[str, str] = {
    "admin": "Admin",
    "security_analyst": "Security Analyst",
    "ciso": "CISO",
    "hr": "HR",
    "employee": "Employee",
}


def normalize_role(role: str) -> str:
    """Normalize role input to canonical snake_case key."""
    return role.strip().lower().replace(" ", "_")


def role_display_name(role: str) -> str:
    """Return a human-friendly role label."""
    normalized = normalize_role(role)
    return ROLE_LABELS.get(normalized, normalized.replace("_", " ").title())


def has_permission(role: str, permission: str) -> bool:
    """Check whether a role has the requested permission."""
    normalized_role = normalize_role(role)
    return permission in ROLE_PERMISSIONS.get(normalized_role, [])


def login() -> str:
    """Prompt for a username and role, then return a validated role."""
    print("\n=== LOGIN ===")
    username = input("Username: ").strip()
    if not username:
        username = "guest"

    valid_roles = ", ".join(role_display_name(role) for role in ROLE_PERMISSIONS)

    while True:
        role_input = input("Role: ").strip()
        role = normalize_role(role_input)
        if role in ROLE_PERMISSIONS:
            print(f"Welcome, {username}.")
            return role
        print("Invalid role. Try one of:")
        print(f"  {valid_roles}")
