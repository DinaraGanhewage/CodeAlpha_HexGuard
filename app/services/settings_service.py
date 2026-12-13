"""User preference and global settings persistence service."""

from __future__ import annotations

from app.extensions import db
from app.models.user import User, UserPreference
from app.services.audit_service import record_audit_log

VALID_THEMES = {"dark", "light", "system"}
VALID_PROFILES = {"quick", "standard", "deep", "custom", "changed"}


def get_default_reviewer() -> User:
    """Return the local default security reviewer user, creating if needed."""
    user = User.query.filter_by(username="reviewer").first()
    if user is None:
        user = User(
            username="reviewer",
            display_name="Security Reviewer",
            email="reviewer@hexguard.local",
            role="reviewer",
        )
        db.session.add(user)
        db.session.flush()
    if user.preference is None:
        pref = UserPreference(
            user_id=user.id,
            theme="dark",
            sidebar_collapsed=False,
            items_per_page=25,
            default_scan_profile="standard",
            enable_network_advisory=False,
        )
        db.session.add(pref)
        db.session.commit()
    return user


def get_user_preferences() -> UserPreference:
    """Fetch persisted preferences for the active local reviewer."""
    user = get_default_reviewer()
    assert user.preference is not None
    return user.preference


def update_user_preferences(
    *,
    theme: str | None = None,
    sidebar_collapsed: bool | None = None,
    items_per_page: int | None = None,
    default_scan_profile: str | None = None,
    enable_network_advisory: bool | None = None,
) -> UserPreference:
    """Validate, persist, and audit user preference updates."""
    pref = get_user_preferences()
    changes: dict[str, object] = {}

    if theme is not None:
        cleaned_theme = theme.strip().lower()
        if cleaned_theme not in VALID_THEMES:
            raise ValueError(f"Unsupported theme '{theme}'. Choose from dark, light, system.")
        pref.theme = cleaned_theme
        changes["theme"] = cleaned_theme

    if sidebar_collapsed is not None:
        pref.sidebar_collapsed = bool(sidebar_collapsed)
        changes["sidebar_collapsed"] = pref.sidebar_collapsed

    if items_per_page is not None:
        bounded = max(10, min(100, int(items_per_page)))
        pref.items_per_page = bounded
        changes["items_per_page"] = bounded

    if default_scan_profile is not None:
        cleaned_profile = default_scan_profile.strip().lower()
        if cleaned_profile not in VALID_PROFILES:
            raise ValueError(f"Unsupported default profile '{default_scan_profile}'.")
        pref.default_scan_profile = cleaned_profile
        changes["default_scan_profile"] = cleaned_profile

    if enable_network_advisory is not None:
        pref.enable_network_advisory = bool(enable_network_advisory)
        changes["enable_network_advisory"] = pref.enable_network_advisory

    db.session.commit()

    if changes:
        record_audit_log(
            action="settings_updated",
            entity_type="user_preference",
            entity_id=pref.id,
            summary="Updated user preferences",
            details=changes,
        )
    return pref
