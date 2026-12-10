import re
from datetime import datetime, timezone


def _normalise(value):
    """Normalise an identifier for comparison."""
    return str(value or "").strip().casefold()


def _at_or_before(timestamp, cutoff):
    """Return True when timestamp is valid and no later than cutoff."""
    if not timestamp:
        return False
    try:
        return datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        ) <= datetime.fromisoformat(cutoff.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return False


def resolve_identity(request_email, identities, audit_log, audit_at):
    """
    Resolve a request email to a user using identity snapshots and
    historical changes available at audit_at.

    Returns:
        {
            "user_id": str or None,
            "identifiers": {
                "name": set, "email": set,
                "phone": set, "email_hash": set
            },
            "matched_by": list
        }
    """
    requested = _normalise(request_email)
    if not requested:
        return {
            "user_id": None,
            "identifiers": {},
            "matched_by": []
        }

    candidates = {}
    matched_by = []

    # Match against identity snapshots only if they existed by audit_at.
    for row in identities:
        if not _at_or_before(row.get("updated_at"), audit_at):
            continue

        if _normalise(row.get("email")) == requested:
            user_id = row.get("user_id")
            if user_id:
                candidates[user_id] = row
                matched_by.append("current_email")

    # Match historical email values from events available by audit_at.
    for event in audit_log:
        if not _at_or_before(event.get("event_time"), audit_at):
            continue

        if _normalise(event.get("field_name")) != "email":
            continue

        old_value = _normalise(event.get("old_value"))
        new_value = _normalise(event.get("new_value"))

        if requested in (old_value, new_value):
            user_id = event.get("user_id")
            if user_id:
                candidates.setdefault(user_id, {})
                matched_by.append("historical_email")

    # Do not silently merge two people who share an email.
    if len(candidates) != 1:
        return {
            "user_id": None,
            "identifiers": {},
            "matched_by": sorted(set(matched_by)),
            "candidate_user_ids": sorted(candidates)
        }

    user_id, snapshot = next(iter(candidates.items()))

    identifiers = {
        "name": set(),
        "email": set(),
        "phone": set(),
        "email_hash": set()
    }

    # Add fields from the eligible identity snapshot.
    for field in identifiers:
        value = snapshot.get(field)
        if value:
            identifiers[field].add(value.strip())

    # Reconstruct historical values from audit events.
    field_map = {
        "name": "name",
        "email": "email",
        "phone": "phone",
        "email_hash": "email_hash"
    }

    for event in audit_log:
        if event.get("user_id") != user_id:
            continue
        if not _at_or_before(event.get("event_time"), audit_at):
            continue

        field = field_map.get(
            _normalise(event.get("field_name"))
        )
        if not field:
            continue

        for key in ("old_value", "new_value"):
            value = str(event.get(key) or "").strip()
            if value:
                identifiers[field].add(value)

    return {
        "user_id": user_id,
        "identifiers": identifiers,
        "matched_by": sorted(set(matched_by)),
        "candidate_user_ids": [user_id]
    }
