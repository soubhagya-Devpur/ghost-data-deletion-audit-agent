import re
from datetime import datetime


RESOURCE_PATTERN = re.compile(
    r'\b(?:account|search|export|analytics|support|backup|'
    r'data_flow|marketing|audit_record|tombstone|object|'
    r'cache|delivery|email|telemetry)_[A-Za-z0-9-]+\b',
    re.IGNORECASE
)


def parse_time(value):
    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except (ValueError, TypeError, AttributeError):
        return None


def discover_resources(user_id, identifiers, activities, audit_at):
    """
    Discover resources associated with a user using identity-linked
    activity and exact identity references available by audit_at.

    This function discovers ownership only. It does not determine
    whether a resource has been deleted, redacted, or anonymized.
    """
    cutoff = parse_time(audit_at)
    if not cutoff or not user_id:
        return []

    emails = {
        str(value).strip().casefold()
        for value in identifiers.get("email", set())
        if value
    }

    resources = {}

    for activity in activities:
        event_time = parse_time(activity.get("event_time"))
        if not event_time or event_time > cutoff:
            continue

        details = activity.get("details", "")
        details_lower = details.casefold()

        # Require an exact user ID or known email in the event details.
        user_match = bool(re.search(
            rf'(?<![A-Za-z0-9_]){re.escape(user_id)}'
            rf'(?![A-Za-z0-9_])',
            details,
            re.IGNORECASE
        ))

        email_match = any(
            email in details_lower for email in emails
        )

        if not (user_match or email_match):
            continue

        found_ids = set(
            RESOURCE_PATTERN.findall(details)
        )

        resource_id = activity.get("resource_id", "").strip()
        if resource_id:
            found_ids.add(resource_id)

        for rid in found_ids:
            entry = resources.setdefault(rid, {
                "resource_id": rid,
                "events": []
            })

            entry["events"].append({
                "activity_id": activity.get("activity_id"),
                "event_time": activity.get("event_time"),
                "event_type": activity.get("event_type"),
                "reported_result": activity.get("reported_result"),
                "details": details
            })

    return sorted(
        resources.values(),
        key=lambda item: item["resource_id"]
    )
