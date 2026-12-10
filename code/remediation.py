def make_step(step_no, phase, system_id, resource_id,
              operation, state, evidence_id=""):
    return {
        "step_no": step_no,
        "phase": phase,
        "system_id": system_id,
        "resource_id": resource_id,
        "operation": operation,
        "state": state,
        "evidence_id": evidence_id
    }


SYSTEMS = {
    "USER_PROFILE": "account_service",
    "SECONDARY_IDENTIFIER": "identity_service",
    "SEARCH_INDEX_ENTRY": "search_service",
    "CACHE_ENTRY": "cache_service",
    "SUPPORT_MESSAGE": "support_platform",
    "SUPPORT_ATTACHMENT": "support_platform",
    "ANALYTICS_PROFILE": "analytics_platform",
    "PRODUCT_TELEMETRY": "telemetry_platform",
    "USER_EXPORT": "export_service",
    "MARKETING_PROFILE": "marketing_platform",
    "EMAIL_DELIVERY_LOG": "email_service",
    "SECURITY_AUDIT_LOG": "security_service",
    "LEGAL_HOLD_RECORD": "legal_service",
    "BACKUP_ARCHIVE": "backup_service",
    "ACCOUNT_TOMBSTONE": "identity_service",
    "DATA_FLOW": "integration_service"
}

OPERATIONS = {
    "DELETE": "DELETE_RECORD",
    "REDACT": "REDACT_RECORD",
    "ANONYMIZE": "ANONYMIZE_RECORD",
    "RETAIN": "PRESERVE_RECORD",
    "REVIEW": "MANUAL_REVIEW"
}


def build_plan(findings):
    steps = []
    step_no = 1

    # Phase 1: evidence-backed findings.
    for item in findings:
        steps.append(make_step(
            step_no,
            "FINDING",
            item.get("system_id") or SYSTEMS.get(
                item.get("category"), "unknown"
            ),
            item["resource_id"],
            "RECORD_CURRENT_STATE",
            item.get("observed_state", "UNKNOWN"),
            item.get("evidence_id", "")
        ))
        step_no += 1

    # Phase 2a: stop propagation and block restores first.
    for item in findings:
        category = item.get("category")
        state = item.get("observed_state")

        if category == "DATA_FLOW" and state in ("ACTIVE", "ENABLED"):
            steps.append(make_step(
                step_no, "REMEDIATION", "integration_service",
                item["resource_id"], "DISABLE_DATA_FLOW", "PLANNED"
            ))
            step_no += 1

        elif category == "BACKUP_ARCHIVE" and state in (
            "RESTORABLE", "UNBLOCKED"
        ):
            steps.append(make_step(
                step_no, "REMEDIATION", "backup_service",
                item["resource_id"], "BLOCK_RESTORE", "PLANNED"
            ))
            step_no += 1

    # Phase 2b: apply category-specific cleanup.
    for item in findings:
        category = item.get("category")
        action = item.get("required_action")
        state = item.get("observed_state")

        if category in ("DATA_FLOW", "BACKUP_ARCHIVE"):
            continue

        operation = None

        if action == "DELETE" and state not in (
            "ABSENT", "DELETED", "NOT_FOUND"
        ):
            operation = OPERATIONS["DELETE"]

        elif action == "REDACT" and state not in (
            "REDACTED", "ANONYMIZED"
        ):
            operation = OPERATIONS["REDACT"]

        elif action == "ANONYMIZE" and state not in (
            "ANONYMIZED", "DEIDENTIFIED"
        ):
            operation = OPERATIONS["ANONYMIZE"]

        if operation:
            steps.append(make_step(
                step_no,
                "REMEDIATION",
                item.get("system_id") or SYSTEMS.get(category, "unknown"),
                item["resource_id"],
                operation,
                "PLANNED"
            ))
            step_no += 1

    return steps


def add_verifications(steps, requirements):
    step_no = len(steps) + 1

    for item in requirements:
        steps.append(make_step(
            step_no,
            "VERIFICATION",
            item["system_id"],
            item["resource_id"],
            item["operation"],
            item["expected_state"],
            ""
        ))
        step_no += 1

    return steps
