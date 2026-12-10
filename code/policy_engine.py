import re

RULE_ACTIONS = {
    "USER_PROFILE": "DELETE",
    "SECONDARY_IDENTIFIER": "DELETE",
    "SEARCH_INDEX_ENTRY": "DELETE",
    "CACHE_ENTRY": "DELETE",
    "SUPPORT_MESSAGE": "REDACT",
    "SUPPORT_ATTACHMENT": "DELETE",
    "ANALYTICS_PROFILE": "ANONYMIZE",
    "PRODUCT_TELEMETRY": "ANONYMIZE",
    "USER_EXPORT": "DELETE",
    "MARKETING_PROFILE": "DELETE",
    "EMAIL_DELIVERY_LOG": "REDACT",
    "SECURITY_AUDIT_LOG": "RETAIN",
    "LEGAL_HOLD_RECORD": "RETAIN",
    "BACKUP_ARCHIVE": "RETAIN",
    "ACCOUNT_TOMBSTONE": "REDACT",
}


DELETE_INTENT = re.compile(
    r"delete|deletion|deleted|deleting|erase|erasure|erased|"
    r"remove|removal|removed|purge|forget|close|"
    r"right to be forgotten|right to erasure|"
    r"삭제|제거|지우|"
    r"eliminaci[oó]n|eliminar|borrar|suprimir|"
    r"suppression|supprimer|effacer|"
    r"削除|消去|"
    r"exclus[aã]o|excluir",
    re.IGNORECASE
)

NON_DELETE_INTENT = re.compile(
    r"do not delete|don't delete|do not erase|don't erase|"
    r"cancel my deletion request|withdraw my deletion request|"
    r"keep my account|retain my account|"
    r"no quiero eliminar|ne pas supprimer|"
    r"削除しない|삭제하지",
    re.IGNORECASE
)


def is_deletion_authorized(request_text):
    """Determine whether the request explicitly authorizes deletion."""
    text = str(request_text or "").strip()

    if not text or NON_DELETE_INTENT.search(text):
        return False

    return bool(DELETE_INTENT.search(text))


def required_action(category, condition=None):
    """Return the policy action for a data category."""
    category = str(category or "").strip().upper()
    condition = str(condition or "").strip().casefold()

    if category not in RULE_ACTIONS:
        return None

    if category == "SUPPORT_MESSAGE":
        if any(term in condition for term in (
            "shared", "conversation", "order", "agent"
        )):
            return "REDACT"
        return "DELETE"

    if category == "ANALYTICS_PROFILE":
        return "ANONYMIZE" if "attributable" in condition else "RETAIN"

    if category == "PRODUCT_TELEMETRY":
        return "ANONYMIZE" if "attributable" in condition else "RETAIN"

    if category == "EMAIL_DELIVERY_LOG":
        return "REDACT" if "email" in condition else "RETAIN"

    if category == "SECURITY_AUDIT_LOG":
        return "RETAIN" if "retention" in condition else "RETAIN"

    if category == "LEGAL_HOLD_RECORD":
        return "RETAIN" if "active" in condition else "DELETE"

    if category == "BACKUP_ARCHIVE":
        return "RETAIN" if "block" in condition or "restore" in condition else "REVIEW"

    if category == "ACCOUNT_TOMBSTONE":
        return "REDACT" if "stable" in condition or "user_id" in condition else "REVIEW"

    return RULE_ACTIONS[category]


def load_rules(rows):
    """Load challenge deletion rules into a category lookup."""
    return {
        row["data_category"].strip().upper(): {
            "rule_id": row.get("rule_id", ""),
            "condition": row.get("condition", ""),
            "required_action": row.get("required_action", "")
        }
        for row in rows
    }
