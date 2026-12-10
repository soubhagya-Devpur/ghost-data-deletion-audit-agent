import json

VALID_STATUSES = {"COMPLETE", "INCOMPLETE", "NOT_APPLICABLE"}
VALID_PHASES = {"FINDING": 1, "REMEDIATION": 2, "VERIFICATION": 3}

STEP_FIELDS = {
    "step_no", "phase", "system_id", "resource_id",
    "operation", "state", "evidence_id"
}


def validate_step_order(steps):
    phases = []
    for step in steps:
        phase = step.get("phase")
        if phase not in VALID_PHASES:
            return False
        phases.append(VALID_PHASES[phase])
    return phases == sorted(phases)


def validate_case(row, known_evidence=None):
    errors = []

    if row.get("deletion_status") not in VALID_STATUSES:
        errors.append("Invalid deletion_status")

    try:
        steps = json.loads(row.get("steps_json", "[]"))
    except (TypeError, json.JSONDecodeError):
        return ["steps_json is not valid JSON"]

    if not isinstance(steps, list):
        return ["steps_json must contain a JSON array"]

    if row.get("deletion_status") == "NOT_APPLICABLE" and steps:
        errors.append("NOT_APPLICABLE must have empty steps")

    for index, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            errors.append(f"Step {index} is not an object")
            continue

        if set(step) != STEP_FIELDS:
            errors.append(f"Step {index} has incorrect fields")

        if step.get("step_no") != index:
            errors.append(f"Step {index} has incorrect step_no")

        if not step.get("system_id") or not step.get("resource_id"):
            errors.append(f"Step {index} missing system/resource")

        if step.get("phase") == "FINDING" and not step.get("evidence_id"):
            errors.append(f"Finding {index} has no evidence reference")

        if step.get("phase") in ("REMEDIATION", "VERIFICATION"):
            if step.get("evidence_id"):
                errors.append(f"Planned step {index} must have empty evidence_id")

        if known_evidence is not None:
            evidence_id = step.get("evidence_id")
            if evidence_id and evidence_id not in known_evidence:
                errors.append(f"Unknown evidence_id in step {index}")

    if not validate_step_order(steps):
        errors.append("Steps are not in FINDING/REMEDIATION/VERIFICATION order")

    return errors


def validate_output(rows, expected_case_ids, known_evidence=None):
    errors = []

    if len(rows) != len(expected_case_ids):
        errors.append(
            f"Expected {len(expected_case_ids)} rows, found {len(rows)}"
        )

    actual_ids = [row.get("case_id") for row in rows]

    if len(actual_ids) != len(set(actual_ids)):
        errors.append("Duplicate case_id values")

    if set(actual_ids) != set(expected_case_ids):
        errors.append("Output case IDs do not match input case IDs")

    if actual_ids != sorted(actual_ids):
        errors.append("Rows are not sorted by case_id")

    for row in rows:
        for error in validate_case(row, known_evidence):
            errors.append(f'{row.get("case_id")}: {error}')

    return errors
