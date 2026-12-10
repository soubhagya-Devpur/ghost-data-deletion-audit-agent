#!/usr/bin/env python3
"""Validate output.csv and score the public 32-case sample."""
from __future__ import annotations
import csv, json, sys
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "code"))
import main as agent
import importlib
agent = importlib.reload(agent)

FIELDS = ["case_id", "deletion_status", "steps_json"]
STEP_FIELDS = {"step_no", "phase", "system_id", "resource_id", "operation", "state", "evidence_id"}
OPS = {
    "FINDING": {"REPORT_REMAINING_RECORD":"PRESENT","REPORT_EXPOSED_PII":"PRESENT","REPORT_ACTIVE_DATA_FLOW":"ACTIVE","REPORT_RESTORE_RISK":"ACTIVE"},
    "REMEDIATION": {"DISABLE_DATA_FLOW":"DISABLED","BLOCK_RESTORE":"BLOCKED","DELETE_RECORD":"ABSENT","REDACT_RECORD":"REDACTED","ANONYMIZE_RECORD":"ANONYMIZED"},
    "VERIFICATION": {"VERIFY_RECORD_ABSENT":"ABSENT","VERIFY_RECORD_PRESENT":"PRESENT","VERIFY_RECORD_REDACTED":"REDACTED","VERIFY_RECORD_ANONYMIZED":"ANONYMIZED","VERIFY_DATA_FLOW_DISABLED":"DISABLED","VERIFY_RESTORE_BLOCKED":"BLOCKED"}
}

def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))

def tuple_step(x):
    return tuple(x[k] for k in ("phase","system_id","resource_id","operation","state","evidence_id"))

def main():
    requests = read_csv(ROOT / "dataset" / "deletion_requests.csv")
    output_path = ROOT / "output.csv"
    with output_path.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
        header = reader.fieldnames

    issues=[]
    if header != FIELDS: issues.append("Incorrect output header.")
    if len(rows) != len(requests): issues.append(f"Expected {len(requests)} rows; found {len(rows)}.")
    if [r["case_id"] for r in rows] != sorted(r["case_id"] for r in rows): issues.append("Rows are not sorted by case_id.")
    known_evidence={r["file_id"] for r in read_csv(ROOT/"dataset"/"evidence_files.csv")}
    counts=Counter(r["deletion_status"] for r in rows)
    step_counts=Counter()
    for row in rows:
        try: steps=json.loads(row["steps_json"])
        except Exception:
            issues.append(f'{row["case_id"]}: invalid steps_json'); continue
        if not isinstance(steps,list): issues.append(f'{row["case_id"]}: steps_json is not an array'); continue
        if row["deletion_status"]=="NOT_APPLICABLE" and steps: issues.append(f'{row["case_id"]}: NOT_APPLICABLE must have [].')
        phase_order=[]
        for i,step in enumerate(steps,1):
            if set(step)!=STEP_FIELDS: issues.append(f'{row["case_id"]}: invalid step fields')
            if step.get("step_no")!=i: issues.append(f'{row["case_id"]}: non-consecutive step numbers')
            phase=step.get("phase")
            phase_order.append({"FINDING":0,"REMEDIATION":1,"VERIFICATION":2}.get(phase,-1))
            if step.get("operation") not in OPS.get(phase,{}): issues.append(f'{row["case_id"]}: unsupported operation')
            elif OPS[phase][step["operation"]]!=step.get("state"): issues.append(f'{row["case_id"]}: operation/state mismatch')
            eid=step.get("evidence_id","")
            if phase=="FINDING" and (not eid or eid not in known_evidence): issues.append(f'{row["case_id"]}: finding missing valid evidence')
            if row["deletion_status"]=="COMPLETE" and (phase!="VERIFICATION" or not eid or eid not in known_evidence):
                issues.append(f'{row["case_id"]}: COMPLETE must contain evidence-backed verification only')
            if row["deletion_status"]=="INCOMPLETE" and phase in ("REMEDIATION","VERIFICATION") and eid:
                issues.append(f'{row["case_id"]}: future step must have empty evidence_id')
            step_counts[phase]+=1
        if phase_order!=sorted(phase_order): issues.append(f'{row["case_id"]}: phase order invalid')

    # Public sample evaluation; sample files are never imported by the prediction pipeline.
    sample_requests=read_csv(ROOT/"dataset"/"sample_deletion_requests.csv")
    sample_output={r["case_id"]:r for r in read_csv(ROOT/"dataset"/"sample_output.csv")}
    identities=read_csv(ROOT/"dataset"/"user_identities.csv")
    audit=read_csv(ROOT/"dataset"/"user_audit_log.csv")
    manifest=read_csv(ROOT/"dataset"/"evidence_files.csv")
    predicted={}
    for request in sample_requests:
        status,steps=agent.build_case(request,identities,audit,manifest)
        predicted[request["case_id"]]=(status,steps)

    status_correct=sum(predicted[c][0]==sample_output[c]["deletion_status"] for c in predicted)
    tp=fp=fn=0
    exact_sequences=0
    field_correct=field_total=0
    for cid,(status,got) in predicted.items():
        expected=json.loads(sample_output[cid]["steps_json"])
        if got==expected: exact_sequences+=1
        ekeys=Counter(tuple_step(x) for x in expected)
        gkeys=Counter(tuple_step(x) for x in got)
        tp+=sum((ekeys&gkeys).values())
        fp+=sum((gkeys-ekeys).values())
        fn+=sum((ekeys-gkeys).values())
        for i in range(max(len(expected),len(got))):
            if i>=len(expected) or i>=len(got):
                field_total+=len(STEP_FIELDS)
            else:
                for key in ("step_no","phase","system_id","resource_id","operation","state","evidence_id"):
                    field_total+=1
                    field_correct += expected[i].get(key)==got[i].get(key)

    precision=tp/(tp+fp) if tp+fp else 0
    recall=tp/(tp+fn) if tp+fn else 0
    f1=2*precision*recall/(precision+recall) if precision+recall else 0
    print("OUTPUT VALIDATION")
    print(f"rows={len(rows)} statuses={dict(counts)} steps={dict(step_counts)}")
    print(f"issues={len(issues)}")
    for issue in issues[:30]: print(" -",issue)
    print("\nPUBLIC SAMPLE")
    print(f"status_accuracy={status_correct}/{len(sample_requests)} ({status_correct/len(sample_requests):.2%})")
    print(f"step_tuple_precision={precision:.2%} recall={recall:.2%} f1={f1:.2%} (TP={tp}, FP={fp}, FN={fn})")
    print(f"positional_field_accuracy={field_correct}/{field_total} ({field_correct/field_total:.2%})")
    print(f"exact_sequence_accuracy={exact_sequences}/{len(sample_requests)} ({exact_sequences/len(sample_requests):.2%})")

    # Participant-created regression cases.
    custom=[
        ("marketing opt-out only", "Please stop promotional emails and keep my account active.", False),
        ("English deletion", "Please permanently delete my account and associated personal data.", True),
        ("Korean deletion", "이 이메일 주소에 연결된 계정의 영구 삭제를 요청합니다.", True),
        ("explicit negation", "Please do not delete my account.", False),
        ("access request", "Please send me a copy of the information held on my account.", False),
    ]
    custom_pass=sum(agent.authorized(text)==expected for _,text,expected in custom)
    cutoff_test=not agent.evidence_time_ok({"observed_at":"2026-09-16T00:00:00Z"},agent.parse_dt("2026-09-15T23:59:59Z"))
    print(f"custom_authorization_cases={custom_pass}/{len(custom)}; future_evidence_cutoff={'PASS' if cutoff_test else 'FAIL'}")
    if issues: raise SystemExit(1)

if __name__=="__main__":
    main()
