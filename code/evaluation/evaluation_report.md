# Evaluation Report — Ghost Data Still Exists

## Run summary

- Input: `dataset/deletion_requests.csv`
- Output: root-level `output.csv`
- Requests processed: **518**
- Status distribution: **160 COMPLETE, 352 INCOMPLETE, 6 NOT_APPLICABLE**
- Total emitted steps: **2,467** (650 FINDING, 650 REMEDIATION, 1,167 VERIFICATION)
- Runtime for the final full-dataset run: approximately **39.5 seconds** in the development environment.

## Output-contract validation

The validation script checked the complete generated file:

- Exact header and column order: PASS (`case_id,deletion_status,steps_json`)
- Exactly 518 rows: PASS
- Sorted by `case_id`: PASS
- Valid JSON arrays and exact step fields: PASS
- Consecutive step numbers: PASS
- Allowed phases, operations, and operation/state combinations: PASS
- FINDING evidence references present in the participant evidence manifest: PASS
- COMPLETE cases contain evidence-backed VERIFICATION steps only: PASS
- INCOMPLETE future remediation/verification steps have empty evidence references: PASS
- NOT_APPLICABLE rows have empty step arrays: PASS
- Total structural validation issues: **0**

## Public 32-case sample evaluation

The pipeline was run against `sample_deletion_requests.csv` and compared with `sample_output.csv`. These sample files are used only by the evaluation script, not by the prediction pipeline.

| Metric | Result |
|---|---:|
| Deletion-status accuracy | **32/32 (100.00%)** |
| Step-tuple precision | **99.38%** (161 TP, 1 FP) |
| Step-tuple recall | **83.42%** (161 TP, 32 FN) |
| Step-tuple F1 | **90.70%** |
| Positional field accuracy | **980/1,358 (72.16%)** |
| Exact sequence accuracy | **10/32 (31.25%)** |

Positional field accuracy compares each step position and its seven required fields; missing or extra positions count as incorrect fields. Step-tuple precision/recall treats the six semantic fields (phase, system, resource, operation, state, evidence reference) as a multiset, so it does not by itself measure ordering. Exact sequence accuracy is the strictest measure and requires every step and its order to match.

## Additional participant-created evaluation cases

| Case | Expected | Result |
|---|---|---|
| Promotional-email opt-out while keeping the account | NOT deletion-authorized | PASS |
| Explicit English request for permanent account deletion | Deletion-authorized | PASS |
| Korean account-deletion request | Deletion-authorized | PASS |
| Explicit “do not delete my account” instruction | NOT deletion-authorized | PASS |
| Access/copy request without deletion intent | NOT deletion-authorized | PASS |
| Evidence timestamp after `audit_at` | Excluded | PASS |

## Failures found and improvements made

1. **False identity matches from string prefixes.** A naïve substring check could match `user_43` against `user_437`. Matching was changed to exact user-ID, email, and hash tokens, with conservative phone/name handling.
2. **Incomplete trace grouping.** Some log files correlate records using `requestId` rather than `trace_id`. Both forms are now grouped so a lookup line and its resource-result line can be considered together.
3. **Evidence time leakage.** The loader filters both manifest capture times and embedded observation/update timestamps against each request's `audit_at`.
4. **Resource extraction noise.** Resource identifiers are restricted to concrete typed identifiers with numeric suffixes; service names and field names are not accepted as resource IDs.
5. **Policy-state interpretation.** The parser distinguishes active data flows, restore-eligible backups, remaining search/export records, identifiable analytics/support records, and retained/redacted records. Future steps use empty evidence references.
6. **Authorization negation.** Direct negation such as “do not delete” is checked before deletion-intent terms. English and Korean deletion phrasing are included.
7. **OCR association risk.** Multi-resource screenshots are matched conservatively at the OCR-line level instead of assigning every resource in a screenshot to every email shown in it. A small OCR email repair threshold is used only for image evidence.

## Known limitations requiring further work

- **Eight authorized requests have no evidence record that could be safely linked to the subject by the request's audit cutoff.** They remain `INCOMPLETE` with an empty `steps_json` rather than receiving invented resource IDs or unsupported findings: `case_61`, `case_363`, `case_369`, `case_416`, `case_417`, `case_517`, `case_519`, and `case_521`.
- Some anonymized records contain no surviving subject identifier. Without a trustworthy cross-reference, the agent cannot safely attribute those records to a particular subject. This contributes to the public-sample step recall and exact-sequence gap.
- The implementation is a deterministic evidence parser and policy engine. It does not call an external LLM and does not claim to infer relationships that the participant-visible evidence does not establish.

The public sample status score is strong, but the step/sequence results and the eight evidence gaps mean this artifact should be treated as a tested working submission candidate, **not a guaranteed full-score solution**.
