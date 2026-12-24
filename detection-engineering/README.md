# Detection engineering — from investigation to SIEM signals

## Design rationale

The case exposed two distinct analytical signals. The first is a content-level relationship: a domain-shaped HTML label points to another host and the body contains an administrative-verification theme. The second consists of unusual construction markers in headers and MIME metadata. Separating them preserves review context without suppressing a content alert merely because simulation markers are present.

<img src="../assets/detection-workflow.png" alt="Detection engineering pipeline: EML evidence, Python analyzer, JSON enrichment, independent PH-01 and PH-02 review signals." width="100%">

| Detection | Case evidence | Predicate | Review outcome |
|---|---|---|---|
| PH-01 · Content mismatch | E04 + E05 | `link_mismatch_count > 0 AND admin_request = true` | Host mismatch plus administrative context |
| PH-02 · Header and metadata | E01–E03 | `simulation_marker_count > 0` | Campaign-authorization review |

The rules intentionally use independent predicates. Campaign context and deceptive content are distinct signals; both remain visible to the analyst.

## Normalized event contract

The analyzer emits one JSON event per message with schema 1.0 and event_type email_analysis. The Splunk prototype uses `index=email_security` and `sourcetype=email_analysis:json` as lab-specific placeholders.

| Field | Type | Case meaning |
|---|---|---|
| link_mismatch_count | integer | Deduplicated different host pairs extracted from domain-shaped HTML labels |
| admin_request | boolean | Administrative-verification language heuristic |
| simulation_marker_count | integer | Distinct marker classes in inspected content and headers |
| simulation_markers | array | Names of the identified marker classes |
| declared_authentication | object | Authentication-Results claims grouped by method |
| authentication_verified | boolean | Offline parser verification status; always false |
| assessment | string | Local review classification, separate from a compromise verdict |

The public event contract avoids recipient/sender addresses, raw URL paths, and query tokens. A production integration would enrich message/recipient identifiers from trusted gateway telemetry in an authorized environment.

## Implemented artifacts

- [PH-01 SPL prototype](splunk/ph-01-content-mismatch.spl) — content context correlation.
- [PH-02 SPL prototype](splunk/ph-02-simulation-review.spl) — header and campaign-marker review.
- [Reference evaluator](../automation/detection_evaluator.py) — executable Python implementation of both intended predicates.
- [Recorded evaluation result](validation-results.json) — actual output for the public case fixture.
- [Automated tests](../tests/test_detection_evaluator.py) — predicate behavior, strict event schema, and end-to-end fixture validation.

## Executed case validation

The analyzer generated the public JSON sample. The local evaluator returned two review signals:

| Detection | Observed input | Result |
|---|---|---|
| PH-01 | 1 unique mismatch; administrative context detected | Triggered |
| PH-02 | 3 header/MIME marker classes | Triggered |

The Python predicate suite verified the independent content-only and simulation-only paths, simultaneous triggering and input validation. The parser suite exercised domain normalization, attachment separation, duplicate-link handling and ambiguous authentication claims.

```bash
python -m automation.email_analyzer evidence/sanitized-sample.eml > evidence/example-analysis.json
python -m automation.detection_evaluator evidence/example-analysis.json
python -m unittest discover -s tests -v
```

## Tuning and deployment design

Exact-host mismatch is a useful review signal, not proof of malicious destination behavior. Legitimate tracking services, links through approved redirection providers and alternate subdomains can produce mismatches. The administrative-context condition adds precision but may miss other social-engineering themes. The construction-marker heuristic is case-specific rather than an exhaustive phishing-simulation detector.

For live SIEM deployment, relevant design decisions include mapping the observed field types, calculating normal mismatch rates from representative authorized samples, correlating campaign authorization, preserving trusted recipient/message identifiers, and choosing deduplication and alert routing policies.

**Validation boundary:** executable validation covers the Python analyzer and equivalent local rule predicates. The supplied SPL is a deployment design; Splunk-specific execution, ingestion behavior and alert tuning remain environment-dependent.
