# Engineering validation record

**Runtime:** Python 3.12.16; standard-library implementation.  
**Scope:** local execution on the original source message (private aggregate only), sanitized fixture and automated regression tests.

## Recorded outcomes

| Validation artifact | Observed result |
|---|---|
| Python regression suite | **19 tests passed**: 13 parser tests and 6 detection-evaluator tests |
| Original source EML | 1 distinct host mismatch; administrative context; 4 header/MIME marker classes; four declared PASS claims |
| Sanitized fixture | 1 distinct host mismatch; administrative context; 3 header/MIME marker classes; four declared PASS claims |
| PH-01 reference predicate | Triggered on public fixture |
| PH-02 reference predicate | Triggered on public fixture |
| Generated output artifacts | Analyzer JSON and reference-evaluation JSON reproduced from local execution |

## Verification coverage

The parser tests cover the original case relationships, exact-host normalization, nested anchor markup, duplicate links, non-HTTP anchors, conflicting authentication claims, MIME attachment isolation, simulation boundary handling, signature-placeholder field scoping, administrative-text extraction and the input size limit.

The detection suite verifies the independent content and simulation review paths, combined triggering, the context conjunction and the strict schema contract. The end-to-end fixture test exercises both modules together.

## Reproducibility

```bash
python -m unittest discover -s tests -v
python -m automation.email_analyzer evidence/sanitized-sample.eml
python -m automation.detection_evaluator evidence/example-analysis.json
```

[Recorded analyzer JSON](../evidence/example-analysis.json) · [Recorded rule evaluation JSON](../detection-engineering/validation-results.json)

## Scope and provenance

The original investigation report and EML belong to the case evidence set. The engineering extension was prepared with AI assistance, exercised locally, and is presented as a portfolio demonstrator. The historical tool observations are transcribed from the report. Authentication cryptography, historical reputation reproduction, live production exposure telemetry, operational containment and execution of SPL on a Splunk instance are outside this local validation scope. The GitHub CI workflow is provided for future repository execution.
