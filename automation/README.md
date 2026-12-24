# Implementation — offline email analysis and detection evaluation

The engineering extension converts the original investigation mechanisms into a small, reproducible pipeline.

## Components

| Module | Function |
|---|---|
| [email_analyzer.py](email_analyzer.py) | MIME-aware extraction, authentication claim parsing, exact-host comparison, header and MIME marker detection and JSON normalization |
| [detection_evaluator.py](detection_evaluator.py) | Validates the event contract and evaluates independent PH-01 and PH-02 review predicates |

The Python standard library is the sole dependency. Input is a local EML capped at 5 MiB. The tool parses content without fetching URLs or executing attachments; it emits domain/IP values defanged and omits the message body, addresses and URL paths. The original source and sanitized fixture were both evaluated offline.

## Run

```bash
python -m automation.email_analyzer evidence/sanitized-sample.eml
python -m automation.detection_evaluator evidence/example-analysis.json
python -m unittest discover -s tests -v
```

## Design decisions

- **Authentication:** extracted assertions remain distinct from cryptographic or gateway verification. Conflicting header claims are preserved as conflicting.
- **Host normalization:** case folding, trailing DNS-dot normalization and IDNA encoding support exact-host comparisons. Generic anchor text is outside this particular detection.
- **MIME boundary:** attachments and attached messages are isolated from outer-body inspection. Deduplication counts distinct displayed/target host pairs rather than repeated buttons.
- **Header and MIME evidence:** marker classes correspond to concrete patterns in the case; signature placeholders are identified in signature/hash values rather than domain or selector names.
- **Output:** the evaluator returns triggered review signals without claiming maliciousness, user impact or production incident execution.

The implementation is a focused defensive demonstrator, not a fully hardened mail gateway or authentication verifier. Exact-host comparison can include benign tracking/alias differences, MIME/HTML handling is heuristic, and destination behavior falls outside offline parsing. Private hostnames may still be sensitive even when defanged.
