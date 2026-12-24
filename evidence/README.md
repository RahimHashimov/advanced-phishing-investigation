# Public evidence and reproducibility

The underlying investigation used the original EML and a ten-page analysis report dated 20 July 2026. This public edition retains the evidence relationships without publishing the source message, recipient identity, tracking tokens, original campaign identifiers or screenshots containing those details.

| Artifact | Evidence value |
|---|---|
| [email-headers.txt](email-headers.txt) | Defanged analytical excerpt of the recorded header and HTML observations |
| [sanitized-sample.eml](sanitized-sample.eml) | Minimal non-deliverable regression fixture with reserved example domains and documentation IP addresses |
| [example-analysis.json](example-analysis.json) | Actual normalized analyzer result derived from the sanitized fixture |
| [validation-results.json](../detection-engineering/validation-results.json) | Actual local evaluation of PH-01 and PH-02 on the normalized fixture |

The public fixture preserves the domain-label/href relationship, authentication assertions, administrative-verification context and three header/MIME marker classes. The private source contains a fourth marker class (simulation-like campaign identifier). The four marker classes and one unique host mismatch were reproduced from the private source during local validation.

The original evidence remains the forensic source; the public artifacts are derivatives suitable for technical review and reproducible testing. The historical vendor observations are documented separately in [threat intelligence](../threat-intelligence/reputation-analysis.md).
