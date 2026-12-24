# PH-001 — case disposition and response rationale

**Case type:** Email forensics and phishing analysis  
**Assessment:** High-confidence phishing indicators  
**Response scope:** Case-specific operational design based on the available evidence

## 1. Investigation decision record

| Decision | Evidence | Rationale |
|---|---|---|
| Identified suspicious phishing-style content | E01–E05 | Explicit construction markers, non-production relay address and deceptive hyperlink presentation reinforce one another. |
| Assessed message behavior as suspicious | E04–E06 | The administrative-verification theme and misleading domain presentation align with the historical negative domain classifications. |
| Distinguished reputation from sender authorization | E01, E06 | Embedded authentication assertions and shared-infrastructure reputation have different evidentiary meanings. |
| Prioritized campaign-specific review over infrastructure-wide blocking | E04, E06 | A broad block of shared cloud infrastructure could disrupt legitimate service; campaign-scoped controls have lower collateral impact. |

The assessment is based on the original investigation and offline evidence processing. The source report identified the message as a phishing exercise. [Technical evidence matrix](../case-report/technical-analysis.md).

## 2. Production response design

For an equivalent unexpected message in a monitored production environment, the response design would start with evidence preservation and campaign-authorization review. The case-specific identifiers would support scope determination across the mail gateway and mailbox environment. Proxy, DNS, endpoint and identity logs would provide additional context about interaction and potential exposure.

| Evidence-driven decision point | Operational response design | Owner / coordination |
|---|---|---|
| Campaign-context indicators | Validate exercise authorization and intended recipient scope | SOC and security-awareness team |
| Unauthorized or unexpected delivery | Targeted message quarantine and related-message scoping | SOC and messaging team |
| User interaction or credential exposure | Identity and session investigation; proportionate credential/session controls under approval | SOC and IAM |
| Endpoint activity associated with compromise | Endpoint investigation and controlled isolation if warranted | Incident response and endpoint team |

The design separates suspicious delivery from a confirmed exposure event and tailors containment to the available production telemetry. It preserves business continuity by avoiding indiscriminate blocking of shared cloud services.

## 3. Closure and detection feedback

A production case record would include the final disposition, campaign authorization status, affected recipient scope, correlation queries, actions and observed validation results. Those details would support escalation decisions and an auditable closure rationale.

For this portfolio case, the implemented follow-up is the **offline signal-extraction and detection-design extension**: PH-01 for misleading link presentation plus administrative context and PH-02 for header and campaign-marker review. [Detection design and executed local validation](../detection-engineering/README.md).

The recorded investigation scope is the original email evidence, historical tool observations and the subsequent offline analysis. The operational response above is a proposed design rather than a production execution record.
