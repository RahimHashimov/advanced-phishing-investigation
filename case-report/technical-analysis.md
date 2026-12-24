# Technical investigation report — PH-001

**Investigation:** Rahim Hashimov  
**Source assessment date:** 20 July 2026  
**Evidence scope:** supplied RFC 5322 / MIME message and historical analysis records  
**Assessment:** High-confidence phishing indicators

## Analytic question

Why did an apparently reputable message, with embedded PASS authentication results and a clean scanner verdict, contain a misleading domain reference and transport/authentication anomalies?

The investigation examined the message at three levels: originating metadata and trust boundaries, rendered-intent versus extracted artifacts, and historical external intelligence. This allowed the classification to be based on the evidence rather than a single reputation verdict.

## Evidence provenance

The original EML and ten-page investigation report are retained privately. The public evidence consists of defanged analytical excerpts and a minimal regression fixture with reserved example domains. The page references below refer to the private source PDF, while the public artifacts reproduce key observations and relationships.

| Evidence ID | Source report pages | Observed evidence | Analytical contribution |
|---|---|---|---|
| E01 | 4 | Authentication-Results asserts SPF/DKIM/DMARC/ARC PASS; placeholder DKIM/ARC signatures; MXToolbox detailed inconsistencies | Separates embedded assertions from independent authentication evidence |
| E02 | 3–4 | Two Received hops with 2-second interval; one documentation-only IP | Documentation-range address is a transport-context marker; transit time separately interpreted as ordinary |
| E03 | 4, 8 | Explicit simulation MIME boundary and campaign naming | Strong additional evidence of exercise-like origin |
| E04 | 5 | Visible label and actual href refer to distinct hosts | Establishes misleading hyperlink presentation |
| E05 | 5 | Administrative-verification theme, discount, project details, lookalike branding | Establishes social-engineering context |
| E06 | 5–7 | Domain-level negative categories and clean classifications for other artifacts | Corroborates suspicious content while separating shared infrastructure reputation |

See [defanged header/content excerpt](../evidence/email-headers.txt) and [observable inventory](../threat-intelligence/indicators.csv).

## 1. Header analysis — authentication trust boundary

I examined the message's Authentication-Results, DKIM-Signature, ARC headers and recorded delivery chain. The submitted Authentication-Results asserted four PASS values. Google Admin Toolbox displayed those assertions, while MXToolbox detailed results identified inconsistencies. The literal placeholder values in DKIM/ARC and the simulation boundary supplied additional evidence independently of the displayed PASS results.

| Layer | Observation | Interpretation |
|---|---|---|
| Authentication-Results | SPF, DKIM, DMARC, ARC: PASS (embedded claim) | Asserted results depend on the trustworthiness of the receiving boundary. |
| DKIM and ARC | Signature/hash placeholders | Authentication anomaly; a placeholder is not cryptographic proof. |
| Received headers | Two claimed transport hops | Supplied route records a two-second gap. |
| One claimed relay IP | `192[.]0[.]2[.]12` | TEST-NET-1 documentation address, consistent with constructed transport metadata. |
| Campaign and MIME metadata | Simulation-like campaign naming and explicit SimEngine boundary | Independent contextual markers within the email structure. |

The combined evidence is stronger than any single field. The recorded inter-hop delay is ordinary and was excluded as a suspicious indicator. The visible mail-chain endpoint differs from Exchange Online mailbox delivery; absence of a particular mailbox-delivery header therefore carried little analytical weight.

## 2. MIME and content analysis

The content analysis compared the human-visible hyperlink label with the target encoded in the HTML attribute:

```text
Visible link label:  docsign[.]com
Actual href host:    aws[.]amazon[.]com
```

The original path and query token were removed for publication. The relationship survives redaction: the domain the recipient sees differs from the host in the actual hyperlink. I correlated this discrepancy with the administrative-verification theme, discount incentive and document-signature branding (E05). The email used familiar business-project references to add plausibility.

This is evidence of deceptive presentation. It is not, on its own, evidence that the actual hosted destination executed malicious behavior. The scanner's clean result concerned the extracted URL and message artifacts, while the displayed domain was assessed separately.

## 3. Intelligence and correlation

I compared the observed reputation results by artifact type. Palo Alto and Broadcom categorized the referenced domain negatively; IPQualityScore described it as suspicious with a risk score of 47/100. VirusTotal reported a clean originating IP. The automated scanner reported a clean message and AWS URL.

| Hypothesis | Supporting evidence | Assessment |
|---|---|---|
| Phishing exercise (source report classification) | E01–E03: placeholders, documentation IP and simulation naming; E04–E05: emulated phishing content | Strongly supported; selected classification |
| Ordinary promotional email | Shared cloud infrastructure and clean scanner verdicts | Clean infrastructure alone does not explain the header anomalies and deceptive indicators |
| Malicious production campaign | E04–E06: phishing-like content and historical negative domain reputation | Suspicious pattern informs production response design; production execution is outside the evidence scope |

The final decision was not a reputation majority vote. Header and MIME artifacts provide context for the source report's exercise classification; content and reputation indicators explain the message-level risk. The source investigation rated the message high risk in an unexpected production context.

## 4. Decision and engineering translation

**Assessment:** High-confidence phishing indicators. The four strongest reproducible marker classes are the signature placeholders, documentation IP, explicit boundary marker and simulation-like campaign marker. The link-label mismatch and administrative theme provide an additional detection opportunity.

| Evidence | Engineering control |
|---|---|
| E04–E05 | PH-01: content mismatch combined with administrative language |
| E01–E03 | PH-02: header and campaign-marker review stream |
| E06 | Contextual enrichment of individual observables rather than blanket blocklists |

The local engineering extension extracted the matching signals from the original message and public fixture. See the [validation record](validation.md) for measured output and the [detection design](../detection-engineering/README.md) for rule predicates.

## 5. ATT&CK mapping

- **T1566.002 – Spearphishing Link:** the targeted business message contains a link.
- **T1036 – Masquerading:** misleading brand and domain presentation imitate a recognizable service.
- **T1204.001 – Malicious Link:** user interaction is the modeled next step.

These are mappings of the emulated intent and behavior, not a reconstruction of actual attack execution.

## Case disposition

The available artifacts support the classification and an evidence-led response design. [Case disposition and production response rationale](../incident-response/phishing-playbook.md) records the analytical decision and the operational actions that would follow if equivalent indicators appeared unexpectedly in a monitored production environment.
