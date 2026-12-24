<div align="center">

<img src="assets/banner.svg" alt="Advanced phishing investigation — email forensics, detection engineering and incident response" width="100%">

![SOC Case Study](https://img.shields.io/badge/SOC-Email%20Forensics-0969da?style=flat-square)
![Python](https://img.shields.io/badge/Python-Offline%20Analyzer-3776AB?style=flat-square&logo=python&logoColor=white)
![Splunk](https://img.shields.io/badge/Splunk-Detection%20Design-090909?style=flat-square&logo=splunk&logoColor=white)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-Behavior%20Mapping-AC2828?style=flat-square)

**Rahim Hashimov · Cybersecurity Portfolio Case PH-001**

[Technical analysis](case-report/technical-analysis.md) · [Evidence](evidence/) · [Threat intelligence](threat-intelligence/) · [Detection engineering](detection-engineering/) · [Case disposition](incident-response/phishing-playbook.md)

</div>

## Investigation outcome

During this email investigation, I identified deceptive hyperlink presentation and inconsistencies between the message's declared authentication results and its actual header construction. Correlation with historical threat intelligence revealed suspicious classifications for the referenced lookalike domain despite clean results for other artifacts.

**Assessment: high-confidence phishing indicators identified.** The original assessment considered the message high risk if received unexpectedly in production. This case demonstrates how artifact-level investigation and contextual correlation can identify phishing-style behavior beyond an automated scanner's verdict.

| Case date | Evidence source | Link mismatch | Header / MIME marker classes |
| :--- | :--- | :---: | :---: |
| 20 July 2026 | RFC 5322 / MIME email and investigation report | **1** | **4** |

The marker count and link mismatch are reproduced by the offline analyzer on the private source message. The public fixture preserves the underlying analytical mechanism using reserved example domains.

<img src="assets/findings.png" width="100%" alt="Artifact-level correlation: automated clean verdicts, deceptive link presentation, and authentication and transport anomalies.">

## 01 / Technical investigation and evidence

My investigation followed the message from its transport and authentication metadata through MIME content, hyperlink extraction and threat intelligence.

<img src="assets/investigation-workflow.png" alt="Investigation workflow: email evidence, header and routing analysis, MIME analysis, threat intelligence, evidence correlation, phishing-risk assessment and detection design." width="100%">

| Evidence | Technical finding | Analytical significance |
| :--- | :--- | :--- |
| E01 · Authentication | SPF, DKIM, DMARC and ARC declared PASS; placeholder signatures and inconsistent tool findings | Declared assertions and verified authentication are distinct evidence sources. |
| E02 · Transport | Documentation-range relay IP and two-second recorded hop interval | Transport metadata requires validation; the delay itself is ordinary. |
| E03 · MIME | Distinctive MIME boundary and campaign marker | Additional evidence for campaign correlation. |
| E04 · HTML | Visible label `docsign[.]com` differed from the actual href host `aws[.]amazon[.]com` | Deceptive presentation and potential href-only detection gap. |
| E05 · Content | Administrative verification request, discount and business-project references | Social-engineering pretext and intended account-related action. |
| E06 · Intelligence | Negative classifications of the referenced domain; clean classifications of other artifacts | Artifact-level verdicts answer different questions. |

[Full evidence matrix and analysis](case-report/technical-analysis.md) · [Defanged source excerpts](evidence/email-headers.txt)

### Why the link mismatch matters

```text
Displayed domain       →  docsign[.]com
Actual href host       →  aws[.]amazon[.]com
Historical scanner     →  clean rating for extracted AWS URL
Analytical correlation →  deceptive presentation + administrative pretext
```

The displayed domain is the artifact the recipient was presented with; the href is the actual extracted destination. Their differing identities explain a plausible detection gap when analysis focuses on href reputation alone. The scanner's proprietary logic is outside the available evidence.

## 02 / Threat intelligence correlation

The original investigation recorded the following historical assessments on or before **20 July 2026**.

| Source | Artifact | Recorded result |
| :--- | :--- | :--- |
| Palo Alto Networks URL Filtering | Referenced domain | Phishing category |
| Broadcom WebPulse | Referenced domain | Security Risk; Placeholders and Suspicious |
| IPQualityScore | Referenced domain | Suspicious; risk score **47/100**; redirected |
| VirusTotal | Claimed originating IP | Clean at observation time |
| Automated email scanner | Extracted URL and message | Clean at observation time |
| MXToolbox / Google Admin Toolbox | Headers | Detailed inconsistency vs displayed PASS assertions |

The domain and IP reputation observations were treated as contextual evidence, rather than as votes for a single classification. A clean shared IP rating and a negative referenced-domain rating can coexist.

[Historical intelligence record](threat-intelligence/reputation-analysis.md) · [Observable inventory](threat-intelligence/indicators.csv)

## 03 / ATT&CK behavior mapping

| Technique | Evidence-based relationship |
| :--- | :--- |
| [T1566.002](https://attack.mitre.org/techniques/T1566/002/) · Spearphishing Link | E04–E05 · Targeted link embedded in a business pretext. |
| [T1036](https://attack.mitre.org/techniques/T1036/) · Masquerading | E04–E05 · Misleading brand and link presentation. |
| [T1204.001](https://attack.mitre.org/techniques/T1204/001/) · Malicious Link | E04–E05 · User interaction is the modeled objective. |

These mappings describe the phishing behaviors reflected in the message content.

## 04 / Engineering extension

The investigation has been extended into a reproducible offline analysis pipeline. It extracts evidence from EML bytes, emits normalized JSON and exposes fields suitable for detection design.

<img src="assets/engineering-pipeline.png" alt="Offline analysis pipeline: EML fixture, Python parser, normalized JSON, tested local evaluator, proposed Splunk integration and analyst review signals." width="100%">

| Component | Delivered artifact |
| :--- | :--- |
| Evidence extraction | [Python analyzer](automation/email_analyzer.py) |
| Rule evaluation | [Local detection evaluator](automation/detection_evaluator.py) |
| SIEM detection design | [PH-01](detection-engineering/splunk/ph-01-content-mismatch.spl) · [PH-02](detection-engineering/splunk/ph-02-simulation-review.spl) |
| Reproducible output | [Sanitized JSON event](evidence/example-analysis.json) · [Rule evaluation](detection-engineering/validation-results.json) |
| Automated verification | **19 passing regression tests** · [Validation record](case-report/validation.md) |
| Case disposition | [Decisions and proposed production response](incident-response/phishing-playbook.md) |

### Reproduce the results

Python 3.10+; standard library only. Analysis is performed locally without network requests.

```bash
python -m automation.email_analyzer evidence/sanitized-sample.eml
python -m automation.detection_evaluator evidence/example-analysis.json
python -m unittest discover -s tests -v
```

**Recorded result from the source message and public fixture:**

| Field | Private source aggregate | Public fixture |
| :--- | ---: | ---: |
| Unique link mismatch pairs | 1 | 1 |
| Distinct header / MIME marker classes | 4 | 3 |
| Administrative-verification signal | Detected | Detected |
| Declared authentication claims | PASS (4 methods) | PASS (4 methods) |

| Detection | Local reference evaluation of the public case |
| :--- | :--- |
| PH-01 · Content mismatch and administrative context | Triggered |
| PH-02 · Header and metadata review | Triggered |

The local evaluator validates the intended predicates against analyzer output; the corresponding SPL files are implementation prototypes for a Splunk lab.

## 05 / Decision and response rationale

I classified the delivered sample based on the strongest available evidence: deceptive link presentation, administrative-social-engineering context, header/MIME anomalies, and cross-artifact reputation findings. The disposition separates suspicious content from the verified scope of the investigation.

The documented response design prioritizes evidence preservation, campaign ownership validation, narrowly targeted controls and investigation of potential user exposure. This protects shared cloud infrastructure from unnecessary domain-wide or IP-wide blocking. [Read the case-specific decision record](incident-response/phishing-playbook.md).

---

### Scope and provenance

This personal portfolio case is based on the author's investigation report and supplied email. The source report identifies the email as a phishing exercise; the analysis demonstrates techniques applicable to enterprise SOC investigations. The public edition is deliberately redacted; the engineering extension was prepared with AI assistance and locally tested during portfolio packaging. The historical vendor observations are reported as of the source investigation date. The analysis covers email evidence and offline processing; live mail/identity/endpoint telemetry, SPL execution in a Splunk instance and production containment are separate operational activities.

[Validation and limitations](case-report/validation.md) · [Evidence handling](evidence/README.md)
