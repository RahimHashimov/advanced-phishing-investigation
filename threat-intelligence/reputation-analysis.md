# Threat intelligence correlation

**Source:** original investigation report, pages 5–7; observations on or before 20 July 2026.

The investigation used multiple sources to assess distinct artifacts: the visible referenced domain, the actual href, the sender domain, the claimed originating IP and the submitted header. Vendor results were reconciled by artifact and analytical purpose.

| Vendor / tool | Artifact | Recorded result | Evidentiary interpretation |
|---|---|---|---|
| Palo Alto URL Filtering | `docsign[.]com` | Phishing category | Negative reputation for the referenced domain |
| Broadcom WebPulse | Same domain | Security Risk: Placeholders and Suspicious | Corroborating negative reputation |
| IPQualityScore | Same domain | Suspicious=true; score 47/100; redirected=true | Contextual risk/redirect signal; vendor also recorded phishing/malware/spam=false |
| VirusTotal | Claimed IP `148[.]163[.]158[.]122` | Clean | Reputation result for the IP, not the presented domain or message intent |
| Automated email scanner | Message, sender domain and actual href | Clean; zero attachments | Different inspection scope from the domain-label analysis |
| URLScan / Safe Browsing | Earlier checks | Earlier clean or unclassified results as recorded | Historical infrastructure observations |
| MXToolbox | Header and auth checks | Contradictory detailed findings | Relevant to authentication and trust-boundary analysis |
| Google Admin Toolbox | Submitted header | Displayed declared PASS results | Header visualization |

The material analytical distinction was the negative classification of the visible referenced domain compared with clean ratings for other artifacts. The negative findings corroborated the suspicious pretext while the header and MIME anomalies supplied independent campaign context.

The recorded reputation findings are historical observations from the source report. Domain ownership, IP resolution and reputation are time-sensitive; production controls require current, artifact-specific context. [Defanged observable inventory](indicators.csv).
