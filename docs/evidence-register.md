# Evidence register and provenance

## Sources

| ID | Artifact | Scope |
|---|---|---|
| S1 | [Walkthrough PDF](AWS_CloudTrail_Investigation_Walkthrough.pdf), 14 pages | Original write-up, commands, eight terminal figures |
| S2 | [Screenshots](../screenshots/README.md) | Eight figures extracted byte-for-byte from S1 |
| V1 | [Local validation run](../evidence/local-validation/validation.txt) | Scripts executed against the synthetic fixture |

The PDF is copied unchanged; its SHA-256 is recorded in [source-manifest.json](../evidence/source-manifest.json) and checked by the validation suite.

## Claim-to-evidence map

| Claim | Source | Limit |
|---|---|---|
| 8 log files, 37 events | S1 p.6, p.9 (Fig. 4, 6) | From the original run; logs not committed here |
| 104.102.221.250 made 27 of 37 events | S1 p.9 (Fig. 6) | Address count only; operator unknown |
| Same address browsed with Chrome, then used aws-cli as `level1` | S1 p.10 (Fig. 7) | User agents are self-reported |
| Key `ASIAZQNB3KHGIGYQXVVG` used by Lambda and by the Mac | S1 p.11 (Fig. 8) | The key-to-session link is AWS-issued, so this is strong |
| `level3` used for `ListBuckets` at 23:09:28 | S1 p.8, p.11 (Fig. 5, 8) | How the key was obtained comes from the flaws2 scenario, not the logs |
| Five `AccessDenied` on `CreateLogStream` | S1 p.9 (Fig. 6) | Shows a logging gap, not attacker action |
| XQL detection | S1 p.13 | Not executed in a live XSIAM tenant |

## Reconstruction

Commands were transcribed from S1. They were packaged as scripts with two additions that were not in the original PDF: automatic selection of the busiest external IP, and the "one key from two places" summary. Both are tested against the synthetic fixture. The [jq detection](../code/detection.jq) is a local translation of the XQL rule. SPL and KQL translations in the detection spec are reference only.
