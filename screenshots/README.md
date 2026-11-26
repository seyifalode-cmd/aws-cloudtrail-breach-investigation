# Image provenance

These eight PNGs are extracted directly from the image objects embedded in the original [walkthrough PDF](../docs/AWS_CloudTrail_Investigation_Walkthrough.pdf) (`pdfimages -png`). They keep the source pixels; nothing was re-captured, annotated or altered. The secret access key in Figure 3 was blacked out in the original capture, and that redaction is part of the image itself, not a PDF overlay.

| File | PDF page | What it supports |
|---|---:|---|
| [01-homebrew-install.png](01-homebrew-install.png) | 4 | Homebrew installing `awscli` and `jq` |
| [02-credential-mixup.png](02-credential-mixup.png) | 5 | Account number pasted into the key prompt; `InvalidClientTokenId` / `InvalidAccessKeyId` |
| [03-caller-identity.png](03-caller-identity.png) | 5 | Corrected profile; `sts get-caller-identity` returns `user/security`; secret redacted |
| [04-raw-event.png](04-raw-event.png) | 6 | Eight log files unzipped; first raw CloudTrail event printed in full |
| [05-timeline.png](05-timeline.png) | 8 | Sorted timeline opened in TextEdit |
| [06-counts-and-failures.png](06-counts-and-failures.png) | 9 | Counts by address and action; every failed event |
| [07-suspicious-ip-activity.png](07-suspicious-ip-activity.png) | 10 | Everything done from 104.102.221.250, with user agents |
| [08-identity-pivot.png](08-identity-pivot.png) | 11 | `level1` used from two places with one key; `level3` used from the attacker's address |

The access key ID and account number visible in Figures 2–3 are the **public** read-only keys that flaws2.cloud publishes for its Defender track. They are not private credentials.
