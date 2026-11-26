# Data

**No CloudTrail logs are committed to this repository.** The evidence belongs to the flaws2.cloud training environment and is downloaded on demand with [02-download-logs.sh](../code/02-download-logs.sh).

| Property | Value observed in this investigation |
|---|---|
| Source | `s3://flaws2-logs` (flaws2.cloud Defender track, public read-only training keys) |
| Victim account in the logs | `653711331788` |
| Files | 8 gzip-compressed CloudTrail JSON files, `us-east-1`, 28 November 2018 |
| Events | 37 records |
| Time span | 23:02:56 – 23:09:36 UTC |

The small files in [validation/fixtures](../validation/fixtures) are **synthetic**. They copy the shape of the real attack with documentation-only addresses (`203.0.113.0/24`, `198.51.100.0/24`), a placeholder account (`111122223333`) and fake key IDs, so the scripts can be tested offline. They are not evidence and are not the flaws2 data.
