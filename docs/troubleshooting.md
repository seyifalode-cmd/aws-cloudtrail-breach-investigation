# Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `InvalidClientTokenId` / `InvalidAccessKeyId` | Values pasted into the wrong prompts (e.g. account number as Access Key ID) | Re-run `aws configure --profile security`. Key ID: ~20 chars starting `AKIA`; secret: ~40 chars; never type the 12-digit account number |
| `Unable to locate credentials` | Profile name not passed | Add `--profile security` or `export PROFILE=security` |
| `aws s3 sync` downloads nothing | Wrong bucket name or region | Bucket is `s3://flaws2-logs`; region `us-east-1` |
| `jq: error: Cannot iterate over null` | A file is not a CloudTrail log, or still gzipped | Run the `gunzip` step; only pass `*.json` files |
| `Cannot index … with "arn"` / `contains` error on null | Anonymous events have no `userIdentity.arn` | Use `(.userIdentity.arn // "")` as in `role-pivots.sh` |
| Timeline looks unsorted | Times in mixed formats | CloudTrail uses ISO-8601 UTC, which sorts lexically; check you did not mix in other files |
| `gunzip: … already exists` on re-run | Files were already unzipped | Harmless; the script uses `-f` |
| `brew: command not found` | Homebrew not installed | Install from brew.sh, then open a new Terminal |

## Safety

- Use a dedicated profile name for training keys so they never mix with work credentials.
- Black out secrets before sharing screenshots, and check the redaction is in the image, not a layer on top.
- `rm -rf ~/flaws2-logs` and `aws configure --profile security` (blank values) to clean up afterwards.
