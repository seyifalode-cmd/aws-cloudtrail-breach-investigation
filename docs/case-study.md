# Case study: stolen Lambda credentials in a small AWS web estate

**Incident date:** 28 November 2018, 23:02–23:09 UTC · **Account:** 653711331788 (flaws2.cloud training) · **Analyst:** Oluwaseyi Michael Falode · **Status:** Investigation complete; containment recommended

## Executive summary

A website visitor at **104.102.221.250** obtained the temporary credentials of the website's Lambda function (role `level1`) and used them from their own Mac **102 seconds** after AWS issued them. With those credentials they listed storage, enumerated the company's private container images and requested a download link for an image layer. Three minutes later the same address used a second role, `level3`, to list every S3 bucket in the account. Separately, the Lambda function could not write its own logs (five `AccessDenied` errors), leaving a visibility gap.

## Scope of evidence

| Item | Value |
|---|---|
| Log source | CloudTrail, `us-east-1`, 8 files |
| Events reviewed | 37 |
| Distinct source addresses | 2 IPs + 3 AWS service principals |
| Identities involved | Anonymous web access, `assumed-role/level1/level1`, `assumed-role/level3/d190d14a-…` |

## Timeline

| Time (UTC) | Event | Evidence |
|---|---|---|
| 23:02:56 | Visitor browses the site with Chrome on macOS | `GetObject`, no identity, 104.102.221.250 |
| 23:03:08 | Two requests for files that do not exist | `GetObject` → `NoSuchKey` |
| 23:03:12 | Lambda starts; AWS issues temporary key `ASIAZQNB3KHGIGYQXVVG` for `level1` | `AssumeRole` by `lambda.amazonaws.com` |
| 23:03:12–23:03:50 | Function fails to write logs | `CreateLogStream` → `AccessDenied` ×5, 34.234.236.212 |
| **23:04:54** | **Stolen `level1` key used from the visitor's Mac** | `ListObjects`, `aws-cli/1.16.19 … Darwin/17.7.0` |
| 23:05:53 | Container repositories enumerated | `ListImages` |
| 23:06:17–23:06:33 | Image manifest and layer download URL requested | `BatchGetImage`, `GetDownloadUrlForLayer` |
| **23:09:28** | **Second role, `level3`, used to list all buckets** | `ListBuckets`, aws-cli |

## Analysis

**Why 104.102.221.250 was the person of interest.** It produced 27 of 37 events and was the only busy address that was not an AWS service. Most of its events were ordinary anonymous `GetObject` website loads, which on their own are unremarkable.

**Why this is credential theft and not legitimate use.** The same temporary key appears in two contexts:

| | Legitimate owner | Intruder |
|---|---|---|
| Address | 34.234.236.212 (AWS) | 104.102.221.250 (external) |
| User agent | `awslambda-worker` | `aws-cli` on macOS |
| Key | `ASIAZQNB3KHGIGYQXVVG` | `ASIAZQNB3KHGIGYQXVVG` |
| Behaviour | Tried to write its own logs | Listing, image enumeration, layer download |

Temporary `ASIA…` keys are issued to one assumed-role session and do not move on their own. A web visitor's browser fingerprint followed by that session's key from the same IP and an interactive tool shows the key left AWS.

**How the keys were exposed.** The logs do not record this directly. The flaws2 scenario explains it: the Lambda function dumped its environment variables (including its session credentials) in an error message on unexpected input, and the `level3` key was taken from the container's metadata/credential endpoint by abusing the helper service. Treat this as scenario context, not something CloudTrail proves.

## Impact assessment

| Area | Assessment | Confidence |
|---|---|---|
| Container images | Image manifest retrieved and a layer download URL issued; any secrets baked into that image should be presumed exposed | High that URL was issued; the actual download is not in CloudTrail |
| S3 inventory | Full bucket list disclosed to the attacker | High |
| Object data | `ListObjects` on one bucket; no data-plane reads by the stolen identities are recorded here | Medium (S3 data events may not be fully logged) |
| Logging | Lambda could not write logs; application-side evidence is missing | High |

## Unknowns

- Who operates 104.102.221.250, and whether the activity continued after 23:09:36.
- Whether the image layer was actually downloaded (that happens directly against the presigned URL).
- What other `level3` actions occurred in regions or log files not in this set.

## Recommendations

See the [response playbook](response-playbook.md) for the full contain / eradicate / recover sequence and the [detection specification](detection-specification.md) for the rule that would have caught this at 23:04:54.
