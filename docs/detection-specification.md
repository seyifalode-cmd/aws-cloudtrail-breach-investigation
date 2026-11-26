# Detection specification

## Rule: AWS service role used from a human CLI

| Field | Definition |
|---|---|
| Data source | AWS CloudTrail management events |
| Logic | `userIdentity.type = AssumedRole` **and** session issuer ARN contains `service-role` **and** `userAgent` contains `aws-cli` |
| Rationale | Roles created for Lambda/ECS/etc. are used by AWS SDKs inside AWS (`awslambda-worker`, `Boto3`, …). An interactive CLI is not their normal. |
| MITRE ATT&CK | T1552.005 Unsecured Credentials: Cloud Instance Metadata API · T1078.004 Valid Accounts: Cloud Accounts · T1526 Cloud Service Discovery · T1580 Cloud Infrastructure Discovery |
| Severity | High |
| Would have fired at | 23:04:54 UTC (`ListObjects` by `level1`) |
| Implementations | [detection.xql](../code/detection.xql) (Cortex XSIAM), [detection.jq](../code/detection.jq) (local) |

### Known gaps and tuning

- **Path-dependent.** Only roles under `/service-role/` match. The `level3` role in this case has no such path and is **not** caught by this rule. Broaden by maintaining a list of workload role ARNs instead.
- **User-agent is attacker-controlled.** A careful attacker can send `awslambda-worker` or a Boto3 string. Pair with the rule below.
- **Legitimate exceptions.** Engineers sometimes assume a workload role from a laptop to debug. Allow-list known admin source ranges rather than disabling the rule.

## Companion rule: one temporary key, two networks

Flag any `ASIA…` access key observed from more than one source IP where at least one IP is outside AWS ranges, within the key's lifetime. This is the evidence that proved the theft here and does not depend on user agent. Implemented for local hunting in the last section of [03-investigate.sh](../code/03-investigate.sh). AWS GuardDuty's `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` finding covers the EC2 variant of the same idea.

## Companion signal: logging gap

Repeated `AccessDenied` on `logs:CreateLogStream` from a workload role means that workload is unmonitored. Route to the platform team as a hygiene finding, not a security alert.

## jq to SIEM translation

| What you want | jq (this project) | XQL (Cortex XSIAM) | SPL (Splunk) | KQL (Sentinel) |
|---|---|---|---|---|
| Each event | `.Records[]` | each row of dataset | each event | each row |
| Pick columns | `[.a, .b] \| @tsv` | `fields a, b` | `table a b` | `project a, b` |
| Nested field | `.userIdentity.arn` | `json_extract_scalar(userIdentity, "$.arn")` | `userIdentity.arn` | `UserIdentityArn` |
| Keep matching | `select(.x == "y")` | `filter x = "y"` | `where x="y"` | `where x == "y"` |
| Contains | `contains("level1")` | `contains "level1"` | `like(x, "%level1%")` | `has "level1"` |
| Count by field | `sort \| uniq -c` | `comp count() by field` | `stats count by field` | `summarize count() by field` |
| Biggest first | `sort -rn` | `sort desc count` | `sort -count` | `order by count_ desc` |
| Oldest first | `sort` | `sort asc _time` | `sort _time` | `order by TimeGenerated asc` |

The XQL column comes from the walkthrough. SPL and KQL columns are added for reference and were not executed in this project.
