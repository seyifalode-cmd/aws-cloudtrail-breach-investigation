# Response playbook: stolen AWS temporary credentials

Generalised from this case. Actions are recommendations; none were executed against the training account (its keys are read-only).

## 1. Triage (first 15 minutes)

- [ ] Confirm the signal: the same `accessKeyId` appears from two addresses or two user-agent families.
- [ ] Identify the role (`userIdentity.sessionContext.sessionIssuer.arn`) and what it is allowed to do.
- [ ] List every action the key took after the first foreign use (`code/role-pivots.sh`).
- [ ] Check for `AssumeRole`, `GetSessionToken`, `CreateAccessKey`, `CreateUser` or policy changes made by the stolen identity — persistence attempts change the priority.

## 2. Contain

| Action | Why | AWS mechanism |
|---|---|---|
| Revoke active sessions for `level1` and `level3` | Temporary keys keep working until they expire | IAM → Role → *Revoke active sessions* (adds an `aws:TokenIssueTime` deny policy) |
| Block 104.102.221.250 | Stop further web-tier probing | AWS WAF IP set / security group / NACL |
| Rotate any secret inside the downloaded image | A layer download URL was issued | Secrets Manager / Parameter Store rotation; rebuild image |
| Preserve evidence | Logs and images may be needed later | Copy CloudTrail files to a locked bucket (Object Lock); snapshot ECR image digest |

## 3. Eradicate

- Fix the Lambda input handling so errors never print environment variables or credentials.
- Fix the helper container so it cannot be made to proxy the credential/metadata endpoint.
- Remove ECR read permissions from the website role: **least privilege**.
- Scope `level3` to only what the helper service needs; it should not need `s3:ListAllMyBuckets`.

## 4. Recover and verify

- [ ] Re-run the old key: expect `ExpiredToken` / `AccessDenied`.
- [ ] Confirm the Lambda can now write to CloudWatch Logs (the `CreateLogStream` errors stop).
- [ ] Confirm the detection in [detection-specification.md](detection-specification.md) fires on a controlled test and stays quiet on normal Lambda traffic.

## 5. Case note template

```text
Observed:   <facts from logs, with event times and IDs>
Hypothesis: <how the key was exposed; alternatives considered>
Unknown:    <what the logs cannot answer>
Actions:    <containment taken, by whom, when, verified how>
Next:       <follow-ups and owners>
```
