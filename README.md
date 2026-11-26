# AWS CloudTrail Breach Investigation — The Night a Website Gave Away Its Keys

**CloudTrail Log Analysis · Identity Pivoting · Detection Engineering · $0 Budget**

Oluwaseyi Michael Falode | Cybersecurity & Cloud Security Engineer | Toronto, ON | November 2026

![AWS](https://img.shields.io/badge/AWS-CloudTrail-FF9900?style=flat&logo=amazonwebservices&logoColor=white)
![AWS CLI](https://img.shields.io/badge/AWS_CLI-v2-232F3E?style=flat&logo=amazonwebservices&logoColor=white)
![jq](https://img.shields.io/badge/jq-JSON_Analysis-5A5A5A?style=flat)
![XQL](https://img.shields.io/badge/Cortex_XSIAM-XQL-FA582D?style=flat&logo=paloaltonetworks&logoColor=white)
![Bash](https://img.shields.io/badge/Bash-macOS-4EAA25?style=flat&logo=gnubash&logoColor=white)
![Cost](https://img.shields.io/badge/Cost-%240-107C41?style=flat)

---

At 23:02 UTC on 28 November 2018 a visitor browses a small company's website. Twelve minutes later they have the website's own cloud keys, have looked through the company's private container images, and have listed every storage bucket in the account. Nobody noticed in real time. CloudTrail recorded all of it.

This project reads that record the way a SOC analyst would. Starting from raw CloudTrail JSON, it builds a timeline, finds the suspicious address, pivots from address to identity, and **proves a temporary AWS key was stolen**, using only the AWS CLI, `jq` and a Mac Terminal.

**Key finding:** the Lambda role `level1`'s temporary key `ASIAZQNB3KHGIGYQXVVG` was issued at 23:03:12 and used **102 seconds later** from the visitor's Mac (`104.102.221.250`, `aws-cli`) to enumerate S3 and ECR. A second role, `level3`, was then used from the same address to list every bucket.

> **Training scope:** the scenario and logs come from the public [flaws2.cloud](http://flaws2.cloud) **Defender** track, a free AWS security training challenge (credit to its creator). Its read-only keys are published for learners. No AWS account of my own was used and nothing was changed in any environment. The screenshots below are extracted from my original [walkthrough PDF](docs/AWS_CloudTrail_Investigation_Walkthrough.pdf).

## Project at a Glance

| | |
|---|---|
| **Evidence** | 8 CloudTrail files, 37 events, `us-east-1`, account `653711331788` |
| **Tools** | AWS CLI, `jq`, Homebrew, macOS Terminal |
| **Attacker address** | `104.102.221.250`: 27 of 37 events |
| **Compromised identities** | `assumed-role/level1` (Lambda) and `assumed-role/level3` (ECS helper) |
| **Proof of theft** | One temporary key seen from AWS (`awslambda-worker`) **and** from an external Mac (`aws-cli`) |
| **Attacker actions** | `ListObjects` → `ListImages` → `BatchGetImage` → `GetDownloadUrlForLayer` → `ListBuckets` |
| **Secondary finding** | Lambda could not write its own logs: 5× `CreateLogStream` `AccessDenied` (visibility gap) |
| **Detection** | Service role used with the AWS CLI, in XQL (Cortex XSIAM) and `jq` |
| **Validation** | 21 offline checks on a synthetic fixture, all passing |
| **Cost** | $0. No AWS account or credit card needed |

## Contents

- [Why the Command Line, Not the AWS Console](#why-the-command-line-not-the-aws-console)
- [Architecture](#architecture)
- [Key Terms](#key-terms)
- [Phase 1: Install the Tools](#phase-1-install-the-tools)
- [Phase 2: Connect to the Training Account](#phase-2-connect-to-the-training-account)
- [Phase 3: Download the Evidence and Read One Event](#phase-3-download-the-evidence-and-read-one-event)
- [Phase 4: Build the Timeline](#phase-4-build-the-timeline)
- [Phase 5: Count, Then Find the Failures](#phase-5-count-then-find-the-failures)
- [Phase 6: Zoom In on the Suspicious Address](#phase-6-zoom-in-on-the-suspicious-address)
- [Phase 7: Follow the Identity and Prove the Key Was Stolen](#phase-7-follow-the-identity-and-prove-the-key-was-stolen)
- [The Full Attack, Reconstructed](#the-full-attack-reconstructed)
- [Response and Detection](#response-and-detection)
- [Results and Evidence](#results-and-evidence)
- [How to Reproduce](#how-to-reproduce)
- [Repository Structure](#repository-structure)
- [Lessons Learned and Limitations](#lessons-learned-and-limitations)
- [Skills Demonstrated](#skills-demonstrated)

## Why the Command Line, Not the AWS Console

The usual way to learn AWS security is to open an account and click around the console. AWS free credits only go to **brand-new** customers. I had held an account before, so my new one did not qualify, and anything I built could have landed on my card. I closed it.

Instead I used flaws2.cloud's Defender track, which lends read-only keys to a training account holding the real CloudTrail logs of an attack. That turned out to be the better way to learn. Splunk, Microsoft Sentinel and Palo Alto XSIAM all do the same things underneath: read these records, filter, count, and build timelines. Learn the records and every tool gets easier.

## Architecture

```text
flaws2.cloud training account (653711331788)
  s3://flaws2-logs ── CloudTrail *.json.gz (8 files)
            │  aws s3 sync --profile security   (public read-only keys)
            ▼
  ~/flaws2-logs ── gunzip ── 37 JSON events
            │
            ▼  jq + sort + uniq
  ┌─────────────────────────────────────────────────────────────┐
  │ Timeline ─▶ Counts ─▶ Failures ─▶ Suspect IP ─▶ Identity    │
  │                                     pivot     pivot + key   │
  └─────────────────────────────────────────────────────────────┘
            │
            ▼
  Findings ─▶ Attack reconstruction ─▶ Response plan ─▶ XQL / jq detection
```

Everything runs locally and read-only. The only network calls are `sts get-caller-identity` and the S3 download.

## Key Terms

| Term | Meaning |
|---|---|
| **CloudTrail** | AWS's audit log. Every API action becomes one event record. |
| **Event** | One record: *who* did *what*, *when*, from *which address*, with *which tool*. |
| **Role** | A set of permissions a person or service temporarily "wears". |
| **Access key** | A credential pair for programs. `AKIA…` = long-term; `ASIA…` = temporary, issued when a role is assumed. |
| **User agent** | The tool that made the request: browser, AWS CLI, or an AWS service. |
| **jq** | A command-line JSON processor; here, a search engine for log records. |
| **S3 / ECR / Lambda** | File storage / container image registry / on-demand functions. |

---

## Phase 1: Install the Tools

```bash
brew install awscli jq
aws --version
jq --version
```

![Homebrew installing the AWS CLI and jq](screenshots/01-homebrew-install.png)

*Figure 1: Homebrew downloads the AWS CLI and jq with their dependencies. Walkthrough page 4.*

Script: [01-install-tools.sh](code/01-install-tools.sh).

## Phase 2: Connect to the Training Account

From flaws2.cloud → **Defender**, copy the Access Key ID and Secret Access Key into a dedicated profile so they never mix with anything else on the machine:

```bash
aws configure --profile security     # region: us-east-1, output: json
```

### A real mistake I made

On my first try I pasted the **account number** where the Access Key ID goes, and the Access Key ID where the secret goes. AWS answered `InvalidClientTokenId` and `InvalidAccessKeyId`.

![Credential mix-up producing InvalidClientTokenId](screenshots/02-credential-mixup.png)

*Figure 2: The account number went into the key prompt, so every call was rejected. Walkthrough page 5.*

**How to tell them apart:** the Access Key ID is about 20 characters and starts with `AKIA`. The secret is about 40 characters of letters, digits, `/` and `+`. The account number is 12 digits, and you never type it in. AWS shows it back to you.

After fixing the profile, ask AWS "who am I?":

```bash
aws sts get-caller-identity --profile security
```

![get-caller-identity returning user/security](screenshots/03-caller-identity.png)

*Figure 3: AWS confirms the identity `user/security`. The secret key is blacked out in the original capture. Walkthrough page 5.*

> **Analyst note:** attackers run this exact call first when they find a key. A `GetCallerIdentity` from an unfamiliar address is a classic early warning.

## Phase 3: Download the Evidence and Read One Event

```bash
mkdir ~/flaws2-logs && cd ~/flaws2-logs
aws s3 sync s3://flaws2-logs . --profile security
find . -type f | wc -l                       # 8
find . -name "*.gz" -exec gunzip {} \;
find . -name "*.json" -exec jq '.Records[0]' {} \; | head -60
```

![Eight files unzipped and one raw event printed](screenshots/04-raw-event.png)

*Figure 4: Eight log files, then one full raw CloudTrail event. Walkthrough page 6.*

Reading one raw event first shows which fields matter:

| Field | Meaning | Value in Figure 4 |
|---|---|---|
| `eventTime` | When (UTC) | `2018-11-28T23:03:12Z` |
| `eventName` | What was attempted | `CreateLogStream` |
| `sourceIPAddress` | From where | `34.234.236.212` |
| `userAgent` | Which tool | `awslambda-worker` (AWS Lambda itself) |
| `userIdentity.arn` | Who, wearing which role | `assumed-role/level1/level1` |
| `userIdentity.accessKeyId` | Which key | `ASIAZQNB3KHGIGYQXVVG` (temporary) |
| `errorCode` | Present only on failure | `AccessDenied` |

Script: [02-download-logs.sh](code/02-download-logs.sh).

## Phase 4: Build the Timeline

One pipeline turns every record into one line, keeps five fields, and sorts oldest first:

```bash
find . -name "*.json" -exec cat {} \; \
  | jq -r '.Records[]
           | [.eventTime, .sourceIPAddress, .userIdentity.arn, .eventName, .errorCode] | @tsv' \
  | sort > timeline.txt
open timeline.txt
```

| Piece | What it does |
|---|---|
| `find … -exec cat {} \;` | Opens every log file |
| `.Records[]` | Iterates over every event |
| `[ .eventTime, … ]` | Picks the five fields |
| `@tsv` | Prints them as tab-separated columns |
| `sort > timeline.txt` | Puts them in time order and saves to a file |

![Sorted timeline in TextEdit](screenshots/05-timeline.png)

*Figure 5: The timeline. Blank identity columns are anonymous website visitors. Walkthrough page 8.*

## Phase 5: Count, Then Find the Failures

A timeline is long. Counting shows where to look first.

```bash
find . -name "*.json" -exec cat {} \; | jq -r '.Records[].sourceIPAddress' | sort | uniq -c | sort -rn
find . -name "*.json" -exec cat {} \; | jq -r '.Records[].eventName'       | sort | uniq -c | sort -rn
find . -name "*.json" -exec cat {} \; \
  | jq -r '.Records[] | select(.errorCode != null)
           | [.eventTime, .sourceIPAddress, .eventName, .errorCode] | @tsv' | sort
```

![Counts by address and action, then failed events](screenshots/06-counts-and-failures.png)

*Figure 6: Counts by address and by action, then every failed event. Walkthrough page 9.*

| Observation | Interpretation |
|---|---|
| `104.102.221.250` made **27 of 37** events | Busiest address and not an AWS service. **Person of interest.** |
| 22 of all events are `GetObject` | Mostly someone loading the website |
| 2× `NoSuchKey` from that address | Requests for files that do not exist, which can mean probing |
| 5× `AccessDenied` from `34.234.236.212` | The website's own Lambda cannot write logs. Not an attack, but a **logging gap** |

## Phase 6: Zoom In on the Suspicious Address

The equivalent of a SIEM filter, showing everything one address did with the tool it used:

```bash
find . -name "*.json" -exec cat {} \; \
  | jq -r '.Records[] | select(.sourceIPAddress == "104.102.221.250")
           | [.eventTime, .userIdentity.arn, .eventName, .userAgent] | @tsv' | sort
```

![All activity from 104.102.221.250](screenshots/07-suspicious-ip-activity.png)

*Figure 7: Everything done from 104.102.221.250, oldest first. Walkthrough page 10.*

**This is where the story breaks open.** One address does two very different things:

- From **23:02:56** it browses the site with **Chrome on a Mac** and no identity: an ordinary visitor.
- At **23:04:54** it suddenly acts as role **`level1`**, using the **AWS CLI on macOS (Darwin)**. A visitor should never hold one of the company's roles.
- At **23:09:28** it acts as a **second** role, **`level3`**, and lists every bucket in the account.

The question changes from *what did this address do?* to *how did a visitor end up holding the company's role?* Stop following the **address**; start following the **identity**.

## Phase 7: Follow the Identity and Prove the Key Was Stolen

List everything `level1` did from any address, then the access key used each time, then the same for `level3`. (`// ""` treats anonymous events as empty so `contains` does not error.)

```bash
find . -name "*.json" -exec cat {} \; \
  | jq -r '.Records[] | select((.userIdentity.arn // "") | contains("level1"))
           | [.eventTime, .sourceIPAddress, .eventName, .userAgent] | @tsv' | sort

find . -name "*.json" -exec cat {} \; \
  | jq -r '.Records[] | select((.userIdentity.arn // "") | contains("level1"))
           | [.eventTime, .sourceIPAddress, .userIdentity.accessKeyId, .eventName] | @tsv' | sort

find . -name "*.json" -exec cat {} \; \
  | jq -r '.Records[] | select((.userIdentity.arn // "") | contains("level3"))
           | [.eventTime, .sourceIPAddress, .eventName, .userAgent] | @tsv' | sort
```

![level1 used from two places with one key; level3 from the attacker](screenshots/08-identity-pivot.png)

*Figure 8: The `level1` role used from two places with the same key, and `level3` used from the attacker's address. Walkthrough page 11.*

**This is the proof:**

| | The real owner | The intruder |
|---|---|---|
| Address | `34.234.236.212` (inside AWS) | `104.102.221.250` (outside AWS) |
| Tool | `awslambda-worker` | `aws-cli/1.16.19 … Darwin/17.7.0` |
| Key | `ASIAZQNB3KHGIGYQXVVG` | **`ASIAZQNB3KHGIGYQXVVG` (the same key)** |
| Actions | Tried to write its own logs | Listed files, container images, then requested an image-layer download |

A temporary key issued to the website's code at 23:03:12 was used from someone's Mac 102 seconds later. Keys do not move by themselves: **it was stolen.** In the flaws2 scenario, the Lambda printed its environment, including these keys, in an error message on unexpected input. The `level3` key was taken in a similar way from the container running the helper service.

Script: [role-pivots.sh](code/role-pivots.sh). [03-investigate.sh](code/03-investigate.sh) runs Phases 3–7 in one go and adds an automatic "same key from more than one address" check.

---

## The Full Attack, Reconstructed

| Time (UTC) | What happened | Evidence |
|---|---|---|
| 23:02:56 | Visitor browses the website with Chrome on a Mac | `GetObject`, no identity, `104.102.221.250` |
| 23:03:08 | Two requests for files that do not exist | `GetObject` → `NoSuchKey` |
| 23:03:12 | Website code starts; receives temporary key `ASIA…XVVG` for `level1` | `AssumeRole` by `lambda.amazonaws.com` |
| 23:03:12 – 23:03:50 | Code fails to write its logs (logging gap, not the attack) | `CreateLogStream` → `AccessDenied` |
| **23:04:54** | **Stolen key used from the visitor's Mac.** Lists files in storage | `ListObjects`, `level1`, aws-cli |
| 23:05:53 | Lists the company's container images | `ListImages` |
| 23:06:17 – 23:06:33 | Fetches an image's details and a download link for one layer | `BatchGetImage`, `GetDownloadUrlForLayer` |
| **23:09:28** | **Second role, `level3`, used** to list every storage bucket | `ListBuckets`, `level3`, aws-cli |

**Why it matters:** container images often contain secrets such as passwords, API keys and configuration. Downloading one can hand an attacker the next set of keys. Listing every bucket is how an attacker maps where the valuable data lives.

| MITRE ATT&CK | Technique | Observed as |
|---|---|---|
| T1595 | Active Scanning | `NoSuchKey` probes |
| T1552 | Unsecured Credentials | Lambda/container credentials exposed |
| T1078.004 | Valid Accounts: Cloud Accounts | Stolen `ASIA…` keys used with the CLI |
| T1619 | Cloud Storage Object Discovery | `ListObjects`, `ListBuckets` |
| T1526 / T1580 | Cloud Service / Infrastructure Discovery | `ListImages`, `BatchGetImage` |
| T1530 | Data from Cloud Storage | `GetDownloadUrlForLayer` on an ECR image |

## Response and Detection

**Contain:** close the ways back in first.

- Revoke active sessions for `level1` and `level3`. Temporary keys otherwise keep working until they expire.
- Block `104.102.221.250` at the web application firewall.
- Treat secrets inside the downloaded container image as exposed and rotate them.

**Fix the causes:**

- Make the Lambda handle bad input safely and never print its environment or keys in errors.
- Apply **least privilege**: the website role never needed to read container images.
- Fix the helper service so it cannot be tricked into handing out its own credentials.
- Grant the Lambda `logs:CreateLogStream` so the next investigation is not half blind.

**Detect it next time.** The strongest signal: a role meant for an AWS service, suddenly used with the AWS CLI from outside AWS.

```sql
dataset = amazon_aws_raw
| alter identity_type = json_extract_scalar(userIdentity, "$.type")
| alter role = json_extract_scalar(userIdentity, "$.sessionContext.sessionIssuer.arn")
| filter identity_type = "AssumedRole"
| filter role contains "service-role"
| filter userAgent contains "aws-cli"
| fields _time, role, sourceIPAddress, eventName, userAgent
```

The same logic runs locally as [detection.jq](code/detection.jq). The [detection specification](docs/detection-specification.md) covers ATT&CK mapping, known gaps (it misses `level3`, whose role is not under `/service-role/`), a companion "one key, two networks" rule, and a jq → XQL / SPL / KQL translation table. The [response playbook](docs/response-playbook.md) turns the steps above into a reusable checklist.

---

## Results and Evidence

| Deliverable | Where | Status |
|---|---|---|
| 14-page original walkthrough | [PDF](docs/AWS_CloudTrail_Investigation_Walkthrough.pdf) | Original, unchanged (SHA-256 in [manifest](evidence/source-manifest.json)) |
| Eight terminal figures | [screenshots](screenshots/README.md) | Extracted from the PDF with page provenance |
| Investigation scripts | [code](code) | Packaged from the walkthrough commands; tested offline |
| Incident report | [Case study](docs/case-study.md) | Timeline, analysis, impact, unknowns |
| Response playbook | [Playbook](docs/response-playbook.md) | Contain / eradicate / recover / verify |
| Detection | [Spec](docs/detection-specification.md), [XQL](code/detection.xql), [jq](code/detection.jq) | XQL not run in a live tenant; jq version tested |
| Claim-to-evidence map | [Evidence register](docs/evidence-register.md) | Every finding traced to a figure |
| Validation run | [validation.txt](evidence/local-validation/validation.txt) | 21/21 checks passed |

## How to Reproduce

### Option A: Re-run the real investigation (about 2 hours, $0)

**Prerequisites:** macOS or Linux, Homebrew (or your package manager), and the public keys from flaws2.cloud → Defender.

```bash
git clone https://github.com/seyifalode-cmd/aws-cloudtrail-breach-investigation.git
cd aws-cloudtrail-breach-investigation
code/01-install-tools.sh
aws configure --profile security
code/02-download-logs.sh ~/flaws2-logs
code/03-investigate.sh ~/flaws2-logs
code/role-pivots.sh ~/flaws2-logs level1 level3
```

Expected highlights (values from the original run in Figures 6–8):

```text
  27 104.102.221.250
==== Step 7: everything from 104.102.221.250 (time, identity, action, tool) ====
ASIAZQNB3KHGIGYQXVVG used from:
    104.102.221.250  (aws-cli/1.16.19 Python/2.7.10 Darwin/17.7.0 botocore/1.12.9)
    34.234.236.212  (awslambda-worker)
```

### Option B: Check the repository offline (no AWS)

```bash
validation/check_project.sh
```

Runs every script against a small **synthetic** fixture that mimics the attack, then verifies the PDF hash and all Markdown links. See [validation/README.md](validation/README.md) and [troubleshooting](docs/troubleshooting.md).

## Repository Structure

```text
aws-cloudtrail-breach-investigation/
├── README.md
├── code/
│   ├── 01-install-tools.sh          # Homebrew install of awscli + jq
│   ├── 02-download-logs.sh          # whoami, S3 sync, gunzip
│   ├── 03-investigate.sh            # Phases 3–7: timeline, counts, failures, IP + key pivots
│   ├── role-pivots.sh               # Follow a role across every address
│   ├── detection.xql                # Cortex XSIAM rule
│   └── detection.jq                 # Same rule, runnable locally
├── data/
│   └── README.md                    # Where the logs come from (not committed)
├── screenshots/                     # Eight figures extracted from the PDF
│   └── README.md                    # Page-level provenance
├── validation/
│   ├── check_project.sh             # 21 offline checks
│   ├── fixtures/                    # Synthetic CloudTrail records (not evidence)
│   └── README.md
├── evidence/
│   ├── source-manifest.json         # Original PDF hash
│   └── local-validation/
│       └── validation.txt           # Saved validation run
└── docs/
    ├── AWS_CloudTrail_Investigation_Walkthrough.pdf
    ├── case-study.md
    ├── detection-specification.md
    ├── evidence-register.md
    ├── response-playbook.md
    └── troubleshooting.md
```

## Lessons Learned and Limitations

- **Follow the identity, not just the address.** The address found the suspect; the identity proved the theft.
- **Compare each identity with its own normal.** `level1` normally appears as `awslambda-worker` from inside AWS. The AWS CLI on a Mac is not its normal.
- **The same key in two places means stolen.** Temporary keys belong to one session.
- **Missing logs are a finding too.** The `AccessDenied` errors meant the company could not see its own code.
- **You do not need a budget to learn cloud security.** Real logs, free tools and curiosity are enough.

**Limitations:** 37 events is a small, curated dataset. User agents are self-reported and can be spoofed. CloudTrail does not show how the keys leaked (that comes from the flaws2 scenario) or whether the image layer was actually downloaded via the presigned URL. The XQL rule has not been run in a live XSIAM tenant, and it misses roles outside `/service-role/`. The validation fixture is synthetic.

## Skills Demonstrated

**Cloud log analysis:** CloudTrail event structure, `userIdentity` / `sessionContext` fields, temporary vs long-term keys, AWS-service vs external source addresses.

**Investigation method:** timeline building, frequency analysis, failure review, IP-to-identity pivoting, and proving credential theft through key reuse across networks.

**Detection engineering:** behavioural rule design (service role + CLI), XQL authoring, gap analysis, and ATT&CK mapping.

**Incident response:** containment priorities for stolen STS credentials, root-cause fixes, least privilege, and logging-gap remediation.

**Tooling and communication:** AWS CLI, jq, Bash automation, offline validation, evidence provenance, and a beginner-friendly write-up.

---

*Scenario and logs: [flaws2.cloud](http://flaws2.cloud) Defender track, a free public AWS security training challenge. All analysis, commands and write-up by Oluwaseyi Michael Falode.*

*Oluwaseyi Michael Falode · Cybersecurity & Cloud Security Engineer · Toronto, ON · November 2026*

[GitHub](https://github.com/seyifalode-cmd) · [LinkedIn](https://www.linkedin.com/in/oluwaseyi-falode-bb3b1651/)
