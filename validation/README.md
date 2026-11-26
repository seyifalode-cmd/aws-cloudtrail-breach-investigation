# Validation

Run from the repository root (needs `bash`, `jq`, `python3`):

```bash
validation/check_project.sh
```

What it checks, with no AWS access:

1. Every shell script parses (`bash -n`).
2. [03-investigate.sh](../code/03-investigate.sh) runs end to end on the synthetic [fixtures](fixtures), writes a sorted 9-event timeline, counts the busiest address, lists both failures (`NoSuchKey`, `AccessDenied`), auto-selects the suspect IP, finds both roles used from it, and flags the one access key seen from two places while leaving the other key alone.
3. [role-pivots.sh](../code/role-pivots.sh) shows the same key used by the service and by the CLI.
4. [detection.jq](../code/detection.jq), the local mirror of the XQL rule, fires on the two service-role + `aws-cli` events and ignores the legitimate Lambda call and the non-service role.
5. The source PDF matches the SHA-256 in [source-manifest.json](../evidence/source-manifest.json).
6. Every relative Markdown link in the repository resolves.

**Scope.** The fixture is synthetic and small. Passing these checks shows the commands behave as documented. It does not re-run the original flaws2 investigation, and the XQL rule has not been executed in a live XSIAM tenant. A saved run is in [validation.txt](../evidence/local-validation/validation.txt).
