# Cloud Audit Toolkit

[![CI](https://github.com/rumaiiis/cloud-audit-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/cloud-audit-toolkit/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![CodeQL](https://github.com/rumaiiis/cloud-audit-toolkit/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/cloud-audit-toolkit/actions/workflows/codeql.yml)

Read-only AWS security audit with CIS Benchmark v1.5 mapping. Checks IAM, S3, security groups, and CloudTrail. Ships with mock mode so you can run it without touching a real account.

```bash
pip install -e .
cloud-audit audit                    # full audit, HTML report
cloud-audit iam                      # just IAM checks
cloud-audit audit --format all       # HTML + JSON + CSV
```

## Checks

**IAM** -- root access keys, root MFA, admin accounts without MFA, wildcard `*:*` policies, stale access keys (90+ days), policies attached directly to users instead of groups.

**S3** -- public bucket policies, public ACLs, missing encryption, versioning disabled, access logging disabled. Public buckets with sensitive data flag as CRITICAL.

**Security groups** -- SSH/RDP/DB ports open to 0.0.0.0/0, overly broad CIDRs, unused groups.

**CloudTrail** -- not multi-region, log validation disabled, missing CloudWatch integration, unencrypted logs, trails that aren't actually logging.

Each finding maps to the relevant CIS AWS Foundations Benchmark v1.5 control (1.4, 1.5, 2.1, 4.1, etc.) and comes with a severity level and remediation guidance.

## Sample output

```text
$ cloud-audit audit
[+] Running audit in mock mode (synthetic AWS environment)
[+] Scanning 4 domains: IAM, S3, Security Groups, CloudTrail

    IAM Audit:
    [!] CRITICAL  Root account has active access keys        CIS 1.4
    [!] HIGH      Root account MFA not enabled               CIS 1.5
    [!] HIGH      3 users with admin access, no MFA          CIS 1.2
    [!] MEDIUM    2 policies with wildcard *:* actions       CIS 1.22
    [-] LOW       5 access keys older than 90 days           CIS 1.3

    S3 Audit:
    [!] CRITICAL  1 bucket publicly readable (data-exports)  CIS 2.1.1
    [!] HIGH      3 buckets missing server-side encryption   CIS 2.1.2
    [!] MEDIUM    4 buckets without versioning               CIS 2.1.3

    Security Groups:
    [!] HIGH      SSH (22) open to 0.0.0.0/0 on sg-0a1b2c   CIS 4.1
    [!] HIGH      RDP (3389) open to 0.0.0.0/0 on sg-3d4e5f CIS 4.2

    CloudTrail:
    [!] MEDIUM    Trail not multi-region                     CIS 3.1
    [!] MEDIUM    Log validation disabled                    CIS 3.2

[*] Summary: 4 critical, 5 high, 4 medium, 1 low
[*] CIS coverage: 14/40 controls checked

[*] HTML report -> output/audit_report.html
```

HTML report includes finding breakdown by severity, CIS control mapping, remediation steps, and risk score gauge.

## Mock mode

Runs by default. Built-in synthetic data simulates a typical AWS environment with common misconfigs baked in. Good for demos, training, and CI. No credentials or boto3 needed.

## Output

HTML report with finding breakdown by severity, CIS control mapping, and remediation steps. Also exports to JSON and CSV for integration with other tools.

## Tests

```bash
pytest tests/ -v
```

100+ tests covering all auditors, CIS mapping, and reporting.

## Limitations

Mock mode only right now. Live AWS scanning (via boto3) is stubbed but not wired up. Covers a subset of CIS v1.5, not the complete benchmark. Single-account only, no auto-remediation.

## See also

- [entra-posture-audit](https://github.com/rumaiiis/entra-posture-audit) -- same idea but for Entra ID/M365
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- ATT&CK coverage mapping for Sentinel

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT

## Docker

```bash
docker build -t rumaiiis/cloud-audit-toolkit .
docker run --rm rumaiiis/cloud-audit-toolkit --help
```
