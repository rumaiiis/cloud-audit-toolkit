# Cloud Audit Toolkit

[![CI](https://github.com/rumaiiis/cloud-audit-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/cloud-audit-toolkit/actions/workflows/ci.yml)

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
