# Changelog

## 0.3.0

- Add HTML report with finding breakdown by severity and CIS control mapping
- Add JSON and CSV export formats for integration with other tools
- Add severity-based summary cards and remediation guidance in reports

## 0.2.0

- Add S3 bucket auditor covering public policies, ACLs, encryption, versioning, and logging
- Add security group auditor for SSH/RDP/DB open ports and broad CIDR detection
- Add CloudTrail auditor for multi-region, log validation, and encryption checks

## 0.1.0

- Initial release
- IAM auditor with root access key, root MFA, admin MFA, wildcard policy, and stale key checks
- CIS AWS Foundations Benchmark v1.5 control mapping for all findings
- Built-in mock mode with synthetic AWS environment data
- Remediation guidance for every finding
