# Cloud Audit Toolkit

[![CI](https://github.com/rumaiiis/cloud-audit-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/cloud-audit-toolkit/actions/workflows/ci.yml)

AWS read-only security audit tool with CIS Benchmark mapping, IAM analysis, S3 bucket checks, security group review, and CloudTrail verification. Works in offline/mock mode with synthetic data for demo purposes -- no real AWS account needed.

## Architecture

```mermaid
graph TB
    CLI[CLI Interface<br/>argparse subcommands] --> IAM[IAM Auditor]
    CLI --> S3[S3 Auditor]
    CLI --> SG[Security Group Auditor]
    CLI --> CT[CloudTrail Auditor]
    
    IAM --> MockData[Mock Data Provider]
    S3 --> MockData
    SG --> MockData
    CT --> MockData
    
    IAM --> Findings[Findings Collection]
    S3 --> Findings
    SG --> Findings
    CT --> Findings
    
    Findings --> CIS[CIS Mapper<br/>v1.5 Controls]
    CIS --> Reporter[HTML Reporter<br/>Dark Theme]
    CIS --> Exporter[Exporter<br/>JSON / CSV]
    
    Reporter --> Report[audit-report.html]
    Exporter --> JSON[audit-findings.json]
    Exporter --> CSV[audit-findings.csv]
    
    Models[Data Models<br/>dataclasses] -.-> IAM
    Models -.-> S3
    Models -.-> SG
    Models -.-> CT
```

## Project Structure

```
src/cloud_audit/
    __init__.py          # Package init
    __main__.py          # python -m support
    models.py            # Dataclasses: Finding, AuditResult, AuditSummary, etc.
    mock_data.py         # Synthetic AWS config data
    iam_auditor.py       # IAM security checks
    s3_auditor.py        # S3 bucket security checks
    sg_auditor.py        # Security group checks
    cloudtrail_auditor.py # CloudTrail configuration checks
    cis_mapper.py        # CIS AWS Foundations Benchmark v1.5 mapping
    reporter.py          # Dark-themed HTML report generator
    exporter.py          # JSON and CSV export
    cli.py               # CLI with argparse subcommands
tests/                   # 100+ pytest tests
samples/                 # Example output files
```

## Installation

```bash
# Clone the repository
git clone https://github.com/rumaiiis/cloud-audit-toolkit.git
cd cloud-audit-toolkit

# Install in development mode
pip install -e ".[dev]"

# Or install with optional AWS support
pip install -e ".[aws]"
```

## Usage

### Full Audit (all checks)

```bash
# Run full audit with HTML report (default)
cloud-audit audit

# Run full audit with all output formats
cloud-audit audit --format all

# Specify output directory
cloud-audit --output-dir ./reports audit --format all
```

### Individual Module Checks

```bash
# IAM security audit
cloud-audit iam

# S3 bucket security audit
cloud-audit s3

# Security group audit
cloud-audit sg

# CloudTrail audit
cloud-audit cloudtrail
```

### Generate Report

```bash
# Generate HTML report
cloud-audit report --format html

# Generate JSON export
cloud-audit report --format json

# Generate all formats
cloud-audit report --format all
```

### Run as Python Module

```bash
python -m cloud_audit audit --format all
```

## Mock Mode

The tool runs in mock mode by default, using built-in synthetic data that simulates a real AWS environment with common security misconfigurations. This makes it ideal for:

- **Demonstrations** -- Show security audit capabilities without real credentials
- **Training** -- Learn about AWS security best practices
- **Testing** -- Validate the tool's detection logic
- **CI/CD** -- Run as part of a pipeline without AWS access

## Security Checks

### IAM Auditor
| Check | Finding ID | Severity | Description |
|-------|-----------|----------|-------------|
| Root Access Keys | IAM-001 | CRITICAL | Root account has active access keys |
| Root MFA | IAM-002 | CRITICAL | Root account lacks MFA |
| Admin Without MFA | IAM-003 | CRITICAL | Admin user without MFA enabled |
| Wildcard Permissions | IAM-004 | HIGH | Policy with `*:*` permissions |
| Unused Access Keys | IAM-005 | MEDIUM | Access keys unused for 90+ days |
| Policies on Users | IAM-006 | LOW | Policies attached to users, not groups |
| Console Without MFA | IAM-007 | MEDIUM | Console user without MFA |

### S3 Auditor
| Check | Finding ID | Severity | Description |
|-------|-----------|----------|-------------|
| Public Policy | S3-001 | HIGH/CRITICAL | Bucket has public policy |
| Public ACL | S3-002 | HIGH/CRITICAL | Bucket has public ACL |
| Missing Encryption | S3-003 | MEDIUM | No server-side encryption |
| Missing Versioning | S3-004 | MEDIUM | Versioning not enabled |
| Missing Logging | S3-005 | LOW | Access logging not enabled |

### Security Group Auditor
| Check | Finding ID | Severity | Description |
|-------|-----------|----------|-------------|
| Open SSH | SG-001 | HIGH | SSH (22) open to 0.0.0.0/0 |
| Open RDP | SG-002 | HIGH | RDP (3389) open to 0.0.0.0/0 |
| Open Databases | SG-003 | HIGH | DB ports open to 0.0.0.0/0 |
| Broad CIDR | SG-004 | MEDIUM | Overly broad CIDR range |
| Unused Groups | SG-005 | LOW | Security group not attached |

### CloudTrail Auditor
| Check | Finding ID | Severity | Description |
|-------|-----------|----------|-------------|
| Multi-Region | CT-001 | HIGH | Trail not multi-region |
| Log Validation | CT-002 | MEDIUM | No log file validation |
| S3 Logging | CT-003 | MEDIUM | CloudTrail S3 bucket lacks logging |
| CloudWatch | CT-004 | MEDIUM | No CloudWatch integration |
| Encryption | CT-005 | MEDIUM | Logs not encrypted with KMS |
| Logging Active | CT-006 | HIGH | Trail not actively logging |

## CIS AWS Foundations Benchmark v1.5 Mapping

| CIS Control | Title | Section | Mapped Findings |
|-------------|-------|---------|-----------------|
| 1.4 | No root account access key | IAM | IAM-001 |
| 1.5 | MFA enabled for root | IAM | IAM-002, IAM-003 |
| 1.10 | MFA for all console users | IAM | IAM-003, IAM-007 |
| 1.16 | Policies on groups/roles only | IAM | IAM-004, IAM-006 |
| 2.1 | CloudTrail in all regions | Logging | CT-001, CT-006 |
| 2.2 | Log file validation enabled | Logging | CT-002 |
| 2.6 | S3 bucket access logging | Logging | S3-005, CT-003 |
| 2.7 | CloudTrail logs encrypted | Logging | CT-005 |
| 3.1 | Metric filter: unauthorized API | Monitoring | CT-001, CT-004 |
| 3.3 | Metric filter: root usage | Monitoring | CT-004 |
| 3.4 | Metric filter: IAM changes | Monitoring | CT-004 |
| 3.5 | Metric filter: CloudTrail changes | Monitoring | CT-004 |
| 3.8 | Metric filter: S3 changes | Monitoring | S3-001, S3-002 |
| 3.10 | Metric filter: SG changes | Monitoring | SG-001, SG-002, SG-003, SG-004 |
| 3.14 | Metric filter: VPC changes | Monitoring | -- |
| 4.1 | No SSH from 0.0.0.0/0 | Networking | SG-001 |
| 4.2 | No RDP from 0.0.0.0/0 | Networking | SG-002 |

## Severity Levels

| Level | Description | Examples |
|-------|-------------|----------|
| **CRITICAL** | Immediate action required | Root access keys, admin without MFA, public S3 with sensitive data |
| **HIGH** | High-priority remediation | Wildcard IAM permissions, SSH/RDP open to internet, no CloudTrail |
| **MEDIUM** | Should be addressed soon | Unused access keys, missing encryption/versioning |
| **LOW** | Best practice improvement | Missing logging, policies on users instead of groups |
| **INFO** | Informational recommendation | General best practice guidance |

## Running Tests

```bash
# Run all tests
python -m pytest tests/ -v

# Run with coverage
python -m pytest tests/ --cov=cloud_audit --cov-report=term-missing

# Run specific module tests
python -m pytest tests/test_iam_auditor.py -v
```

## Limitations

- **Mock mode only** -- This version uses synthetic data. Live AWS scanning requires boto3 and valid AWS credentials (not yet implemented)
- **CIS subset** -- Maps to a subset of CIS AWS Foundations Benchmark v1.5 controls, not the complete benchmark
- **Read-only** -- Performs analysis only, does not modify any AWS resources
- **Single account** -- Designed for single-account auditing; multi-account/organization support is not included
- **Point-in-time** -- Provides a snapshot audit; continuous monitoring requires additional tooling
- **No auto-remediation** -- Provides remediation guidance but does not automatically apply fixes

## See Also

- [entra-posture-audit](https://github.com/rumaiiis/entra-posture-audit) -- Microsoft Entra ID security posture assessment with CIS/ISO/NIST mapping
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- MITRE ATT&CK coverage mapping for Sentinel analytics rules

## License

MIT License -- see [LICENSE](LICENSE) for details.

---

**Rumais PP** -- Cyber Threat Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)
