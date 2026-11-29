"""Tests for mock data generation."""

from __future__ import annotations

from cloud_audit.mock_data import (
    get_mock_cloudtrail_configs,
    get_mock_iam_policies,
    get_mock_iam_users,
    get_mock_s3_buckets,
    get_mock_security_groups,
)


class TestMockIAMUsers:
    def test_returns_users(self) -> None:
        users = get_mock_iam_users()
        assert len(users) >= 5

    def test_has_root_user(self) -> None:
        users = get_mock_iam_users()
        root_users = [u for u in users if u.is_root]
        assert len(root_users) == 1

    def test_root_has_access_keys(self) -> None:
        users = get_mock_iam_users()
        root = next(u for u in users if u.is_root)
        assert len(root.access_keys) > 0

    def test_has_user_without_mfa(self) -> None:
        users = get_mock_iam_users()
        no_mfa = [u for u in users if not u.has_mfa and u.has_console_access]
        assert len(no_mfa) >= 1


class TestMockIAMPolicies:
    def test_returns_policies(self) -> None:
        policies = get_mock_iam_policies()
        assert len(policies) >= 3

    def test_has_wildcard_policy(self) -> None:
        policies = get_mock_iam_policies()
        wildcards = [
            p for p in policies
            if any("*" in s.actions for s in p.statement)
        ]
        assert len(wildcards) >= 1


class TestMockS3Buckets:
    def test_returns_buckets(self) -> None:
        buckets = get_mock_s3_buckets()
        assert len(buckets) >= 4

    def test_has_public_bucket(self) -> None:
        buckets = get_mock_s3_buckets()
        public = [b for b in buckets if b.is_public_policy]
        assert len(public) >= 1


class TestMockSecurityGroups:
    def test_returns_groups(self) -> None:
        groups = get_mock_security_groups()
        assert len(groups) >= 4

    def test_has_ssh_open(self) -> None:
        groups = get_mock_security_groups()
        ssh_open = any(
            any(r.from_port <= 22 <= r.to_port and r.cidr == "0.0.0.0/0"
                for r in sg.inbound_rules)
            for sg in groups
        )
        assert ssh_open


class TestMockCloudTrail:
    def test_returns_configs(self) -> None:
        configs = get_mock_cloudtrail_configs()
        assert len(configs) >= 2

    def test_has_non_multiregion(self) -> None:
        configs = get_mock_cloudtrail_configs()
        non_mr = [c for c in configs if not c.is_multi_region]
        assert len(non_mr) >= 1
