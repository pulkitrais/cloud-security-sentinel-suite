"""
Unit tests for Cloud Secrets, Key Vault & KMS Defense Engine.
"""

import json
import unittest

from secrets_security import (
    SecretExposureScanner,
    SecretThreatCategory,
    SecretsVaultDefenseSuite,
    ThreatSeverity,
    VaultAuditTelemetryAnalyzer,
    VaultGuardrailSynthesizer,
    VaultPolicyAuditor,
    compute_shannon_entropy,
    redact_secret,
)


class TestSecretsVaultDefense(unittest.TestCase):
    """Test suite for secret scanning, vault posture auditing, and KMS telemetry."""

    def setUp(self) -> None:
        self.scanner = SecretExposureScanner()
        self.auditor = VaultPolicyAuditor(trusted_account_ids=["111122223333"])
        self.telemetry = VaultAuditTelemetryAnalyzer(
            bulk_read_threshold=5,
            trusted_account_ids=["111122223333"],
        )
        self.synthesizer = VaultGuardrailSynthesizer()
        self.suite = SecretsVaultDefenseSuite(
            trusted_account_ids=["111122223333"],
            bulk_read_threshold=5,
        )

    def test_secret_exposure_scanner_detects_credentials_and_redacts(self) -> None:
        """Verify detection of cloud keys, PATs, private keys, and high-entropy secrets."""
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        gh_pat = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        pem_header = "-----BEGIN RSA " + "PRIVATE KEY-----"
        high_entropy_val = "x9K!mP2qL8vZ4nR7wT1yB6cF3hJ5dN0sA"
        config_blob = (
            f"aws_access_key_id = '{aws_key}'\n"
            f"github_token = '{gh_pat}'\n"
            f"{pem_header}\n"
            f"api_key = '{high_entropy_val}'\n"
        )
        result = self.scanner.scan_content(config_blob, "deploy/prod.tfvars")

        self.assertGreaterEqual(result.total_secrets_detected, 4)
        self.assertEqual(result.risk_level, ThreatSeverity.CRITICAL)
        self.assertEqual(result.risk_score, 100)
        for finding in result.findings:
            redacted = finding.evidence.get("redacted_value", "")
            self.assertNotIn(aws_key, redacted)
            self.assertNotIn(gh_pat, redacted)
            self.assertNotIn(high_entropy_val, redacted)

    def test_secret_exposure_scanner_ignores_clean_and_placeholder_configs(self) -> None:
        """Verify clean Terraform/env templates with placeholders produce zero findings."""
        clean_config = (
            "# Reference secrets from Key Vault\n"
            "api_key = 'placeholder_your_secret_here_value'\n"
            "key_vault_secret_ref = '${azurerm_key_vault_secret.db.id}'\n"
        )
        result = self.scanner.scan_content(clean_config, "main.tf")
        self.assertEqual(result.total_secrets_detected, 0)
        self.assertEqual(result.risk_score, 0)
        self.assertEqual(result.risk_level, ThreatSeverity.INFO)

    def test_shannon_entropy_and_redaction_helpers(self) -> None:
        """Verify Shannon entropy distinguishes random keys from repetitive strings."""
        self.assertEqual(compute_shannon_entropy(""), 0.0)
        self.assertLess(compute_shannon_entropy("aaaaaaaaaaaa"), 1.0)
        self.assertGreater(
            compute_shannon_entropy("aB9$kLm2Np7Qx4Rt8Vz1Wy6"),
            4.0,
        )
        self.assertEqual(redact_secret("short"), "*****")
        self.assertEqual(redact_secret("1234567890abcdef"), "1234...cdef")

    def test_azure_key_vault_compliant_vs_misconfigured(self) -> None:
        """Verify Azure Key Vault auditor flags missing purge protection, RBAC, and ACLs."""
        compliant_vault = {
            "properties": {
                "enableSoftDelete": True,
                "enablePurgeProtection": True,
                "enableRbacAuthorization": True,
                "publicNetworkAccess": "Disabled",
                "networkAcls": {"defaultAction": "Deny"},
            }
        }
        clean_res = self.auditor.audit_azure_key_vault(compliant_vault, "kv-prod-sec")
        self.assertTrue(clean_res.is_compliant)
        self.assertEqual(clean_res.risk_score, 0)

        insecure_vault = {
            "properties": {
                "enableSoftDelete": False,
                "enablePurgeProtection": False,
                "enableRbacAuthorization": False,
                "publicNetworkAccess": "Enabled",
                "networkAcls": {"defaultAction": "Allow"},
                "accessPolicies": [
                    {
                        "objectId": "sp-rogue-01",
                        "permissions": {"secrets": ["get", "list", "purge"], "keys": ["all"]},
                    }
                ],
            }
        }
        bad_res = self.auditor.audit_azure_key_vault(insecure_vault, "kv-legacy-dev")
        self.assertFalse(bad_res.is_compliant)
        self.assertEqual(bad_res.risk_level, ThreatSeverity.CRITICAL)
        finding_ids = {f.finding_id for f in bad_res.findings}
        self.assertIn("AKV-001", finding_ids)
        self.assertIn("AKV-002", finding_ids)
        self.assertIn("AKV-003", finding_ids)
        self.assertIn("AKV-004", finding_ids)
        self.assertIn("AKV-005-0", finding_ids)

    def test_aws_kms_key_audit(self) -> None:
        """Verify AWS KMS audit traps wildcard principals, external accounts, and no rotation."""
        bad_meta = {"KeyRotationEnabled": False}
        bad_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": ["kms:Decrypt", "kms:ScheduleKeyDeletion"],
                    "Resource": "*",
                },
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                    "Action": "kms:CreateGrant",
                    "Resource": "*",
                },
            ],
        }
        res = self.auditor.audit_aws_kms_key(bad_meta, bad_policy, "arn:aws:kms:us-east-1:111122223333:key/k1")
        self.assertFalse(res.is_compliant)
        self.assertEqual(res.risk_level, ThreatSeverity.CRITICAL)
        categories = {f.category for f in res.findings}
        self.assertIn(SecretThreatCategory.AWS_KMS_POLICY, categories)
        self.assertIn(SecretThreatCategory.UNAUTHORIZED_KEY_GRANT, categories)
        self.assertIn(SecretThreatCategory.RANSOMWARE_KEY_DESTRUCTION, categories)

    def test_aws_secrets_manager_audit(self) -> None:
        """Verify Secrets Manager auditor detects disabled rotation, missing CMK, and wildcard policy."""
        meta = {"RotationEnabled": False}
        policy = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "secretsmanager:GetSecretValue",
                    "Resource": "*",
                }
            ]
        }
        res = self.auditor.audit_aws_secrets_manager(meta, policy, "arn:aws:secretsmanager:us-east-1:111122223333:secret:prod")
        self.assertFalse(res.is_compliant)
        ids = {f.finding_id for f in res.findings}
        self.assertIn("SM-001", ids)
        self.assertIn("SM-002", ids)
        self.assertIn("SM-003-0", ids)

    def test_telemetry_analyzer_detects_bulk_harvesting_and_ransomware_ops(self) -> None:
        """Verify real-time telemetry analysis traps bulk secret reads, key purge, and external grants."""
        events = [
            {
                "operation": "SecretGet",
                "principal": "sp-compromised",
                "resource_id": "kv-prod",
                "secret_name": f"db-secret-{i}",
                "source_ip": "185.220.101.9",
                "user_agent": "python-requests/2.31.0",
                "is_tor_exit": True,
            }
            for i in range(6)
        ]
        events.append(
            {
                "operation": "ScheduleKeyDeletion",
                "principal": "attacker-admin",
                "resource_id": "arn:aws:kms:us-east-1:111122223333:key/prod-cmk",
                "source_ip": "198.51.100.44",
                "user_agent": "aws-cli/2.15",
            }
        )
        events.append(
            {
                "operation": "CreateGrant",
                "principal": "attacker-admin",
                "resource_id": "arn:aws:kms:us-east-1:111122223333:key/prod-cmk",
                "grantee_principal": "arn:aws:iam::999988887777:role/ExfilRole",
                "source_ip": "198.51.100.44",
            }
        )

        res = self.telemetry.analyze_events(events)
        self.assertEqual(res.events_analyzed, 8)
        self.assertEqual(res.risk_level, ThreatSeverity.CRITICAL)
        self.assertIn("sp-compromised", res.suspected_principals)
        self.assertIn("attacker-admin", res.suspected_principals)
        categories = {f.category for f in res.findings}
        self.assertIn(SecretThreatCategory.BULK_SECRET_HARVESTING, categories)
        self.assertIn(SecretThreatCategory.RANSOMWARE_KEY_DESTRUCTION, categories)
        self.assertIn(SecretThreatCategory.UNAUTHORIZED_KEY_GRANT, categories)
        self.assertIn(SecretThreatCategory.ANOMALOUS_VAULT_ACCESS, categories)

    def test_guardrail_synthesis_and_executive_report(self) -> None:
        """Verify hardened KMS policy JSON, Azure KV Terraform HCL, and executive report output."""
        kms_json = self.synthesizer.generate_hardened_aws_kms_policy(
            account_id="111122223333",
            admin_role_arn="arn:aws:iam::111122223333:role/KMSAdmin",
            workload_role_arn="arn:aws:iam::111122223333:role/AppWorkload",
        )
        parsed = json.loads(kms_json)
        self.assertEqual(len(parsed["Statement"]), 2)
        self.assertIn("kms:ViaService", json.dumps(parsed))

        tf_hcl = self.synthesizer.generate_hardened_azure_kv_terraform("kv-prod-01", "rg-sec")
        self.assertIn("purge_protection_enabled    = true", tf_hcl)
        self.assertIn("enable_rbac_authorization   = true", tf_hcl)
        self.assertIn('default_action = "Deny"', tf_hcl)

        scan_res = self.suite.scanner.scan_content("db_pass = 'changeme'", "clean.env")
        policy_res = self.suite.policy_auditor.audit_azure_key_vault(
            {"enableSoftDelete": False}, "kv-test"
        )
        telemetry_res = self.suite.telemetry_analyzer.analyze_events([])
        report = self.suite.generate_executive_report([scan_res], [policy_res], telemetry_res)
        self.assertIn("# Cloud Secrets, Key Vault & KMS Security Report", report)
        self.assertIn("Azure Key Vault Soft-Delete Disabled", report)


if __name__ == "__main__":
    unittest.main()
