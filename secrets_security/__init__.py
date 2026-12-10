"""
Cloud Secrets, Key Vault & KMS Defense Package.
"""

from secrets_security.vault_kms_defense_engine import (
    SecretExposureScanner,
    SecretScanResult,
    SecretsVaultDefenseSuite,
    SecretThreatCategory,
    TelemetryAnomalyResult,
    ThreatSeverity,
    VaultAuditTelemetryAnalyzer,
    VaultFinding,
    VaultGuardrailSynthesizer,
    VaultPolicyAuditResult,
    VaultPolicyAuditor,
    compute_shannon_entropy,
    redact_secret,
)

__all__ = [
    "ThreatSeverity",
    "SecretThreatCategory",
    "VaultFinding",
    "SecretScanResult",
    "VaultPolicyAuditResult",
    "TelemetryAnomalyResult",
    "SecretExposureScanner",
    "VaultPolicyAuditor",
    "VaultAuditTelemetryAnalyzer",
    "VaultGuardrailSynthesizer",
    "SecretsVaultDefenseSuite",
    "compute_shannon_entropy",
    "redact_secret",
]
