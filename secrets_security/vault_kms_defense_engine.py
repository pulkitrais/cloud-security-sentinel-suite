"""
Cloud Secrets, Key Vault & KMS Defense Engine.

Provides multi-cloud secret exposure scanning (pattern + Shannon entropy),
Azure Key Vault / AWS KMS / AWS Secrets Manager policy & posture auditing,
real-time Key Vault and KMS audit telemetry anomaly detection (bulk secret
harvesting, cloud ransomware key deletion/purging, unauthorized grants),
and automated least-privilege guardrail synthesis.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple


class ThreatSeverity(str, Enum):
    """Normalized severity levels aligned with Microsoft Sentinel."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


class SecretThreatCategory(str, Enum):
    """Taxonomy of cloud secret, Key Vault, and KMS threats."""

    HARDCODED_CREDENTIAL = "hardcoded_credential"
    HIGH_ENTROPY_TOKEN = "high_entropy_token"
    AZURE_KV_POSTURE = "azure_key_vault_posture"
    AWS_KMS_POLICY = "aws_kms_policy"
    AWS_SECRETS_MANAGER = "aws_secrets_manager"
    BULK_SECRET_HARVESTING = "bulk_secret_harvesting"
    RANSOMWARE_KEY_DESTRUCTION = "ransomware_key_destruction"
    UNAUTHORIZED_KEY_GRANT = "unauthorized_key_grant"
    ANOMALOUS_VAULT_ACCESS = "anomalous_vault_access"


SEVERITY_WEIGHTS: Dict[ThreatSeverity, int] = {
    ThreatSeverity.CRITICAL: 40,
    ThreatSeverity.HIGH: 25,
    ThreatSeverity.MEDIUM: 12,
    ThreatSeverity.LOW: 5,
    ThreatSeverity.INFO: 0,
}

# Compiled credential signatures (MITRE T1552.001 / T1528)
CREDENTIAL_SIGNATURES: List[Tuple[str, ThreatSeverity, str, re.Pattern[str]]] = [
    (
        "AWS Access Key ID",
        ThreatSeverity.CRITICAL,
        "T1552.001",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "Azure Storage / Service Bus Connection String",
        ThreatSeverity.CRITICAL,
        "T1552.001",
        re.compile(
            r"(?i)(?:AccountKey|SharedAccessKey)\s*=\s*[A-Za-z0-9+/=]{24,}"
        ),
    ),
    (
        "Azure Client Secret Assignment",
        ThreatSeverity.HIGH,
        "T1552.001",
        re.compile(
            r"(?i)(?:AZURE_CLIENT_SECRET|client_secret)\s*[:=]\s*['\"]?"
            r"[A-Za-z0-9_.~-]{16,}['\"]?"
        ),
    ),
    (
        "RSA / EC Private Key Material",
        ThreatSeverity.CRITICAL,
        "T1552.004",
        re.compile(
            r"-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP)?\s*PRIVATE KEY-----"
        ),
    ),
    (
        "GitHub Personal Access Token",
        ThreatSeverity.CRITICAL,
        "T1552.001",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b"),
    ),
    (
        "JSON Web Token (Bearer Credential)",
        ThreatSeverity.HIGH,
        "T1528",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
    ),
    (
        "Database URI with Embedded Password",
        ThreatSeverity.HIGH,
        "T1552.001",
        re.compile(
            r"(?i)\b(?:postgres|mysql|mongodb(?:\+srv)?|redis|sqlserver)://"
            r"[A-Za-z0-9_.-]+:[^@\s]{6,}@[^\s/]+"
        ),
    ),
]

HIGH_ENTROPY_ASSIGNMENT_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|password|passwd|encryption[_-]?key|"
    r"signing[_-]?key|master[_-]?key)\s*[:=]\s*['\"]"
    r"([^\s'\"]{20,})['\"]"
)

PLACEHOLDER_VALUES = {
    "changeme",
    "placeholder",
    "example",
    "your_secret_here",
    "redacted",
    "dummy",
    "xxxxxxxx",
}

DANGEROUS_KV_SECRET_PERMS = {"get", "list", "delete", "purge", "recover", "set", "*"}
DANGEROUS_KMS_ACTIONS = {
    "kms:*",
    "kms:decrypt",
    "kms:creategrant",
    "kms:schedulekeydeletion",
    "kms:disablekey",
    "kms:putkeypolicy",
}
DESTRUCTIVE_TELEMETRY_OPS = {
    "schedulekeydeletion",
    "disablekey",
    "keypurge",
    "secretpurge",
    "certificatepurge",
    "vaultdelete",
    "deletesecret",
}
SECRET_READ_OPS = {
    "secretget",
    "secretlist",
    "getsecretvalue",
    "batchgetsecretvalue",
    "keydecrypt",
    "decrypt",
}


def compute_shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character for a given string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_secret(value: str) -> str:
    """Mask secret material before storing findings or emitting reports."""
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def _derive_risk_level(score: int) -> ThreatSeverity:
    """Map numeric risk score (0-100) to normalized ThreatSeverity."""
    if score >= 80:
        return ThreatSeverity.CRITICAL
    if score >= 50:
        return ThreatSeverity.HIGH
    if score >= 25:
        return ThreatSeverity.MEDIUM
    if score > 0:
        return ThreatSeverity.LOW
    return ThreatSeverity.INFO


def _compute_score(findings: Sequence["VaultFinding"]) -> int:
    """Compute capped 0-100 posture risk score from finding severities."""
    total = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    return min(100, total)


def _normalize_list(value: Any) -> List[str]:
    """Normalize string or list-of-strings policy values to lowercase list."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value.lower()]
    if isinstance(value, list):
        return [str(item).lower() for item in value]
    return [str(value).lower()]


@dataclass
class VaultFinding:
    """Single security finding from secret scanning, policy audit, or telemetry."""

    finding_id: str
    category: SecretThreatCategory
    severity: ThreatSeverity
    title: str
    description: str
    resource_id: str
    mitre_attack_id: str
    remediation: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SecretScanResult:
    """Result of scanning source/IaC content for hardcoded secrets."""

    artifact_name: str
    findings: List[VaultFinding]
    risk_score: int
    risk_level: ThreatSeverity
    total_secrets_detected: int


@dataclass
class VaultPolicyAuditResult:
    """Posture evaluation result for an Azure Key Vault, KMS key, or Secret."""

    resource_id: str
    provider: str
    is_compliant: bool
    risk_score: int
    risk_level: ThreatSeverity
    findings: List[VaultFinding]


@dataclass
class TelemetryAnomalyResult:
    """Result of analyzing Key Vault / KMS audit telemetry streams."""

    events_analyzed: int
    findings: List[VaultFinding]
    risk_score: int
    risk_level: ThreatSeverity
    suspected_principals: List[str]


class SecretExposureScanner:
    """Detects hardcoded credentials and high-entropy secrets in IaC/configs."""

    def __init__(self, entropy_threshold: float = 3.8) -> None:
        self.entropy_threshold = entropy_threshold

    def scan_content(
        self,
        content: str,
        artifact_name: str = "inline_config",
    ) -> SecretScanResult:
        """Scan configuration, Terraform, or YAML text for exposed secrets."""
        findings: List[VaultFinding] = []
        seen_spans: set[Tuple[int, str]] = set()

        for line_num, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            for title, severity, mitre_id, pattern in CREDENTIAL_SIGNATURES:
                for match in pattern.finditer(line):
                    raw_secret = match.group(0)
                    key = (line_num, raw_secret)
                    if key in seen_spans:
                        continue
                    seen_spans.add(key)
                    findings.append(
                        VaultFinding(
                            finding_id=f"SEC-SIG-{line_num}-{len(findings) + 1}",
                            category=SecretThreatCategory.HARDCODED_CREDENTIAL,
                            severity=severity,
                            title=f"Hardcoded {title} Exposed",
                            description=(
                                f"Detected plaintext {title} on line {line_num} of "
                                f"'{artifact_name}'."
                            ),
                            resource_id=artifact_name,
                            mitre_attack_id=mitre_id,
                            remediation=(
                                "Rotate the exposed credential immediately, purge it "
                                "from version control history, and retrieve secrets "
                                "dynamically from Azure Key Vault or AWS Secrets Manager."
                            ),
                            evidence={
                                "line": line_num,
                                "redacted_value": redact_secret(raw_secret),
                                "signature": title,
                            },
                        )
                    )

            for match in HIGH_ENTROPY_ASSIGNMENT_RE.finditer(line):
                candidate = match.group(1)
                if any(p in candidate.lower() for p in PLACEHOLDER_VALUES):
                    continue
                if candidate.startswith("${") or candidate.startswith("{{"):
                    continue
                if any(
                    line_num == ln and candidate in val
                    for ln, val in seen_spans
                ):
                    continue
                entropy = compute_shannon_entropy(candidate)
                if entropy >= self.entropy_threshold:
                    seen_spans.add((line_num, candidate))
                    findings.append(
                        VaultFinding(
                            finding_id=f"SEC-ENT-{line_num}-{len(findings) + 1}",
                            category=SecretThreatCategory.HIGH_ENTROPY_TOKEN,
                            severity=ThreatSeverity.HIGH,
                            title="High-Entropy Secret Assignment Detected",
                            description=(
                                f"Line {line_num} in '{artifact_name}' assigns a "
                                f"high-entropy value (Shannon entropy {entropy:.2f} "
                                "bits/char) to a sensitive variable."
                            ),
                            resource_id=artifact_name,
                            mitre_attack_id="T1552.001",
                            remediation=(
                                "Replace literal secret values with Key Vault / "
                                "Secrets Manager references or short-lived OIDC tokens."
                            ),
                            evidence={
                                "line": line_num,
                                "entropy": round(entropy, 2),
                                "redacted_value": redact_secret(candidate),
                            },
                        )
                    )

        score = _compute_score(findings)
        return SecretScanResult(
            artifact_name=artifact_name,
            findings=findings,
            risk_score=score,
            risk_level=_derive_risk_level(score),
            total_secrets_detected=len(findings),
        )


class VaultPolicyAuditor:
    """Audits Azure Key Vault, AWS KMS, and AWS Secrets Manager configurations."""

    def __init__(self, trusted_account_ids: Optional[Sequence[str]] = None) -> None:
        self.trusted_account_ids = set(trusted_account_ids or [])

    def audit_azure_key_vault(
        self,
        vault_config: Dict[str, Any],
        vault_id: str = "azure-key-vault",
    ) -> VaultPolicyAuditResult:
        """Evaluate Azure Key Vault properties for soft-delete, purge, RBAC & network."""
        findings: List[VaultFinding] = []
        props = vault_config.get("properties", vault_config)

        if not props.get("enableSoftDelete", False):
            findings.append(
                VaultFinding(
                    finding_id="AKV-001",
                    category=SecretThreatCategory.AZURE_KV_POSTURE,
                    severity=ThreatSeverity.HIGH,
                    title="Azure Key Vault Soft-Delete Disabled",
                    description=(
                        f"Key Vault '{vault_id}' lacks soft-delete protection, "
                        "preventing recovery after accidental or malicious deletion."
                    ),
                    resource_id=vault_id,
                    mitre_attack_id="T1485",
                    remediation="Enable soft-delete with at least a 90-day retention.",
                    evidence={"enableSoftDelete": False},
                )
            )

        if not props.get("enablePurgeProtection", False):
            findings.append(
                VaultFinding(
                    finding_id="AKV-002",
                    category=SecretThreatCategory.AZURE_KV_POSTURE,
                    severity=ThreatSeverity.CRITICAL,
                    title="Azure Key Vault Purge Protection Disabled",
                    description=(
                        f"Key Vault '{vault_id}' has purge protection disabled, "
                        "allowing attackers to permanently destroy keys/secrets "
                        "(cloud ransomware impact)."
                    ),
                    resource_id=vault_id,
                    mitre_attack_id="T1486",
                    remediation="Set enablePurgeProtection=true on the Key Vault.",
                    evidence={"enablePurgeProtection": False},
                )
            )

        if not props.get("enableRbacAuthorization", False):
            findings.append(
                VaultFinding(
                    finding_id="AKV-003",
                    category=SecretThreatCategory.AZURE_KV_POSTURE,
                    severity=ThreatSeverity.MEDIUM,
                    title="Key Vault Legacy Access Policies Enabled Instead of Azure RBAC",
                    description=(
                        f"Key Vault '{vault_id}' relies on legacy vault access "
                        "policies rather than granular Azure RBAC authorization."
                    ),
                    resource_id=vault_id,
                    mitre_attack_id="T1098.001",
                    remediation="Enable Azure RBAC authorization (enableRbacAuthorization=true).",
                    evidence={"enableRbacAuthorization": False},
                )
            )

        network_acls = props.get("networkAcls", {})
        default_action = str(network_acls.get("defaultAction", "Allow")).lower()
        public_access = str(props.get("publicNetworkAccess", "Enabled")).lower()
        if default_action != "deny" and public_access != "disabled":
            findings.append(
                VaultFinding(
                    finding_id="AKV-004",
                    category=SecretThreatCategory.AZURE_KV_POSTURE,
                    severity=ThreatSeverity.HIGH,
                    title="Key Vault Public Network Access Unrestricted",
                    description=(
                        f"Key Vault '{vault_id}' permits public network access "
                        "without a default-deny firewall or private endpoint."
                    ),
                    resource_id=vault_id,
                    mitre_attack_id="T1190",
                    remediation=(
                        "Set networkAcls.defaultAction='Deny' and enforce "
                        "Azure Private Link endpoints."
                    ),
                    evidence={
                        "defaultAction": default_action,
                        "publicNetworkAccess": public_access,
                    },
                )
            )

        for idx, policy in enumerate(props.get("accessPolicies", [])):
            perms = policy.get("permissions", {})
            secret_perms = {p.lower() for p in perms.get("secrets", [])}
            key_perms = {p.lower() for p in perms.get("keys", [])}
            principal = policy.get("objectId", f"policy-{idx}")
            if "purge" in secret_perms or "purge" in key_perms or "*" in secret_perms:
                findings.append(
                    VaultFinding(
                        finding_id=f"AKV-005-{idx}",
                        category=SecretThreatCategory.AZURE_KV_POSTURE,
                        severity=ThreatSeverity.HIGH,
                        title="Overprivileged Key Vault Access Policy (Purge/Wildcard)",
                        description=(
                            f"Principal '{principal}' holds destructive purge or "
                            f"wildcard permissions on '{vault_id}'."
                        ),
                        resource_id=vault_id,
                        mitre_attack_id="T1485",
                        remediation="Remove 'purge' and wildcard permissions from policies.",
                        evidence={
                            "objectId": principal,
                            "secret_perms": sorted(secret_perms),
                            "key_perms": sorted(key_perms),
                        },
                    )
                )

        score = _compute_score(findings)
        return VaultPolicyAuditResult(
            resource_id=vault_id,
            provider="AzureKeyVault",
            is_compliant=len(findings) == 0,
            risk_score=score,
            risk_level=_derive_risk_level(score),
            findings=findings,
        )

    def audit_aws_kms_key(
        self,
        key_metadata: Dict[str, Any],
        key_policy: Dict[str, Any],
        key_arn: str = "arn:aws:kms:us-east-1:123456789012:key/demo",
    ) -> VaultPolicyAuditResult:
        """Audit AWS KMS key rotation state and IAM key policy statements."""
        findings: List[VaultFinding] = []

        if not key_metadata.get("KeyRotationEnabled", False):
            findings.append(
                VaultFinding(
                    finding_id="KMS-001",
                    category=SecretThreatCategory.AWS_KMS_POLICY,
                    severity=ThreatSeverity.MEDIUM,
                    title="AWS KMS Automatic Key Rotation Disabled",
                    description=(
                        f"KMS key '{key_arn}' does not have annual automatic "
                        "cryptographic key rotation enabled."
                    ),
                    resource_id=key_arn,
                    mitre_attack_id="T1552",
                    remediation="Enable annual KMS key rotation (EnableKeyRotation).",
                    evidence={"KeyRotationEnabled": False},
                )
            )

        for idx, stmt in enumerate(key_policy.get("Statement", [])):
            if str(stmt.get("Effect", "")).lower() != "allow":
                continue

            actions = set(_normalize_list(stmt.get("Action")))
            principal = stmt.get("Principal", {})
            aws_principals = _normalize_list(
                principal.get("AWS") if isinstance(principal, dict) else principal
            )
            conditions = stmt.get("Condition", {})

            has_wildcard_principal = "*" in aws_principals or "arn:aws:iam::*:root" in aws_principals
            has_risky_action = bool(actions & DANGEROUS_KMS_ACTIONS)

            if has_wildcard_principal and has_risky_action and not conditions:
                findings.append(
                    VaultFinding(
                        finding_id=f"KMS-002-{idx}",
                        category=SecretThreatCategory.AWS_KMS_POLICY,
                        severity=ThreatSeverity.CRITICAL,
                        title="Unrestricted Wildcard Principal in AWS KMS Key Policy",
                        description=(
                            f"Statement {idx} on '{key_arn}' grants {sorted(actions)} "
                            "to wildcard principal '*' without IAM Condition constraints."
                        ),
                        resource_id=key_arn,
                        mitre_attack_id="T1098",
                        remediation=(
                            "Restrict Principal to explicit IAM roles and enforce "
                            "kms:ViaService and aws:PrincipalOrgID conditions."
                        ),
                        evidence={"statement_index": idx, "actions": sorted(actions)},
                    )
                )

            external_principals = [
                p for p in aws_principals
                if self._is_untrusted_aws_principal(p)
            ]
            if external_principals and has_risky_action:
                findings.append(
                    VaultFinding(
                        finding_id=f"KMS-003-{idx}",
                        category=SecretThreatCategory.UNAUTHORIZED_KEY_GRANT,
                        severity=ThreatSeverity.HIGH,
                        title="Untrusted Cross-Account AWS KMS Key Access",
                        description=(
                            f"KMS key '{key_arn}' permits {sorted(actions)} for "
                            f"unrecognized external principals: {external_principals}."
                        ),
                        resource_id=key_arn,
                        mitre_attack_id="T1550.001",
                        remediation="Remove untrusted external AWS account principals.",
                        evidence={
                            "external_principals": external_principals,
                            "actions": sorted(actions),
                        },
                    )
                )

            if "kms:schedulekeydeletion" in actions and has_wildcard_principal:
                findings.append(
                    VaultFinding(
                        finding_id=f"KMS-004-{idx}",
                        category=SecretThreatCategory.RANSOMWARE_KEY_DESTRUCTION,
                        severity=ThreatSeverity.CRITICAL,
                        title="Wildcard KMS Key Deletion Permission Exposed",
                        description=(
                            f"KMS policy statement {idx} exposes key deletion "
                            "capabilities broadly, creating ransomware risk."
                        ),
                        resource_id=key_arn,
                        mitre_attack_id="T1486",
                        remediation="Restrict kms:ScheduleKeyDeletion to break-glass admins.",
                        evidence={"statement_index": idx},
                    )
                )

        score = _compute_score(findings)
        return VaultPolicyAuditResult(
            resource_id=key_arn,
            provider="AWSKMS",
            is_compliant=len(findings) == 0,
            risk_score=score,
            risk_level=_derive_risk_level(score),
            findings=findings,
        )

    def audit_aws_secrets_manager(
        self,
        secret_metadata: Dict[str, Any],
        resource_policy: Optional[Dict[str, Any]] = None,
        secret_arn: str = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db",
    ) -> VaultPolicyAuditResult:
        """Audit AWS Secrets Manager rotation, KMS encryption, and resource policy."""
        findings: List[VaultFinding] = []

        if not secret_metadata.get("RotationEnabled", False):
            findings.append(
                VaultFinding(
                    finding_id="SM-001",
                    category=SecretThreatCategory.AWS_SECRETS_MANAGER,
                    severity=ThreatSeverity.MEDIUM,
                    title="AWS Secrets Manager Rotation Disabled",
                    description=(
                        f"Secret '{secret_arn}' lacks automatic credential rotation."
                    ),
                    resource_id=secret_arn,
                    mitre_attack_id="T1552",
                    remediation="Configure automatic rotation via Lambda rotation handler.",
                    evidence={"RotationEnabled": False},
                )
            )

        if not secret_metadata.get("KmsKeyId"):
            findings.append(
                VaultFinding(
                    finding_id="SM-002",
                    category=SecretThreatCategory.AWS_SECRETS_MANAGER,
                    severity=ThreatSeverity.LOW,
                    title="Secret Encrypted with Default Key Instead of Customer CMK",
                    description=(
                        f"Secret '{secret_arn}' does not specify a Customer Managed "
                        "KMS Key (CMK) for granular cryptographic access control."
                    ),
                    resource_id=secret_arn,
                    mitre_attack_id="T1552",
                    remediation="Bind a dedicated Customer Managed KMS Key to the secret.",
                    evidence={"KmsKeyId": None},
                )
            )

        if resource_policy:
            for idx, stmt in enumerate(resource_policy.get("Statement", [])):
                if str(stmt.get("Effect", "")).lower() != "allow":
                    continue
                actions = set(_normalize_list(stmt.get("Action")))
                principal = stmt.get("Principal", {})
                aws_principals = _normalize_list(
                    principal.get("AWS") if isinstance(principal, dict) else principal
                )
                if (
                    "*" in aws_principals
                    and (
                        "secretsmanager:getsecretvalue" in actions
                        or "secretsmanager:*" in actions
                    )
                    and not stmt.get("Condition")
                ):
                    findings.append(
                        VaultFinding(
                            finding_id=f"SM-003-{idx}",
                            category=SecretThreatCategory.AWS_SECRETS_MANAGER,
                            severity=ThreatSeverity.CRITICAL,
                            title="Public/Wildcard GetSecretValue Resource Policy",
                            description=(
                                f"Resource policy on '{secret_arn}' grants "
                                "unconditioned secret read access to '*'."
                            ),
                            resource_id=secret_arn,
                            mitre_attack_id="T1555",
                            remediation="Restrict Principal and add aws:PrincipalOrgID.",
                            evidence={"statement_index": idx},
                        )
                    )

        score = _compute_score(findings)
        return VaultPolicyAuditResult(
            resource_id=secret_arn,
            provider="AWSSecretsManager",
            is_compliant=len(findings) == 0,
            risk_score=score,
            risk_level=_derive_risk_level(score),
            findings=findings,
        )

    def _is_untrusted_aws_principal(self, principal: str) -> bool:
        """Check whether an ARN contains an untrusted external AWS account ID."""
        if not self.trusted_account_ids or principal == "*":
            return False
        match = re.search(r":(\d{12}):", principal)
        if not match:
            return False
        return match.group(1) not in self.trusted_account_ids


class VaultAuditTelemetryAnalyzer:
    """Detects Key Vault / KMS bulk exfiltration, key destruction, and anomalies."""

    def __init__(
        self,
        bulk_read_threshold: int = 10,
        trusted_account_ids: Optional[Sequence[str]] = None,
    ) -> None:
        self.bulk_read_threshold = bulk_read_threshold
        self.trusted_account_ids = set(trusted_account_ids or [])

    def analyze_events(self, events: Sequence[Dict[str, Any]]) -> TelemetryAnomalyResult:
        """Inspect normalized Azure Key Vault / AWS CloudTrail KMS audit events."""
        findings: List[VaultFinding] = []
        reads_by_principal: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        suspected: set[str] = set()

        for idx, event in enumerate(events):
            op = str(event.get("operation", "")).lower()
            principal = str(event.get("principal", "unknown"))
            resource = str(event.get("resource_id", "unknown-vault"))
            source_ip = str(event.get("source_ip", ""))
            user_agent = str(event.get("user_agent", "")).lower()

            if op in DESTRUCTIVE_TELEMETRY_OPS:
                suspected.add(principal)
                findings.append(
                    VaultFinding(
                        finding_id=f"TEL-DEST-{idx + 1}",
                        category=SecretThreatCategory.RANSOMWARE_KEY_DESTRUCTION,
                        severity=ThreatSeverity.CRITICAL,
                        title=f"Destructive Vault/KMS Operation: {event.get('operation')}",
                        description=(
                            f"Principal '{principal}' executed '{event.get('operation')}' "
                            f"on '{resource}' from IP '{source_ip}', matching cloud "
                            "ransomware or anti-forensic key destruction."
                        ),
                        resource_id=resource,
                        mitre_attack_id="T1486",
                        remediation=(
                            "Cancel scheduled key deletion immediately, revoke the "
                            "caller's active tokens, and initiate SOAR containment."
                        ),
                        evidence={
                            "principal": principal,
                            "operation": event.get("operation"),
                            "source_ip": source_ip,
                        },
                    )
                )

            if op == "creategrant":
                grantee = str(event.get("grantee_principal", ""))
                if grantee and self._is_external_grantee(grantee):
                    suspected.add(principal)
                    findings.append(
                        VaultFinding(
                            finding_id=f"TEL-GRANT-{idx + 1}",
                            category=SecretThreatCategory.UNAUTHORIZED_KEY_GRANT,
                            severity=ThreatSeverity.HIGH,
                            title="External AWS KMS Key Grant Issued",
                            description=(
                                f"Principal '{principal}' granted KMS permissions on "
                                f"'{resource}' to external grantee '{grantee}'."
                            ),
                            resource_id=resource,
                            mitre_attack_id="T1098",
                            remediation="Revoke the KMS grant via RetireGrant/RevokeGrant.",
                            evidence={
                                "principal": principal,
                                "grantee_principal": grantee,
                            },
                        )
                    )

            if op in SECRET_READ_OPS:
                reads_by_principal[principal].append(event)

            if event.get("is_tor_exit") or any(
                ua in user_agent for ua in ("python-requests", "curl/", "powershell")
            ):
                if op in SECRET_READ_OPS or op in DESTRUCTIVE_TELEMETRY_OPS:
                    suspected.add(principal)
                    findings.append(
                        VaultFinding(
                            finding_id=f"TEL-ANOM-{idx + 1}",
                            category=SecretThreatCategory.ANOMALOUS_VAULT_ACCESS,
                            severity=ThreatSeverity.HIGH,
                            title="Anomalous Client or Tor Exit Node Vault Access",
                            description=(
                                f"Sensitive operation '{event.get('operation')}' on "
                                f"'{resource}' by '{principal}' used suspicious client "
                                f"'{event.get('user_agent')}' from IP '{source_ip}'."
                            ),
                            resource_id=resource,
                            mitre_attack_id="T1555",
                            remediation="Enforce Conditional Access and private endpoints.",
                            evidence={
                                "principal": principal,
                                "user_agent": event.get("user_agent"),
                                "source_ip": source_ip,
                                "is_tor_exit": bool(event.get("is_tor_exit", False)),
                            },
                        )
                    )

        for principal, read_events in reads_by_principal.items():
            unique_targets = {
                str(e.get("secret_name") or e.get("resource_id") or i)
                for i, e in enumerate(read_events)
            }
            if len(read_events) >= self.bulk_read_threshold or (
                len(unique_targets) >= self.bulk_read_threshold
            ):
                suspected.add(principal)
                findings.append(
                    VaultFinding(
                        finding_id=f"TEL-BULK-{len(findings) + 1}",
                        category=SecretThreatCategory.BULK_SECRET_HARVESTING,
                        severity=ThreatSeverity.CRITICAL,
                        title="Bulk Cloud Secret Enumeration & Harvesting Spike",
                        description=(
                            f"Principal '{principal}' performed {len(read_events)} "
                            f"secret/key read operations across {len(unique_targets)} "
                            "distinct targets, exceeding the burst threshold."
                        ),
                        resource_id=str(read_events[0].get("resource_id", "vault")),
                        mitre_attack_id="T1555.006",
                        remediation=(
                            "Revoke principal sessions, rotate all accessed secrets, "
                            "and enforce per-workload least-privilege RBAC scoping."
                        ),
                        evidence={
                            "principal": principal,
                            "read_count": len(read_events),
                            "unique_targets": len(unique_targets),
                        },
                    )
                )

        score = _compute_score(findings)
        return TelemetryAnomalyResult(
            events_analyzed=len(events),
            findings=findings,
            risk_score=score,
            risk_level=_derive_risk_level(score),
            suspected_principals=sorted(suspected),
        )

    def _is_external_grantee(self, grantee: str) -> bool:
        """Identify whether a KMS CreateGrant grantee belongs to an untrusted account."""
        match = re.search(r":(\d{12}):", grantee)
        if not match:
            return False
        if not self.trusted_account_ids:
            return True
        return match.group(1) not in self.trusted_account_ids


class VaultGuardrailSynthesizer:
    """Synthesizes hardened AWS KMS key policies and Azure Key Vault IaC blocks."""

    def generate_hardened_aws_kms_policy(
        self,
        account_id: str,
        admin_role_arn: str,
        workload_role_arn: str,
        aws_service_principal: str = "secretsmanager.us-east-1.amazonaws.com",
    ) -> str:
        """Generate least-privilege AWS KMS key policy JSON with ViaService guard."""
        policy = {
            "Version": "2012-10-17",
            "Id": "sentinel-hardened-kms-policy",
            "Statement": [
                {
                    "Sid": "AllowKeyAdministrationWithoutDecrypt",
                    "Effect": "Allow",
                    "Principal": {"AWS": admin_role_arn},
                    "Action": [
                        "kms:Create*",
                        "kms:Describe*",
                        "kms:Enable*",
                        "kms:List*",
                        "kms:Put*",
                        "kms:Update*",
                        "kms:Revoke*",
                        "kms:Disable*",
                        "kms:Get*",
                        "kms:Delete*",
                        "kms:TagResource",
                        "kms:UntagResource",
                        "kms:ScheduleKeyDeletion",
                        "kms:CancelKeyDeletion",
                    ],
                    "Resource": "*",
                },
                {
                    "Sid": "AllowScopedWorkloadCryptographicUse",
                    "Effect": "Allow",
                    "Principal": {"AWS": workload_role_arn},
                    "Action": [
                        "kms:Encrypt",
                        "kms:Decrypt",
                        "kms:ReEncrypt*",
                        "kms:GenerateDataKey*",
                        "kms:DescribeKey",
                    ],
                    "Resource": "*",
                    "Condition": {
                        "StringEquals": {
                            "kms:ViaService": aws_service_principal,
                            "kms:CallerAccount": account_id,
                        }
                    },
                },
            ],
        }
        return json.dumps(policy, indent=2)

    def generate_hardened_azure_kv_terraform(
        self,
        vault_name: str,
        resource_group: str,
        location: str = "eastus",
    ) -> str:
        """Generate hardened Terraform configuration for an Azure Key Vault."""
        return (
            f'resource "azurerm_key_vault" "{vault_name.replace("-", "_")}" {{\n'
            f'  name                        = "{vault_name}"\n'
            f'  location                    = "{location}"\n'
            f'  resource_group_name         = "{resource_group}"\n'
            f'  tenant_id                   = var.azure_tenant_id\n'
            f'  sku_name                    = "premium"\n'
            f'  soft_delete_retention_days  = 90\n'
            f'  purge_protection_enabled    = true\n'
            f'  enable_rbac_authorization   = true\n'
            f'  public_network_access_enabled = false\n\n'
            f'  network_acls {{\n'
            f'    default_action = "Deny"\n'
            f'    bypass         = "AzureServices"\n'
            f'  }}\n'
            f'}}\n'
        )


class SecretsVaultDefenseSuite:
    """Unified facade for secret scanning, vault posture auditing, and telemetry."""

    def __init__(
        self,
        trusted_account_ids: Optional[Sequence[str]] = None,
        bulk_read_threshold: int = 10,
    ) -> None:
        self.scanner = SecretExposureScanner()
        self.policy_auditor = VaultPolicyAuditor(trusted_account_ids=trusted_account_ids)
        self.telemetry_analyzer = VaultAuditTelemetryAnalyzer(
            bulk_read_threshold=bulk_read_threshold,
            trusted_account_ids=trusted_account_ids,
        )
        self.guardrail_synthesizer = VaultGuardrailSynthesizer()

    def generate_executive_report(
        self,
        scan_results: Sequence[SecretScanResult],
        policy_results: Sequence[VaultPolicyAuditResult],
        telemetry_result: Optional[TelemetryAnomalyResult] = None,
    ) -> str:
        """Compile a Markdown posture & incident summary across all evaluations."""
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        all_findings: List[VaultFinding] = []
        for s in scan_results:
            all_findings.extend(s.findings)
        for p in policy_results:
            all_findings.extend(p.findings)
        if telemetry_result:
            all_findings.extend(telemetry_result.findings)

        sev_counts = Counter(f.severity.value for f in all_findings)
        lines = [
            "# Cloud Secrets, Key Vault & KMS Security Report",
            f"Generated: {generated_at}",
            "",
            "## Executive Summary",
            f"- Artifacts Scanned for Leaked Secrets: {len(scan_results)}",
            f"- Cloud Vault/KMS Resources Audited: {len(policy_results)}",
            f"- Audit Telemetry Events Analyzed: "
            f"{telemetry_result.events_analyzed if telemetry_result else 0}",
            f"- Total Findings: {len(all_findings)} "
            f"(Critical: {sev_counts.get('Critical', 0)}, "
            f"High: {sev_counts.get('High', 0)}, "
            f"Medium: {sev_counts.get('Medium', 0)}, "
            f"Low: {sev_counts.get('Low', 0)})",
            "",
        ]

        if all_findings:
            lines.append("## Prioritized Findings")
            for finding in all_findings:
                lines.append(
                    f"- **[{finding.severity.value}] {finding.title}** "
                    f"(`{finding.resource_id}`, MITRE `{finding.mitre_attack_id}`): "
                    f"{finding.description}"
                )
        else:
            lines.append("## Prioritized Findings")
            lines.append("- No secret exposures, policy drifts, or anomalies detected.")

        return "\n".join(lines)
