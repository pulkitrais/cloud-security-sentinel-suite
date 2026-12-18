"""
Cloud Compute, Serverless & IMDS Metadata Defense Engine.

Provides multi-cloud compute, metadata service, and serverless security controls:
1. IMDSPostureAuditor: Audits AWS EC2 instances/launch templates and Azure VMs
   for IMDSv1 exposure, container-escape hop limits (>1), exposed management
   identities, and insecure user-data bootstrap scripts.
2. ServerlessSecurityAuditor: Audits AWS Lambda and Azure Functions for
   anonymous/public triggers, wildcard IAM roles, plaintext secrets in
   environment variables, EOL runtimes, and untrusted layers/CORS policies.
3. ComputeTelemetryAnalyzer: Hunts CloudTrail and Azure Activity Logs for
   IMDS credential replay from external IPs, public/cross-account EBS/Managed
   Disk snapshot exfiltration, serverless backdoor persistence, VM RunCommand
   living-off-the-land execution, and unapproved GPU instance hijacking.
4. ComputeGuardrailSynthesizer: Generates AWS SCP/IAM Deny JSON policies
   enforcing IMDSv2 and snapshot locks, plus hardened Terraform HCL templates.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


class ThreatSeverity(str, Enum):
    """Normalized severity levels aligned with Microsoft Sentinel."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


class CloudProvider(str, Enum):
    """Supported cloud compute platforms."""

    AWS = "aws"
    AZURE = "azure"


class ComputeThreatCategory(str, Enum):
    """Taxonomy of cloud compute, IMDS, and serverless threats."""

    IMDS_V1_EXPOSED = "imds_v1_exposed"
    IMDS_HOP_LIMIT_EXCESSIVE = "imds_hop_limit_excessive"
    PUBLIC_PRIVILEGED_COMPUTE = "public_privileged_compute"
    INSECURE_USER_DATA = "insecure_user_data"
    SERVERLESS_PUBLIC_EXPOSURE = "serverless_public_exposure"
    SERVERLESS_OVERPRIVILEGED_ROLE = "serverless_overprivileged_role"
    SERVERLESS_PLAINTEXT_SECRET = "serverless_plaintext_secret"
    SERVERLESS_EOL_RUNTIME = "serverless_eol_runtime"
    SERVERLESS_UNTRUSTED_LAYER = "serverless_untrusted_layer"
    SERVERLESS_WEAK_TRANSPORT = "serverless_weak_transport"
    IMDS_CREDENTIAL_REPLAY = "imds_credential_replay"
    SNAPSHOT_EXFILTRATION = "snapshot_exfiltration"
    SERVERLESS_BACKDOOR_PERSISTENCE = "serverless_backdoor_persistence"
    VM_RUN_COMMAND_ABUSE = "vm_run_command_abuse"
    COMPUTE_CRYPTO_HIJACKING = "compute_crypto_hijacking"


SEVERITY_WEIGHTS: Dict[ThreatSeverity, int] = {
    ThreatSeverity.CRITICAL: 40,
    ThreatSeverity.HIGH: 25,
    ThreatSeverity.MEDIUM: 12,
    ThreatSeverity.LOW: 5,
    ThreatSeverity.INFO: 0,
}

# Runtimes that have reached End-of-Life and no longer receive security patches.
EOL_RUNTIMES: Set[str] = {
    "python2.7",
    "python3.6",
    "python3.7",
    "nodejs10.x",
    "nodejs12.x",
    "nodejs14.x",
    "nodejs16.x",
    "dotnetcore2.1",
    "dotnetcore3.1",
    "ruby2.5",
    "ruby2.7",
    "java8",
    "go1.x",
}

SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?:secret|password|passwd|token|api[_-]?key|private[_-]?key|access[_-]?key|conn[_-]?str)",
    re.IGNORECASE,
)

CREDENTIAL_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub PAT", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("Private Key PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Azure Connection String", re.compile(r"AccountKey=[A-Za-z0-9+/=]{24,}")),
    ("Bearer / JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)

PLACEHOLDER_VALUES: Set[str] = {
    "",
    "changeme",
    "replace_me",
    "placeholder",
    "example",
    "dummy",
    "none",
    "null",
}

PRIVILEGED_ROLE_MARKERS: Set[str] = {
    "*",
    "administratoraccess",
    "poweruseraccess",
    "owner",
    "contributor",
    "user access administrator",
}

GPU_CRYPTO_INSTANCE_PREFIXES: Tuple[str, ...] = (
    "p3.",
    "p4d.",
    "p5.",
    "g4dn.",
    "g5.",
    "standard_nc",
    "standard_nd",
)

UNTRUSTED_USER_DATA_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Remote pipe-to-shell execution", re.compile(r"(?:curl|wget)\s+[^\n|]+\|\s*(?:ba)?sh\b", re.IGNORECASE)),
    ("Disabled TLS verification", re.compile(r"(?:curl\s+[^#\n]*-k|--insecure|verify\s*=\s*False)", re.IGNORECASE)),
)


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _redact_secret(value: str) -> str:
    """Mask sensitive material while preserving brief prefix/suffix for triage."""
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "***REDACTED***"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def _is_placeholder(value: str) -> bool:
    """Check whether an environment value is a safe template or secret-ref placeholder."""
    lower = value.strip().lower()
    if lower in PLACEHOLDER_VALUES:
        return True
    return (
        lower.startswith("${")
        or lower.startswith("{{")
        or lower.startswith("@microsoft.keyvault(")
        or lower.startswith("arn:aws:secretsmanager:")
        or lower.startswith("resolve:ssm:")
    )


def _is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid globally routable IP address."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
    )


def _is_ip_in_cidrs(ip_str: str, cidrs: Sequence[str]) -> bool:
    """Check whether an IP address falls inside any CIDR range in cidrs."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def _compute_risk_score(findings: Sequence["ComputeFinding"]) -> int:
    """Compute bounded 0-100 risk score from finding severities."""
    raw = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    return min(100, raw)


def _is_privileged_role(role_name: str, actions: Sequence[str]) -> bool:
    """Detect whether a role name or action list confers broad admin privilege."""
    lower_role = role_name.lower()
    if any(marker in lower_role for marker in ("admin", "owner", "contributor", "fullaccess")):
        return True
    normalized = {str(act).strip().lower() for act in actions}
    return bool(normalized & {"*", "*:*", "iam:*", "iam:passrole"})


@dataclass
class ComputeFinding:
    """Normalized finding emitted by compute and serverless auditors."""

    rule_id: str
    title: str
    category: ComputeThreatCategory
    severity: ThreatSeverity
    provider: CloudProvider
    resource_id: str
    description: str
    mitre_attack: str
    remediation: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class IMDSAuditResult:
    """Result of auditing a VM or EC2 instance metadata and identity posture."""

    resource_id: str
    provider: CloudProvider
    imdsv2_enforced: bool
    hop_limit: Optional[int]
    risk_score: int
    findings: List[ComputeFinding] = field(default_factory=list)

    @property
    def is_compliant(self) -> bool:
        """Return True when no High or Critical findings exist."""
        return not any(
            f.severity in (ThreatSeverity.CRITICAL, ThreatSeverity.HIGH) for f in self.findings
        )


@dataclass
class ServerlessAuditResult:
    """Result of auditing an AWS Lambda or Azure Function configuration."""

    function_name: str
    provider: CloudProvider
    runtime: str
    risk_score: int
    findings: List[ComputeFinding] = field(default_factory=list)

    @property
    def is_compliant(self) -> bool:
        """Return True when no High or Critical findings exist."""
        return not any(
            f.severity in (ThreatSeverity.CRITICAL, ThreatSeverity.HIGH) for f in self.findings
        )


@dataclass
class TelemetryAlert:
    """Security alert generated from CloudTrail or Azure Activity telemetry."""

    alert_id: str
    title: str
    category: ComputeThreatCategory
    severity: ThreatSeverity
    provider: CloudProvider
    mitre_attack: str
    actor: str
    source_ip: str
    target_resource: str
    timestamp: str
    summary: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ComputeDefenseReport:
    """Aggregated compute, IMDS, and serverless security posture report."""

    generated_at: str
    imds_results: List[IMDSAuditResult]
    serverless_results: List[ServerlessAuditResult]
    telemetry_alerts: List[TelemetryAlert]
    overall_risk_score: int
    severity_counts: Dict[str, int]


class IMDSPostureAuditor:
    """Audits AWS EC2 and Azure VM compute configurations for IMDS and SSRF risks."""

    def audit_ec2_instance(self, config: Dict[str, Any]) -> IMDSAuditResult:
        """Evaluate an AWS EC2 instance or Launch Template metadata configuration."""
        instance_id = str(config.get("instance_id") or config.get("resource_id") or "unknown-ec2")
        metadata_opts = config.get("metadata_options") or {}
        http_endpoint = str(metadata_opts.get("http_endpoint", "enabled")).lower()
        http_tokens = str(metadata_opts.get("http_tokens", "optional")).lower()
        hop_limit_raw = metadata_opts.get("http_put_response_hop_limit", 1)
        hop_limit = int(hop_limit_raw) if hop_limit_raw is not None else 1

        findings: List[ComputeFinding] = []
        imdsv2_enforced = http_endpoint == "disabled" or http_tokens == "required"

        if http_endpoint != "disabled" and http_tokens != "required":
            findings.append(
                ComputeFinding(
                    rule_id="CMP-IMDS-001",
                    title="EC2 Instance Allows Unauthenticated IMDSv1 Requests",
                    category=ComputeThreatCategory.IMDS_V1_EXPOSED,
                    severity=ThreatSeverity.CRITICAL,
                    provider=CloudProvider.AWS,
                    resource_id=instance_id,
                    description=(
                        "Instance metadata service permits IMDSv1 (HttpTokens=optional), "
                        "enabling SSRF vulnerabilities to steal temporary IAM role credentials."
                    ),
                    mitre_attack="T1552.005",
                    remediation="Set MetadataOptions.HttpTokens to 'required' to enforce IMDSv2.",
                    evidence={"http_tokens": http_tokens, "http_endpoint": http_endpoint},
                )
            )

        if http_endpoint != "disabled" and hop_limit > 1:
            findings.append(
                ComputeFinding(
                    rule_id="CMP-IMDS-002",
                    title="EC2 IMDSv2 Hop Limit Exceeds Single Host Boundary",
                    category=ComputeThreatCategory.IMDS_HOP_LIMIT_EXCESSIVE,
                    severity=ThreatSeverity.HIGH,
                    provider=CloudProvider.AWS,
                    resource_id=instance_id,
                    description=(
                        f"HttpPutResponseHopLimit is set to {hop_limit} (>1), allowing "
                        "containers or bridged pods on the host to request IMDSv2 session tokens."
                    ),
                    mitre_attack="T1552.005",
                    remediation="Restrict HttpPutResponseHopLimit to 1 on EC2 instances running containers.",
                    evidence={"http_put_response_hop_limit": hop_limit},
                )
            )

        self._check_public_privileged_exposure(
            findings=findings,
            provider=CloudProvider.AWS,
            resource_id=instance_id,
            has_public_ip=bool(config.get("public_ip") or config.get("associate_public_ip_address")),
            role_name=str(config.get("iam_instance_profile") or ""),
            role_actions=config.get("iam_actions") or [],
        )
        self._check_user_data(
            findings=findings,
            provider=CloudProvider.AWS,
            resource_id=instance_id,
            user_data=str(config.get("user_data") or ""),
        )

        return IMDSAuditResult(
            resource_id=instance_id,
            provider=CloudProvider.AWS,
            imdsv2_enforced=imdsv2_enforced,
            hop_limit=hop_limit,
            risk_score=_compute_risk_score(findings),
            findings=findings,
        )

    def audit_azure_vm(self, config: Dict[str, Any]) -> IMDSAuditResult:
        """Evaluate an Azure VM or VMSS Managed Identity and bootstrap posture."""
        vm_id = str(config.get("vm_id") or config.get("name") or "unknown-azure-vm")
        findings: List[ComputeFinding] = []

        # Azure IMDS requires Metadata: true header, so check host firewall / proxy hardening
        # and Managed Identity scope + public exposure.
        imds_proxy_blocked = bool(config.get("imds_local_firewall_enforced", True))
        if not imds_proxy_blocked:
            findings.append(
                ComputeFinding(
                    rule_id="CMP-IMDS-003",
                    title="Azure VM Lacks Local IMDS Access Restriction for Untrusted Processes",
                    category=ComputeThreatCategory.IMDS_V1_EXPOSED,
                    severity=ThreatSeverity.MEDIUM,
                    provider=CloudProvider.AZURE,
                    resource_id=vm_id,
                    description=(
                        "Local OS firewall or proxy rules do not restrict 169.254.169.254 access "
                        "to privileged system services, increasing local SSRF credential theft risk."
                    ),
                    mitre_attack="T1552.005",
                    remediation="Restrict 169.254.169.254 outbound access to root/SYSTEM via OS firewall.",
                    evidence={"imds_local_firewall_enforced": False},
                )
            )

        roles = [str(r) for r in (config.get("managed_identity_roles") or [])]
        role_summary = ", ".join(roles)
        self._check_public_privileged_exposure(
            findings=findings,
            provider=CloudProvider.AZURE,
            resource_id=vm_id,
            has_public_ip=bool(config.get("public_ip")),
            role_name=role_summary,
            role_actions=roles,
        )

        self._check_user_data(
            findings=findings,
            provider=CloudProvider.AZURE,
            resource_id=vm_id,
            user_data=str(config.get("custom_data") or config.get("user_data") or ""),
        )

        return IMDSAuditResult(
            resource_id=vm_id,
            provider=CloudProvider.AZURE,
            imdsv2_enforced=imds_proxy_blocked,
            hop_limit=None,
            risk_score=_compute_risk_score(findings),
            findings=findings,
        )

    def _check_public_privileged_exposure(
        self,
        *,
        findings: List[ComputeFinding],
        provider: CloudProvider,
        resource_id: str,
        has_public_ip: bool,
        role_name: str,
        role_actions: Sequence[str],
    ) -> None:
        """Flag internet-facing compute instances attached to privileged cloud identities."""
        if has_public_ip and _is_privileged_role(role_name, role_actions):
            findings.append(
                ComputeFinding(
                    rule_id="CMP-EXP-001",
                    title="Publicly Routable Compute Workload Holds Privileged Identity",
                    category=ComputeThreatCategory.PUBLIC_PRIVILEGED_COMPUTE,
                    severity=ThreatSeverity.HIGH,
                    provider=provider,
                    resource_id=resource_id,
                    description=(
                        "Compute workload has a public IP address combined with an administrative "
                        "or wildcard IAM/Managed Identity role."
                    ),
                    mitre_attack="T1078.004",
                    remediation=(
                        "Remove the public IP behind a load balancer/bastion and scope the "
                        "instance identity to least-privilege actions."
                    ),
                    evidence={"public_ip": True, "role": role_name or list(role_actions)},
                )
            )

    def _check_user_data(
        self,
        *,
        findings: List[ComputeFinding],
        provider: CloudProvider,
        resource_id: str,
        user_data: str,
    ) -> None:
        """Scan VM bootstrap/user-data scripts for embedded secrets or unsafe curl|bash."""
        if not user_data:
            return

        for label, pattern in CREDENTIAL_PATTERNS:
            match = pattern.search(user_data)
            if match:
                findings.append(
                    ComputeFinding(
                        rule_id="CMP-UD-001",
                        title=f"Plaintext {label} Embedded in Compute User-Data",
                        category=ComputeThreatCategory.INSECURE_USER_DATA,
                        severity=ThreatSeverity.CRITICAL,
                        provider=provider,
                        resource_id=resource_id,
                        description=(
                            f"Bootstrap script contains a hardcoded {label} readable via IMDS "
                            "user-data endpoint or cloud control plane."
                        ),
                        mitre_attack="T1552.001",
                        remediation="Remove credentials from user-data and fetch via Secrets Manager/Key Vault.",
                        evidence={"secret_type": label, "redacted_match": _redact_secret(match.group(0))},
                    )
                )

        for label, pattern in UNTRUSTED_USER_DATA_PATTERNS:
            if pattern.search(user_data):
                findings.append(
                    ComputeFinding(
                        rule_id="CMP-UD-002",
                        title=f"Insecure Bootstrap Pattern in User-Data: {label}",
                        category=ComputeThreatCategory.INSECURE_USER_DATA,
                        severity=ThreatSeverity.HIGH,
                        provider=provider,
                        resource_id=resource_id,
                        description=f"Compute startup script uses unsafe pattern: {label}.",
                        mitre_attack="T1059.004",
                        remediation="Pin remote artifacts with SHA-256 checksums and enforce TLS verification.",
                        evidence={"pattern": label},
                    )
                )


class ServerlessSecurityAuditor:
    """Audits AWS Lambda and Azure Functions for exposure, secrets, and IAM drift."""

    def __init__(self, trusted_layer_accounts: Optional[Sequence[str]] = None) -> None:
        self.trusted_layer_accounts: Set[str] = set(trusted_layer_accounts or ())

    def audit_aws_lambda(self, config: Dict[str, Any]) -> ServerlessAuditResult:
        """Audit an AWS Lambda function configuration."""
        fn_name = str(config.get("function_name") or "unknown-lambda")
        runtime = str(config.get("runtime") or "unknown").lower()
        findings: List[ComputeFinding] = []

        # 1. Public Function URL or wildcard resource policy
        fn_url_auth = str((config.get("function_url_config") or {}).get("auth_type") or "").upper()
        if fn_url_auth == "NONE" or bool(config.get("public_resource_policy")):
            findings.append(
                ComputeFinding(
                    rule_id="SLS-EXP-001",
                    title="AWS Lambda Exposed Without IAM Authentication",
                    category=ComputeThreatCategory.SERVERLESS_PUBLIC_EXPOSURE,
                    severity=ThreatSeverity.HIGH,
                    provider=CloudProvider.AWS,
                    resource_id=fn_name,
                    description=(
                        "Lambda Function URL has AuthType=NONE or a resource policy granting "
                        "Principal '*' invocation rights."
                    ),
                    mitre_attack="T1190",
                    remediation="Enforce AWS_IAM auth on Function URLs or front with authenticated API Gateway.",
                    evidence={"auth_type": fn_url_auth or "WILDCARD_POLICY"},
                )
            )

        # 2. Overprivileged execution role
        role_name = str(config.get("role_name") or "")
        role_actions = [str(a) for a in (config.get("role_actions") or [])]
        if _is_privileged_role(role_name, role_actions):
            findings.append(
                ComputeFinding(
                    rule_id="SLS-IAM-001",
                    title="Lambda Execution Role Grants Overprivileged or Wildcard Permissions",
                    category=ComputeThreatCategory.SERVERLESS_OVERPRIVILEGED_ROLE,
                    severity=ThreatSeverity.CRITICAL,
                    provider=CloudProvider.AWS,
                    resource_id=fn_name,
                    description=(
                        "Serverless execution role permits wildcard/admin actions or iam:PassRole, "
                        "allowing RCE or SSRF to escalate across the AWS account."
                    ),
                    mitre_attack="T1078.004",
                    remediation="Scope the Lambda execution role to exact resource ARNs and required API actions.",
                    evidence={"role_name": role_name, "actions": role_actions},
                )
            )

        # 3. Untrusted third-party Lambda layers
        for layer_arn in config.get("layers") or []:
            arn_str = str(layer_arn)
            parts = arn_str.split(":")
            account_id = parts[4] if len(parts) >= 5 else ""
            if (
                account_id
                and self.trusted_layer_accounts
                and account_id not in self.trusted_layer_accounts
            ):
                findings.append(
                    ComputeFinding(
                        rule_id="SLS-SUP-001",
                        title="Lambda References Untrusted External Layer Account",
                        category=ComputeThreatCategory.SERVERLESS_UNTRUSTED_LAYER,
                        severity=ThreatSeverity.HIGH,
                        provider=CloudProvider.AWS,
                        resource_id=fn_name,
                        description=(
                            f"Lambda layer belongs to untrusted AWS account '{account_id}', "
                            "introducing supply-chain code execution risk."
                        ),
                        mitre_attack="T1195.002",
                        remediation="Vendor and audit layer artifacts inside an approved internal AWS account.",
                        evidence={"layer_arn": arn_str, "account_id": account_id},
                    )
                )

        self._check_runtime_and_env(
            findings=findings,
            provider=CloudProvider.AWS,
            resource_id=fn_name,
            runtime=runtime,
            env_vars=config.get("environment") or {},
        )

        return ServerlessAuditResult(
            function_name=fn_name,
            provider=CloudProvider.AWS,
            runtime=runtime,
            risk_score=_compute_risk_score(findings),
            findings=findings,
        )

    def audit_azure_function(self, config: Dict[str, Any]) -> ServerlessAuditResult:
        """Audit an Azure Function App configuration."""
        fn_name = str(config.get("function_name") or config.get("name") or "unknown-az-func")
        runtime = str(config.get("runtime") or "unknown").lower()
        findings: List[ComputeFinding] = []

        auth_level = str(config.get("auth_level") or "function").lower()
        cors_origins = [str(o) for o in (config.get("cors_allowed_origins") or [])]
        if auth_level == "anonymous" or "*" in cors_origins:
            findings.append(
                ComputeFinding(
                    rule_id="SLS-EXP-002",
                    title="Azure Function Exposes Anonymous Trigger or Wildcard CORS",
                    category=ComputeThreatCategory.SERVERLESS_PUBLIC_EXPOSURE,
                    severity=ThreatSeverity.HIGH,
                    provider=CloudProvider.AZURE,
                    resource_id=fn_name,
                    description=(
                        "Function App allows anonymous HTTP invocation or wildcard '*' CORS origins."
                    ),
                    mitre_attack="T1190",
                    remediation="Require Entra ID EasyAuth or function-key auth and restrict CORS origins.",
                    evidence={"auth_level": auth_level, "cors_allowed_origins": cors_origins},
                )
            )

        https_only = bool(config.get("https_only", True))
        min_tls = str(config.get("min_tls_version") or "1.2")
        if not https_only or min_tls in ("1.0", "1.1"):
            findings.append(
                ComputeFinding(
                    rule_id="SLS-TLS-001",
                    title="Azure Function Lacks HTTPS Enforcement or Uses Deprecated TLS",
                    category=ComputeThreatCategory.SERVERLESS_WEAK_TRANSPORT,
                    severity=ThreatSeverity.MEDIUM,
                    provider=CloudProvider.AZURE,
                    resource_id=fn_name,
                    description="Function App permits cleartext HTTP or TLS versions below 1.2.",
                    mitre_attack="T1557",
                    remediation="Set https_only=true and min_tls_version='1.2' or '1.3'.",
                    evidence={"https_only": https_only, "min_tls_version": min_tls},
                )
            )

        roles = [str(r) for r in (config.get("managed_identity_roles") or [])]
        if _is_privileged_role(", ".join(roles), roles):
            findings.append(
                ComputeFinding(
                    rule_id="SLS-IAM-002",
                    title="Azure Function Managed Identity Assigned Privileged RBAC Role",
                    category=ComputeThreatCategory.SERVERLESS_OVERPRIVILEGED_ROLE,
                    severity=ThreatSeverity.CRITICAL,
                    provider=CloudProvider.AZURE,
                    resource_id=fn_name,
                    description="Function App Managed Identity holds Owner/Contributor/Admin privileges.",
                    mitre_attack="T1078.004",
                    remediation="Replace broad subscription roles with resource-scoped least-privilege RBAC.",
                    evidence={"managed_identity_roles": roles},
                )
            )

        self._check_runtime_and_env(
            findings=findings,
            provider=CloudProvider.AZURE,
            resource_id=fn_name,
            runtime=runtime,
            env_vars=config.get("app_settings") or config.get("environment") or {},
        )

        return ServerlessAuditResult(
            function_name=fn_name,
            provider=CloudProvider.AZURE,
            runtime=runtime,
            risk_score=_compute_risk_score(findings),
            findings=findings,
        )

    def _check_runtime_and_env(
        self,
        *,
        findings: List[ComputeFinding],
        provider: CloudProvider,
        resource_id: str,
        runtime: str,
        env_vars: Dict[str, Any],
    ) -> None:
        """Check for EOL runtimes and plaintext credentials inside environment variables."""
        if runtime in EOL_RUNTIMES:
            findings.append(
                ComputeFinding(
                    rule_id="SLS-RT-001",
                    title=f"Serverless Function Uses End-of-Life Runtime ({runtime})",
                    category=ComputeThreatCategory.SERVERLESS_EOL_RUNTIME,
                    severity=ThreatSeverity.MEDIUM,
                    provider=provider,
                    resource_id=resource_id,
                    description=f"Runtime '{runtime}' is End-of-Life and lacks security updates.",
                    mitre_attack="T1190",
                    remediation="Upgrade function runtime to a currently supported LTS release.",
                    evidence={"runtime": runtime},
                )
            )

        for key, raw_val in env_vars.items():
            val = str(raw_val or "")
            if not val or _is_placeholder(val):
                continue

            matched_label = next(
                (label for label, pat in CREDENTIAL_PATTERNS if pat.search(val)),
                None,
            )
            high_entropy_sensitive = bool(
                SENSITIVE_ENV_KEY_RE.search(str(key))
                and len(val) >= 16
                and _shannon_entropy(val) >= 3.5
            )
            if matched_label or high_entropy_sensitive:
                findings.append(
                    ComputeFinding(
                        rule_id="SLS-SEC-001",
                        title=f"Plaintext Secret Exposed in Serverless Environment Variable '{key}'",
                        category=ComputeThreatCategory.SERVERLESS_PLAINTEXT_SECRET,
                        severity=ThreatSeverity.HIGH,
                        provider=provider,
                        resource_id=resource_id,
                        description=(
                            f"Environment variable '{key}' stores an unreferenced plaintext secret "
                            "instead of a Key Vault / Secrets Manager reference."
                        ),
                        mitre_attack="T1552.001",
                        remediation="Migrate secret to KMS-backed Secrets Manager or Azure Key Vault reference.",
                        evidence={
                            "variable": key,
                            "detection": matched_label or "High-entropy sensitive key",
                            "redacted_value": _redact_secret(val),
                        },
                    )
                )


class ComputeTelemetryAnalyzer:
    """Analyzes AWS CloudTrail and Azure Activity logs for compute & IMDS threats."""

    def __init__(
        self,
        approved_egress_cidrs: Optional[Sequence[str]] = None,
        approved_regions: Optional[Sequence[str]] = None,
        trusted_aws_accounts: Optional[Sequence[str]] = None,
    ) -> None:
        self.approved_egress_cidrs: List[str] = list(approved_egress_cidrs or ())
        self.approved_regions: Set[str] = set(
            approved_regions or ("us-east-1", "us-west-2", "eastus", "westeurope")
        )
        self.trusted_aws_accounts: Set[str] = set(trusted_aws_accounts or ())

    def analyze_events(self, events: Sequence[Dict[str, Any]]) -> List[TelemetryAlert]:
        """Evaluate normalized cloud audit events for compute, IMDS, and serverless threats."""
        alerts: List[TelemetryAlert] = []
        for idx, event in enumerate(events):
            alerts.extend(self._evaluate_event(event, idx))
        return alerts

    def _evaluate_event(self, event: Dict[str, Any], idx: int) -> List[TelemetryAlert]:
        """Dispatch single event checks across IMDS replay, snapshots, serverless, and compute."""
        alerts: List[TelemetryAlert] = []
        event_name = str(event.get("eventName") or event.get("operationName") or "")
        provider = (
            CloudProvider.AZURE
            if "Microsoft." in event_name or event.get("provider") == "azure"
            else CloudProvider.AWS
        )
        actor = str(event.get("actor") or event.get("userIdentityArn") or "unknown")
        source_ip = str(event.get("sourceIPAddress") or event.get("callerIpAddress") or "")
        target = str(event.get("resourceId") or event.get("targetResource") or "unknown")
        ts = str(event.get("eventTime") or datetime.now(timezone.utc).isoformat())
        params = event.get("requestParameters") or {}

        # 1. IMDS / Managed Identity credential replay from external IP
        is_instance_identity = bool(
            event.get("isInstanceRole")
            or "assumed-role/" in actor.lower()
            or "managedidentity" in actor.lower()
            or event.get("identityType") in ("EC2InstanceProfile", "ManagedIdentity")
        )
        if is_instance_identity and _is_public_ip(source_ip):
            if not _is_ip_in_cidrs(source_ip, self.approved_egress_cidrs):
                alerts.append(
                    TelemetryAlert(
                        alert_id=f"CMP-TEL-IMDS-{idx}",
                        title="Cloud Instance / Managed Identity Credentials Replayed from External IP",
                        category=ComputeThreatCategory.IMDS_CREDENTIAL_REPLAY,
                        severity=ThreatSeverity.CRITICAL,
                        provider=provider,
                        mitre_attack="T1552.005",
                        actor=actor,
                        source_ip=source_ip,
                        target_resource=target,
                        timestamp=ts,
                        summary=(
                            f"Compute identity '{actor}' executed '{event_name}' from external IP "
                            f"{source_ip} outside approved cloud/NAT CIDRs."
                        ),
                        evidence={"eventName": event_name, "sourceIPAddress": source_ip},
                    )
                )

        # 2. EBS Snapshot public/external sharing or Azure Managed Disk SAS export
        if event_name == "ModifySnapshotAttribute":
            shared_public = bool(params.get("shareWithAll")) or "all" in str(
                params.get("createVolumePermission", "")
            ).lower()
            ext_accounts = [
                str(a)
                for a in (params.get("targetAccountIds") or [])
                if self.trusted_aws_accounts and str(a) not in self.trusted_aws_accounts
            ]
            if shared_public or ext_accounts:
                alerts.append(
                    TelemetryAlert(
                        alert_id=f"CMP-TEL-SNAP-{idx}",
                        title="AWS EBS Snapshot Shared Publicly or With Untrusted External Account",
                        category=ComputeThreatCategory.SNAPSHOT_EXFILTRATION,
                        severity=ThreatSeverity.CRITICAL,
                        provider=CloudProvider.AWS,
                        mitre_attack="T1537",
                        actor=actor,
                        source_ip=source_ip,
                        target_resource=target,
                        timestamp=ts,
                        summary=(
                            f"Snapshot '{target}' permissions modified by '{actor}' "
                            f"(public={shared_public}, untrusted_accounts={ext_accounts})."
                        ),
                        evidence={"public": shared_public, "untrusted_accounts": ext_accounts},
                    )
                )

        if event_name == "Microsoft.Compute/disks/beginGetAccess/action":
            alerts.append(
                TelemetryAlert(
                    alert_id=f"CMP-TEL-DISK-{idx}",
                    title="Azure Managed Disk Exported via Direct SAS Access URI",
                    category=ComputeThreatCategory.SNAPSHOT_EXFILTRATION,
                    severity=ThreatSeverity.HIGH,
                    provider=CloudProvider.AZURE,
                    mitre_attack="T1537",
                    actor=actor,
                    source_ip=source_ip,
                    target_resource=target,
                    timestamp=ts,
                    summary=f"Managed disk SAS URI generated for '{target}' by '{actor}'.",
                    evidence={"operation": event_name, "sourceIPAddress": source_ip},
                )
            )

        # 3. Serverless backdoor persistence
        if event_name in ("AddPermission", "AddPermission20150331v2") and str(
            params.get("principal") or ""
        ) == "*":
            alerts.append(
                TelemetryAlert(
                    alert_id=f"CMP-TEL-SLS-{idx}",
                    title="AWS Lambda Resource Policy Opened to Wildcard Public Principal",
                    category=ComputeThreatCategory.SERVERLESS_BACKDOOR_PERSISTENCE,
                    severity=ThreatSeverity.CRITICAL,
                    provider=CloudProvider.AWS,
                    mitre_attack="T1098",
                    actor=actor,
                    source_ip=source_ip,
                    target_resource=target,
                    timestamp=ts,
                    summary=f"Wildcard Lambda invoke permission added to '{target}' by '{actor}'.",
                    evidence={"eventName": event_name, "principal": "*"},
                )
            )
        elif event_name in ("UpdateFunctionCode20150331v2", "UpdateFunctionCode") and not event.get(
            "isCiPipeline"
        ):
            alerts.append(
                TelemetryAlert(
                    alert_id=f"CMP-TEL-SLSCODE-{idx}",
                    title="Unapproved Direct Lambda Code Modification Outside CI/CD Pipeline",
                    category=ComputeThreatCategory.SERVERLESS_BACKDOOR_PERSISTENCE,
                    severity=ThreatSeverity.HIGH,
                    provider=CloudProvider.AWS,
                    mitre_attack="T1525",
                    actor=actor,
                    source_ip=source_ip,
                    target_resource=target,
                    timestamp=ts,
                    summary=f"Non-CI principal '{actor}' updated code on Lambda '{target}'.",
                    evidence={"eventName": event_name},
                )
            )

        # 4. VM RunCommand / SSM remote execution abuse
        if event_name in (
            "SendCommand",
            "StartSession",
            "Microsoft.Compute/virtualMachines/runCommand/action",
        ):
            alerts.append(
                TelemetryAlert(
                    alert_id=f"CMP-TEL-CMD-{idx}",
                    title="Cloud Control-Plane Remote Execution Invoked on Compute Host",
                    category=ComputeThreatCategory.VM_RUN_COMMAND_ABUSE,
                    severity=ThreatSeverity.HIGH,
                    provider=provider,
                    mitre_attack="T1651",
                    actor=actor,
                    source_ip=source_ip,
                    target_resource=target,
                    timestamp=ts,
                    summary=f"Control-plane execution '{event_name}' triggered on '{target}' by '{actor}'.",
                    evidence={"eventName": event_name, "parameters": params},
                )
            )

        # 5. GPU / Cryptomining compute hijacking in unapproved regions
        if event_name in ("RunInstances", "Microsoft.Compute/virtualMachines/write"):
            instance_type = str(params.get("instanceType") or params.get("vmSize") or "").lower()
            region = str(event.get("awsRegion") or event.get("location") or "").lower()
            instance_count = int(params.get("maxCount") or params.get("count") or 1)
            is_gpu = instance_type.startswith(GPU_CRYPTO_INSTANCE_PREFIXES)
            unapproved_region = bool(region and region not in self.approved_regions)
            if is_gpu and (unapproved_region or instance_count >= 4):
                alerts.append(
                    TelemetryAlert(
                        alert_id=f"CMP-TEL-GPU-{idx}",
                        title="Suspicious High-Cost GPU Compute Provisioning (Potential Cryptojacking)",
                        category=ComputeThreatCategory.COMPUTE_CRYPTO_HIJACKING,
                        severity=ThreatSeverity.HIGH,
                        provider=provider,
                        mitre_attack="T1496",
                        actor=actor,
                        source_ip=source_ip,
                        target_resource=target,
                        timestamp=ts,
                        summary=(
                            f"Provisioned {instance_count}x '{instance_type}' in region '{region}' "
                            f"by '{actor}'."
                        ),
                        evidence={
                            "instanceType": instance_type,
                            "region": region,
                            "count": instance_count,
                        },
                    )
                )

        return alerts


class ComputeGuardrailSynthesizer:
    """Generates preventative multi-cloud IAM/SCP policies and hardened Terraform."""

    def generate_aws_imdsv2_scp(self) -> Dict[str, Any]:
        """Return an AWS Organizations SCP enforcing IMDSv2 and blocking public EBS snapshots."""
        return {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "DenyEC2LaunchWithoutIMDSv2",
                    "Effect": "Deny",
                    "Action": ["ec2:RunInstances"],
                    "Resource": "arn:aws:ec2:*:*:instance/*",
                    "Condition": {
                        "StringNotEquals": {"ec2:MetadataHttpTokens": "required"}
                    },
                },
                {
                    "Sid": "DenyExcessiveIMDSHopLimit",
                    "Effect": "Deny",
                    "Action": ["ec2:RunInstances", "ec2:ModifyInstanceMetadataOptions"],
                    "Resource": "arn:aws:ec2:*:*:instance/*",
                    "Condition": {
                        "NumericGreaterThan": {"ec2:MetadataHttpPutResponseHopLimit": "1"}
                    },
                },
                {
                    "Sid": "DenyPublicEBSSnapshotSharing",
                    "Effect": "Deny",
                    "Action": ["ec2:ModifySnapshotAttribute"],
                    "Resource": "*",
                    "Condition": {
                        "StringEquals": {"ec2:Add/group": "all"}
                    },
                },
            ],
        }

    def generate_hardened_lambda_terraform(
        self,
        function_name: str,
        region: str = "us-east-1",
    ) -> str:
        """Emit hardened Terraform HCL for an AWS Lambda with KMS env encryption and VPC."""
        safe_name = re.sub(r"[^a-zA-Z0-9_-]", "-", function_name).strip("-") or "hardened-fn"
        return f'''# Hardened Compute & Serverless Guardrail Template ({region})
resource "aws_launch_template" "{safe_name}_ec2_imdsv2" {{
  name_prefix = "{safe_name}-imdsv2-"

  metadata_options {{
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }}
}}

resource "aws_lambda_function" "{safe_name}" {{
  function_name                  = "{safe_name}"
  role                           = aws_iam_role.{safe_name}_least_priv.arn
  runtime                        = "python3.12"
  handler                        = "handler.main"
  kms_key_arn                    = var.kms_key_arn
  reserved_concurrent_executions = 50

  vpc_config {{
    subnet_ids         = var.private_subnet_ids
    security_group_ids = [var.lambda_egress_sg_id]
  }}

  tracing_config {{
    mode = "Active"
  }}
}}
'''


class ComputeDefenseSuite:
    """Orchestrates IMDS, serverless, and compute telemetry audits into an executive report."""

    def __init__(
        self,
        trusted_layer_accounts: Optional[Sequence[str]] = None,
        approved_egress_cidrs: Optional[Sequence[str]] = None,
        approved_regions: Optional[Sequence[str]] = None,
        trusted_aws_accounts: Optional[Sequence[str]] = None,
    ) -> None:
        self.imds_auditor = IMDSPostureAuditor()
        self.serverless_auditor = ServerlessSecurityAuditor(trusted_layer_accounts=trusted_layer_accounts)
        self.telemetry_analyzer = ComputeTelemetryAnalyzer(
            approved_egress_cidrs=approved_egress_cidrs,
            approved_regions=approved_regions,
            trusted_aws_accounts=trusted_aws_accounts,
        )
        self.synthesizer = ComputeGuardrailSynthesizer()

    def run_assessment(
        self,
        ec2_configs: Sequence[Dict[str, Any]] = (),
        azure_vm_configs: Sequence[Dict[str, Any]] = (),
        lambda_configs: Sequence[Dict[str, Any]] = (),
        azure_function_configs: Sequence[Dict[str, Any]] = (),
        telemetry_events: Sequence[Dict[str, Any]] = (),
    ) -> ComputeDefenseReport:
        """Run all compute, IMDS, serverless, and telemetry analyzers and compile a report."""
        imds_results: List[IMDSAuditResult] = [
            self.imds_auditor.audit_ec2_instance(cfg) for cfg in ec2_configs
        ] + [
            self.imds_auditor.audit_azure_vm(cfg) for cfg in azure_vm_configs
        ]

        serverless_results: List[ServerlessAuditResult] = [
            self.serverless_auditor.audit_aws_lambda(cfg) for cfg in lambda_configs
        ] + [
            self.serverless_auditor.audit_azure_function(cfg) for cfg in azure_function_configs
        ]

        alerts = self.telemetry_analyzer.analyze_events(telemetry_events)

        severity_counts: Dict[str, int] = {sev.value: 0 for sev in ThreatSeverity}
        all_weights = 0
        for res in imds_results:
            for finding in res.findings:
                severity_counts[finding.severity.value] += 1
                all_weights += SEVERITY_WEIGHTS[finding.severity]
        for res in serverless_results:
            for finding in res.findings:
                severity_counts[finding.severity.value] += 1
                all_weights += SEVERITY_WEIGHTS[finding.severity]
        for alert in alerts:
            severity_counts[alert.severity.value] += 1
            all_weights += SEVERITY_WEIGHTS[alert.severity]

        return ComputeDefenseReport(
            generated_at=datetime.now(timezone.utc).isoformat(),
            imds_results=imds_results,
            serverless_results=serverless_results,
            telemetry_alerts=alerts,
            overall_risk_score=min(100, all_weights),
            severity_counts=severity_counts,
        )

    def generate_executive_report(self, report: ComputeDefenseReport) -> str:
        """Render a concise Markdown executive posture report from a ComputeDefenseReport."""
        lines = [
            "# Cloud Compute, Serverless & IMDS Defense Report",
            f"- **Generated At:** {report.generated_at}",
            f"- **Overall Risk Score:** {report.overall_risk_score}/100",
            (
                "- **Severity Breakdown:** "
                + ", ".join(f"{k}: {v}" for k, v in report.severity_counts.items() if v > 0)
                if any(report.severity_counts.values())
                else "- **Severity Breakdown:** No findings detected"
            ),
            "",
            "## Audited Compute & IMDS Workloads",
        ]
        for res in report.imds_results:
            status = "COMPLIANT" if res.is_compliant else "NON-COMPLIANT"
            lines.append(
                f"- `{res.resource_id}` ({res.provider.value.upper()}): "
                f"{status} | IMDSv2={res.imdsv2_enforced} | Risk={res.risk_score}/100"
            )

        lines.append("")
        lines.append("## Audited Serverless Functions")
        for res in report.serverless_results:
            status = "COMPLIANT" if res.is_compliant else "NON-COMPLIANT"
            lines.append(
                f"- `{res.function_name}` ({res.provider.value.upper()}, {res.runtime}): "
                f"{status} | Risk={res.risk_score}/100"
            )

        lines.append("")
        lines.append(f"## Telemetry Threat Alerts ({len(report.telemetry_alerts)})")
        for alert in report.telemetry_alerts:
            lines.append(
                f"- **[{alert.severity.value}]** {alert.title} (`{alert.mitre_attack}`) — {alert.summary}"
            )

        return "\n".join(lines)
