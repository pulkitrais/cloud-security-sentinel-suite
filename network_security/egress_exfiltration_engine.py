"""
Cloud Network Egress, DNS Tunneling & Data Exfiltration Defense Engine.

Provides multi-cloud network egress threat detection and posture enforcement:
1. DNSTunnelingDetector: Detects DNS exfiltration/C2 tunneling (high-entropy
   subdomains, hex/base32 payload encoding, TXT/NULL bursts) and DGA domains.
2. EgressFlowAnalyzer: Detects asymmetric outbound data exfiltration, periodic
   C2 beaconing (via inter-arrival jitter / coefficient of variation), and
   unauthorized outbound management/tunnel ports in VPC and NSG flow logs.
3. NetworkPolicyAuditor: Audits Azure NSGs and AWS Security Groups for exposed
   management/data ports, unrestricted egress, and disabled flow logging.
4. EgressGuardrailSynthesizer: Emits hardened Azure Firewall rule collections
   and least-privilege AWS Security Group + VPC Flow Log Terraform guardrails.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import statistics
from collections import Counter, defaultdict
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


class EgressThreatCategory(str, Enum):
    """Taxonomy of cloud network egress and exfiltration threats."""

    DNS_TUNNELING = "dns_tunneling"
    DGA_DOMAIN = "dga_domain"
    DATA_EXFILTRATION = "data_exfiltration"
    C2_BEACONING = "c2_beaconing"
    UNAUTHORIZED_EGRESS_PORT = "unauthorized_egress_port"
    PERMISSIVE_NSG_POLICY = "permissive_nsg_policy"
    PERMISSIVE_AWS_SG_POLICY = "permissive_aws_sg_policy"
    MISSING_FLOW_LOGS = "missing_flow_logs"


SEVERITY_WEIGHTS: Dict[ThreatSeverity, int] = {
    ThreatSeverity.CRITICAL: 40,
    ThreatSeverity.HIGH: 25,
    ThreatSeverity.MEDIUM: 12,
    ThreatSeverity.LOW: 5,
    ThreatSeverity.INFO: 0,
}

# Ports frequently abused for unauthorized lateral movement, DB exfiltration,
# or covert C2 tunnels when initiated outbound from internal cloud workloads.
HIGH_RISK_EGRESS_PORTS: Dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    4444: "Reverse Shell / Metasploit Default",
    5432: "PostgreSQL",
    6379: "Redis",
    6667: "IRC C2",
    9001: "Tor ORPort",
    9050: "Tor SOCKS Proxy",
}

SENSITIVE_INGRESS_PORTS: Dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

HIGH_RISK_DNS_RECORD_TYPES: Set[str] = {"TXT", "NULL", "CNAME", "MX", "SRV"}

HEX_LABEL_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
BASE32_LABEL_RE = re.compile(r"^[A-Z2-7=]{24,}$")
BASE64URL_LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{28,}={0,2}$")

DEFAULT_TRUSTED_SUFFIXES: Tuple[str, ...] = (
    "microsoft.com",
    "azure.com",
    "windows.net",
    "amazonaws.com",
    "cloudfront.net",
    "googleapis.com",
    "github.com",
    "githubusercontent.com",
    "ubuntu.com",
    "debian.org",
)


def compute_shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character for a string."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid globally routable public IP address."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return bool(addr.is_global and not addr.is_multicast)


def compute_beacon_jitter(
    timestamps: Sequence[float],
) -> Optional[Tuple[float, float]]:
    """
    Compute (mean_interval_sec, coefficient_of_variation) for epoch timestamps.

    Returns None when fewer than 4 intervals exist or mean interval is <= 0.
    """
    if len(timestamps) < 5:
        return None
    ordered = sorted(timestamps)
    intervals = [
        ordered[i + 1] - ordered[i]
        for i in range(len(ordered) - 1)
        if ordered[i + 1] > ordered[i]
    ]
    if len(intervals) < 4:
        return None
    mean_iv = statistics.mean(intervals)
    if mean_iv <= 0:
        return None
    stdev_iv = statistics.pstdev(intervals)
    return mean_iv, (stdev_iv / mean_iv)


def _parse_epoch(ts_value: Any) -> Optional[float]:
    """Normalize epoch seconds or ISO-8601 timestamp strings into epoch float."""
    if isinstance(ts_value, (int, float)):
        return float(ts_value)
    if isinstance(ts_value, str) and ts_value.strip():
        cleaned = ts_value.strip().replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(cleaned).timestamp()
        except ValueError:
            return None
    return None


def _compute_risk_score(findings: Sequence[NetworkFinding]) -> int:
    """Compute a capped 0-100 risk score from finding severities."""
    total = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    return min(100, total)


def _extract_apex_domain(fqdn: str) -> str:
    """Extract a two-label apex domain from an FQDN."""
    labels = [lbl for lbl in fqdn.strip(".").lower().split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    return ".".join(labels[-2:])


def _port_in_spec(target_port: int, spec: Any) -> bool:
    """Check whether target_port is covered by an Azure/AWS port spec."""
    if spec is None:
        return False
    spec_str = str(spec).strip()
    if spec_str in ("*", "Any", "any", "-1"):
        return True
    if spec_str.isdigit():
        return int(spec_str) == target_port
    if "-" in spec_str:
        parts = spec_str.split("-", 1)
        if parts[0].isdigit() and parts[1].isdigit():
            return int(parts[0]) <= target_port <= int(parts[1])
    return False


@dataclass(frozen=True)
class NetworkFinding:
    """Structured security finding for network egress, DNS, or firewall audits."""

    finding_id: str
    category: EgressThreatCategory
    severity: ThreatSeverity
    title: str
    description: str
    resource_id: str
    mitre_technique: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    remediation: str = ""


@dataclass
class DNSAnalysisResult:
    """Aggregated outcome of DNS tunneling and DGA analysis."""

    queries_inspected: int
    findings: List[NetworkFinding] = field(default_factory=list)
    suspected_tunnel_domains: Set[str] = field(default_factory=set)
    high_risk_sources: Set[str] = field(default_factory=set)
    risk_score: int = 0


@dataclass
class FlowAnalysisResult:
    """Aggregated outcome of cloud VPC/NSG flow log exfiltration analysis."""

    flows_inspected: int
    total_outbound_bytes: int
    findings: List[NetworkFinding] = field(default_factory=list)
    suspicious_destinations: Set[str] = field(default_factory=set)
    risk_score: int = 0


@dataclass
class PolicyAuditResult:
    """Aggregated outcome of cloud NSG / Security Group posture audit."""

    resource_id: str
    provider: str
    is_compliant: bool
    risk_score: int
    findings: List[NetworkFinding] = field(default_factory=list)


class DNSTunnelingDetector:
    """
    Detects DNS covert channels, data exfiltration over DNS, and DGA domains.
    """

    def __init__(
        self,
        entropy_threshold: float = 3.65,
        long_label_threshold: int = 32,
        fqdn_length_threshold: int = 80,
        burst_subdomain_threshold: int = 10,
        trusted_suffixes: Sequence[str] = DEFAULT_TRUSTED_SUFFIXES,
    ) -> None:
        self.entropy_threshold = entropy_threshold
        self.long_label_threshold = long_label_threshold
        self.fqdn_length_threshold = fqdn_length_threshold
        self.burst_subdomain_threshold = burst_subdomain_threshold
        self.trusted_suffixes = tuple(s.lower() for s in trusted_suffixes)

    def _is_trusted(self, fqdn: str) -> bool:
        normalized = fqdn.strip(".").lower()
        return any(
            normalized == suffix or normalized.endswith(f".{suffix}")
            for suffix in self.trusted_suffixes
        )

    def analyze_queries(
        self,
        queries: Sequence[Dict[str, Any]],
    ) -> DNSAnalysisResult:
        """Analyze DNS query telemetry records for tunneling and DGA activity."""
        findings: List[NetworkFinding] = []
        suspected_domains: Set[str] = set()
        high_risk_sources: Set[str] = set()
        subdomains_by_source_apex: Dict[Tuple[str, str], Set[str]] = (
            defaultdict(set)
        )
        txt_bursts: Dict[Tuple[str, str], int] = defaultdict(int)
        flagged_tunnel_fqdns: Set[Tuple[str, str]] = set()

        for idx, query in enumerate(queries):
            raw_domain = str(query.get("domain", "")).strip(".").lower()
            if not raw_domain or "." not in raw_domain:
                continue
            if self._is_trusted(raw_domain):
                continue

            src_ip = str(query.get("source_ip", "unknown"))
            qtype = str(query.get("query_type", "A")).upper()
            labels = [lbl for lbl in raw_domain.split(".") if lbl]
            apex = _extract_apex_domain(raw_domain)
            subdomain_labels = labels[:-2] if len(labels) > 2 else []

            if subdomain_labels:
                subdomains_by_source_apex[(src_ip, apex)].add(
                    ".".join(subdomain_labels)
                )
            if qtype in HIGH_RISK_DNS_RECORD_TYPES:
                txt_bursts[(src_ip, apex)] += 1

            max_label_len = max((len(lbl) for lbl in subdomain_labels), default=0)
            sub_joined = "".join(subdomain_labels)
            sub_entropy = compute_shannon_entropy(sub_joined)

            encoded_match = any(
                HEX_LABEL_RE.match(lbl)
                or BASE32_LABEL_RE.match(lbl.upper())
                or BASE64URL_LABEL_RE.match(lbl)
                for lbl in subdomain_labels
            )
            deep_or_long = (
                len(raw_domain) >= self.fqdn_length_threshold
                or max_label_len >= self.long_label_threshold
                or len(labels) >= 6
            )
            high_entropy_sub = (
                len(sub_joined) >= 16 and sub_entropy >= self.entropy_threshold
            )

            if (encoded_match or (deep_or_long and high_entropy_sub)) and (
                src_ip,
                raw_domain,
            ) not in flagged_tunnel_fqdns:
                flagged_tunnel_fqdns.add((src_ip, raw_domain))
                suspected_domains.add(apex)
                high_risk_sources.add(src_ip)
                findings.append(
                    NetworkFinding(
                        finding_id=f"NET-DNS-TUN-{idx + 1:03d}",
                        category=EgressThreatCategory.DNS_TUNNELING,
                        severity=(
                            ThreatSeverity.CRITICAL
                            if encoded_match and qtype in HIGH_RISK_DNS_RECORD_TYPES
                            else ThreatSeverity.HIGH
                        ),
                        title=f"Suspected DNS Tunneling Payload to {apex}",
                        description=(
                            f"Host {src_ip} issued a {qtype} DNS query with "
                            f"high-entropy/encoded subdomain labels to {apex}."
                        ),
                        resource_id=src_ip,
                        mitre_technique="T1048.003",
                        evidence={
                            "domain_sample": raw_domain[:96],
                            "query_type": qtype,
                            "subdomain_entropy": round(sub_entropy, 3),
                            "max_label_length": max_label_len,
                            "fqdn_length": len(raw_domain),
                            "encoded_label_detected": encoded_match,
                        },
                        remediation=(
                            f"Sinkhole {apex} in DNS RPZ/Azure DNS Security "
                            f"Policy and isolate host {src_ip} for C2 triage."
                        ),
                    )
                )
                continue

            # DGA heuristic on second-level domain when no deep tunnel exists
            sld = labels[-2]
            if len(sld) >= 14:
                sld_entropy = compute_shannon_entropy(sld)
                vowels = sum(1 for ch in sld if ch in "aeiou")
                vowel_ratio = vowels / len(sld)
                if sld_entropy >= 3.55 and vowel_ratio <= 0.22:
                    suspected_domains.add(apex)
                    high_risk_sources.add(src_ip)
                    findings.append(
                        NetworkFinding(
                            finding_id=f"NET-DNS-DGA-{idx + 1:03d}",
                            category=EgressThreatCategory.DGA_DOMAIN,
                            severity=ThreatSeverity.MEDIUM,
                            title=f"Potential DGA Domain Resolution: {apex}",
                            description=(
                                f"Second-level domain '{sld}' exhibits high "
                                f"entropy ({sld_entropy:.2f}) and low vowel "
                                "density characteristic of DGA malware."
                            ),
                            resource_id=src_ip,
                            mitre_technique="T1568.002",
                            evidence={
                                "domain": apex,
                                "sld_entropy": round(sld_entropy, 3),
                                "vowel_ratio": round(vowel_ratio, 3),
                            },
                            remediation=(
                                "Block uncategorized DGA domains at recursive "
                                "DNS resolver and inspect process tree on host."
                            ),
                        )
                    )

        # Aggregate unique subdomain burst detection per (source_ip, apex)
        for (src_ip, apex), unique_subs in subdomains_by_source_apex.items():
            txt_count = txt_bursts.get((src_ip, apex), 0)
            if len(unique_subs) >= self.burst_subdomain_threshold:
                suspected_domains.add(apex)
                high_risk_sources.add(src_ip)
                findings.append(
                    NetworkFinding(
                        finding_id=f"NET-DNS-BURST-{len(findings) + 1:03d}",
                        category=EgressThreatCategory.DNS_TUNNELING,
                        severity=ThreatSeverity.CRITICAL,
                        title=f"High-Volume Unique Subdomain Burst to {apex}",
                        description=(
                            f"Host {src_ip} queried {len(unique_subs)} unique "
                            f"subdomains under {apex} ({txt_count} TXT/NULL/"
                            "CNAME queries), indicating active DNS exfiltration."
                        ),
                        resource_id=src_ip,
                        mitre_technique="T1071.004",
                        evidence={
                            "apex_domain": apex,
                            "unique_subdomains": len(unique_subs),
                            "high_risk_rr_queries": txt_count,
                        },
                        remediation=(
                            f"Enforce DNS rate-limiting, sinkhole {apex}, and "
                            "trigger automated endpoint quarantine."
                        ),
                    )
                )

        return DNSAnalysisResult(
            queries_inspected=len(queries),
            findings=findings,
            suspected_tunnel_domains=suspected_domains,
            high_risk_sources=high_risk_sources,
            risk_score=_compute_risk_score(findings),
        )


class EgressFlowAnalyzer:
    """
    Analyzes Azure NSG Flow Logs and AWS VPC Flow Logs for exfiltration,
    periodic C2 beaconing, and unauthorized outbound port usage.
    """

    def __init__(
        self,
        exfil_bytes_threshold: int = 50 * 1024 * 1024,
        asymmetry_ratio_threshold: float = 8.0,
        beacon_min_samples: int = 5,
        beacon_max_cv: float = 0.15,
    ) -> None:
        self.exfil_bytes_threshold = exfil_bytes_threshold
        self.asymmetry_ratio_threshold = asymmetry_ratio_threshold
        self.beacon_min_samples = beacon_min_samples
        self.beacon_max_cv = beacon_max_cv

    def analyze_flows(
        self,
        flows: Sequence[Dict[str, Any]],
    ) -> FlowAnalysisResult:
        """Analyze network flow telemetry for exfiltration and C2 beaconing."""
        findings: List[NetworkFinding] = []
        suspicious_dests: Set[str] = set()
        total_out = 0

        pair_bytes: Dict[Tuple[str, str], Tuple[int, int]] = defaultdict(
            lambda: (0, 0)
        )
        beacon_timestamps: Dict[Tuple[str, str, int], List[float]] = (
            defaultdict(list)
        )
        unauthorized_ports_seen: Set[Tuple[str, str, int]] = set()

        for flow in flows:
            action = str(flow.get("action", "Allow")).lower()
            if action in ("deny", "drop", "reject"):
                continue

            src_ip = str(flow.get("source_ip", "unknown"))
            dst_ip = str(flow.get("dest_ip", ""))
            dst_port = int(flow.get("dest_port", 0) or 0)
            bytes_out = int(flow.get("bytes_out", 0) or 0)
            bytes_in = int(flow.get("bytes_in", 0) or 0)
            total_out += bytes_out

            if not is_public_ip(dst_ip):
                continue

            prev_out, prev_in = pair_bytes[(src_ip, dst_ip)]
            pair_bytes[(src_ip, dst_ip)] = (
                prev_out + bytes_out,
                prev_in + bytes_in,
            )

            epoch = _parse_epoch(flow.get("timestamp"))
            if epoch is not None:
                beacon_timestamps[(src_ip, dst_ip, dst_port)].append(epoch)

            if (
                dst_port in HIGH_RISK_EGRESS_PORTS
                and (src_ip, dst_ip, dst_port) not in unauthorized_ports_seen
            ):
                unauthorized_ports_seen.add((src_ip, dst_ip, dst_port))
                suspicious_dests.add(dst_ip)
                svc = HIGH_RISK_EGRESS_PORTS[dst_port]
                sev = (
                    ThreatSeverity.CRITICAL
                    if dst_port in (4444, 6667, 9001, 9050)
                    else ThreatSeverity.HIGH
                )
                findings.append(
                    NetworkFinding(
                        finding_id=f"NET-PORT-{len(findings) + 1:03d}",
                        category=EgressThreatCategory.UNAUTHORIZED_EGRESS_PORT,
                        severity=sev,
                        title=f"Unauthorized Outbound {svc} (Port {dst_port}) Egress",
                        description=(
                            f"Workload {src_ip} established allowed outbound "
                            f"{svc} connection to public IP {dst_ip}:{dst_port}."
                        ),
                        resource_id=src_ip,
                        mitre_technique="T1090"
                        if dst_port in (9001, 9050)
                        else "T1021",
                        evidence={
                            "source_ip": src_ip,
                            "dest_ip": dst_ip,
                            "dest_port": dst_port,
                            "service": svc,
                        },
                        remediation=(
                            f"Block outbound TCP/{dst_port} in NSG/Firewall "
                            "and verify workload integrity."
                        ),
                    )
                )

        # 1. Asymmetric high-volume outbound exfiltration checks
        for (src_ip, dst_ip), (sum_out, sum_in) in pair_bytes.items():
            ratio = sum_out / max(sum_in, 1)
            if (
                sum_out >= self.exfil_bytes_threshold
                and ratio >= self.asymmetry_ratio_threshold
            ):
                suspicious_dests.add(dst_ip)
                mb_out = round(sum_out / (1024 * 1024), 2)
                findings.append(
                    NetworkFinding(
                        finding_id=f"NET-EXFIL-{len(findings) + 1:03d}",
                        category=EgressThreatCategory.DATA_EXFILTRATION,
                        severity=ThreatSeverity.CRITICAL,
                        title=f"High-Volume Asymmetric Egress to {dst_ip}",
                        description=(
                            f"Host {src_ip} transmitted {mb_out} MB outbound to "
                            f"public IP {dst_ip} with {ratio:.1f}x out/in ratio."
                        ),
                        resource_id=src_ip,
                        mitre_technique="T1048",
                        evidence={
                            "source_ip": src_ip,
                            "dest_ip": dst_ip,
                            "bytes_out": sum_out,
                            "bytes_in": sum_in,
                            "asymmetry_ratio": round(ratio, 2),
                        },
                        remediation=(
                            f"Inject emergency perimeter block for {dst_ip} "
                            f"and quarantine {src_ip} via SOAR playbook."
                        ),
                    )
                )

        # 2. Periodic C2 beacon jitter checks
        for (src_ip, dst_ip, dst_port), epochs in beacon_timestamps.items():
            if len(epochs) < self.beacon_min_samples:
                continue
            jitter = compute_beacon_jitter(epochs)
            if jitter is None:
                continue
            mean_iv, cv = jitter
            if mean_iv >= 10.0 and cv <= self.beacon_max_cv:
                suspicious_dests.add(dst_ip)
                findings.append(
                    NetworkFinding(
                        finding_id=f"NET-BEACON-{len(findings) + 1:03d}",
                        category=EgressThreatCategory.C2_BEACONING,
                        severity=ThreatSeverity.HIGH,
                        title=f"Periodic C2 Beaconing Detected to {dst_ip}:{dst_port}",
                        description=(
                            f"Host {src_ip} shows periodic callbacks every "
                            f"{mean_iv:.1f}s (CV={cv:.3f}) across "
                            f"{len(epochs)} connections to {dst_ip}:{dst_port}."
                        ),
                        resource_id=src_ip,
                        mitre_technique="T1071.001",
                        evidence={
                            "source_ip": src_ip,
                            "dest_ip": dst_ip,
                            "dest_port": dst_port,
                            "connection_count": len(epochs),
                            "mean_interval_sec": round(mean_iv, 2),
                            "jitter_cv": round(cv, 4),
                        },
                        remediation=(
                            f"Capture memory/process telemetry on {src_ip} and "
                            f"sinkhole/block egress to {dst_ip}."
                        ),
                    )
                )

        return FlowAnalysisResult(
            flows_inspected=len(flows),
            total_outbound_bytes=total_out,
            findings=findings,
            suspicious_destinations=suspicious_dests,
            risk_score=_compute_risk_score(findings),
        )


class NetworkPolicyAuditor:
    """
    Audits Azure NSGs and AWS Security Groups for risky ingress exposure,
    unrestricted outbound egress, and missing flow log telemetry.
    """

    PUBLIC_SOURCES: Set[str] = {"*", "0.0.0.0/0", "::/0", "internet"}

    def audit_azure_nsg(
        self,
        nsg_spec: Dict[str, Any],
        nsg_name: str = "azure-nsg",
    ) -> PolicyAuditResult:
        """Audit an Azure Network Security Group configuration."""
        findings: List[NetworkFinding] = []
        rules = nsg_spec.get("securityRules", [])

        for rule in rules:
            props = rule.get("properties", rule)
            rule_name = str(rule.get("name", "unnamed-rule"))
            access = str(props.get("access", "")).lower()
            direction = str(props.get("direction", "")).lower()
            if access != "allow":
                continue

            src = str(props.get("sourceAddressPrefix", "")).lower()
            dst = str(props.get("destinationAddressPrefix", "")).lower()
            dst_ports = props.get("destinationPortRanges") or [
                props.get("destinationPortRange", "")
            ]

            if direction == "inbound" and src in self.PUBLIC_SOURCES:
                exposed = [
                    f"{port}/{svc}"
                    for port, svc in SENSITIVE_INGRESS_PORTS.items()
                    if any(_port_in_spec(port, p) for p in dst_ports)
                ]
                if exposed:
                    findings.append(
                        NetworkFinding(
                            finding_id=f"NET-NSG-IN-{len(findings) + 1:03d}",
                            category=EgressThreatCategory.PERMISSIVE_NSG_POLICY,
                            severity=ThreatSeverity.CRITICAL,
                            title=f"NSG Rule '{rule_name}' Exposes Sensitive Ports to Internet",
                            description=(
                                f"Inbound Allow rule '{rule_name}' permits "
                                f"public source '{src}' to reach {', '.join(exposed)}."
                            ),
                            resource_id=nsg_name,
                            mitre_technique="T1190",
                            evidence={
                                "rule_name": rule_name,
                                "source": src,
                                "exposed_ports": exposed,
                            },
                            remediation=(
                                "Restrict inbound management/DB ports to Azure "
                                "Bastion, VPN, or private VNet CIDRs."
                            ),
                        )
                    )

            if direction == "outbound" and dst in self.PUBLIC_SOURCES:
                any_port = any(str(p).strip() in ("*", "0-65535") for p in dst_ports)
                if any_port:
                    findings.append(
                        NetworkFinding(
                            finding_id=f"NET-NSG-OUT-{len(findings) + 1:03d}",
                            category=EgressThreatCategory.PERMISSIVE_NSG_POLICY,
                            severity=ThreatSeverity.MEDIUM,
                            title=f"Unrestricted Any-Port Internet Egress in '{rule_name}'",
                            description=(
                                f"Outbound rule '{rule_name}' allows unrestricted "
                                "all-port traffic directly to Internet."
                            ),
                            resource_id=nsg_name,
                            mitre_technique="T1048",
                            evidence={"rule_name": rule_name, "destination": dst},
                            remediation=(
                                "Route egress through Azure Firewall with UDR "
                                "and enforce FQDN/port allowlists."
                            ),
                        )
                    )

        flow_enabled = bool(nsg_spec.get("flowLogsEnabled", False))
        retention_days = int(nsg_spec.get("flowLogRetentionDays", 0) or 0)
        if not flow_enabled or retention_days < 90:
            findings.append(
                NetworkFinding(
                    finding_id=f"NET-NSG-LOG-{len(findings) + 1:03d}",
                    category=EgressThreatCategory.MISSING_FLOW_LOGS,
                    severity=ThreatSeverity.HIGH,
                    title="Azure NSG Flow Logs Disabled or Short Retention",
                    description=(
                        f"NSG '{nsg_name}' has flowLogsEnabled={flow_enabled}, "
                        f"retentionDays={retention_days} (required >= 90)."
                    ),
                    resource_id=nsg_name,
                    mitre_technique="T1562.007",
                    evidence={
                        "flowLogsEnabled": flow_enabled,
                        "flowLogRetentionDays": retention_days,
                    },
                    remediation=(
                        "Enable NSG Flow Logs v2 with Traffic Analytics and "
                        "retain logs for at least 90 days."
                    ),
                )
            )

        risk_score = _compute_risk_score(findings)
        return PolicyAuditResult(
            resource_id=nsg_name,
            provider="azure",
            is_compliant=len(findings) == 0,
            risk_score=risk_score,
            findings=findings,
        )

    def audit_aws_security_group(
        self,
        sg_spec: Dict[str, Any],
        sg_id: str = "sg-unknown",
    ) -> PolicyAuditResult:
        """Audit an AWS EC2 Security Group configuration."""
        findings: List[NetworkFinding] = []

        for perm in sg_spec.get("IpPermissions", []):
            proto = str(perm.get("IpProtocol", ""))
            from_p = perm.get("FromPort")
            to_p = perm.get("ToPort")
            cidrs = [
                r.get("CidrIp", "").lower()
                for r in perm.get("IpRanges", [])
                if r.get("CidrIp")
            ] + [
                r.get("CidrIpv6", "").lower()
                for r in perm.get("Ipv6Ranges", [])
                if r.get("CidrIpv6")
            ]
            if not any(c in self.PUBLIC_SOURCES for c in cidrs):
                continue

            if proto == "-1":
                exposed = ["ALL_PORTS"]
            else:
                exposed = [
                    f"{port}/{svc}"
                    for port, svc in SENSITIVE_INGRESS_PORTS.items()
                    if from_p is not None
                    and to_p is not None
                    and int(from_p) <= port <= int(to_p)
                ]
            if exposed:
                findings.append(
                    NetworkFinding(
                        finding_id=f"NET-AWS-IN-{len(findings) + 1:03d}",
                        category=EgressThreatCategory.PERMISSIVE_AWS_SG_POLICY,
                        severity=ThreatSeverity.CRITICAL,
                        title="AWS Security Group Exposes Sensitive Ports to 0.0.0.0/0",
                        description=(
                            f"Security Group {sg_id} allows global ingress on "
                            f"{', '.join(exposed)}."
                        ),
                        resource_id=sg_id,
                        mitre_technique="T1190",
                        evidence={"cidrs": cidrs, "exposed": exposed},
                        remediation=(
                            "Replace 0.0.0.0/0 ingress with AWS SSM Session "
                            "Manager or corporate VPN CIDR blocks."
                        ),
                    )
                )

        for perm in sg_spec.get("IpPermissionsEgress", []):
            proto = str(perm.get("IpProtocol", ""))
            cidrs = [
                r.get("CidrIp", "").lower()
                for r in perm.get("IpRanges", [])
                if r.get("CidrIp")
            ]
            if proto == "-1" and any(c in self.PUBLIC_SOURCES for c in cidrs):
                findings.append(
                    NetworkFinding(
                        finding_id=f"NET-AWS-OUT-{len(findings) + 1:03d}",
                        category=EgressThreatCategory.PERMISSIVE_AWS_SG_POLICY,
                        severity=ThreatSeverity.MEDIUM,
                        title="AWS Security Group Allows Unrestricted 0.0.0.0/0 Egress",
                        description=(
                            f"Security Group {sg_id} permits all-protocol "
                            "outbound egress to 0.0.0.0/0."
                        ),
                        resource_id=sg_id,
                        mitre_technique="T1048",
                        evidence={"cidrs": cidrs, "protocol": proto},
                        remediation=(
                            "Scope egress rules to port 443 and route outbound "
                            "traffic via AWS Network Firewall or NAT allowlist."
                        ),
                    )
                )

        if not bool(sg_spec.get("vpcFlowLogsEnabled", False)):
            findings.append(
                NetworkFinding(
                    finding_id=f"NET-AWS-LOG-{len(findings) + 1:03d}",
                    category=EgressThreatCategory.MISSING_FLOW_LOGS,
                    severity=ThreatSeverity.HIGH,
                    title="AWS VPC Flow Logs Disabled",
                    description=(
                        f"VPC associated with {sg_id} has vpcFlowLogsEnabled=False."
                    ),
                    resource_id=sg_id,
                    mitre_technique="T1562.007",
                    evidence={"vpcFlowLogsEnabled": False},
                    remediation=(
                        "Enable AWS VPC Flow Logs targeting CloudWatch Logs "
                        "or an encrypted S3 audit bucket."
                    ),
                )
            )

        risk_score = _compute_risk_score(findings)
        return PolicyAuditResult(
            resource_id=sg_id,
            provider="aws",
            is_compliant=len(findings) == 0,
            risk_score=risk_score,
            findings=findings,
        )


class EgressGuardrailSynthesizer:
    """
    Generates least-privilege Azure Firewall policies and AWS Terraform
    egress & flow-log guardrails.
    """

    def synthesize_azure_firewall_rules(
        self,
        allowed_fqdns: Sequence[str],
        collection_name: str = "ZeroTrustEgressCollection",
    ) -> str:
        """Generate hardened Azure Firewall Network & Application rules JSON."""
        fqdn_list = sorted({f.strip().lower() for f in allowed_fqdns if f.strip()})
        if not fqdn_list:
            fqdn_list = ["login.microsoftonline.com", "management.azure.com"]

        policy = {
            "name": collection_name,
            "properties": {
                "priority": 200,
                "ruleCollections": [
                    {
                        "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                        "name": "DenyHighRiskEgressPorts",
                        "priority": 100,
                        "action": {"type": "Deny"},
                        "rules": [
                            {
                                "ruleType": "NetworkRule",
                                "name": "BlockCovertAndManagementEgress",
                                "ipProtocols": ["TCP"],
                                "sourceAddresses": ["10.0.0.0/8", "172.16.0.0/12"],
                                "destinationAddresses": ["*"],
                                "destinationPorts": [
                                    "22",
                                    "23",
                                    "445",
                                    "3389",
                                    "4444",
                                    "6667",
                                    "9001",
                                    "9050",
                                ],
                            }
                        ],
                    },
                    {
                        "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                        "name": "AllowApprovedHTTPSDestinations",
                        "priority": 200,
                        "action": {"type": "Allow"},
                        "rules": [
                            {
                                "ruleType": "ApplicationRule",
                                "name": "ApprovedCloudAPIs",
                                "protocols": [
                                    {"protocolType": "Https", "port": 443}
                                ],
                                "sourceAddresses": ["10.0.0.0/8"],
                                "targetFqdns": fqdn_list,
                            }
                        ],
                    },
                ],
            },
        }
        return json.dumps(policy, indent=2)

    def synthesize_aws_egress_terraform(
        self,
        vpc_id: str,
        allowed_cidrs: Sequence[str],
        sg_name: str = "hardened-workload-egress-sg",
    ) -> str:
        """Generate hardened AWS Security Group + VPC Flow Logs Terraform HCL."""
        cidrs = sorted({c.strip() for c in allowed_cidrs if c.strip()})
        if not cidrs:
            cidrs = ["10.0.0.0/8"]
        cidr_hcl = ", ".join(f'"{c}"' for c in cidrs)

        return (
            f'resource "aws_security_group" "{sg_name}" {{\n'
            f'  name        = "{sg_name}"\n'
            '  description = "Least-privilege egress security group"\n'
            f'  vpc_id      = "{vpc_id}"\n\n'
            "  egress {\n"
            '    description = "Allow HTTPS only to approved CIDRs"\n'
            "    from_port   = 443\n"
            "    to_port     = 443\n"
            '    protocol    = "tcp"\n'
            f"    cidr_blocks = [{cidr_hcl}]\n"
            "  }\n"
            "}\n\n"
            f'resource "aws_flow_log" "{sg_name}_vpc_flow_log" {{\n'
            f'  vpc_id               = "{vpc_id}"\n'
            '  traffic_type         = "ALL"\n'
            '  log_destination_type = "s3"\n'
            '  max_aggregation_interval = 60\n'
            "}\n"
        )


class NetworkEgressDefenseSuite:
    """
    Unified facade aggregating DNS tunneling, flow-log exfiltration/beaconing,
    and cloud firewall posture findings into an executive report.
    """

    def __init__(self) -> None:
        self.dns_detector = DNSTunnelingDetector()
        self.flow_analyzer = EgressFlowAnalyzer()
        self.policy_auditor = NetworkPolicyAuditor()
        self.guardrail_synth = EgressGuardrailSynthesizer()

    def generate_executive_report(
        self,
        dns_result: Optional[DNSAnalysisResult] = None,
        flow_result: Optional[FlowAnalysisResult] = None,
        policy_results: Sequence[PolicyAuditResult] = (),
    ) -> str:
        """Compile a prioritized Markdown network egress defense report."""
        all_findings: List[NetworkFinding] = []
        if dns_result:
            all_findings.extend(dns_result.findings)
        if flow_result:
            all_findings.extend(flow_result.findings)
        for policy_res in policy_results:
            all_findings.extend(policy_res.findings)

        sev_order = {
            ThreatSeverity.CRITICAL: 0,
            ThreatSeverity.HIGH: 1,
            ThreatSeverity.MEDIUM: 2,
            ThreatSeverity.LOW: 3,
            ThreatSeverity.INFO: 4,
        }
        all_findings.sort(key=lambda f: sev_order.get(f.severity, 99))

        composite_risk = _compute_risk_score(all_findings)
        critical_cnt = sum(
            1 for f in all_findings if f.severity == ThreatSeverity.CRITICAL
        )
        high_cnt = sum(
            1 for f in all_findings if f.severity == ThreatSeverity.HIGH
        )
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

        lines = [
            "# Cloud Network Egress & Exfiltration Defense Report",
            "",
            f"- **Generated:** {generated_at}",
            f"- **Composite Egress Risk Score:** {composite_risk}/100",
            f"- **Total Findings:** {len(all_findings)} "
            f"(Critical: {critical_cnt}, High: {high_cnt})",
            f"- **DNS Queries Inspected:** "
            f"{dns_result.queries_inspected if dns_result else 0}",
            f"- **Network Flows Inspected:** "
            f"{flow_result.flows_inspected if flow_result else 0}",
            f"- **Cloud Firewall Policies Audited:** {len(policy_results)}",
            "",
        ]

        if not all_findings:
            lines.append(
                "All inspected DNS queries, flow logs, and cloud firewall "
                "policies passed zero-trust egress checks with zero findings."
            )
            return "\n".join(lines)

        lines.extend(
            [
                "## Prioritized Findings",
                "",
                "| ID | Severity | Category | Resource | MITRE | Title |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for finding in all_findings:
            lines.append(
                f"| {finding.finding_id} | {finding.severity.value} | "
                f"{finding.category.value} | `{finding.resource_id}` | "
                f"{finding.mitre_technique} | {finding.title} |"
            )

        lines.extend(["", "## Recommended Containment Actions", ""])
        for finding in all_findings[:5]:
            lines.append(f"- **{finding.finding_id}**: {finding.remediation}")

        return "\n".join(lines)
