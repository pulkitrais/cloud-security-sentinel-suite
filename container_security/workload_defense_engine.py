"""
Cloud Container & Kubernetes Workload Runtime Threat Defense Engine.

Engineered for multi-cloud container orchestration environments (Azure AKS,
AWS EKS, Google GKE, self-managed K8s). Implements container breakout
and escape detection, runtime process/network anomaly identification,
Kubernetes audit log threat modeling, and automated least-privilege
admission guardrail synthesis.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple


class ThreatSeverity(str, Enum):
    """Severity ratings mapped to CVSS / Sentinel severity standards."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EscapeVectorType(str, Enum):
    """Categorization of container breakout and privilege escalation primitives."""
    PRIVILEGED_FLAG = "PRIVILEGED_FLAG"
    HOST_ROOT_MOUNT = "HOST_ROOT_MOUNT"
    DOCKER_SOCKET_MOUNT = "DOCKER_SOCKET_MOUNT"
    SENSITIVE_HOST_MOUNT = "SENSITIVE_HOST_MOUNT"
    DANGEROUS_CAPABILITY = "DANGEROUS_CAPABILITY"
    HOST_PID_NAMESPACE = "HOST_PID_NAMESPACE"
    HOST_NETWORK_NAMESPACE = "HOST_NETWORK_NAMESPACE"
    HOST_IPC_NAMESPACE = "HOST_IPC_NAMESPACE"
    WRITEABLE_ROOTFS = "WRITEABLE_ROOTFS"
    PRIVILEGE_ESCALATION_ALLOWED = "PRIVILEGE_ESCALATION_ALLOWED"
    SERVICE_ACCOUNT_AUTOMOUNT = "SERVICE_ACCOUNT_AUTOMOUNT"
    ROOT_USER_EXECUTION = "ROOT_USER_EXECUTION"


class ProcessAnomalyType(str, Enum):
    """Categorization of runtime process, network, and execution anomalies."""
    REVERSE_SHELL = "REVERSE_SHELL"
    CRYPTOMINER = "CRYPTOMINER"
    VOLATILE_EXECUTION = "VOLATILE_EXECUTION"
    CREDENTIAL_ACCESS = "CREDENTIAL_ACCESS"
    CONTAINER_ESCAPE_ATTEMPT = "CONTAINER_ESCAPE_ATTEMPT"
    SUSPICIOUS_PACKAGE_MANAGER = "SUSPICIOUS_PACKAGE_MANAGER"


@dataclass
class SecurityFinding:
    """Represents a discrete security finding or threat anomaly."""
    finding_id: str
    title: str
    category: str  # ESCAPE_VECTOR, RUNTIME_ANOMALY, AUDIT_VIOLATION, MISCONFIGURATION
    severity: ThreatSeverity
    description: str
    mitre_attack_id: str
    resource: str
    remediation_guidance: str
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity.value,
            "description": self.description,
            "mitre_attack_id": self.mitre_attack_id,
            "resource": self.resource,
            "remediation_guidance": self.remediation_guidance,
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }


@dataclass
class WorkloadRiskProfile:
    """Aggregated risk assessment and compliance posture for a workload."""
    resource_id: str
    namespace: str
    risk_score: float  # 0.0 to 100.0
    risk_level: str    # LOW, MEDIUM, HIGH, CRITICAL
    findings: List[SecurityFinding] = field(default_factory=list)
    escape_vectors: List[str] = field(default_factory=list)
    pod_security_standard: str = "Restricted"  # Privileged, Baseline, Restricted
    passed_checks: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "resource_id": self.resource_id,
            "namespace": self.namespace,
            "risk_score": round(self.risk_score, 2),
            "risk_level": self.risk_level,
            "escape_vectors": self.escape_vectors,
            "pod_security_standard": self.pod_security_standard,
            "passed_checks": self.passed_checks,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "timestamp": self.timestamp,
        }


class ContainerEscapeDetector:
    """
    Evaluates Kubernetes Pod and Workload specifications (JSON/YAML) to detect
    misconfigurations that permit container escape to the underlying host.
    """

    # Linux capabilities granting kernel or device control equivalent to host root
    CRITICAL_CAPABILITIES: Set[str] = {
        "CAP_SYS_ADMIN",
        "SYS_ADMIN",
        "CAP_SYS_RAWIO",
        "SYS_RAWIO",
        "CAP_SYS_MODULE",
        "SYS_MODULE",
    }

    HIGH_RISK_CAPABILITIES: Set[str] = {
        "CAP_SYS_PTRACE",
        "SYS_PTRACE",
        "CAP_NET_ADMIN",
        "NET_ADMIN",
        "CAP_DAC_OVERRIDE",
        "DAC_OVERRIDE",
        "CAP_DAC_READ_SEARCH",
        "DAC_READ_SEARCH",
        "CAP_BPF",
        "BPF",
        "CAP_PERFMON",
        "PERFMON",
        "CAP_SYS_CHROOT",
        "SYS_CHROOT",
    }

    # Sockets and sensitive host paths that allow immediate daemon hijacking or host takeover
    CRITICAL_SOCKET_PATHS: Set[str] = {
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/run/containerd/containerd.sock",
        "/var/run/containerd/containerd.sock",
        "/run/crio/crio.sock",
        "/var/run/crio/crio.sock",
    }

    CRITICAL_HOST_PATHS: Set[str] = {
        "/",
        "/root",
        "/etc",
        "/etc/kubernetes",
        "/etc/kubernetes/pki",
        "/var/lib/kubelet",
        "/var/lib/kubelet/pki",
        "/proc",
        "/sys",
        "/dev",
    }

    def detect_escape_vectors(self, manifest: Dict[str, Any], default_namespace: str = "default") -> List[SecurityFinding]:
        """
        Inspect a Kubernetes Pod, Deployment, DaemonSet, StatefulSet, or Job manifest.
        Returns a list of detected escape vectors and security findings.
        """
        findings: List[SecurityFinding] = []
        if not isinstance(manifest, dict):
            return findings

        # Extract pod spec based on manifest kind
        kind = manifest.get("kind", "Pod")
        metadata = manifest.get("metadata", {})
        resource_name = metadata.get("name", "unnamed-workload")
        namespace = metadata.get("namespace", default_namespace)
        full_resource_id = f"{kind}/{namespace}/{resource_name}"

        # Traverse nested pod templates (Deployment, DaemonSet, etc.)
        pod_spec = manifest
        if "spec" in manifest:
            if "template" in manifest["spec"] and "spec" in manifest["spec"]["template"]:
                pod_spec = manifest["spec"]["template"]["spec"]
            else:
                pod_spec = manifest["spec"]

        if not isinstance(pod_spec, dict):
            return findings

        # 1. Pod-level host namespace sharing checks
        if pod_spec.get("hostPID") is True:
            findings.append(SecurityFinding(
                finding_id=self._generate_finding_id(full_resource_id, "hostPID"),
                title="Container Configured with Host PID Namespace Sharing",
                category="ESCAPE_VECTOR",
                severity=ThreatSeverity.CRITICAL,
                description=(
                    f"Workload '{full_resource_id}' specifies 'hostPID: true'. Processes in this "
                    "pod can view, signal, and inject code into all processes on the host node, "
                    "enabling trivial node-level compromise."
                ),
                mitre_attack_id="T1611",
                resource=full_resource_id,
                remediation_guidance="Set 'hostPID: false' or remove the field in the pod spec.",
                metadata={"vector_type": EscapeVectorType.HOST_PID_NAMESPACE.value}
            ))

        if pod_spec.get("hostNetwork") is True:
            findings.append(SecurityFinding(
                finding_id=self._generate_finding_id(full_resource_id, "hostNetwork"),
                title="Container Configured with Host Network Namespace Sharing",
                category="ESCAPE_VECTOR",
                severity=ThreatSeverity.HIGH,
                description=(
                    f"Workload '{full_resource_id}' specifies 'hostNetwork: true'. The container shares "
                    "the host node's network stack, allowing sniffing of loopback traffic, bypassing network "
                    "policies, and direct unauthenticated access to the Cloud Instance Metadata Service (IMDS)."
                ),
                mitre_attack_id="T1611",
                resource=full_resource_id,
                remediation_guidance="Set 'hostNetwork: false' and use standard cluster overlay networking.",
                metadata={"vector_type": EscapeVectorType.HOST_NETWORK_NAMESPACE.value}
            ))

        if pod_spec.get("hostIPC") is True:
            findings.append(SecurityFinding(
                finding_id=self._generate_finding_id(full_resource_id, "hostIPC"),
                title="Container Configured with Host IPC Namespace Sharing",
                category="ESCAPE_VECTOR",
                severity=ThreatSeverity.HIGH,
                description=(
                    f"Workload '{full_resource_id}' specifies 'hostIPC: true'. The container can read and "
                    "manipulate host inter-process communication mechanisms such as shared memory segments."
                ),
                mitre_attack_id="T1611",
                resource=full_resource_id,
                remediation_guidance="Set 'hostIPC: false' to isolate inter-process communication.",
                metadata={"vector_type": EscapeVectorType.HOST_IPC_NAMESPACE.value}
            ))

        # Check ServiceAccount automount token
        automount_sa = pod_spec.get("automountServiceAccountToken")
        if automount_sa is not False and namespace != "kube-system":
            findings.append(SecurityFinding(
                finding_id=self._generate_finding_id(full_resource_id, "automountServiceAccountToken"),
                title="Automount Service Account Token Enabled on Workload",
                category="MISCONFIGURATION",
                severity=ThreatSeverity.MEDIUM,
                description=(
                    f"Workload '{full_resource_id}' automatically mounts the Kubernetes ServiceAccount "
                    "JWT token into the pod filesystem (/var/run/secrets/kubernetes.io/serviceaccount). "
                    "If the container is compromised, the attacker can use this token to query the Kube API."
                ),
                mitre_attack_id="T1552.007",
                resource=full_resource_id,
                remediation_guidance="Explicitly specify 'automountServiceAccountToken: false' unless API access is mandatory.",
                metadata={"vector_type": EscapeVectorType.SERVICE_ACCOUNT_AUTOMOUNT.value}
            ))

        # 2. Volume and hostPath inspection
        volumes = pod_spec.get("volumes", [])
        if isinstance(volumes, list):
            for vol in volumes:
                if not isinstance(vol, dict) or "hostPath" not in vol:
                    continue
                hp = vol.get("hostPath", {})
                hp_path = hp.get("path", "").rstrip("/") or "/"
                vol_name = vol.get("name", "unnamed-volume")

                # Docker / containerd socket mount
                if hp_path in self.CRITICAL_SOCKET_PATHS:
                    findings.append(SecurityFinding(
                        finding_id=self._generate_finding_id(full_resource_id, f"socket_{vol_name}"),
                        title="Dangerous Container Runtime Socket Mounted from Host",
                        category="ESCAPE_VECTOR",
                        severity=ThreatSeverity.CRITICAL,
                        description=(
                            f"Workload '{full_resource_id}' mounts container runtime socket '{hp_path}' "
                            f"via volume '{vol_name}'. Attackers with shell access can control the host daemon "
                            "and spin up root-level escape containers."
                        ),
                        mitre_attack_id="T1611",
                        resource=f"{full_resource_id} (vol:{vol_name})",
                        remediation_guidance="Never mount runtime sockets into pods. Use unprivileged sidecars or CSI drivers.",
                        metadata={"vector_type": EscapeVectorType.DOCKER_SOCKET_MOUNT.value, "path": hp_path}
                    ))
                # Root hostPath mount
                elif hp_path == "/":
                    findings.append(SecurityFinding(
                        finding_id=self._generate_finding_id(full_resource_id, f"root_hostpath_{vol_name}"),
                        title="Host Node Root Filesystem Mounted into Container",
                        category="ESCAPE_VECTOR",
                        severity=ThreatSeverity.CRITICAL,
                        description=(
                            f"Workload '{full_resource_id}' mounts the host root directory '/' via volume '{vol_name}'. "
                            "This grants unrestricted read/write access to host binaries, configuration files, and cron jobs."
                        ),
                        mitre_attack_id="T1611",
                        resource=f"{full_resource_id} (vol:{vol_name})",
                        remediation_guidance="Remove hostPath mount of '/' immediately. Use PersistentVolumeClaims.",
                        metadata={"vector_type": EscapeVectorType.HOST_ROOT_MOUNT.value, "path": hp_path}
                    ))
                # Sensitive directory hostPath mount
                elif hp_path in self.CRITICAL_HOST_PATHS:
                    findings.append(SecurityFinding(
                        finding_id=self._generate_finding_id(full_resource_id, f"sensitive_hostpath_{vol_name}"),
                        title=f"Sensitive Host Path '{hp_path}' Mounted into Container",
                        category="ESCAPE_VECTOR",
                        severity=ThreatSeverity.HIGH,
                        description=(
                            f"Workload '{full_resource_id}' mounts sensitive host directory '{hp_path}' via volume '{vol_name}'. "
                            "Allows tampering with node services, kubelet certificates, or kernel properties."
                        ),
                        mitre_attack_id="T1611",
                        resource=f"{full_resource_id} (vol:{vol_name})",
                        remediation_guidance=f"Disallow hostPath mounts for '{hp_path}'.",
                        metadata={"vector_type": EscapeVectorType.SENSITIVE_HOST_MOUNT.value, "path": hp_path}
                    ))

        # 3. Container-level securityContext evaluation
        containers = []
        if isinstance(pod_spec.get("containers"), list):
            containers.extend(pod_spec["containers"])
        if isinstance(pod_spec.get("initContainers"), list):
            containers.extend(pod_spec["initContainers"])

        for c in containers:
            if not isinstance(c, dict):
                continue
            c_name = c.get("name", "unnamed-container")
            c_resource = f"{full_resource_id}/container/{c_name}"
            sec_ctx = c.get("securityContext", {})
            if not isinstance(sec_ctx, dict):
                sec_ctx = {}

            # Privileged container flag
            if sec_ctx.get("privileged") is True:
                findings.append(SecurityFinding(
                    finding_id=self._generate_finding_id(c_resource, "privileged_true"),
                    title="Privileged Container Execution Enabled",
                    category="ESCAPE_VECTOR",
                    severity=ThreatSeverity.CRITICAL,
                    description=(
                        f"Container '{c_name}' in workload '{full_resource_id}' has 'securityContext.privileged: true'. "
                        "Privileged mode bypasses all kernel seccomp, AppArmor, and cgroup isolation boundaries, "
                        "providing direct access to all host hardware devices."
                    ),
                    mitre_attack_id="T1611",
                    resource=c_resource,
                    remediation_guidance="Set 'securityContext.privileged: false'. Grant only specific capabilities if needed.",
                    metadata={"vector_type": EscapeVectorType.PRIVILEGED_FLAG.value}
                ))

            # Capabilities inspection
            caps = sec_ctx.get("capabilities", {})
            if isinstance(caps, dict):
                added_caps = set(caps.get("add", []))
                # Critical caps
                crit_match = added_caps.intersection(self.CRITICAL_CAPABILITIES)
                if crit_match:
                    findings.append(SecurityFinding(
                        finding_id=self._generate_finding_id(c_resource, f"caps_critical_{sorted(crit_match)[0]}"),
                        title=f"Container Added Critical Linux Capability: {', '.join(sorted(crit_match))}",
                        category="ESCAPE_VECTOR",
                        severity=ThreatSeverity.CRITICAL,
                        description=(
                            f"Container '{c_name}' in '{full_resource_id}' requests critical capabilities {sorted(crit_match)}. "
                            "CAP_SYS_ADMIN or CAP_SYS_RAWIO provides kernel-level device access and direct breakout primitives."
                        ),
                        mitre_attack_id="T1611",
                        resource=c_resource,
                        remediation_guidance=f"Remove capabilities {sorted(crit_match)} from 'capabilities.add'.",
                        metadata={"vector_type": EscapeVectorType.DANGEROUS_CAPABILITY.value, "capabilities": list(crit_match)}
                    ))

                # High risk caps
                high_match = added_caps.intersection(self.HIGH_RISK_CAPABILITIES)
                if high_match:
                    findings.append(SecurityFinding(
                        finding_id=self._generate_finding_id(c_resource, f"caps_high_{sorted(high_match)[0]}"),
                        title=f"Container Added High-Risk Capability: {', '.join(sorted(high_match))}",
                        category="ESCAPE_VECTOR",
                        severity=ThreatSeverity.HIGH,
                        description=(
                            f"Container '{c_name}' in '{full_resource_id}' requests capabilities {sorted(high_match)}. "
                            "Enables memory inspection (SYS_PTRACE), raw packet manipulation (NET_ADMIN), or file DAC bypass."
                        ),
                        mitre_attack_id="T1611",
                        resource=c_resource,
                        remediation_guidance=f"Remove capabilities {sorted(high_match)}.",
                        metadata={"vector_type": EscapeVectorType.DANGEROUS_CAPABILITY.value, "capabilities": list(high_match)}
                    ))

            # allowPrivilegeEscalation
            if sec_ctx.get("allowPrivilegeEscalation") is not False:
                findings.append(SecurityFinding(
                    finding_id=self._generate_finding_id(c_resource, "allowPrivilegeEscalation"),
                    title="AllowPrivilegeEscalation Not Explicitly Disabled",
                    category="MISCONFIGURATION",
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"Container '{c_name}' allows child processes to acquire more privileges than their parent "
                        "(allowPrivilegeEscalation != false), enabling SUID binary privilege escalation."
                    ),
                    mitre_attack_id="T1548",
                    resource=c_resource,
                    remediation_guidance="Set 'securityContext.allowPrivilegeEscalation: false'.",
                    metadata={"vector_type": EscapeVectorType.PRIVILEGE_ESCALATION_ALLOWED.value}
                ))

            # readOnlyRootFilesystem
            if sec_ctx.get("readOnlyRootFilesystem") is not True:
                findings.append(SecurityFinding(
                    finding_id=self._generate_finding_id(c_resource, "readOnlyRootFilesystem"),
                    title="Container Root Filesystem is Writable",
                    category="MISCONFIGURATION",
                    severity=ThreatSeverity.LOW,
                    description=(
                        f"Container '{c_name}' has a writable root filesystem. Attackers can persist malicious binaries, "
                        "modify shared libraries, or download tools directly into the container image."
                    ),
                    mitre_attack_id="T1059",
                    resource=c_resource,
                    remediation_guidance="Set 'securityContext.readOnlyRootFilesystem: true' and mount emptyDir volumes for temp data.",
                    metadata={"vector_type": EscapeVectorType.WRITEABLE_ROOTFS.value}
                ))

            # Run as root
            run_as_non_root = sec_ctx.get("runAsNonRoot")
            run_as_user = sec_ctx.get("runAsUser")
            if run_as_non_root is not True or run_as_user == 0:
                findings.append(SecurityFinding(
                    finding_id=self._generate_finding_id(c_resource, "runAsRoot"),
                    title="Container Permitted to Run as Root User (UID 0)",
                    category="MISCONFIGURATION",
                    severity=ThreatSeverity.MEDIUM,
                    description=(
                        f"Container '{c_name}' does not mandate non-root execution (runAsUser=0 or runAsNonRoot!=true). "
                        "Root processes inside containers share UID 0 with host root if user namespaces are disabled."
                    ),
                    mitre_attack_id="T1078",
                    resource=c_resource,
                    remediation_guidance="Set 'securityContext.runAsNonRoot: true' and 'runAsUser: 10001'.",
                    metadata={"vector_type": EscapeVectorType.ROOT_USER_EXECUTION.value}
                ))

        return findings

    @staticmethod
    def _generate_finding_id(resource: str, suffix: str) -> str:
        raw = f"{resource}:{suffix}"
        return f"FIND-ESC-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:10].upper()}"


class RuntimeAnomalyDetector:
    """
    Analyzes live container runtime events (process execution, network connections,
    file modifications) to detect active post-exploitation, reverse shells,
    and cryptomining activity.
    """

    # Interactive and reverse shell patterns
    REVERSE_SHELL_PATTERNS = [
        re.compile(r"bash\s+-i\s+>&?\s+/dev/tcp/", re.IGNORECASE),
        re.compile(r"/bin/(sh|bash)\s+-c\s+.*?(nc|netcat|socat|ncat)\s+.*?-e\s+/bin/", re.IGNORECASE),
        re.compile(r"python[23]?\s+-c\s+.*?import\s+(socket|pty|subprocess)", re.IGNORECASE),
        re.compile(r"perl\s+-e\s+.*?use\s+Socket", re.IGNORECASE),
        re.compile(r"ruby\s+-rsocket\s+-e", re.IGNORECASE),
        re.compile(r"mkfifo\s+/tmp/.*?;\s*(cat|nc|sh)", re.IGNORECASE),
    ]

    # Cryptominer binary names and command arguments
    CRYPTOMINER_BINARIES = {
        "xmrig", "minerd", "ccminer", "cpuminer", "ethminer",
        "monerod", "stratum", "xmr-stak", "nanominer"
    }
    CRYPTOMINER_POOLS_REGEX = re.compile(
        r"(stratum\+tcp|stratum\+ssl|nicehash|nanopool|minexmr|supportxmr|moneroocean|pool\.supportxmr\.com)",
        re.IGNORECASE
    )

    # Volatile execution paths
    VOLATILE_EXECUTION_DIRS = (
        "/dev/shm",
        "/tmp",
        "/var/tmp",
        "/run",
        "/proc",
    )

    # Sensitive Kubernetes & host credential files
    SENSITIVE_FILES = {
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
        "/etc/shadow",
        "/etc/passwd",
        "/proc/kcore",
        "/root/.ssh/id_rsa",
        "/root/.aws/credentials",
    }

    def analyze_process_event(self, event: Dict[str, Any]) -> Optional[SecurityFinding]:
        """
        Evaluate a process execution event (e.g. from eBPF, Falco, Microsoft Defender for Containers).
        """
        if not isinstance(event, dict):
            return None

        cmdline = str(event.get("cmdline", "")).strip()
        binary_path = str(event.get("binary_path", "")).strip()
        container_id = event.get("container_id", "unknown-container")
        pod_name = event.get("pod_name", "unknown-pod")
        namespace = event.get("namespace", "default")
        resource_id = f"pod/{namespace}/{pod_name}/container/{container_id}"

        # 1. Reverse shell detection
        for pattern in self.REVERSE_SHELL_PATTERNS:
            if pattern.search(cmdline):
                return SecurityFinding(
                    finding_id=self._generate_finding_id(resource_id, "reverse_shell"),
                    title="Interactive Reverse Shell Command Execution Detected",
                    category="RUNTIME_ANOMALY",
                    severity=ThreatSeverity.CRITICAL,
                    description=(
                        f"Container '{resource_id}' executed a confirmed reverse shell sequence: '{cmdline[:120]}'. "
                        "An external adversary likely achieved interactive command execution."
                    ),
                    mitre_attack_id="T1609",
                    resource=resource_id,
                    remediation_guidance="Immediately quarantine the compromised pod and revoke its ServiceAccount credentials.",
                    metadata={
                        "anomaly_type": ProcessAnomalyType.REVERSE_SHELL.value,
                        "cmdline": cmdline,
                        "binary_path": binary_path
                    }
                )

        # 2. Cryptominer detection
        binary_name = binary_path.split("/")[-1].lower()
        is_miner_name = binary_name in self.CRYPTOMINER_BINARIES or any(m in cmdline.lower() for m in self.CRYPTOMINER_BINARIES)
        is_miner_pool = bool(self.CRYPTOMINER_POOLS_REGEX.search(cmdline))

        if is_miner_name or is_miner_pool:
            return SecurityFinding(
                finding_id=self._generate_finding_id(resource_id, "cryptominer"),
                title="Cryptocurrency Mining Process Detected in Container",
                category="RUNTIME_ANOMALY",
                severity=ThreatSeverity.HIGH,
                description=(
                    f"Cryptocurrency mining activity detected in '{resource_id}'. Binary: '{binary_path}', "
                    f"Parameters: '{cmdline[:120]}'. Indicates resource hijacking."
                ),
                mitre_attack_id="T1496",
                resource=resource_id,
                remediation_guidance="Terminate the malicious container, inspect the parent image, and verify cluster ingress points.",
                metadata={
                    "anomaly_type": ProcessAnomalyType.CRYPTOMINER.value,
                    "cmdline": cmdline,
                    "binary_path": binary_path
                }
            )

        # 3. Volatile directory execution
        if any(binary_path.startswith(vdir) for vdir in self.VOLATILE_EXECUTION_DIRS):
            return SecurityFinding(
                finding_id=self._generate_finding_id(resource_id, f"volatile_exec_{binary_name}"),
                title="Executable Launched from Volatile or Temp Directory",
                category="RUNTIME_ANOMALY",
                severity=ThreatSeverity.HIGH,
                description=(
                    f"Process '{binary_path}' in container '{resource_id}' was executed from temporary storage "
                    f"directory. Attackers drop compiled payloads into memory-backed mounts to evade image inspection."
                ),
                mitre_attack_id="T1059",
                resource=resource_id,
                remediation_guidance="Enforce readOnlyRootFilesystem and mount temp dirs with noexec flag.",
                metadata={
                    "anomaly_type": ProcessAnomalyType.VOLATILE_EXECUTION.value,
                    "cmdline": cmdline,
                    "binary_path": binary_path
                }
            )

        # 4. Container escape primitives execution (nsenter, unshare, cgroup release_agent)
        if binary_name in {"nsenter", "unshare"} or "release_agent" in cmdline:
            return SecurityFinding(
                finding_id=self._generate_finding_id(resource_id, "escape_primitive"),
                title="Container Breakout Utility Invoked (nsenter/cgroup)",
                category="RUNTIME_ANOMALY",
                severity=ThreatSeverity.CRITICAL,
                description=(
                    f"Breakout tool '{binary_name}' executed in '{resource_id}' with command: '{cmdline[:120]}'. "
                    "Indicates active attempt to escape container namespaces into the host node."
                ),
                mitre_attack_id="T1611",
                resource=resource_id,
                remediation_guidance="Isolate the host node immediately and drain all unaffected workloads.",
                metadata={
                    "anomaly_type": ProcessAnomalyType.CONTAINER_ESCAPE_ATTEMPT.value,
                    "cmdline": cmdline,
                    "binary_path": binary_path
                }
            )

        return None

    def analyze_file_access_event(self, event: Dict[str, Any]) -> Optional[SecurityFinding]:
        """
        Evaluate file access telemetry for credential theft or sensitive path inspection.
        """
        if not isinstance(event, dict):
            return None

        filepath = str(event.get("filepath", "")).strip()
        operation = str(event.get("operation", "read")).lower()
        container_id = event.get("container_id", "unknown-container")
        pod_name = event.get("pod_name", "unknown-pod")
        namespace = event.get("namespace", "default")
        process = event.get("process", "unknown")
        resource_id = f"pod/{namespace}/{pod_name}/container/{container_id}"

        if filepath in self.SENSITIVE_FILES and operation in {"read", "open", "copy"}:
            return SecurityFinding(
                finding_id=self._generate_finding_id(resource_id, f"file_access_{filepath}"),
                title="Sensitive Credential File Accessed within Container",
                category="RUNTIME_ANOMALY",
                severity=ThreatSeverity.HIGH,
                description=(
                    f"Process '{process}' accessed sensitive file '{filepath}' in container '{resource_id}'. "
                    "May indicate internal credential harvesting or privilege escalation."
                ),
                mitre_attack_id="T1552.007",
                resource=resource_id,
                remediation_guidance="Restrict access to service account tokens and audit application privileges.",
                metadata={
                    "anomaly_type": ProcessAnomalyType.CREDENTIAL_ACCESS.value,
                    "filepath": filepath,
                    "process": process
                }
            )

        return None

    @staticmethod
    def _generate_finding_id(resource: str, suffix: str) -> str:
        raw = f"{resource}:{suffix}"
        return f"FIND-RUN-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:10].upper()}"


class KubernetesAuditAnalyzer:
    """
    Analyzes Kubernetes Audit Log streams (from AKS Diagnostic Logs, EKS CloudWatch,
    or GKE Audit Logs) to detect cluster-level privilege escalation, unauthorized
    ClusterRoleBindings, and anomalous API access.
    """

    HIGH_RISK_VERBS: Set[str] = {"create", "update", "patch", "delete"}

    def analyze_audit_record(self, record: Dict[str, Any]) -> Optional[SecurityFinding]:
        """
        Evaluate a single Kubernetes audit log JSON record.
        """
        if not isinstance(record, dict):
            return None

        verb = str(record.get("verb", "")).lower()
        user_info = record.get("user", {})
        username = user_info.get("username", "unknown-user")
        user_groups = user_info.get("groups", [])
        object_ref = record.get("objectRef", {})
        resource_type = object_ref.get("resource", "")
        resource_name = object_ref.get("name", "")
        namespace = object_ref.get("namespace", "")
        stage = record.get("stage", "")

        # Skip non-mutation or non-response stages if stage is present
        if stage and stage not in {"ResponseComplete", "ResponseStarted"}:
            return None

        # 1. Detect ClusterRoleBinding creation or binding to 'cluster-admin'
        if resource_type == "clusterrolebindings" and verb in self.HIGH_RISK_VERBS:
            request_obj = record.get("requestObject", {})
            role_ref = request_obj.get("roleRef", {})
            role_name = role_ref.get("name", "")
            subjects = request_obj.get("subjects", [])

            if role_name == "cluster-admin" or "*" in role_name:
                subject_names = [s.get("name", "") for s in subjects if isinstance(s, dict)]
                return SecurityFinding(
                    finding_id=self._generate_finding_id(f"crb/{resource_name}", "cluster_admin_grant"),
                    title="Cluster-Admin ClusterRoleBinding Created or Modified",
                    category="AUDIT_VIOLATION",
                    severity=ThreatSeverity.CRITICAL,
                    description=(
                        f"User '{username}' bound cluster-wide administrator rights ('cluster-admin') "
                        f"to subjects {subject_names} via ClusterRoleBinding '{resource_name}'. "
                        "This grants total control over all cluster nodes, namespaces, and secrets."
                    ),
                    mitre_attack_id="T1098",
                    resource=f"clusterrolebinding/{resource_name}",
                    remediation_guidance="Audit and delete unauthorized ClusterRoleBindings immediately. Enforce RBAC least-privilege.",
                    metadata={
                        "username": username,
                        "verb": verb,
                        "role_name": role_name,
                        "subjects": subjects
                    }
                )

        # 2. Detect mass Secret enumeration by non-controller entities
        if resource_type == "secrets" and verb in {"list", "watch"} and namespace != "kube-system":
            is_controller = any(g.startswith("system:serviceaccount:kube-system") or g == "system:nodes" for g in user_groups)
            if not is_controller and not username.startswith("system:"):
                return SecurityFinding(
                    finding_id=self._generate_finding_id(f"secrets/{namespace}", f"mass_list_{username}"),
                    title="Anomalous Bulk Secret Enumeration via Kubernetes API",
                    category="AUDIT_VIOLATION",
                    severity=ThreatSeverity.HIGH,
                    description=(
                        f"User or ServiceAccount '{username}' executed a bulk '{verb}' operation on secrets "
                        f"in namespace '{namespace}'. Potential credential exfiltration."
                    ),
                    mitre_attack_id="T1552.007",
                    resource=f"namespace/{namespace}/secrets",
                    remediation_guidance="Limit secret read permissions to specific required secret names via RBAC resourceNames.",
                    metadata={"username": username, "verb": verb, "namespace": namespace}
                )

        # 3. Detect interactive exec into pods ('pods/exec')
        subresource = object_ref.get("subresource", "")
        if resource_type == "pods" and subresource == "exec" and verb in {"create", "get"}:
            return SecurityFinding(
                finding_id=self._generate_finding_id(f"exec/{namespace}/{resource_name}", f"{username}"),
                title="Interactive Shell Executed Inside Pod via Kube API",
                category="AUDIT_VIOLATION",
                severity=ThreatSeverity.MEDIUM,
                description=(
                    f"User '{username}' initiated an interactive exec session into pod '{resource_name}' "
                    f"in namespace '{namespace}'. Interactive pod access should be audited in production."
                ),
                mitre_attack_id="T1609",
                resource=f"pod/{namespace}/{resource_name}",
                remediation_guidance="Restrict 'pods/exec' access to break-glass jump identities with JIT approvals.",
                metadata={"username": username, "pod": resource_name, "namespace": namespace}
            )

        return None

    @staticmethod
    def _generate_finding_id(resource: str, suffix: str) -> str:
        raw = f"{resource}:{suffix}"
        return f"FIND-AUD-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:10].upper()}"


class AdmissionGuardrailSynthesizer:
    """
    Synthesizes automated policy-as-code guardrails for Kubernetes clusters:
    - Kubernetes ValidatingAdmissionPolicy (Kubernetes 1.28+ native CEL)
    - OPA Gatekeeper ConstraintTemplate and Constraint (Rego)
    - Kyverno ClusterPolicy
    """

    @staticmethod
    def synthesize_validating_admission_policy(policy_name: str = "enforce-restricted-workload-isolation") -> str:
        """
        Generate native Kubernetes 1.28+ ValidatingAdmissionPolicy using Common Expression Language (CEL).
        Blocks privileged containers, hostPath volume mounts, and host namespaces.
        """
        yaml_content = f"""apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: {policy_name}
  labels:
    security.sentinel.io/policy: restricted-container-defense
    security.sentinel.io/framework: mitre-attack-containers
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
      - apiGroups: ["apps"]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["deployments", "daemonsets", "statefulsets"]
  validations:
    # 1. Deny privileged containers (MITRE T1611)
    - expression: >-
        !has(object.spec.template) ?
        !object.spec.containers.exists(c, has(c.securityContext) && c.securityContext.privileged == true) :
        !object.spec.template.spec.containers.exists(c, has(c.securityContext) && c.securityContext.privileged == true)
      message: "Privileged containers are strictly disallowed under policy {policy_name} (MITRE T1611)."
      reason: Forbidden

    # 2. Deny hostPID, hostNetwork, hostIPC sharing (MITRE T1611)
    - expression: >-
        !has(object.spec.template) ?
        (!has(object.spec.hostPID) || object.spec.hostPID == false) &&
        (!has(object.spec.hostNetwork) || object.spec.hostNetwork == false) &&
        (!has(object.spec.hostIPC) || object.spec.hostIPC == false) :
        (!has(object.spec.template.spec.hostPID) || object.spec.template.spec.hostPID == false) &&
        (!has(object.spec.template.spec.hostNetwork) || object.spec.template.spec.hostNetwork == false) &&
        (!has(object.spec.template.spec.hostIPC) || object.spec.template.spec.hostIPC == false)
      message: "Host namespace sharing (hostPID, hostNetwork, hostIPC) is prohibited (MITRE T1611)."
      reason: Forbidden

    # 3. Deny hostPath volume mounts to root or sockets
    - expression: >-
        !has(object.spec.template) ?
        (!has(object.spec.volumes) || !object.spec.volumes.exists(v, has(v.hostPath))) :
        (!has(object.spec.template.spec.volumes) || !object.spec.template.spec.volumes.exists(v, has(v.hostPath)))
      message: "hostPath volume mounts are disallowed in user workloads to prevent host breakout (MITRE T1611)."
      reason: Forbidden
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: {policy_name}-binding
spec:
  policyName: {policy_name}
  validationActions: [Deny]
  matchResources:
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values: ["kube-system", "kube-node-lease"]
"""
        return yaml_content.strip()

    @staticmethod
    def synthesize_opa_gatekeeper_constraint(constraint_name: str = "k8s-disallow-privileged-containers") -> str:
        """
        Generate OPA Gatekeeper ConstraintTemplate and Constraint (Rego).
        """
        yaml_content = f"""apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8sdisallowprivilegedcontainers
  annotations:
    description: "Prohibits privileged containers, hostPID, and dangerous hostPath mounts."
spec:
  crd:
    spec:
      names:
        kind: K8sDisallowPrivilegedContainers
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8sdisallowprivilegedcontainers

        violation[{{"msg": msg}}] {{
            c := input.review.object.spec.containers[_]
            c.securityContext.privileged == true
            msg := sprintf("Privileged container '%v' is forbidden (MITRE T1611)", [c.name])
        }}

        violation[{{"msg": msg}}] {{
            input.review.object.spec.hostPID == true
            msg := "Sharing host PID namespace is forbidden (MITRE T1611)"
        }}

        violation[{{"msg": msg}}] {{
            v := input.review.object.spec.volumes[_]
            v.hostPath
            msg := sprintf("hostPath volume '%v' is forbidden", [v.name])
        }}
---
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sDisallowPrivilegedContainers
metadata:
  name: {constraint_name}
spec:
  enforcementAction: deny
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
    excludedNamespaces:
      - kube-system
"""
        return yaml_content.strip()

    @staticmethod
    def synthesize_kyverno_cluster_policy(policy_name: str = "disallow-privileged-workloads") -> str:
        """
        Generate Kyverno ClusterPolicy to enforce restricted container security standards.
        """
        yaml_content = f"""apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: {policy_name}
  annotations:
    policies.kyverno.io/title: Disallow Privileged Containers and Host Namespaces
    policies.kyverno.io/category: Pod Security Standards (Restricted)
    policies.kyverno.io/severity: high
spec:
  validationFailureAction: Enforce
  background: true
  rules:
    - name: validate-privileged
      match:
        any:
          - resources:
              kinds:
                - Pod
      exclude:
        any:
          - resources:
              namespaces:
                - kube-system
      validate:
        message: "Privileged mode is disallowed. The container must have securityContext.privileged set to false."
        pattern:
          spec:
            containers:
              - =(securityContext):
                  =(privileged): "false"
"""
        return yaml_content.strip()


class WorkloadDefenseEngine:
    """
    Central orchestration engine for Cloud Workload & Container Runtime Security.
    Combines static workload specification audit, runtime process/file anomaly correlation,
    Kubernetes audit log analysis, numerical risk scoring, and guardrail generation.
    """

    def __init__(self) -> None:
        self.escape_detector = ContainerEscapeDetector()
        self.runtime_detector = RuntimeAnomalyDetector()
        self.audit_analyzer = KubernetesAuditAnalyzer()
        self.guardrail_synthesizer = AdmissionGuardrailSynthesizer()

    def assess_workload_specification(self, manifest: Dict[str, Any], namespace: str = "default") -> WorkloadRiskProfile:
        """
        Analyze a Pod or workload controller manifest, identify escape vectors,
        and calculate the workload risk score (0.0 to 100.0).
        """
        findings = self.escape_detector.detect_escape_vectors(manifest, default_namespace=namespace)

        kind = manifest.get("kind", "Pod") if isinstance(manifest, dict) else "Pod"
        metadata = manifest.get("metadata", {}) if isinstance(manifest, dict) else {}
        name = metadata.get("name", "unnamed-workload")
        ns = metadata.get("namespace", namespace)
        resource_id = f"{kind}/{ns}/{name}"

        # Risk scoring weights
        # CRITICAL = 30 pts, HIGH = 15 pts, MEDIUM = 5 pts, LOW = 2 pts
        score = 0.0
        escape_vectors: List[str] = []
        for f in findings:
            if f.severity == ThreatSeverity.CRITICAL:
                score += 30.0
            elif f.severity == ThreatSeverity.HIGH:
                score += 15.0
            elif f.severity == ThreatSeverity.MEDIUM:
                score += 5.0
            elif f.severity == ThreatSeverity.LOW:
                score += 2.0

            if f.category == "ESCAPE_VECTOR":
                vector_name = f.metadata.get("vector_type", f.title)
                if vector_name not in escape_vectors:
                    escape_vectors.append(vector_name)

        # Cap score at 100.0
        capped_score = min(score, 100.0)

        # Determine risk level
        if capped_score >= 60.0:
            risk_level = "CRITICAL"
        elif capped_score >= 35.0:
            risk_level = "HIGH"
        elif capped_score >= 10.0:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        # Determine Pod Security Standard rating
        if any(f.severity in {ThreatSeverity.CRITICAL, ThreatSeverity.HIGH} for f in findings):
            pss = "Privileged"
        elif any(f.severity == ThreatSeverity.MEDIUM for f in findings):
            pss = "Baseline"
        else:
            pss = "Restricted"

        passed = []
        if not any(f.metadata.get("vector_type") == EscapeVectorType.PRIVILEGED_FLAG.value for f in findings):
            passed.append("NoPrivilegedContainers")
        if not any(f.metadata.get("vector_type") == EscapeVectorType.HOST_ROOT_MOUNT.value for f in findings):
            passed.append("NoHostRootMounts")
        if not any(f.metadata.get("vector_type") == EscapeVectorType.DOCKER_SOCKET_MOUNT.value for f in findings):
            passed.append("NoDockerSocketMounts")
        if not any(f.metadata.get("vector_type") == EscapeVectorType.HOST_PID_NAMESPACE.value for f in findings):
            passed.append("NoHostPIDNamespace")

        return WorkloadRiskProfile(
            resource_id=resource_id,
            namespace=ns,
            risk_score=capped_score,
            risk_level=risk_level,
            findings=findings,
            escape_vectors=escape_vectors,
            pod_security_standard=pss,
            passed_checks=passed,
        )

    def analyze_runtime_telemetry(self, events: List[Dict[str, Any]]) -> List[SecurityFinding]:
        """
        Process a batch of runtime container events (process executions and file accesses).
        """
        findings: List[SecurityFinding] = []
        for event in events:
            if not isinstance(event, dict):
                continue
            event_type = event.get("event_type", "process")
            if event_type == "process":
                f = self.runtime_detector.analyze_process_event(event)
                if f:
                    findings.append(f)
            elif event_type == "file":
                f = self.runtime_detector.analyze_file_access_event(event)
                if f:
                    findings.append(f)
        return findings

    def analyze_audit_log_stream(self, records: List[Dict[str, Any]]) -> List[SecurityFinding]:
        """
        Process a batch of Kubernetes audit log records.
        """
        findings: List[SecurityFinding] = []
        for record in records:
            if not isinstance(record, dict):
                continue
            f = self.audit_analyzer.analyze_audit_record(record)
            if f:
                findings.append(f)
        return findings

    def synthesize_remediation_guardrails(self, format_type: str = "validating_admission_policy") -> str:
        """
        Synthesize admission policy guardrails in the requested format.
        Supported formats: 'validating_admission_policy', 'opa_gatekeeper', 'kyverno'.
        """
        fmt = format_type.lower()
        if fmt in {"validating_admission_policy", "vap", "k8s_vap"}:
            return self.guardrail_synthesizer.synthesize_validating_admission_policy()
        elif fmt in {"opa_gatekeeper", "gatekeeper", "opa"}:
            return self.guardrail_synthesizer.synthesize_opa_gatekeeper_constraint()
        elif fmt in {"kyverno", "cluster_policy"}:
            return self.guardrail_synthesizer.synthesize_kyverno_cluster_policy()
        else:
            raise ValueError(f"Unsupported guardrail format '{format_type}'. Must be 'validating_admission_policy', 'opa_gatekeeper', or 'kyverno'.")

    def generate_security_posture_report(
        self,
        risk_profiles: List[WorkloadRiskProfile],
        runtime_findings: List[SecurityFinding],
        audit_findings: List[SecurityFinding]
    ) -> Dict[str, Any]:
        """
        Compile an end-to-end security posture evaluation report.
        """
        all_findings = []
        for profile in risk_profiles:
            all_findings.extend(profile.findings)
        all_findings.extend(runtime_findings)
        all_findings.extend(audit_findings)

        crit_count = sum(1 for f in all_findings if f.severity == ThreatSeverity.CRITICAL)
        high_count = sum(1 for f in all_findings if f.severity == ThreatSeverity.HIGH)
        med_count = sum(1 for f in all_findings if f.severity == ThreatSeverity.MEDIUM)
        low_count = sum(1 for f in all_findings if f.severity == ThreatSeverity.LOW)

        avg_risk = sum(p.risk_score for p in risk_profiles) / len(risk_profiles) if risk_profiles else 0.0

        return {
            "summary": {
                "workloads_assessed": len(risk_profiles),
                "runtime_events_evaluated": len(runtime_findings),
                "audit_events_flagged": len(audit_findings),
                "total_findings": len(all_findings),
                "average_risk_score": round(avg_risk, 2),
                "findings_by_severity": {
                    "CRITICAL": crit_count,
                    "HIGH": high_count,
                    "MEDIUM": med_count,
                    "LOW": low_count,
                }
            },
            "workloads": [p.to_dict() for p in risk_profiles],
            "runtime_findings": [f.to_dict() for f in runtime_findings],
            "audit_findings": [f.to_dict() for f in audit_findings],
            "mitre_matrix": self._build_mitre_mapping(all_findings),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

    @staticmethod
    def _build_mitre_mapping(findings: List[SecurityFinding]) -> Dict[str, List[str]]:
        mapping: Dict[str, List[str]] = {}
        for f in findings:
            tid = f.mitre_attack_id
            if tid not in mapping:
                mapping[tid] = []
            if f.title not in mapping[tid]:
                mapping[tid].append(f.title)
        return mapping
