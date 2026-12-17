import json
import unittest

from network_security import (
    DNSTunnelingDetector,
    EgressFlowAnalyzer,
    EgressGuardrailSynthesizer,
    EgressThreatCategory,
    NetworkEgressDefenseSuite,
    NetworkPolicyAuditor,
    ThreatSeverity,
    compute_beacon_jitter,
    compute_shannon_entropy,
    is_public_ip,
)


class TestNetworkEgressDefense(unittest.TestCase):
    """Comprehensive tests for Cloud Network Egress & Exfiltration Defense."""

    def test_helpers_entropy_public_ip_and_jitter(self):
        """Verify Shannon entropy, RFC1918 IP filtering, and beacon jitter math."""
        self.assertEqual(compute_shannon_entropy(""), 0.0)
        self.assertLess(compute_shannon_entropy("aaaaaaaaaaaa"), 0.5)
        self.assertGreater(
            compute_shannon_entropy("a9f3c8e1b4d7029a5f8c1e3b7d9a4c2e"),
            3.5,
        )

        self.assertFalse(is_public_ip("10.0.1.5"))
        self.assertFalse(is_public_ip("172.16.5.20"))
        self.assertFalse(is_public_ip("192.168.1.10"))
        self.assertFalse(is_public_ip("100.64.0.1"))
        self.assertFalse(is_public_ip("127.0.0.1"))
        self.assertFalse(is_public_ip("not-an-ip"))
        self.assertTrue(is_public_ip("185.220.101.5"))

        # Periodic 60s beacon with tiny jitter -> CV < 0.05
        periodic = [1000.0, 1060.0, 1121.0, 1180.0, 1240.0, 1301.0]
        res = compute_beacon_jitter(periodic)
        self.assertIsNotNone(res)
        mean_iv, cv = res
        self.assertAlmostEqual(mean_iv, 60.2, places=1)
        self.assertLess(cv, 0.02)

        # Too few samples -> None
        self.assertIsNone(compute_beacon_jitter([100.0, 160.0, 220.0]))

    def test_dns_tunneling_and_burst_detection(self):
        """Verify detection of hex/base32 encoded DNS tunneling and subdomain bursts."""
        detector = DNSTunnelingDetector(burst_subdomain_threshold=5)
        queries = [
            {
                "source_ip": "10.2.0.15",
                "domain": "4a6f686e446f655f7365637265745f7061796c6f6164.c2.evil-tunnel.io",
                "query_type": "TXT",
            }
        ]
        # Add 5 unique subdomains to trigger burst detection
        for i in range(5):
            queries.append(
                {
                    "source_ip": "10.2.0.15",
                    "domain": f"chunk{i}x9a8b7c6d5e4f3a2b.exfil.evil-tunnel.io",
                    "query_type": "TXT",
                }
            )

        res = detector.analyze_queries(queries)
        self.assertEqual(res.queries_inspected, 6)
        self.assertIn("evil-tunnel.io", res.suspected_tunnel_domains)
        self.assertIn("10.2.0.15", res.high_risk_sources)
        self.assertGreaterEqual(res.risk_score, 40)
        categories = {f.category for f in res.findings}
        self.assertIn(EgressThreatCategory.DNS_TUNNELING, categories)

    def test_dns_dga_and_trusted_allowlist(self):
        """Verify DGA heuristic flags random SLD while ignoring trusted cloud suffixes."""
        detector = DNSTunnelingDetector()
        queries = [
            {
                "source_ip": "10.2.0.20",
                "domain": "portal.azure.com",
                "query_type": "A",
            },
            {
                "source_ip": "10.2.0.20",
                "domain": "xkqzwvtrmnpbcdfghj.xyz",
                "query_type": "A",
            },
        ]
        res = detector.analyze_queries(queries)
        self.assertIn("xkqzwvtrmnpbcdfghj.xyz", res.suspected_tunnel_domains)
        self.assertNotIn("azure.com", res.suspected_tunnel_domains)
        self.assertEqual(len(res.findings), 1)
        self.assertEqual(
            res.findings[0].category, EgressThreatCategory.DGA_DOMAIN
        )

    def test_flow_analyzer_exfiltration_beacon_and_unauthorized_ports(self):
        """Verify detection of asymmetric exfiltration, periodic C2 beacons, and Tor egress."""
        analyzer = EgressFlowAnalyzer(
            exfil_bytes_threshold=10 * 1024 * 1024,
            beacon_min_samples=5,
        )
        flows = [
            # High-volume asymmetric outbound exfiltration
            {
                "source_ip": "10.1.0.50",
                "dest_ip": "45.33.32.156",
                "dest_port": 443,
                "bytes_out": 60 * 1024 * 1024,
                "bytes_in": 1024 * 512,
                "action": "Allow",
                "timestamp": "2026-12-17T08:00:00Z",
            },
            # Unauthorized Tor SOCKS egress
            {
                "source_ip": "10.1.0.51",
                "dest_ip": "185.220.101.5",
                "dest_port": 9050,
                "bytes_out": 45000,
                "bytes_in": 12000,
                "action": "Allow",
                "timestamp": "2026-12-17T08:01:00Z",
            },
            # Denied flow should be ignored
            {
                "source_ip": "10.1.0.52",
                "dest_ip": "93.184.216.34",
                "dest_port": 4444,
                "bytes_out": 90 * 1024 * 1024,
                "bytes_in": 100,
                "action": "Deny",
                "timestamp": "2026-12-17T08:02:00Z",
            },
            # Private IP traffic should be ignored
            {
                "source_ip": "10.1.0.50",
                "dest_ip": "10.1.0.5",
                "dest_port": 22,
                "bytes_out": 80 * 1024 * 1024,
                "bytes_in": 1024,
                "action": "Allow",
                "timestamp": "2026-12-17T08:03:00Z",
            },
        ]
        # Periodic 30s C2 beacon callbacks
        base_ts = 1765950000
        for step in range(6):
            flows.append(
                {
                    "source_ip": "10.1.0.60",
                    "dest_ip": "104.16.132.229",
                    "dest_port": 8443,
                    "bytes_out": 2048,
                    "bytes_in": 1024,
                    "action": "Allow",
                    "timestamp": base_ts + step * 30,
                }
            )

        res = analyzer.analyze_flows(flows)
        categories = {f.category for f in res.findings}
        self.assertIn(EgressThreatCategory.DATA_EXFILTRATION, categories)
        self.assertIn(EgressThreatCategory.UNAUTHORIZED_EGRESS_PORT, categories)
        self.assertIn(EgressThreatCategory.C2_BEACONING, categories)
        self.assertNotIn("93.184.216.34", res.suspicious_destinations)
        self.assertNotIn("10.1.0.5", res.suspicious_destinations)
        self.assertGreaterEqual(res.risk_score, 80)

    def test_azure_nsg_and_aws_sg_audits(self):
        """Verify Azure NSG and AWS Security Group policy auditing."""
        auditor = NetworkPolicyAuditor()

        bad_nsg = {
            "flowLogsEnabled": False,
            "flowLogRetentionDays": 14,
            "securityRules": [
                {
                    "name": "AllowSSHFromInternet",
                    "properties": {
                        "access": "Allow",
                        "direction": "Inbound",
                        "sourceAddressPrefix": "*",
                        "destinationPortRange": "22",
                    },
                },
                {
                    "name": "AllowAllOutbound",
                    "properties": {
                        "access": "Allow",
                        "direction": "Outbound",
                        "destinationAddressPrefix": "Internet",
                        "destinationPortRange": "*",
                    },
                },
            ],
        }
        nsg_res = auditor.audit_azure_nsg(bad_nsg, "prod-app-nsg")
        self.assertFalse(nsg_res.is_compliant)
        self.assertEqual(nsg_res.provider, "azure")
        self.assertEqual(len(nsg_res.findings), 3)

        clean_nsg = {
            "flowLogsEnabled": True,
            "flowLogRetentionDays": 90,
            "securityRules": [
                {
                    "name": "AllowBastionSSH",
                    "properties": {
                        "access": "Allow",
                        "direction": "Inbound",
                        "sourceAddressPrefix": "10.0.1.0/24",
                        "destinationPortRange": "22",
                    },
                }
            ],
        }
        clean_res = auditor.audit_azure_nsg(clean_nsg, "hardened-nsg")
        self.assertTrue(clean_res.is_compliant)
        self.assertEqual(clean_res.risk_score, 0)

        bad_sg = {
            "vpcFlowLogsEnabled": False,
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 3389,
                    "ToPort": 3389,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
            "IpPermissionsEgress": [
                {
                    "IpProtocol": "-1",
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        }
        sg_res = auditor.audit_aws_security_group(bad_sg, "sg-0abc123")
        self.assertFalse(sg_res.is_compliant)
        self.assertEqual(sg_res.provider, "aws")
        self.assertEqual(len(sg_res.findings), 3)

    def test_guardrail_synthesis_and_executive_report(self):
        """Verify Azure Firewall JSON, AWS Terraform HCL, and executive report output."""
        synth = EgressGuardrailSynthesizer()
        az_json = synth.synthesize_azure_firewall_rules(
            ["api.github.com", "login.microsoftonline.com"]
        )
        parsed = json.loads(az_json)
        self.assertEqual(parsed["name"], "ZeroTrustEgressCollection")
        self.assertEqual(len(parsed["properties"]["ruleCollections"]), 2)

        tf_hcl = synth.synthesize_aws_egress_terraform(
            "vpc-01234567", ["10.10.0.0/16"], "app-egress"
        )
        self.assertIn('resource "aws_security_group" "app-egress"', tf_hcl)
        self.assertIn('resource "aws_flow_log" "app-egress_vpc_flow_log"', tf_hcl)
        self.assertIn("443", tf_hcl)

        suite = NetworkEgressDefenseSuite()
        dns_res = suite.dns_detector.analyze_queries(
            [
                {
                    "source_ip": "10.0.0.9",
                    "domain": "53656372657444617461457866696c5061796c6f6164.evil.org",
                    "query_type": "TXT",
                }
            ]
        )
        report = suite.generate_executive_report(dns_result=dns_res)
        self.assertIn("# Cloud Network Egress & Exfiltration Defense Report", report)
        self.assertIn("T1048.003", report)
        self.assertIn("Prioritized Findings", report)


if __name__ == "__main__":
    unittest.main()
