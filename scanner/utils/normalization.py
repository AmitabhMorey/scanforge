"""
Result normalization utilities.
"""

from typing import Any, Dict, List, Optional

from scanner.adapters.base import ScanResult


class ResultNormalizer:
    """Utility class for normalizing scan results from different tools."""

    @staticmethod
    def normalize_port_info(port_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize port information from different tools.
        
        Args:
            port_data: Raw port data from scan tool
            
        Returns:
            Normalized port information
        """
        normalized = {
            "port": None,
            "protocol": "tcp",
            "state": "unknown",
            "service": None,
            "version": None,
            "banner": None,
        }

        # Handle different port data formats
        if "port" in port_data:
            normalized["port"] = int(port_data["port"])
        elif "portid" in port_data:
            normalized["port"] = int(port_data["portid"])

        if "protocol" in port_data:
            normalized["protocol"] = port_data["protocol"].lower()

        if "state" in port_data:
            normalized["state"] = port_data["state"].lower()

        if "service" in port_data:
            service_info = port_data["service"]
            if isinstance(service_info, dict):
                normalized["service"] = service_info.get("name")
                normalized["version"] = service_info.get("version")
                normalized["banner"] = service_info.get("banner")
            else:
                normalized["service"] = str(service_info)

        return normalized

    @staticmethod
    def normalize_vulnerability_info(vuln_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize vulnerability information.
        
        Args:
            vuln_data: Raw vulnerability data
            
        Returns:
            Normalized vulnerability information
        """
        normalized = {
            "id": None,
            "title": None,
            "description": None,
            "severity": "info",
            "cvss_score": None,
            "cve_id": None,
            "references": [],
        }

        # Handle different vulnerability data formats
        if "id" in vuln_data:
            normalized["id"] = vuln_data["id"]
        elif "cve" in vuln_data:
            normalized["id"] = vuln_data["cve"]
            normalized["cve_id"] = vuln_data["cve"]

        if "title" in vuln_data:
            normalized["title"] = vuln_data["title"]
        elif "summary" in vuln_data:
            normalized["title"] = vuln_data["summary"]

        if "description" in vuln_data:
            normalized["description"] = vuln_data["description"]

        if "severity" in vuln_data:
            normalized["severity"] = ResultNormalizer._normalize_severity(
                vuln_data["severity"]
            )

        if "cvss" in vuln_data:
            normalized["cvss_score"] = float(vuln_data["cvss"])
        elif "score" in vuln_data:
            normalized["cvss_score"] = float(vuln_data["score"])

        if "references" in vuln_data:
            normalized["references"] = vuln_data["references"]

        return normalized

    @staticmethod
    def normalize_host_info(host_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Normalize host information.
        
        Args:
            host_data: Raw host data
            
        Returns:
            Normalized host information
        """
        normalized = {
            "ip": None,
            "hostname": None,
            "os": None,
            "mac_address": None,
            "status": "unknown",
            "ports": [],
        }

        # Handle different host data formats
        if "address" in host_data:
            normalized["ip"] = host_data["address"]
        elif "ip" in host_data:
            normalized["ip"] = host_data["ip"]

        if "hostname" in host_data:
            normalized["hostname"] = host_data["hostname"]
        elif "hostnames" in host_data and host_data["hostnames"]:
            normalized["hostname"] = host_data["hostnames"][0]

        if "os" in host_data:
            normalized["os"] = host_data["os"]
        elif "osmatch" in host_data and host_data["osmatch"]:
            normalized["os"] = host_data["osmatch"][0].get("name")

        if "mac" in host_data:
            normalized["mac_address"] = host_data["mac"]

        if "status" in host_data:
            normalized["status"] = host_data["status"].lower()
        elif "state" in host_data:
            normalized["status"] = host_data["state"].lower()

        return normalized

    @staticmethod
    def _normalize_severity(severity: Any) -> str:
        """
        Normalize severity levels to standard format.
        
        Args:
            severity: Raw severity value
            
        Returns:
            Normalized severity (critical, high, medium, low, info)
        """
        if isinstance(severity, (int, float)):
            # CVSS score based severity
            if severity >= 9.0:
                return "critical"
            elif severity >= 7.0:
                return "high"
            elif severity >= 4.0:
                return "medium"
            elif severity >= 0.1:
                return "low"
            else:
                return "info"

        if isinstance(severity, str):
            severity_lower = severity.lower()
            
            # Map common severity terms
            severity_mapping = {
                "critical": "critical",
                "high": "high",
                "medium": "medium",
                "moderate": "medium",
                "low": "low",
                "info": "info",
                "informational": "info",
                "none": "info",
            }
            
            return severity_mapping.get(severity_lower, "info")

        return "info"

    @staticmethod
    def merge_results(results: List[ScanResult]) -> ScanResult:
        """
        Merge multiple scan results for the same target.
        
        Args:
            results: List of scan results to merge
            
        Returns:
            Merged scan result
        """
        if not results:
            raise ValueError("Cannot merge empty results list")

        if len(results) == 1:
            return results[0]

        # Use first result as base
        merged = results[0]
        merged.tool = "merged"
        merged.metadata["merged_tools"] = [result.tool for result in results]

        # Merge findings from all results
        all_findings = []
        for result in results:
            all_findings.extend(result.findings)

        merged.findings = all_findings
        merged.severity = merged.get_highest_severity()

        # Merge metadata
        for result in results[1:]:
            for key, value in result.metadata.items():
                if key not in merged.metadata:
                    merged.metadata[key] = value

        return merged