"""
Nmap scan adapter implementation.
"""

import asyncio
import json
import logging
import subprocess
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

from scanner.adapters.base import ScanAdapter, ScanResult
from scanner.adapters.registry import register_adapter
from scanner.utils.normalization import ResultNormalizer

logger = logging.getLogger(__name__)


@register_adapter
class NmapAdapter(ScanAdapter):
    """Nmap scan adapter."""

    def __init__(self, config: Dict[str, Any]):
        """Initialize Nmap adapter."""
        super().__init__(config)
        self.nmap_path = config.get("nmap_path", "/usr/bin/nmap")
        self.timeout = config.get("timeout", 300)  # 5 minutes default
        self.max_rate = config.get("max_rate", 1000)

    @property
    def name(self) -> str:
        """Get adapter name."""
        return "nmap"

    @property
    def supported_scan_types(self) -> List[str]:
        """Get supported scan types."""
        return [
            "tcp_syn",
            "tcp_connect",
            "udp",
            "service_detection",
            "os_detection",
            "script_scan",
            "ping_scan",
            "comprehensive",
        ]

    def validate_config(self, config: Dict[str, Any]) -> bool:
        """
        Validate Nmap configuration.
        
        Args:
            config: Configuration dictionary
            
        Returns:
            True if configuration is valid
            
        Raises:
            ValueError: If configuration is invalid
        """
        nmap_path = config.get("nmap_path", "/usr/bin/nmap")
        
        # Check if nmap executable exists
        try:
            result = subprocess.run(
                [nmap_path, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                raise ValueError(f"Nmap not found at {nmap_path}")
        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            raise ValueError(f"Nmap validation failed: {e}")

        return True

    async def scan(
        self, targets: List[str], scan_type: str, options: Dict[str, Any]
    ) -> List[ScanResult]:
        """
        Perform Nmap scan on targets.
        
        Args:
            targets: List of targets to scan
            scan_type: Type of scan to perform
            options: Additional scan options
            
        Returns:
            List of ScanResult objects
        """
        if scan_type not in self.supported_scan_types:
            raise ValueError(f"Unsupported scan type: {scan_type}")

        # Validate targets
        valid_targets = self.validate_targets(targets)
        if not valid_targets:
            logger.warning("No valid targets provided for Nmap scan")
            return []

        # Build Nmap command
        cmd = self._build_nmap_command(valid_targets, scan_type, options)
        
        logger.info(f"Running Nmap command: {' '.join(cmd)}")

        try:
            # Run Nmap scan
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=self.timeout
            )

            if process.returncode != 0:
                error_msg = f"Nmap scan failed: {stderr.decode()}"
                logger.error(error_msg)
                return [
                    self.create_result(target, "failed", error_msg)
                    for target in valid_targets
                ]

            # Parse XML output
            xml_output = stdout.decode()
            return self._parse_nmap_output(xml_output, scan_type)

        except asyncio.TimeoutError:
            error_msg = f"Nmap scan timed out after {self.timeout} seconds"
            logger.error(error_msg)
            return [
                self.create_result(target, "timeout", error_msg)
                for target in valid_targets
            ]
        except Exception as e:
            error_msg = f"Nmap scan error: {str(e)}"
            logger.error(error_msg)
            return [
                self.create_result(target, "failed", error_msg)
                for target in valid_targets
            ]

    def _build_nmap_command(
        self, targets: List[str], scan_type: str, options: Dict[str, Any]
    ) -> List[str]:
        """
        Build Nmap command based on scan type and options.
        
        Args:
            targets: List of targets to scan
            scan_type: Type of scan
            options: Additional options
            
        Returns:
            List of command arguments
        """
        cmd = [self.nmap_path]

        # Add XML output
        cmd.extend(["-oX", "-"])

        # Add scan type specific options
        scan_options = {
            "tcp_syn": ["-sS"],
            "tcp_connect": ["-sT"],
            "udp": ["-sU"],
            "service_detection": ["-sV"],
            "os_detection": ["-O"],
            "script_scan": ["-sC"],
            "ping_scan": ["-sn"],
            "comprehensive": ["-sS", "-sV", "-O", "-sC"],
        }

        cmd.extend(scan_options.get(scan_type, ["-sS"]))

        # Add rate limiting
        cmd.extend(["--max-rate", str(self.max_rate)])

        # Add custom options
        if "ports" in options:
            cmd.extend(["-p", options["ports"]])

        if "timing" in options:
            cmd.extend([f"-T{options['timing']}"])

        if "scripts" in options:
            cmd.extend(["--script", options["scripts"]])

        if options.get("aggressive", False):
            cmd.append("-A")

        if options.get("no_ping", False):
            cmd.append("-Pn")

        # Add targets
        cmd.extend(targets)

        return cmd

    def _parse_nmap_output(self, xml_output: str, scan_type: str) -> List[ScanResult]:
        """
        Parse Nmap XML output into ScanResult objects.
        
        Args:
            xml_output: XML output from Nmap
            scan_type: Type of scan performed
            
        Returns:
            List of ScanResult objects
        """
        results = []

        try:
            root = ET.fromstring(xml_output)
        except ET.ParseError as e:
            logger.error(f"Failed to parse Nmap XML output: {e}")
            return results

        # Parse each host
        for host in root.findall("host"):
            result = self._parse_host(host, scan_type)
            if result:
                results.append(result)

        return results

    def _parse_host(self, host_elem: ET.Element, scan_type: str) -> Optional[ScanResult]:
        """
        Parse individual host from Nmap XML.
        
        Args:
            host_elem: Host XML element
            scan_type: Type of scan performed
            
        Returns:
            ScanResult object or None
        """
        # Get host address
        address_elem = host_elem.find("address[@addrtype='ipv4']")
        if address_elem is None:
            address_elem = host_elem.find("address[@addrtype='ipv6']")
        
        if address_elem is None:
            return None

        target = address_elem.get("addr")
        
        # Create result
        result = self.create_result(target)

        # Get host status
        status_elem = host_elem.find("status")
        if status_elem is not None:
            state = status_elem.get("state", "unknown")
            if state != "up":
                result.status = "failed"
                result.error_message = f"Host is {state}"
                return result

        # Parse hostnames
        hostnames = []
        hostnames_elem = host_elem.find("hostnames")
        if hostnames_elem is not None:
            for hostname in hostnames_elem.findall("hostname"):
                name = hostname.get("name")
                if name:
                    hostnames.append(name)

        if hostnames:
            result.metadata["hostnames"] = hostnames

        # Parse ports
        ports_elem = host_elem.find("ports")
        if ports_elem is not None:
            self._parse_ports(ports_elem, result)

        # Parse OS detection
        os_elem = host_elem.find("os")
        if os_elem is not None:
            self._parse_os_info(os_elem, result)

        # Parse script results
        hostscript_elem = host_elem.find("hostscript")
        if hostscript_elem is not None:
            self._parse_script_results(hostscript_elem, result)

        return result

    def _parse_ports(self, ports_elem: ET.Element, result: ScanResult) -> None:
        """
        Parse port information from Nmap XML.
        
        Args:
            ports_elem: Ports XML element
            result: ScanResult to update
        """
        open_ports = []
        
        for port in ports_elem.findall("port"):
            port_id = port.get("portid")
            protocol = port.get("protocol", "tcp")
            
            state_elem = port.find("state")
            if state_elem is None:
                continue
                
            state = state_elem.get("state")
            
            port_info = {
                "port": int(port_id),
                "protocol": protocol,
                "state": state,
            }

            # Parse service information
            service_elem = port.find("service")
            if service_elem is not None:
                port_info["service"] = service_elem.get("name")
                port_info["version"] = service_elem.get("version")
                port_info["product"] = service_elem.get("product")
                port_info["extrainfo"] = service_elem.get("extrainfo")

            # Normalize port information
            normalized_port = ResultNormalizer.normalize_port_info(port_info)
            
            if state == "open":
                open_ports.append(normalized_port)
                
                # Add finding for open port
                severity = "low"
                if normalized_port["port"] in [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995]:
                    severity = "info"  # Common services
                elif normalized_port["port"] in [135, 139, 445, 1433, 3389]:
                    severity = "medium"  # Potentially risky services

                result.add_finding(
                    "open_port",
                    f"Port {port_id}/{protocol} is open",
                    severity,
                    **normalized_port,
                )

            # Parse script results for this port
            script_elem = port.find("script")
            if script_elem is not None:
                self._parse_port_scripts(script_elem, result, normalized_port)

        if open_ports:
            result.metadata["open_ports"] = open_ports

    def _parse_os_info(self, os_elem: ET.Element, result: ScanResult) -> None:
        """
        Parse OS detection information.
        
        Args:
            os_elem: OS XML element
            result: ScanResult to update
        """
        os_matches = []
        
        for osmatch in os_elem.findall("osmatch"):
            name = osmatch.get("name")
            accuracy = osmatch.get("accuracy")
            
            if name and accuracy:
                os_matches.append({
                    "name": name,
                    "accuracy": int(accuracy),
                })

        if os_matches:
            # Sort by accuracy and take the best match
            os_matches.sort(key=lambda x: x["accuracy"], reverse=True)
            best_match = os_matches[0]
            
            result.metadata["os_detection"] = os_matches
            result.add_finding(
                "os_detection",
                f"Detected OS: {best_match['name']} ({best_match['accuracy']}% accuracy)",
                "info",
                os_name=best_match["name"],
                accuracy=best_match["accuracy"],
            )

    def _parse_script_results(self, script_elem: ET.Element, result: ScanResult) -> None:
        """
        Parse script scan results.
        
        Args:
            script_elem: Script XML element
            result: ScanResult to update
        """
        for script in script_elem.findall("script"):
            script_id = script.get("id")
            script_output = script.get("output", "")
            
            if script_id and script_output:
                # Determine severity based on script type
                severity = "info"
                if "vuln" in script_id.lower():
                    severity = "medium"
                elif "brute" in script_id.lower():
                    severity = "high"

                result.add_finding(
                    "script_result",
                    f"Script {script_id}: {script_output[:200]}...",
                    severity,
                    script_id=script_id,
                    output=script_output,
                )

    def _parse_port_scripts(
        self, script_elem: ET.Element, result: ScanResult, port_info: Dict[str, Any]
    ) -> None:
        """
        Parse script results for a specific port.
        
        Args:
            script_elem: Script XML element
            result: ScanResult to update
            port_info: Port information
        """
        script_id = script_elem.get("id")
        script_output = script_elem.get("output", "")
        
        if script_id and script_output:
            severity = "info"
            if "vuln" in script_id.lower():
                severity = "medium"

            result.add_finding(
                "port_script",
                f"Port {port_info['port']}/{port_info['protocol']} - {script_id}: {script_output[:200]}...",
                severity,
                port=port_info["port"],
                protocol=port_info["protocol"],
                script_id=script_id,
                output=script_output,
            )