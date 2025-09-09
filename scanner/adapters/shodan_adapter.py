"""
Shodan scan adapter implementation.
"""

import asyncio
import logging
from typing import Any, Dict, List, Optional

import aiohttp
import shodan

from scanner.adapters.base import ScanAdapter, ScanResult
from scanner.adapters.registry import register_adapter
from scanner.utils.normalization import ResultNormalizer

logger = logging.getLogger(__name__)


@register_adapter
class ShodanAdapter(ScanAdapter):
    """Shodan scan adapter."""

    def __init__(self, config: Dict[str, Any]):
        """Initialize Shodan adapter."""
        super().__init__(config)
        self.api_key = config.get("api_key", "")
        self.timeout = config.get("timeout", 30)
        self.max_retries = config.get("max_retries", 3)
        self.retry_delay = config.get("retry_delay", 1)
        
        if self.api_key:
            self.api = shodan.Shodan(self.api_key)
        else:
            self.api = None

    @property
    def name(self) -> str:
        """Get adapter name."""
        return "shodan"

    @property
    def supported_scan_types(self) -> List[str]:
        """Get supported scan types."""
        return [
            "host_lookup",
            "search",
            "dns_lookup",
            "port_scan",
            "vulnerability_scan",
        ]

    def validate_config(self, config: Dict[str, Any]) -> bool:
        """
        Validate Shodan configuration.
        
        Args:
            config: Configuration dictionary
            
        Returns:
            True if configuration is valid
            
        Raises:
            ValueError: If configuration is invalid
        """
        api_key = config.get("api_key", "")
        
        if not api_key:
            raise ValueError("Shodan API key is required")

        # Test API key validity
        try:
            test_api = shodan.Shodan(api_key)
            test_api.info()  # This will raise an exception if API key is invalid
        except shodan.APIError as e:
            raise ValueError(f"Invalid Shodan API key: {e}")
        except Exception as e:
            raise ValueError(f"Shodan API validation failed: {e}")

        return True

    async def scan(
        self, targets: List[str], scan_type: str, options: Dict[str, Any]
    ) -> List[ScanResult]:
        """
        Perform Shodan scan on targets.
        
        Args:
            targets: List of targets to scan
            scan_type: Type of scan to perform
            options: Additional scan options
            
        Returns:
            List of ScanResult objects
        """
        if scan_type not in self.supported_scan_types:
            raise ValueError(f"Unsupported scan type: {scan_type}")

        if not self.api:
            error_msg = "Shodan API key not configured"
            logger.error(error_msg)
            return [
                self.create_result(target, "failed", error_msg)
                for target in targets
            ]

        # Validate targets
        valid_targets = self.validate_targets(targets)
        if not valid_targets:
            logger.warning("No valid targets provided for Shodan scan")
            return []

        results = []
        
        # Process each target
        for target in valid_targets:
            try:
                result = await self._scan_target(target, scan_type, options)
                results.append(result)
                
                # Add delay between requests to respect rate limits
                if len(valid_targets) > 1:
                    await asyncio.sleep(self.retry_delay)
                    
            except Exception as e:
                error_msg = f"Shodan scan error for {target}: {str(e)}"
                logger.error(error_msg)
                results.append(self.create_result(target, "failed", error_msg))

        return results

    async def _scan_target(
        self, target: str, scan_type: str, options: Dict[str, Any]
    ) -> ScanResult:
        """
        Scan individual target with retry logic.
        
        Args:
            target: Target to scan
            scan_type: Type of scan
            options: Scan options
            
        Returns:
            ScanResult object
        """
        for attempt in range(self.max_retries):
            try:
                if scan_type == "host_lookup":
                    return await self._host_lookup(target, options)
                elif scan_type == "search":
                    return await self._search_scan(target, options)
                elif scan_type == "dns_lookup":
                    return await self._dns_lookup(target, options)
                elif scan_type == "port_scan":
                    return await self._port_scan(target, options)
                elif scan_type == "vulnerability_scan":
                    return await self._vulnerability_scan(target, options)
                else:
                    return self.create_result(
                        target, "failed", f"Unsupported scan type: {scan_type}"
                    )
                    
            except shodan.APIError as e:
                if "rate limit" in str(e).lower() and attempt < self.max_retries - 1:
                    wait_time = (attempt + 1) * self.retry_delay
                    logger.warning(f"Rate limited, waiting {wait_time}s before retry")
                    await asyncio.sleep(wait_time)
                    continue
                else:
                    return self.create_result(target, "failed", f"Shodan API error: {e}")
            except Exception as e:
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(self.retry_delay)
                    continue
                else:
                    return self.create_result(target, "failed", f"Scan error: {e}")

        return self.create_result(target, "failed", "Max retries exceeded")

    async def _host_lookup(self, target: str, options: Dict[str, Any]) -> ScanResult:
        """
        Perform host lookup using Shodan.
        
        Args:
            target: IP address to lookup
            options: Lookup options
            
        Returns:
            ScanResult object
        """
        result = self.create_result(target)
        
        try:
            # Run in thread pool to avoid blocking
            loop = asyncio.get_event_loop()
            host_info = await loop.run_in_executor(None, self.api.host, target)
            
            # Parse host information
            self._parse_host_info(host_info, result)
            
        except shodan.APIError as e:
            if "No information available" in str(e):
                result.add_finding(
                    "host_info",
                    f"No information available for {target}",
                    "info"
                )
            else:
                raise e

        return result

    async def _search_scan(self, query: str, options: Dict[str, Any]) -> ScanResult:
        """
        Perform search scan using Shodan.
        
        Args:
            query: Search query
            options: Search options
            
        Returns:
            ScanResult object
        """
        result = self.create_result(query)
        
        try:
            # Run in thread pool to avoid blocking
            loop = asyncio.get_event_loop()
            search_results = await loop.run_in_executor(
                None, 
                lambda: self.api.search(query, limit=options.get("limit", 100))
            )
            
            # Parse search results
            self._parse_search_results(search_results, result)
            
        except shodan.APIError as e:
            raise e

        return result

    async def _dns_lookup(self, domain: str, options: Dict[str, Any]) -> ScanResult:
        """
        Perform DNS lookup using Shodan.
        
        Args:
            domain: Domain to lookup
            options: DNS options
            
        Returns:
            ScanResult object
        """
        result = self.create_result(domain)
        
        try:
            # Run in thread pool to avoid blocking
            loop = asyncio.get_event_loop()
            dns_info = await loop.run_in_executor(None, self.api.dns.domain_info, domain)
            
            # Parse DNS information
            self._parse_dns_info(dns_info, result)
            
        except shodan.APIError as e:
            if "No information available" in str(e):
                result.add_finding(
                    "dns_info",
                    f"No DNS information available for {domain}",
                    "info"
                )
            else:
                raise e

        return result

    async def _port_scan(self, target: str, options: Dict[str, Any]) -> ScanResult:
        """
        Perform port scan using Shodan (actually host lookup with port focus).
        
        Args:
            target: IP address to scan
            options: Port scan options
            
        Returns:
            ScanResult object
        """
        # Shodan doesn't do active port scanning, so we do host lookup
        # and focus on port information
        result = await self._host_lookup(target, options)
        
        # Filter findings to focus on port information
        port_findings = [
            f for f in result.findings 
            if f["type"] in ["open_port", "service_info"]
        ]
        
        if not port_findings:
            result.add_finding(
                "port_scan",
                f"No port information available for {target}",
                "info"
            )

        return result

    async def _vulnerability_scan(self, target: str, options: Dict[str, Any]) -> ScanResult:
        """
        Perform vulnerability scan using Shodan.
        
        Args:
            target: IP address to scan
            options: Vulnerability scan options
            
        Returns:
            ScanResult object
        """
        result = await self._host_lookup(target, options)
        
        # Filter findings to focus on vulnerabilities
        vuln_findings = [
            f for f in result.findings 
            if f["type"] == "vulnerability"
        ]
        
        if not vuln_findings:
            result.add_finding(
                "vulnerability_scan",
                f"No known vulnerabilities found for {target}",
                "info"
            )

        return result

    def _parse_host_info(self, host_info: Dict[str, Any], result: ScanResult) -> None:
        """
        Parse host information from Shodan API response.
        
        Args:
            host_info: Host information from Shodan
            result: ScanResult to update
        """
        # Basic host information
        result.metadata.update({
            "ip": host_info.get("ip_str"),
            "org": host_info.get("org"),
            "isp": host_info.get("isp"),
            "country": host_info.get("country_name"),
            "city": host_info.get("city"),
            "last_update": host_info.get("last_update"),
        })

        # Parse hostnames
        hostnames = host_info.get("hostnames", [])
        if hostnames:
            result.metadata["hostnames"] = hostnames
            result.add_finding(
                "hostname",
                f"Hostnames: {', '.join(hostnames)}",
                "info",
                hostnames=hostnames
            )

        # Parse ports and services
        ports = host_info.get("ports", [])
        if ports:
            result.metadata["open_ports"] = ports
            result.add_finding(
                "open_ports",
                f"Open ports: {', '.join(map(str, ports))}",
                "info",
                ports=ports
            )

        # Parse service data
        data = host_info.get("data", [])
        for service in data:
            self._parse_service_data(service, result)

        # Parse vulnerabilities
        vulns = host_info.get("vulns", [])
        for vuln_id in vulns:
            self._parse_vulnerability(vuln_id, host_info["vulns"][vuln_id], result)

    def _parse_service_data(self, service: Dict[str, Any], result: ScanResult) -> None:
        """
        Parse individual service data.
        
        Args:
            service: Service data from Shodan
            result: ScanResult to update
        """
        port = service.get("port")
        transport = service.get("transport", "tcp")
        product = service.get("product", "")
        version = service.get("version", "")
        banner = service.get("data", "")

        if port:
            # Normalize port information
            port_info = {
                "port": port,
                "protocol": transport,
                "state": "open",
                "service": product,
                "version": version,
                "banner": banner[:200] if banner else None,
            }

            normalized_port = ResultNormalizer.normalize_port_info(port_info)

            # Determine severity based on service
            severity = "info"
            if port in [21, 23, 135, 139, 445, 1433, 3389]:
                severity = "medium"  # Potentially risky services
            elif "vulnerable" in banner.lower():
                severity = "high"

            result.add_finding(
                "service_info",
                f"Service on port {port}/{transport}: {product} {version}",
                severity,
                **normalized_port
            )

    def _parse_vulnerability(
        self, vuln_id: str, vuln_data: Dict[str, Any], result: ScanResult
    ) -> None:
        """
        Parse vulnerability information.
        
        Args:
            vuln_id: Vulnerability ID (CVE)
            vuln_data: Vulnerability data
            result: ScanResult to update
        """
        # Normalize vulnerability information
        normalized_vuln = ResultNormalizer.normalize_vulnerability_info({
            "id": vuln_id,
            "cve": vuln_id,
            "cvss": vuln_data.get("cvss"),
            "summary": vuln_data.get("summary", ""),
            "references": vuln_data.get("references", []),
        })

        severity = ResultNormalizer._normalize_severity(
            vuln_data.get("cvss", 0)
        )

        result.add_finding(
            "vulnerability",
            f"Vulnerability {vuln_id}: {normalized_vuln['description'] or 'No description'}",
            severity,
            **normalized_vuln
        )

    def _parse_search_results(
        self, search_results: Dict[str, Any], result: ScanResult
    ) -> None:
        """
        Parse search results from Shodan.
        
        Args:
            search_results: Search results from Shodan
            result: ScanResult to update
        """
        total = search_results.get("total", 0)
        matches = search_results.get("matches", [])

        result.metadata["total_results"] = total
        result.metadata["returned_results"] = len(matches)

        result.add_finding(
            "search_results",
            f"Found {total} total results, returned {len(matches)} matches",
            "info",
            total=total,
            returned=len(matches)
        )

        # Parse individual matches
        for match in matches[:10]:  # Limit to first 10 for findings
            ip = match.get("ip_str")
            port = match.get("port")
            org = match.get("org", "Unknown")
            
            result.add_finding(
                "search_match",
                f"Match: {ip}:{port} ({org})",
                "info",
                ip=ip,
                port=port,
                org=org,
                data=match.get("data", "")[:100]
            )

    def _parse_dns_info(self, dns_info: Dict[str, Any], result: ScanResult) -> None:
        """
        Parse DNS information from Shodan.
        
        Args:
            dns_info: DNS information from Shodan
            result: ScanResult to update
        """
        # Parse A records
        a_records = dns_info.get("A", [])
        if a_records:
            result.add_finding(
                "dns_a_records",
                f"A records: {', '.join(a_records)}",
                "info",
                records=a_records
            )

        # Parse AAAA records
        aaaa_records = dns_info.get("AAAA", [])
        if aaaa_records:
            result.add_finding(
                "dns_aaaa_records",
                f"AAAA records: {', '.join(aaaa_records)}",
                "info",
                records=aaaa_records
            )

        # Parse MX records
        mx_records = dns_info.get("MX", [])
        if mx_records:
            result.add_finding(
                "dns_mx_records",
                f"MX records: {', '.join(mx_records)}",
                "info",
                records=mx_records
            )

        # Parse NS records
        ns_records = dns_info.get("NS", [])
        if ns_records:
            result.add_finding(
                "dns_ns_records",
                f"NS records: {', '.join(ns_records)}",
                "info",
                records=ns_records
            )

        result.metadata["dns_info"] = dns_info