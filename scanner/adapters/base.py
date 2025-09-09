"""
Base adapter interface and result normalization utilities.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


@dataclass
class ScanResult:
    """Unified scan result format."""

    target: str
    timestamp: datetime
    tool: str
    status: str  # success, failed, timeout
    findings: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    severity: Optional[str] = None
    error_message: Optional[str] = None

    def add_finding(
        self,
        finding_type: str,
        description: str,
        severity: str = "info",
        **kwargs: Any,
    ) -> None:
        """Add a finding to the result."""
        finding = {
            "type": finding_type,
            "description": description,
            "severity": severity,
            "timestamp": datetime.utcnow().isoformat(),
            **kwargs,
        }
        self.findings.append(finding)

    def get_highest_severity(self) -> str:
        """Get the highest severity level from all findings."""
        severity_levels = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        
        if not self.findings:
            return "info"
        
        max_severity = 0
        result_severity = "info"
        
        for finding in self.findings:
            finding_severity = finding.get("severity", "info").lower()
            if finding_severity in severity_levels:
                level = severity_levels[finding_severity]
                if level > max_severity:
                    max_severity = level
                    result_severity = finding_severity
        
        return result_severity

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        return {
            "target": self.target,
            "timestamp": self.timestamp.isoformat(),
            "tool": self.tool,
            "status": self.status,
            "findings": self.findings,
            "metadata": self.metadata,
            "severity": self.severity or self.get_highest_severity(),
            "error_message": self.error_message,
        }


class ScanAdapter(ABC):
    """Abstract base class for scan adapters."""

    def __init__(self, config: Dict[str, Any]):
        """Initialize adapter with configuration."""
        self.config = config
        self.validate_config(config)

    @property
    @abstractmethod
    def name(self) -> str:
        """Get adapter name."""
        pass

    @property
    @abstractmethod
    def supported_scan_types(self) -> List[str]:
        """Get list of supported scan types."""
        pass

    @abstractmethod
    async def scan(
        self, targets: List[str], scan_type: str, options: Dict[str, Any]
    ) -> List[ScanResult]:
        """
        Perform scan on targets.
        
        Args:
            targets: List of targets to scan (IPs, domains, etc.)
            scan_type: Type of scan to perform
            options: Additional scan options
            
        Returns:
            List of ScanResult objects
        """
        pass

    @abstractmethod
    def validate_config(self, config: Dict[str, Any]) -> bool:
        """
        Validate adapter configuration.
        
        Args:
            config: Configuration dictionary
            
        Returns:
            True if configuration is valid
            
        Raises:
            ValueError: If configuration is invalid
        """
        pass

    def validate_targets(self, targets: List[str]) -> List[str]:
        """
        Validate and filter targets.
        
        Args:
            targets: List of targets to validate
            
        Returns:
            List of valid targets
        """
        valid_targets = []
        for target in targets:
            if self._is_valid_target(target):
                valid_targets.append(target)
        return valid_targets

    def _is_valid_target(self, target: str) -> bool:
        """
        Check if target is valid.
        
        Args:
            target: Target to validate
            
        Returns:
            True if target is valid
        """
        import ipaddress
        import re

        # Check if it's a valid IP address
        try:
            ipaddress.ip_address(target)
            return True
        except ValueError:
            pass

        # Check if it's a valid IP network
        try:
            ipaddress.ip_network(target, strict=False)
            return True
        except ValueError:
            pass

        # Check if it's a valid domain name
        domain_pattern = re.compile(
            r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
        )
        if domain_pattern.match(target):
            return True

        return False

    def create_result(
        self,
        target: str,
        status: str = "success",
        error_message: Optional[str] = None,
    ) -> ScanResult:
        """
        Create a new ScanResult for this adapter.
        
        Args:
            target: Target that was scanned
            status: Scan status
            error_message: Error message if scan failed
            
        Returns:
            ScanResult instance
        """
        return ScanResult(
            target=target,
            timestamp=datetime.utcnow(),
            tool=self.name,
            status=status,
            error_message=error_message,
        )