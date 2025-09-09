"""
Unit tests for adapter interface and normalization.
"""

from datetime import datetime
from typing import Any, Dict, List

import pytest

from scanner.adapters.base import ScanAdapter, ScanResult
from scanner.adapters.registry import AdapterRegistry, register_adapter
from scanner.utils.normalization import ResultNormalizer


class MockAdapter(ScanAdapter):
    """Mock adapter for testing."""

    @property
    def name(self) -> str:
        return "mock"

    @property
    def supported_scan_types(self) -> List[str]:
        return ["test"]

    async def scan(
        self, targets: List[str], scan_type: str, options: Dict[str, Any]
    ) -> List[ScanResult]:
        results = []
        for target in targets:
            result = self.create_result(target)
            result.add_finding("test_finding", "Test finding", "medium")
            results.append(result)
        return results

    def validate_config(self, config: Dict[str, Any]) -> bool:
        return True


class TestScanResult:
    """Test ScanResult class."""

    def test_scan_result_creation(self):
        """Test creating a scan result."""
        result = ScanResult(
            target="192.168.1.1",
            timestamp=datetime.utcnow(),
            tool="test",
            status="success",
        )

        assert result.target == "192.168.1.1"
        assert result.tool == "test"
        assert result.status == "success"
        assert result.findings == []
        assert result.metadata == {}

    def test_add_finding(self):
        """Test adding findings to result."""
        result = ScanResult(
            target="192.168.1.1",
            timestamp=datetime.utcnow(),
            tool="test",
            status="success",
        )

        result.add_finding("port", "Port 80 is open", "medium", port=80)

        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding["type"] == "port"
        assert finding["description"] == "Port 80 is open"
        assert finding["severity"] == "medium"
        assert finding["port"] == 80

    def test_get_highest_severity(self):
        """Test getting highest severity from findings."""
        result = ScanResult(
            target="192.168.1.1",
            timestamp=datetime.utcnow(),
            tool="test",
            status="success",
        )

        result.add_finding("finding1", "Low severity", "low")
        result.add_finding("finding2", "High severity", "high")
        result.add_finding("finding3", "Medium severity", "medium")

        assert result.get_highest_severity() == "high"

    def test_to_dict(self):
        """Test converting result to dictionary."""
        timestamp = datetime.utcnow()
        result = ScanResult(
            target="192.168.1.1",
            timestamp=timestamp,
            tool="test",
            status="success",
        )
        result.add_finding("test", "Test finding", "medium")

        result_dict = result.to_dict()

        assert result_dict["target"] == "192.168.1.1"
        assert result_dict["timestamp"] == timestamp.isoformat()
        assert result_dict["tool"] == "test"
        assert result_dict["status"] == "success"
        assert result_dict["severity"] == "medium"
        assert len(result_dict["findings"]) == 1


class TestScanAdapter:
    """Test ScanAdapter base class."""

    def test_adapter_initialization(self):
        """Test adapter initialization."""
        adapter = MockAdapter({})
        assert adapter.name == "mock"
        assert adapter.supported_scan_types == ["test"]

    def test_validate_targets(self):
        """Test target validation."""
        adapter = MockAdapter({})

        # Valid targets
        valid_targets = [
            "192.168.1.1",
            "10.0.0.0/24",
            "example.com",
            "sub.example.com",
        ]
        
        validated = adapter.validate_targets(valid_targets)
        assert len(validated) == len(valid_targets)

        # Invalid targets
        invalid_targets = ["invalid..domain", "999.999.999.999", ""]
        validated = adapter.validate_targets(invalid_targets)
        assert len(validated) == 0

    def test_create_result(self):
        """Test creating scan result."""
        adapter = MockAdapter({})
        result = adapter.create_result("192.168.1.1")

        assert result.target == "192.168.1.1"
        assert result.tool == "mock"
        assert result.status == "success"

    @pytest.mark.asyncio
    async def test_scan_method(self):
        """Test scan method."""
        adapter = MockAdapter({})
        results = await adapter.scan(["192.168.1.1"], "test", {})

        assert len(results) == 1
        result = results[0]
        assert result.target == "192.168.1.1"
        assert result.tool == "mock"
        assert len(result.findings) == 1


class TestAdapterRegistry:
    """Test AdapterRegistry class."""

    def test_registry_registration(self):
        """Test adapter registration."""
        registry = AdapterRegistry()
        registry.register(MockAdapter)

        assert registry.is_registered("mock")
        assert "mock" in registry.list_adapters()

    def test_get_adapter(self):
        """Test getting adapter from registry."""
        registry = AdapterRegistry()
        registry.register(MockAdapter)

        adapter_class = registry.get_adapter("mock")
        assert adapter_class == MockAdapter

    def test_create_adapter(self):
        """Test creating adapter instance."""
        registry = AdapterRegistry()
        registry.register(MockAdapter)

        adapter = registry.create_adapter("mock", {})
        assert isinstance(adapter, MockAdapter)
        assert adapter.name == "mock"

    def test_register_decorator(self):
        """Test register decorator."""
        @register_adapter
        class TestAdapter(ScanAdapter):
            @property
            def name(self) -> str:
                return "test_decorator"

            @property
            def supported_scan_types(self) -> List[str]:
                return ["test"]

            async def scan(self, targets, scan_type, options):
                return []

            def validate_config(self, config):
                return True

        # Should be automatically registered
        from scanner.adapters.registry import adapter_registry
        assert adapter_registry.is_registered("test_decorator")


class TestResultNormalizer:
    """Test ResultNormalizer class."""

    def test_normalize_port_info(self):
        """Test port information normalization."""
        port_data = {
            "port": "80",
            "protocol": "TCP",
            "state": "OPEN",
            "service": {"name": "http", "version": "Apache 2.4"},
        }

        normalized = ResultNormalizer.normalize_port_info(port_data)

        assert normalized["port"] == 80
        assert normalized["protocol"] == "tcp"
        assert normalized["state"] == "open"
        assert normalized["service"] == "http"
        assert normalized["version"] == "Apache 2.4"

    def test_normalize_severity(self):
        """Test severity normalization."""
        # Test CVSS scores
        assert ResultNormalizer._normalize_severity(9.5) == "critical"
        assert ResultNormalizer._normalize_severity(7.5) == "high"
        assert ResultNormalizer._normalize_severity(5.0) == "medium"
        assert ResultNormalizer._normalize_severity(2.0) == "low"
        assert ResultNormalizer._normalize_severity(0.0) == "info"

        # Test string severities
        assert ResultNormalizer._normalize_severity("Critical") == "critical"
        assert ResultNormalizer._normalize_severity("HIGH") == "high"
        assert ResultNormalizer._normalize_severity("moderate") == "medium"
        assert ResultNormalizer._normalize_severity("Low") == "low"
        assert ResultNormalizer._normalize_severity("informational") == "info"

    def test_merge_results(self):
        """Test merging scan results."""
        result1 = ScanResult(
            target="192.168.1.1",
            timestamp=datetime.utcnow(),
            tool="nmap",
            status="success",
        )
        result1.add_finding("port", "Port 80 open", "medium")

        result2 = ScanResult(
            target="192.168.1.1",
            timestamp=datetime.utcnow(),
            tool="shodan",
            status="success",
        )
        result2.add_finding("service", "HTTP service", "low")

        merged = ResultNormalizer.merge_results([result1, result2])

        assert merged.target == "192.168.1.1"
        assert merged.tool == "merged"
        assert len(merged.findings) == 2
        assert merged.metadata["merged_tools"] == ["nmap", "shodan"]
        assert merged.severity == "medium"  # Highest severity from findings