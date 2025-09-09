"""
Unit tests for Shodan adapter.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import shodan

from scanner.adapters.shodan_adapter import ShodanAdapter


class TestShodanAdapter:
    """Test ShodanAdapter class."""

    def test_adapter_initialization(self):
        """Test adapter initialization."""
        config = {"api_key": "test_api_key", "timeout": 30}
        
        with patch("shodan.Shodan") as mock_shodan:
            adapter = ShodanAdapter(config)
        
        assert adapter.name == "shodan"
        assert adapter.api_key == "test_api_key"
        assert adapter.timeout == 30
        assert "host_lookup" in adapter.supported_scan_types

    def test_validate_config_success(self):
        """Test successful configuration validation."""
        config = {"api_key": "valid_api_key"}
        
        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            assert adapter.validate_config(config) is True

    def test_validate_config_invalid_key(self):
        """Test configuration validation with invalid API key."""
        config = {"api_key": "invalid_key"}
        
        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.side_effect = shodan.APIError("Invalid API key")
            mock_shodan_class.return_value = mock_api
            
            with pytest.raises(ValueError, match="Invalid Shodan API key"):
                ShodanAdapter(config)

    def test_validate_config_missing_key(self):
        """Test configuration validation with missing API key."""
        config = {}
        
        with pytest.raises(ValueError, match="Shodan API key is required"):
            ShodanAdapter(config)

    @pytest.mark.asyncio
    async def test_host_lookup_success(self):
        """Test successful host lookup."""
        config = {"api_key": "test_key"}
        
        mock_host_data = {
            "ip_str": "192.168.1.1",
            "org": "Test Organization",
            "isp": "Test ISP",
            "country_name": "United States",
            "city": "Test City",
            "hostnames": ["test.example.com"],
            "ports": [80, 443],
            "data": [
                {
                    "port": 80,
                    "transport": "tcp",
                    "product": "Apache",
                    "version": "2.4.41",
                    "data": "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41"
                }
            ],
            "vulns": {}
        }

        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_api.host.return_value = mock_host_data
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            results = await adapter.scan(["192.168.1.1"], "host_lookup", {})

        assert len(results) == 1
        result = results[0]
        assert result.target == "192.168.1.1"
        assert result.status == "success"
        assert result.metadata["ip"] == "192.168.1.1"
        assert result.metadata["org"] == "Test Organization"
        assert len(result.findings) > 0

    @pytest.mark.asyncio
    async def test_host_lookup_no_info(self):
        """Test host lookup with no information available."""
        config = {"api_key": "test_key"}

        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_api.host.side_effect = shodan.APIError("No information available")
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            results = await adapter.scan(["192.168.1.1"], "host_lookup", {})

        assert len(results) == 1
        result = results[0]
        assert result.status == "success"
        # Should have a finding indicating no information available
        info_findings = [f for f in result.findings if f["type"] == "host_info"]
        assert len(info_findings) == 1
        assert "No information available" in info_findings[0]["description"]

    @pytest.mark.asyncio
    async def test_search_scan(self):
        """Test search scan functionality."""
        config = {"api_key": "test_key"}
        
        mock_search_results = {
            "total": 100,
            "matches": [
                {
                    "ip_str": "192.168.1.1",
                    "port": 80,
                    "org": "Test Org",
                    "data": "HTTP/1.1 200 OK"
                },
                {
                    "ip_str": "192.168.1.2",
                    "port": 443,
                    "org": "Another Org",
                    "data": "HTTPS response"
                }
            ]
        }

        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_api.search.return_value = mock_search_results
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            results = await adapter.scan(["apache"], "search", {"limit": 100})

        assert len(results) == 1
        result = results[0]
        assert result.target == "apache"
        assert result.status == "success"
        assert result.metadata["total_results"] == 100
        assert result.metadata["returned_results"] == 2

    @pytest.mark.asyncio
    async def test_dns_lookup(self):
        """Test DNS lookup functionality."""
        config = {"api_key": "test_key"}
        
        mock_dns_data = {
            "A": ["192.168.1.1", "192.168.1.2"],
            "AAAA": ["2001:db8::1"],
            "MX": ["mail.example.com"],
            "NS": ["ns1.example.com", "ns2.example.com"]
        }

        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_api.dns = MagicMock()
            mock_api.dns.domain_info.return_value = mock_dns_data
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            results = await adapter.scan(["example.com"], "dns_lookup", {})

        assert len(results) == 1
        result = results[0]
        assert result.target == "example.com"
        assert result.status == "success"
        assert result.metadata["dns_info"] == mock_dns_data
        
        # Check for DNS record findings
        dns_findings = [f for f in result.findings if "dns_" in f["type"]]
        assert len(dns_findings) == 4  # A, AAAA, MX, NS records

    @pytest.mark.asyncio
    async def test_vulnerability_scan_with_vulns(self):
        """Test vulnerability scan with vulnerabilities found."""
        config = {"api_key": "test_key"}
        
        mock_host_data = {
            "ip_str": "192.168.1.1",
            "org": "Test Organization",
            "ports": [80, 443],
            "data": [],
            "vulns": {
                "CVE-2021-44228": {
                    "cvss": 10.0,
                    "summary": "Apache Log4j2 Remote Code Execution",
                    "references": ["https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-44228"]
                }
            }
        }

        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_api.host.return_value = mock_host_data
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            results = await adapter.scan(["192.168.1.1"], "vulnerability_scan", {})

        assert len(results) == 1
        result = results[0]
        assert result.status == "success"
        
        # Check for vulnerability findings
        vuln_findings = [f for f in result.findings if f["type"] == "vulnerability"]
        assert len(vuln_findings) == 1
        assert "CVE-2021-44228" in vuln_findings[0]["description"]
        assert vuln_findings[0]["severity"] == "critical"

    @pytest.mark.asyncio
    async def test_rate_limit_retry(self):
        """Test rate limit handling with retry."""
        config = {"api_key": "test_key", "max_retries": 2, "retry_delay": 0.1}

        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            
            # First call raises rate limit error, second succeeds
            mock_api.host.side_effect = [
                shodan.APIError("Rate limit exceeded"),
                {"ip_str": "192.168.1.1", "org": "Test", "ports": [], "data": [], "vulns": {}}
            ]
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            results = await adapter.scan(["192.168.1.1"], "host_lookup", {})

        assert len(results) == 1
        result = results[0]
        assert result.status == "success"
        assert mock_api.host.call_count == 2

    @pytest.mark.asyncio
    async def test_max_retries_exceeded(self):
        """Test behavior when max retries are exceeded."""
        config = {"api_key": "test_key", "max_retries": 2, "retry_delay": 0.1}

        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_api.host.side_effect = shodan.APIError("Rate limit exceeded")
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            results = await adapter.scan(["192.168.1.1"], "host_lookup", {})

        assert len(results) == 1
        result = results[0]
        assert result.status == "failed"
        assert "Rate limit exceeded" in result.error_message

    @pytest.mark.asyncio
    async def test_scan_without_api_key(self):
        """Test scan without API key configured."""
        config = {}  # No API key
        
        with patch("shodan.Shodan"):
            # This should not raise during init since we handle missing key
            adapter = ShodanAdapter.__new__(ShodanAdapter)
            adapter.config = config
            adapter.api_key = ""
            adapter.timeout = 30
            adapter.max_retries = 3
            adapter.retry_delay = 1
            adapter.api = None
            
            results = await adapter.scan(["192.168.1.1"], "host_lookup", {})

        assert len(results) == 1
        result = results[0]
        assert result.status == "failed"
        assert "API key not configured" in result.error_message

    @pytest.mark.asyncio
    async def test_unsupported_scan_type(self):
        """Test unsupported scan type."""
        config = {"api_key": "test_key"}
        
        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            
            with pytest.raises(ValueError, match="Unsupported scan type"):
                await adapter.scan(["192.168.1.1"], "invalid_scan", {})

    @pytest.mark.asyncio
    async def test_port_scan_delegates_to_host_lookup(self):
        """Test that port scan delegates to host lookup."""
        config = {"api_key": "test_key"}
        
        mock_host_data = {
            "ip_str": "192.168.1.1",
            "org": "Test Organization",
            "ports": [80, 443],
            "data": [
                {
                    "port": 80,
                    "transport": "tcp",
                    "product": "Apache",
                    "version": "2.4.41",
                    "data": "HTTP response"
                }
            ],
            "vulns": {}
        }

        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_api.host.return_value = mock_host_data
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            results = await adapter.scan(["192.168.1.1"], "port_scan", {})

        assert len(results) == 1
        result = results[0]
        assert result.status == "success"
        # Should have service info findings (which are port-related)
        service_findings = [f for f in result.findings if f["type"] == "service_info"]
        assert len(service_findings) > 0

    def test_parse_service_data_with_risky_port(self):
        """Test parsing service data with risky port."""
        config = {"api_key": "test_key"}
        
        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)

        result = adapter.create_result("192.168.1.1")
        
        # Service on risky port (SMB)
        service_data = {
            "port": 445,
            "transport": "tcp",
            "product": "Microsoft Windows SMB",
            "version": "2.0",
            "data": "SMB response data"
        }
        
        adapter._parse_service_data(service_data, result)
        
        service_findings = [f for f in result.findings if f["type"] == "service_info"]
        assert len(service_findings) == 1
        assert service_findings[0]["severity"] == "medium"  # Risky service

    @pytest.mark.asyncio
    async def test_invalid_targets_filtered(self):
        """Test that invalid targets are filtered out."""
        config = {"api_key": "test_key"}
        
        with patch("shodan.Shodan") as mock_shodan_class:
            mock_api = MagicMock()
            mock_api.info.return_value = {"plan": "oss"}
            mock_shodan_class.return_value = mock_api
            
            adapter = ShodanAdapter(config)
            
            # All invalid targets
            results = await adapter.scan(["invalid..domain", "999.999.999.999"], "host_lookup", {})

        assert len(results) == 0