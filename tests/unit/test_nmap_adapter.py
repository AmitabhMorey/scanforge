"""
Unit tests for Nmap adapter.
"""

import asyncio
import xml.etree.ElementTree as ET
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from scanner.adapters.nmap_adapter import NmapAdapter


class TestNmapAdapter:
    """Test NmapAdapter class."""

    def test_adapter_initialization(self):
        """Test adapter initialization."""
        config = {"nmap_path": "/usr/bin/nmap", "timeout": 300}
        adapter = NmapAdapter(config)
        
        assert adapter.name == "nmap"
        assert adapter.nmap_path == "/usr/bin/nmap"
        assert adapter.timeout == 300
        assert "tcp_syn" in adapter.supported_scan_types

    def test_validate_config_success(self):
        """Test successful configuration validation."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)
            assert adapter.validate_config(config) is True

    def test_validate_config_failure(self):
        """Test configuration validation failure."""
        config = {"nmap_path": "/invalid/path/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.side_effect = FileNotFoundError()
            
            with pytest.raises(ValueError, match="Nmap validation failed"):
                NmapAdapter(config)

    def test_build_nmap_command_basic(self):
        """Test building basic Nmap command."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        targets = ["192.168.1.1", "192.168.1.2"]
        cmd = adapter._build_nmap_command(targets, "tcp_syn", {})

        assert "/usr/bin/nmap" in cmd
        assert "-oX" in cmd
        assert "-sS" in cmd
        assert "192.168.1.1" in cmd
        assert "192.168.1.2" in cmd

    def test_build_nmap_command_with_options(self):
        """Test building Nmap command with options."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        targets = ["192.168.1.1"]
        options = {
            "ports": "80,443",
            "timing": "4",
            "aggressive": True,
            "no_ping": True,
        }
        
        cmd = adapter._build_nmap_command(targets, "service_detection", options)

        assert "-sV" in cmd
        assert "-p" in cmd
        assert "80,443" in cmd
        assert "-T4" in cmd
        assert "-A" in cmd
        assert "-Pn" in cmd

    @pytest.mark.asyncio
    async def test_scan_success(self):
        """Test successful scan execution."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        # Mock XML output
        xml_output = """<?xml version="1.0" encoding="UTF-8"?>
        <nmaprun>
            <host>
                <status state="up"/>
                <address addr="192.168.1.1" addrtype="ipv4"/>
                <ports>
                    <port protocol="tcp" portid="80">
                        <state state="open"/>
                        <service name="http" version="Apache 2.4"/>
                    </port>
                </ports>
            </host>
        </nmaprun>"""

        with patch("asyncio.create_subprocess_exec") as mock_subprocess:
            mock_process = AsyncMock()
            mock_process.communicate.return_value = (xml_output.encode(), b"")
            mock_process.returncode = 0
            mock_subprocess.return_value = mock_process

            results = await adapter.scan(["192.168.1.1"], "tcp_syn", {})

        assert len(results) == 1
        result = results[0]
        assert result.target == "192.168.1.1"
        assert result.status == "success"
        assert len(result.findings) > 0

    @pytest.mark.asyncio
    async def test_scan_timeout(self):
        """Test scan timeout handling."""
        config = {"nmap_path": "/usr/bin/nmap", "timeout": 1}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        with patch("asyncio.create_subprocess_exec") as mock_subprocess:
            mock_process = AsyncMock()
            mock_process.communicate.side_effect = asyncio.TimeoutError()
            mock_subprocess.return_value = mock_process

            results = await adapter.scan(["192.168.1.1"], "tcp_syn", {})

        assert len(results) == 1
        result = results[0]
        assert result.status == "timeout"
        assert "timed out" in result.error_message

    @pytest.mark.asyncio
    async def test_scan_failure(self):
        """Test scan failure handling."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        with patch("asyncio.create_subprocess_exec") as mock_subprocess:
            mock_process = AsyncMock()
            mock_process.communicate.return_value = (b"", b"Permission denied")
            mock_process.returncode = 1
            mock_subprocess.return_value = mock_process

            results = await adapter.scan(["192.168.1.1"], "tcp_syn", {})

        assert len(results) == 1
        result = results[0]
        assert result.status == "failed"
        assert "Permission denied" in result.error_message

    def test_parse_host_with_ports(self):
        """Test parsing host with open ports."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        xml_data = """
        <host>
            <status state="up"/>
            <address addr="192.168.1.1" addrtype="ipv4"/>
            <ports>
                <port protocol="tcp" portid="80">
                    <state state="open"/>
                    <service name="http" version="Apache 2.4"/>
                </port>
                <port protocol="tcp" portid="443">
                    <state state="open"/>
                    <service name="https"/>
                </port>
            </ports>
        </host>"""

        host_elem = ET.fromstring(xml_data)
        result = adapter._parse_host(host_elem, "tcp_syn")

        assert result is not None
        assert result.target == "192.168.1.1"
        assert result.status == "success"
        assert len(result.findings) == 2  # Two open ports
        assert "open_ports" in result.metadata

    def test_parse_host_with_os_detection(self):
        """Test parsing host with OS detection."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        xml_data = """
        <host>
            <status state="up"/>
            <address addr="192.168.1.1" addrtype="ipv4"/>
            <os>
                <osmatch name="Linux 3.2 - 4.9" accuracy="95"/>
                <osmatch name="Linux 2.6.32" accuracy="90"/>
            </os>
        </host>"""

        host_elem = ET.fromstring(xml_data)
        result = adapter._parse_host(host_elem, "os_detection")

        assert result is not None
        assert "os_detection" in result.metadata
        assert len(result.metadata["os_detection"]) == 2
        
        # Check that findings include OS detection
        os_findings = [f for f in result.findings if f["type"] == "os_detection"]
        assert len(os_findings) == 1
        assert "Linux 3.2 - 4.9" in os_findings[0]["description"]

    def test_parse_host_down(self):
        """Test parsing host that is down."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        xml_data = """
        <host>
            <status state="down"/>
            <address addr="192.168.1.1" addrtype="ipv4"/>
        </host>"""

        host_elem = ET.fromstring(xml_data)
        result = adapter._parse_host(host_elem, "tcp_syn")

        assert result is not None
        assert result.status == "failed"
        assert "down" in result.error_message

    def test_parse_script_results(self):
        """Test parsing script scan results."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        xml_data = """
        <host>
            <status state="up"/>
            <address addr="192.168.1.1" addrtype="ipv4"/>
            <hostscript>
                <script id="smb-vuln-ms17-010" output="VULNERABLE: Remote Code Execution vulnerability in Microsoft SMBv1 servers"/>
                <script id="http-title" output="Apache2 Ubuntu Default Page"/>
            </hostscript>
        </host>"""

        host_elem = ET.fromstring(xml_data)
        result = adapter._parse_host(host_elem, "script_scan")

        assert result is not None
        
        # Check script findings
        script_findings = [f for f in result.findings if f["type"] == "script_result"]
        assert len(script_findings) == 2
        
        # Check vulnerability script has higher severity
        vuln_findings = [f for f in script_findings if "vuln" in f["script_id"]]
        assert len(vuln_findings) == 1
        assert vuln_findings[0]["severity"] == "medium"

    @pytest.mark.asyncio
    async def test_scan_invalid_targets(self):
        """Test scan with invalid targets."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        # All invalid targets
        results = await adapter.scan(["invalid..domain", "999.999.999.999"], "tcp_syn", {})
        assert len(results) == 0

    def test_unsupported_scan_type(self):
        """Test unsupported scan type."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        with pytest.raises(ValueError, match="Unsupported scan type"):
            asyncio.run(adapter.scan(["192.168.1.1"], "invalid_scan", {}))

    def test_comprehensive_scan_options(self):
        """Test comprehensive scan type includes multiple options."""
        config = {"nmap_path": "/usr/bin/nmap"}
        
        with patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            adapter = NmapAdapter(config)

        cmd = adapter._build_nmap_command(["192.168.1.1"], "comprehensive", {})
        
        assert "-sS" in cmd  # SYN scan
        assert "-sV" in cmd  # Service detection
        assert "-O" in cmd   # OS detection
        assert "-sC" in cmd  # Script scan