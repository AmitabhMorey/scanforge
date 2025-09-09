"""
Unit tests for notification service.
"""

import asyncio
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from scanner.models import ScanExecution, ScanJob, ScanResult, User
from scanner.services.notification import NotificationService


@pytest.fixture
def notification_config():
    """Create notification service configuration."""
    return {
        "smtp_server": "smtp.test.com",
        "smtp_port": 587,
        "smtp_username": "test@example.com",
        "smtp_password": "password",
        "notification_recipients": ["admin@example.com", "security@example.com"],
        "notification_max_retries": 2,
        "notification_retry_delay": 1,
        "alert_threshold_critical": True,
        "alert_threshold_high": True,
        "alert_threshold_medium": False,
    }


@pytest.fixture
def notification_service(notification_config):
    """Create notification service instance."""
    return NotificationService(notification_config)


@pytest.fixture
def test_execution():
    """Create test scan execution."""
    user = User(id=1, username="testuser", email="test@example.com")
    job = ScanJob(
        id=1,
        name="Test Scan Job",
        targets='["192.168.1.1"]',
        scan_type="tcp_syn",
        tools='["nmap"]',
        created_by=1,
    )
    job.created_by_user = user
    
    execution = ScanExecution(
        id=1,
        job_id=1,
        status="completed",
        started_at=datetime.utcnow(),
        completed_at=datetime.utcnow(),
        results_count=2,
    )
    execution.job = job
    
    return execution


@pytest.fixture
def test_results():
    """Create test scan results."""
    result1 = ScanResult(
        id=1,
        execution_id=1,
        target="192.168.1.1",
        tool="nmap",
        timestamp=datetime.utcnow(),
        findings='[{"type": "vulnerability", "description": "Critical vulnerability", "severity": "critical", "cve": "CVE-2021-1234"}]',
        severity="critical",
        metadata='{}',
    )
    
    result2 = ScanResult(
        id=2,
        execution_id=1,
        target="192.168.1.1",
        tool="nmap",
        timestamp=datetime.utcnow(),
        findings='[{"type": "open_port", "description": "Port 80 open", "port": 80, "severity": "medium"}]',
        severity="medium",
        metadata='{}',
    )
    
    return [result1, result2]


class TestNotificationService:
    """Test NotificationService class."""

    def test_initialization(self, notification_service, notification_config):
        """Test notification service initialization."""
        assert notification_service.smtp_server == "smtp.test.com"
        assert notification_service.smtp_port == 587
        assert notification_service.smtp_username == "test@example.com"
        assert len(notification_service.notification_recipients) == 2

    def test_is_configured_true(self, notification_service):
        """Test is_configured returns True when properly configured."""
        assert notification_service._is_configured() is True

    def test_is_configured_false(self):
        """Test is_configured returns False when not configured."""
        config = {"smtp_server": "", "smtp_username": "", "smtp_password": ""}
        service = NotificationService(config)
        assert service._is_configured() is False

    def test_analyze_vulnerabilities(self, notification_service, test_results):
        """Test vulnerability analysis."""
        summary = notification_service._analyze_vulnerabilities(test_results)
        
        assert summary["total_results"] == 2
        assert summary["critical_count"] == 1
        assert summary["medium_count"] == 1
        assert summary["high_count"] == 0
        assert len(summary["vulnerabilities"]) == 2

    def test_should_send_alert_critical(self, notification_service, test_results):
        """Test alert threshold for critical vulnerabilities."""
        summary = notification_service._analyze_vulnerabilities(test_results)
        assert notification_service._should_send_alert(summary) is True

    def test_should_send_alert_medium_disabled(self, notification_service):
        """Test alert threshold when medium alerts are disabled."""
        # Create results with only medium severity
        result = ScanResult(
            target="192.168.1.1",
            tool="nmap",
            findings='[{"type": "open_port", "port": 80}]',
            severity="medium",
        )
        
        summary = notification_service._analyze_vulnerabilities([result])
        assert notification_service._should_send_alert(summary) is False

    @pytest.mark.asyncio
    async def test_send_email_success(self, notification_service):
        """Test successful email sending."""
        with patch('aiosmtplib.send') as mock_send:
            mock_send.return_value = None
            
            success = await notification_service._send_email(
                subject="Test Subject",
                body="Test Body",
                recipients=["test@example.com"],
                is_html=False,
            )
            
            assert success is True
            mock_send.assert_called_once()

    @pytest.mark.asyncio
    async def test_send_email_failure_with_retry(self, notification_service):
        """Test email sending with retry on failure."""
        with patch('aiosmtplib.send') as mock_send:
            mock_send.side_effect = Exception("SMTP Error")
            
            success = await notification_service._send_email(
                subject="Test Subject",
                body="Test Body",
                recipients=["test@example.com"],
            )
            
            assert success is False
            assert mock_send.call_count == notification_service.max_retries

    @pytest.mark.asyncio
    async def test_send_email_no_recipients(self, notification_service):
        """Test email sending with no recipients."""
        success = await notification_service._send_email(
            subject="Test Subject",
            body="Test Body",
            recipients=[],
        )
        
        assert success is False

    @pytest.mark.asyncio
    async def test_send_scan_completion_notification(self, notification_service, test_execution, test_results):
        """Test scan completion notification."""
        with patch.object(notification_service, '_send_email') as mock_send:
            mock_send.return_value = True
            
            success = await notification_service.send_scan_completion_notification(
                test_execution, test_results
            )
            
            assert success is True
            mock_send.assert_called_once()
            
            # Check email content
            call_args = mock_send.call_args
            assert "CRITICAL VULNERABILITIES FOUND" in call_args[1]["subject"]
            assert call_args[1]["is_html"] is True

    @pytest.mark.asyncio
    async def test_send_scan_completion_no_alerts(self, notification_service, test_execution):
        """Test scan completion notification with no alertable vulnerabilities."""
        # Create results with only info-level findings
        results = [ScanResult(
            target="192.168.1.1",
            tool="nmap",
            findings='[{"type": "info", "description": "Host is up"}]',
            severity="info",
        )]
        
        with patch.object(notification_service, '_send_email') as mock_send:
            success = await notification_service.send_scan_completion_notification(
                test_execution, results
            )
            
            assert success is True
            mock_send.assert_not_called()  # No email should be sent

    @pytest.mark.asyncio
    async def test_send_vulnerability_alert(self, notification_service):
        """Test vulnerability alert sending."""
        vulnerabilities = [
            {
                "target": "192.168.1.1",
                "severity": "critical",
                "type": "vulnerability",
                "description": "Critical vulnerability found",
                "details": {"cve": "CVE-2021-1234"},
            }
        ]
        
        with patch.object(notification_service, '_send_email') as mock_send:
            mock_send.return_value = True
            
            success = await notification_service.send_vulnerability_alert(
                vulnerabilities, "192.168.1.1"
            )
            
            assert success is True
            mock_send.assert_called_once()
            
            # Check email content
            call_args = mock_send.call_args
            assert "CRITICAL SECURITY ALERT" in call_args[1]["subject"]

    @pytest.mark.asyncio
    async def test_send_vulnerability_alert_no_high_severity(self, notification_service):
        """Test vulnerability alert with no high-severity vulnerabilities."""
        vulnerabilities = [
            {
                "target": "192.168.1.1",
                "severity": "low",
                "type": "info",
                "description": "Low severity finding",
            }
        ]
        
        with patch.object(notification_service, '_send_email') as mock_send:
            success = await notification_service.send_vulnerability_alert(
                vulnerabilities, "192.168.1.1"
            )
            
            assert success is True
            mock_send.assert_not_called()  # No email should be sent

    @pytest.mark.asyncio
    async def test_send_scan_failure_notification(self, notification_service, test_execution):
        """Test scan failure notification."""
        test_execution.status = "failed"
        error_message = "Scan failed due to network timeout"
        
        with patch.object(notification_service, '_send_email') as mock_send:
            mock_send.return_value = True
            
            success = await notification_service.send_scan_failure_notification(
                test_execution, error_message
            )
            
            assert success is True
            mock_send.assert_called_once()
            
            # Check email content
            call_args = mock_send.call_args
            assert "Scan Failed" in call_args[1]["subject"]
            assert error_message in call_args[1]["body"]

    @pytest.mark.asyncio
    async def test_send_system_alert(self, notification_service):
        """Test system alert sending."""
        with patch.object(notification_service, '_send_email') as mock_send:
            mock_send.return_value = True
            
            success = await notification_service.send_system_alert(
                alert_type="error",
                message="Database connection failed",
                details={"error_code": "DB001", "timestamp": "2023-12-01T10:00:00"},
            )
            
            assert success is True
            mock_send.assert_called_once()
            
            # Check email content
            call_args = mock_send.call_args
            assert "System Alert: ERROR" in call_args[1]["subject"]

    @pytest.mark.asyncio
    async def test_notification_not_configured(self):
        """Test notifications when SMTP is not configured."""
        config = {"smtp_server": "", "notification_recipients": []}
        service = NotificationService(config)
        
        success = await service.send_system_alert("info", "Test message")
        assert success is False

    @pytest.mark.asyncio
    async def test_email_template_generation(self, notification_service, test_execution, test_results):
        """Test email template generation."""
        vulnerability_summary = notification_service._analyze_vulnerabilities(test_results)
        
        email_body = await notification_service._generate_scan_completion_email(
            test_execution, test_results, vulnerability_summary
        )
        
        assert isinstance(email_body, str)
        assert "<html>" in email_body
        assert test_execution.job.name in email_body
        assert "Critical:" in email_body
        assert str(vulnerability_summary["critical_count"]) in email_body

    @pytest.mark.asyncio
    async def test_vulnerability_alert_template(self, notification_service):
        """Test vulnerability alert email template."""
        vulnerabilities = [
            {
                "target": "192.168.1.1",
                "severity": "critical",
                "type": "vulnerability",
                "description": "Critical vulnerability",
                "tool": "nmap",
                "details": {"cve": "CVE-2021-1234", "port": 80},
            }
        ]
        
        email_body = await notification_service._generate_vulnerability_alert_email(
            vulnerabilities, "192.168.1.1"
        )
        
        assert isinstance(email_body, str)
        assert "<html>" in email_body
        assert "SECURITY ALERT" in email_body
        assert "192.168.1.1" in email_body
        assert "CVE-2021-1234" in email_body

    def test_alert_thresholds_configuration(self):
        """Test alert threshold configuration."""
        config = {
            "smtp_server": "smtp.test.com",
            "smtp_username": "test@example.com",
            "smtp_password": "password",
            "notification_recipients": ["admin@example.com"],
            "alert_threshold_critical": True,
            "alert_threshold_high": False,
            "alert_threshold_medium": True,
            "alert_threshold_low": False,
            "alert_threshold_info": False,
        }
        
        service = NotificationService(config)
        
        assert service.alert_thresholds["critical"] is True
        assert service.alert_thresholds["high"] is False
        assert service.alert_thresholds["medium"] is True
        assert service.alert_thresholds["low"] is False
        assert service.alert_thresholds["info"] is False