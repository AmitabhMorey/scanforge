"""
Unit tests for error handling and logging utilities.
"""

import logging
from unittest.mock import MagicMock, patch

import pytest

from scanner.utils.exceptions import (
    AuthenticationException,
    ConfigurationException,
    DatabaseException,
    NmapException,
    NotificationException,
    RateLimitException,
    ScanAdapterException,
    ScannerException,
    SchedulerException,
    ShodanException,
    ValidationException,
)
from scanner.utils.logging import AuditLogger, log_exception, log_performance_metric


class TestScannerExceptions:
    """Test custom exception hierarchy."""

    def test_scanner_exception_base(self):
        """Test base ScannerException."""
        exception = ScannerException(
            message="Test error",
            error_code="TEST001",
            details={"key": "value"}
        )
        
        assert str(exception) == "Test error"
        assert exception.message == "Test error"
        assert exception.error_code == "TEST001"
        assert exception.details == {"key": "value"}
        
        exception_dict = exception.to_dict()
        assert exception_dict["error_type"] == "ScannerException"
        assert exception_dict["message"] == "Test error"
        assert exception_dict["error_code"] == "TEST001"
        assert exception_dict["details"] == {"key": "value"}

    def test_scan_adapter_exception(self):
        """Test ScanAdapterException."""
        exception = ScanAdapterException(
            message="Adapter failed",
            adapter_name="test_adapter",
            error_code="ADAPTER001"
        )
        
        assert exception.adapter_name == "test_adapter"
        assert exception.details["adapter_name"] == "test_adapter"

    def test_nmap_exception(self):
        """Test NmapException."""
        exception = NmapException(
            message="Nmap scan failed",
            error_code="NMAP001"
        )
        
        assert exception.adapter_name == "nmap"
        assert exception.details["adapter_name"] == "nmap"

    def test_shodan_exception(self):
        """Test ShodanException."""
        exception = ShodanException(
            message="Shodan API error",
            error_code="SHODAN001"
        )
        
        assert exception.adapter_name == "shodan"
        assert exception.details["adapter_name"] == "shodan"

    def test_configuration_exception(self):
        """Test ConfigurationException."""
        exception = ConfigurationException(
            message="Invalid configuration",
            config_key="smtp_server",
            error_code="CONFIG001"
        )
        
        assert exception.config_key == "smtp_server"
        assert exception.details["config_key"] == "smtp_server"

    def test_authentication_exception(self):
        """Test AuthenticationException."""
        exception = AuthenticationException(
            message="Authentication failed",
            user_id=123,
            error_code="AUTH001"
        )
        
        assert exception.user_id == 123
        assert exception.details["user_id"] == 123

    def test_database_exception(self):
        """Test DatabaseException."""
        exception = DatabaseException(
            message="Database connection failed",
            operation="SELECT",
            error_code="DB001"
        )
        
        assert exception.operation == "SELECT"
        assert exception.details["operation"] == "SELECT"

    def test_scheduler_exception(self):
        """Test SchedulerException."""
        exception = SchedulerException(
            message="Job scheduling failed",
            job_id="job_123",
            error_code="SCHED001"
        )
        
        assert exception.job_id == "job_123"
        assert exception.details["job_id"] == "job_123"

    def test_notification_exception(self):
        """Test NotificationException."""
        exception = NotificationException(
            message="Email sending failed",
            notification_type="email",
            error_code="NOTIFY001"
        )
        
        assert exception.notification_type == "email"
        assert exception.details["notification_type"] == "email"

    def test_validation_exception(self):
        """Test ValidationException."""
        exception = ValidationException(
            message="Invalid input",
            field_name="email",
            field_value="invalid-email",
            error_code="VALID001"
        )
        
        assert exception.field_name == "email"
        assert exception.field_value == "invalid-email"
        assert exception.details["field_name"] == "email"
        assert exception.details["field_value"] == "invalid-email"

    def test_rate_limit_exception(self):
        """Test RateLimitException."""
        exception = RateLimitException(
            message="Rate limit exceeded",
            retry_after=60,
            error_code="RATE001"
        )
        
        assert exception.retry_after == 60
        assert exception.details["retry_after"] == 60


class TestAuditLogger:
    """Test AuditLogger class."""

    @pytest.fixture
    def audit_logger(self):
        """Create audit logger instance."""
        return AuditLogger()

    def test_log_user_action_success(self, audit_logger):
        """Test logging successful user action."""
        with patch.object(audit_logger.logger, 'log') as mock_log:
            audit_logger.log_user_action(
                user_id=123,
                username="testuser",
                action="create_scan",
                resource_type="scan_job",
                resource_id="scan_456",
                details={"targets": ["192.168.1.1"]},
                success=True,
            )
            
            mock_log.assert_called_once()
            call_args = mock_log.call_args
            
            assert call_args[0][0] == logging.INFO  # Log level
            assert "User action: create_scan" in call_args[0][1]  # Message
            
            extra_data = call_args[1]["extra"]
            assert extra_data["event_type"] == "user_action"
            assert extra_data["user_id"] == 123
            assert extra_data["username"] == "testuser"
            assert extra_data["action"] == "create_scan"
            assert extra_data["resource_type"] == "scan_job"
            assert extra_data["resource_id"] == "scan_456"
            assert extra_data["success"] is True

    def test_log_user_action_failure(self, audit_logger):
        """Test logging failed user action."""
        with patch.object(audit_logger.logger, 'log') as mock_log:
            audit_logger.log_user_action(
                user_id=123,
                username="testuser",
                action="delete_scan",
                resource_type="scan_job",
                success=False,
            )
            
            mock_log.assert_called_once()
            call_args = mock_log.call_args
            
            assert call_args[0][0] == logging.WARNING  # Log level for failures
            assert call_args[1]["extra"]["success"] is False

    def test_log_system_event(self, audit_logger):
        """Test logging system event."""
        with patch.object(audit_logger.logger, 'log') as mock_log:
            audit_logger.log_system_event(
                event_type="startup",
                message="Application started",
                details={"version": "1.0.0"},
                severity="info",
            )
            
            mock_log.assert_called_once()
            call_args = mock_log.call_args
            
            assert call_args[0][0] == logging.INFO
            assert call_args[0][1] == "Application started"
            
            extra_data = call_args[1]["extra"]
            assert extra_data["event_type"] == "system_event"
            assert extra_data["system_event_type"] == "startup"
            assert extra_data["severity"] == "info"
            assert extra_data["details"]["version"] == "1.0.0"

    def test_log_security_event(self, audit_logger):
        """Test logging security event."""
        with patch.object(audit_logger.logger, 'warning') as mock_warning:
            audit_logger.log_security_event(
                event_type="failed_login",
                message="Failed login attempt",
                user_id=123,
                ip_address="192.168.1.100",
                details={"attempts": 3},
            )
            
            mock_warning.assert_called_once()
            call_args = mock_warning.call_args
            
            assert call_args[0][0] == "Failed login attempt"
            
            extra_data = call_args[1]["extra"]
            assert extra_data["event_type"] == "security_event"
            assert extra_data["security_event_type"] == "failed_login"
            assert extra_data["user_id"] == 123
            assert extra_data["ip_address"] == "192.168.1.100"
            assert extra_data["details"]["attempts"] == 3


class TestLoggingUtilities:
    """Test logging utility functions."""

    def test_log_exception(self):
        """Test exception logging utility."""
        logger = MagicMock()
        exception = ValueError("Test error")
        context = {"operation": "test"}
        
        log_exception(logger, exception, context, user_id=123)
        
        logger.error.assert_called_once()
        call_args = logger.error.call_args
        
        assert "Exception occurred: ValueError" in call_args[0][0]
        
        extra_data = call_args[1]["extra"]
        assert extra_data["exception_type"] == "ValueError"
        assert extra_data["exception_message"] == "Test error"
        assert extra_data["context"] == {"operation": "test"}
        assert extra_data["user_id"] == 123
        assert call_args[1]["exc_info"] is True

    def test_log_exception_with_custom_exception(self):
        """Test logging custom scanner exception."""
        logger = MagicMock()
        exception = ScannerException(
            message="Custom error",
            error_code="TEST001",
            details={"key": "value"}
        )
        
        log_exception(logger, exception)
        
        logger.error.assert_called_once()
        call_args = logger.error.call_args
        
        extra_data = call_args[1]["extra"]
        assert extra_data["exception_type"] == "ScannerException"
        assert extra_data["error_code"] == "TEST001"
        assert extra_data["details"] == {"key": "value"}

    def test_log_performance_metric(self):
        """Test performance metric logging."""
        with patch('logging.getLogger') as mock_get_logger:
            mock_logger = MagicMock()
            mock_get_logger.return_value = mock_logger
            
            log_performance_metric(
                operation="scan_execution",
                duration=45.5,
                details={"targets": 5, "tool": "nmap"}
            )
            
            mock_get_logger.assert_called_with('scanner.performance')
            mock_logger.info.assert_called_once()
            
            call_args = mock_logger.info.call_args
            assert "Performance metric: scan_execution" in call_args[0][0]
            
            extra_data = call_args[1]["extra"]
            assert extra_data["event_type"] == "performance_metric"
            assert extra_data["operation"] == "scan_execution"
            assert extra_data["duration_seconds"] == 45.5
            assert extra_data["details"]["targets"] == 5
            assert extra_data["details"]["tool"] == "nmap"

    def test_severity_level_mapping(self):
        """Test severity level mapping in system events."""
        audit_logger = AuditLogger()
        
        severity_tests = [
            ("debug", logging.DEBUG),
            ("info", logging.INFO),
            ("warning", logging.WARNING),
            ("error", logging.ERROR),
            ("critical", logging.CRITICAL),
            ("unknown", logging.INFO),  # Default
        ]
        
        for severity, expected_level in severity_tests:
            with patch.object(audit_logger.logger, 'log') as mock_log:
                audit_logger.log_system_event(
                    event_type="test",
                    message="Test message",
                    severity=severity,
                )
                
                mock_log.assert_called_once()
                actual_level = mock_log.call_args[0][0]
                assert actual_level == expected_level, f"Severity {severity} should map to level {expected_level}"