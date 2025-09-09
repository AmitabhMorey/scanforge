"""
Structured logging configuration and utilities.
"""

import json
import logging
import logging.handlers
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

import structlog
from pythonjsonlogger import jsonlogger

from scanner.config import get_settings


class StructuredFormatter(jsonlogger.JsonFormatter):
    """Custom JSON formatter for structured logging."""
    
    def add_fields(self, log_record: Dict[str, Any], record: logging.LogRecord, message_dict: Dict[str, Any]) -> None:
        """Add custom fields to log record."""
        super().add_fields(log_record, record, message_dict)
        
        # Add timestamp
        log_record['timestamp'] = datetime.utcnow().isoformat()
        
        # Add service information
        log_record['service'] = 'network-scanner'
        log_record['version'] = '1.0.0'
        
        # Add level name
        log_record['level'] = record.levelname
        
        # Add module information
        log_record['module'] = record.module
        log_record['function'] = record.funcName
        log_record['line'] = record.lineno
        
        # Add process information
        log_record['process_id'] = record.process
        log_record['thread_id'] = record.thread


class AuditLogger:
    """Specialized logger for audit events."""
    
    def __init__(self):
        """Initialize audit logger."""
        self.logger = logging.getLogger('scanner.audit')
        
    def log_user_action(
        self,
        user_id: int,
        username: str,
        action: str,
        resource_type: str,
        resource_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        success: bool = True,
    ) -> None:
        """
        Log user action for audit trail.
        
        Args:
            user_id: User ID
            username: Username
            action: Action performed
            resource_type: Type of resource affected
            resource_id: ID of the resource
            details: Additional details
            success: Whether the action was successful
        """
        audit_data = {
            'event_type': 'user_action',
            'user_id': user_id,
            'username': username,
            'action': action,
            'resource_type': resource_type,
            'resource_id': resource_id,
            'success': success,
            'details': details or {},
        }
        
        level = logging.INFO if success else logging.WARNING
        self.logger.log(level, f"User action: {action}", extra=audit_data)
    
    def log_system_event(
        self,
        event_type: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
        severity: str = 'info',
    ) -> None:
        """
        Log system event.
        
        Args:
            event_type: Type of system event
            message: Event message
            details: Additional details
            severity: Event severity
        """
        audit_data = {
            'event_type': 'system_event',
            'system_event_type': event_type,
            'severity': severity,
            'details': details or {},
        }
        
        level_mapping = {
            'debug': logging.DEBUG,
            'info': logging.INFO,
            'warning': logging.WARNING,
            'error': logging.ERROR,
            'critical': logging.CRITICAL,
        }
        
        level = level_mapping.get(severity.lower(), logging.INFO)
        self.logger.log(level, message, extra=audit_data)
    
    def log_security_event(
        self,
        event_type: str,
        message: str,
        user_id: Optional[int] = None,
        ip_address: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Log security-related event.
        
        Args:
            event_type: Type of security event
            message: Event message
            user_id: User ID involved
            ip_address: IP address involved
            details: Additional details
        """
        audit_data = {
            'event_type': 'security_event',
            'security_event_type': event_type,
            'user_id': user_id,
            'ip_address': ip_address,
            'details': details or {},
        }
        
        self.logger.warning(message, extra=audit_data)


def setup_logging() -> None:
    """Set up structured logging configuration."""
    settings = get_settings()
    
    # Create logs directory
    log_dir = Path("logs")
    log_dir.mkdir(exist_ok=True)
    
    # Configure structlog
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.UnicodeDecoder(),
            structlog.processors.JSONRenderer()
        ],
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )
    
    # Configure root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, settings.log_level.upper()))
    
    # Remove existing handlers
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)
    
    # Console handler with structured formatting
    console_handler = logging.StreamHandler(sys.stdout)
    console_formatter = StructuredFormatter(
        '%(timestamp)s %(level)s %(name)s %(message)s'
    )
    console_handler.setFormatter(console_formatter)
    root_logger.addHandler(console_handler)
    
    # File handler for application logs
    app_file_handler = logging.handlers.RotatingFileHandler(
        log_dir / "scanner.log",
        maxBytes=10 * 1024 * 1024,  # 10MB
        backupCount=5
    )
    app_file_handler.setFormatter(console_formatter)
    root_logger.addHandler(app_file_handler)
    
    # Separate file handler for audit logs
    audit_logger = logging.getLogger('scanner.audit')
    audit_file_handler = logging.handlers.RotatingFileHandler(
        log_dir / "audit.log",
        maxBytes=10 * 1024 * 1024,  # 10MB
        backupCount=10
    )
    audit_file_handler.setFormatter(console_formatter)
    audit_logger.addHandler(audit_file_handler)
    audit_logger.setLevel(logging.INFO)
    
    # Error file handler for errors and above
    error_file_handler = logging.handlers.RotatingFileHandler(
        log_dir / "errors.log",
        maxBytes=10 * 1024 * 1024,  # 10MB
        backupCount=5
    )
    error_file_handler.setLevel(logging.ERROR)
    error_file_handler.setFormatter(console_formatter)
    root_logger.addHandler(error_file_handler)
    
    # Configure third-party loggers
    logging.getLogger("uvicorn").setLevel(logging.INFO)
    logging.getLogger("fastapi").setLevel(logging.INFO)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
    logging.getLogger("apscheduler").setLevel(logging.INFO)


def get_logger(name: str) -> structlog.BoundLogger:
    """
    Get a structured logger instance.
    
    Args:
        name: Logger name
        
    Returns:
        Structured logger instance
    """
    return structlog.get_logger(name)


def log_exception(
    logger: logging.Logger,
    exception: Exception,
    context: Optional[Dict[str, Any]] = None,
    user_id: Optional[int] = None,
) -> None:
    """
    Log exception with context information.
    
    Args:
        logger: Logger instance
        exception: Exception to log
        context: Additional context information
        user_id: User ID if applicable
    """
    error_data = {
        'exception_type': type(exception).__name__,
        'exception_message': str(exception),
        'context': context or {},
    }
    
    if user_id:
        error_data['user_id'] = user_id
    
    # Add custom exception details if available
    if hasattr(exception, 'to_dict'):
        error_data.update(exception.to_dict())
    
    logger.error(
        f"Exception occurred: {type(exception).__name__}",
        extra=error_data,
        exc_info=True
    )


def log_performance_metric(
    operation: str,
    duration: float,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """
    Log performance metric.
    
    Args:
        operation: Operation name
        duration: Duration in seconds
        details: Additional details
    """
    perf_logger = logging.getLogger('scanner.performance')
    
    metric_data = {
        'event_type': 'performance_metric',
        'operation': operation,
        'duration_seconds': duration,
        'details': details or {},
    }
    
    perf_logger.info(f"Performance metric: {operation}", extra=metric_data)


class LoggingContextManager:
    """Context manager for adding logging context."""
    
    def __init__(self, logger: structlog.BoundLogger, **context):
        """
        Initialize logging context manager.
        
        Args:
            logger: Structured logger
            **context: Context key-value pairs
        """
        self.logger = logger
        self.context = context
        self.bound_logger = None
    
    def __enter__(self) -> structlog.BoundLogger:
        """Enter context and bind logger with context."""
        self.bound_logger = self.logger.bind(**self.context)
        return self.bound_logger
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Exit context."""
        if exc_type is not None:
            self.bound_logger.error(
                "Exception in logging context",
                exception_type=exc_type.__name__,
                exception_message=str(exc_val),
                exc_info=True
            )


def with_logging_context(logger: structlog.BoundLogger, **context):
    """
    Create logging context manager.
    
    Args:
        logger: Structured logger
        **context: Context key-value pairs
        
    Returns:
        LoggingContextManager instance
    """
    return LoggingContextManager(logger, **context)