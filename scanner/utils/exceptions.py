"""
Custom exception hierarchy for the scanner system.
"""

from typing import Any, Dict, Optional


class ScannerException(Exception):
    """Base exception for scanner system."""
    
    def __init__(
        self, 
        message: str, 
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize scanner exception.
        
        Args:
            message: Error message
            error_code: Optional error code
            details: Optional additional details
        """
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        """Convert exception to dictionary."""
        return {
            "error_type": self.__class__.__name__,
            "message": self.message,
            "error_code": self.error_code,
            "details": self.details,
        }


class ScanAdapterException(ScannerException):
    """Exceptions from scan adapters."""
    
    def __init__(
        self, 
        message: str, 
        adapter_name: str,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize scan adapter exception.
        
        Args:
            message: Error message
            adapter_name: Name of the adapter that failed
            error_code: Optional error code
            details: Optional additional details
        """
        super().__init__(message, error_code, details)
        self.adapter_name = adapter_name
        self.details["adapter_name"] = adapter_name


class NmapException(ScanAdapterException):
    """Nmap-specific exceptions."""
    
    def __init__(
        self, 
        message: str, 
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        super().__init__(message, "nmap", error_code, details)


class ShodanException(ScanAdapterException):
    """Shodan-specific exceptions."""
    
    def __init__(
        self, 
        message: str, 
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        super().__init__(message, "shodan", error_code, details)


class ConfigurationException(ScannerException):
    """Configuration-related exceptions."""
    
    def __init__(
        self, 
        message: str, 
        config_key: Optional[str] = None,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize configuration exception.
        
        Args:
            message: Error message
            config_key: Configuration key that caused the error
            error_code: Optional error code
            details: Optional additional details
        """
        super().__init__(message, error_code, details)
        self.config_key = config_key
        if config_key:
            self.details["config_key"] = config_key


class AuthenticationException(ScannerException):
    """Authentication and authorization exceptions."""
    
    def __init__(
        self, 
        message: str, 
        user_id: Optional[int] = None,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize authentication exception.
        
        Args:
            message: Error message
            user_id: User ID involved in the error
            error_code: Optional error code
            details: Optional additional details
        """
        super().__init__(message, error_code, details)
        self.user_id = user_id
        if user_id:
            self.details["user_id"] = user_id


class DatabaseException(ScannerException):
    """Database-related exceptions."""
    
    def __init__(
        self, 
        message: str, 
        operation: Optional[str] = None,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize database exception.
        
        Args:
            message: Error message
            operation: Database operation that failed
            error_code: Optional error code
            details: Optional additional details
        """
        super().__init__(message, error_code, details)
        self.operation = operation
        if operation:
            self.details["operation"] = operation


class SchedulerException(ScannerException):
    """Scheduler-related exceptions."""
    
    def __init__(
        self, 
        message: str, 
        job_id: Optional[str] = None,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize scheduler exception.
        
        Args:
            message: Error message
            job_id: Scheduler job ID that caused the error
            error_code: Optional error code
            details: Optional additional details
        """
        super().__init__(message, error_code, details)
        self.job_id = job_id
        if job_id:
            self.details["job_id"] = job_id


class NotificationException(ScannerException):
    """Notification-related exceptions."""
    
    def __init__(
        self, 
        message: str, 
        notification_type: Optional[str] = None,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize notification exception.
        
        Args:
            message: Error message
            notification_type: Type of notification that failed
            error_code: Optional error code
            details: Optional additional details
        """
        super().__init__(message, error_code, details)
        self.notification_type = notification_type
        if notification_type:
            self.details["notification_type"] = notification_type


class ValidationException(ScannerException):
    """Input validation exceptions."""
    
    def __init__(
        self, 
        message: str, 
        field_name: Optional[str] = None,
        field_value: Optional[Any] = None,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize validation exception.
        
        Args:
            message: Error message
            field_name: Name of the field that failed validation
            field_value: Value that failed validation
            error_code: Optional error code
            details: Optional additional details
        """
        super().__init__(message, error_code, details)
        self.field_name = field_name
        self.field_value = field_value
        if field_name:
            self.details["field_name"] = field_name
        if field_value is not None:
            self.details["field_value"] = str(field_value)


class RateLimitException(ScannerException):
    """Rate limiting exceptions."""
    
    def __init__(
        self, 
        message: str, 
        retry_after: Optional[int] = None,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize rate limit exception.
        
        Args:
            message: Error message
            retry_after: Seconds to wait before retrying
            error_code: Optional error code
            details: Optional additional details
        """
        super().__init__(message, error_code, details)
        self.retry_after = retry_after
        if retry_after:
            self.details["retry_after"] = retry_after


class ResourceException(ScannerException):
    """Resource-related exceptions (memory, disk, etc.)."""
    
    def __init__(
        self, 
        message: str, 
        resource_type: Optional[str] = None,
        error_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        """
        Initialize resource exception.
        
        Args:
            message: Error message
            resource_type: Type of resource that caused the error
            error_code: Optional error code
            details: Optional additional details
        """
        super().__init__(message, error_code, details)
        self.resource_type = resource_type
        if resource_type:
            self.details["resource_type"] = resource_type